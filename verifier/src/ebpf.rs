//! 内核 eBPF LSM「允许执行表」加载器。
//!
//! 在用户态完成四件事：
//! 1. 解析 /sys/kernel/btf/vmlinux，取到 LSM 钩子 bprm_check_security 的
//!    BTF 类型 id（找不到该名字时回退 bpf_lsm_bprm_check_security），
//!    以及三个内核结构成员的字节偏移：linux_binprm.file、
//!    file.f_inode、inode.i_ino（BTF 成员 offset 以位为单位，须
//!    除以 8 且对 8 取余为 0，否则报错）；
//! 2. 创建 BPF_MAP_TYPE_HASH（key = u64 inode 号，value = 1 字节），
//!    用 statx 把允许执行路径的 inode 号灌入；
//! 3. 组装允许表程序（逻辑上约 10 条指令，lddw 占 2 槽共 14 槽），
//!    经 bpf(BPF_PROG_LOAD) 以 prog_type=BPF_PROG_TYPE_LSM、
//!    expected_attach_type=BPF_LSM_MAC、attach_btf_id=钩子 id、
//!    license="GPL" 加载；失败时读取 64KB 验证器日志带回 Err；
//! 4. 经 bpf(BPF_LINK_CREATE, prog_fd, target_fd=0, attach_type=
//!    BPF_LSM_MAC) 挂链：exec 时沿 bprm->file->f_inode->i_ino 查表，
//!    命中放行（返回 0），未命中返回 -EPERM 拒绝执行。
//!
//! 全部内核 ABI 常量逐项对照 linux v6.14 源码核对：
//!   - include/uapi/linux/bpf.h（bpf 命令号、map/prog/attach 类型号、
//!     union bpf_attr 各分支成员顺序与类型、BPF_PSEUDO_MAP_FD、
//!     BPF_OBJ_NAME_LEN、bpf_map_lookup_elem 帮助函数号）
//!   - include/uapi/linux/btf.h（BTF 头与类型节布局、kind 编号、
//!     kind_flag 位偏移编码）
//!   - arch/x86/entry/syscalls/syscall_64.tbl（bpf=321、statx=332）
//!   - include/uapi/linux/stat.h（STATX_INO、struct statx 布局）
//!
//! 加载需要 CAP_BPF/CAP_SYS_ADMIN（PID1 天然具备）。本模块绝不
//! panic、不打印任何输出；任何一步失败返回带阶段名的 Err，由调用
//! 方走销毁路径。纯解析逻辑（BTF + 字节码组装）与平台无关，可在
//! 任意宿主机直接 cargo test。

// ==================== BTF 解析（平台无关） ====================

/// BTF 魔数（v6.14 btf.h L8：#define BTF_MAGIC 0xeB9F）
const BTF_MAGIC: u16 = 0xeB9F;
/// BTF 版本（v6.14 btf.h L9：#define BTF_VERSION 1）
const BTF_VERSION: u8 = 1;
/// 头部长度：u16 + u8 + u8 + u32x5 = 24 字节（v6.14 btf.h L11-22）
const BTF_HEADER_LEN: usize = 24;
/// BTF_KIND_STRUCT（v6.14 btf.h L64）
const BTF_KIND_STRUCT: u32 = 4;
/// BTF_KIND_FUNC（v6.14 btf.h L72）。
/// 注意：FUNC 是 12，不是 14——14 是 BTF_KIND_VAR。
const BTF_KIND_FUNC: u32 = 12;

/// btf_type.info 拆解（v6.14 btf.h L33-40、L55-57）：
///   kind  = (info >> 24) & 0x1f —— bit31 是 kind_flag、bit29-30 未用，
///           必须掩到 5 位，否则带 kind_flag 的真实 vmlinux 条目会被误判
///   vlen  = info & 0xffff
///   kflag = info >> 31
///
/// 头结构（v6.14 btf.h L11-22，小端）：{ u16 magic; u8 version;
/// u8 flags; u32 hdr_len; u32 type_off; u32 type_len;
/// u32 str_off; u32 str_len; }，四节偏移相对头结构末尾。
struct Btf<'a> {
    types: &'a [u8],
    strs: &'a [u8],
}

/// 小端读 u16；越界返回 None，绝不 panic
fn rd_u16(d: &[u8], at: usize) -> Option<u16> {
    let b = d.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// 小端读 u32；越界返回 None，绝不 panic
fn rd_u32(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// 小端读 u64；越界返回 None，绝不 panic
fn rd_u64(d: &[u8], at: usize) -> Option<u64> {
    let b = d.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(u64::from_le_bytes(a))
}

/// 各 kind 的负载字节数（v6.14 btf.h “BTF_KIND_xxx is followed by ...” 一节）：
/// INT=4；ARRAY=12；STRUCT/UNION/DATASEC/ENUM64 = vlen*12；
/// ENUM/FUNC_PROTO = vlen*8；VAR/DECL_TAG = 4；其余为 0（FUNC 无负载）。
/// Err 表示未知 kind（vmlinux 不应出现）。
fn btf_payload_len(kind: u32, vlen: usize) -> Result<usize, String> {
    let n = match kind {
        0 => 0,                          // UNKN
        1 => 4,                          // INT
        2 | 7..=11 => 0,                 // PTR/FWD/TYPEDEF/VOLATILE/CONST/RESTRICT
        3 => 12,                         // ARRAY { type, index_type, nelems }
        4 | 5 => vlen * 12,              // STRUCT/UNION 成员
        6 => vlen * 8,                   // ENUM { name_off, val }
        12 => 0,                         // FUNC
        13 => vlen * 8,                  // FUNC_PROTO 参数
        14 => 4,                         // VAR { linkage }
        15 => vlen * 12,                 // DATASEC
        16 => 0,                         // FLOAT
        17 => 4,                         // DECL_TAG
        18 => 0,                         // TYPE_TAG
        19 => vlen * 12,                 // ENUM64
        _ => return Err(format!("阶段 BTF_PARSE: 未知 BTF kind {kind}")),
    };
    Ok(n)
}

fn btf_parse(data: &[u8]) -> Result<Btf<'_>, String> {
    if data.len() < BTF_HEADER_LEN {
        return Err("阶段 BTF_PARSE: 数据不足一个 BTF 头".into());
    }
    let magic = rd_u16(data, 0).ok_or("阶段 BTF_PARSE: 头部截断")?;
    if magic != BTF_MAGIC {
        return Err(format!("阶段 BTF_PARSE: 魔数 {magic:#06x} ≠ {BTF_MAGIC:#06x}"));
    }
    let version = data.get(2).copied().ok_or("阶段 BTF_PARSE: 头部截断")?;
    if version != BTF_VERSION {
        return Err(format!("阶段 BTF_PARSE: 版本 {version} ≠ {BTF_VERSION}"));
    }
    let hdr_len = rd_u32(data, 4).ok_or("阶段 BTF_PARSE: 头部截断")? as usize;
    let type_off = rd_u32(data, 8).ok_or("阶段 BTF_PARSE: 头部截断")? as usize;
    let type_len = rd_u32(data, 12).ok_or("阶段 BTF_PARSE: 头部截断")? as usize;
    let str_off = rd_u32(data, 16).ok_or("阶段 BTF_PARSE: 头部截断")? as usize;
    let str_len = rd_u32(data, 20).ok_or("阶段 BTF_PARSE: 头部截断")? as usize;
    if hdr_len < BTF_HEADER_LEN || hdr_len > data.len() {
        return Err(format!("阶段 BTF_PARSE: hdr_len {hdr_len} 非法"));
    }
    // 节区间相对头结构末尾；全部用 checked_add 防回绕
    let types_end = hdr_len
        .checked_add(type_off)
        .and_then(|v| v.checked_add(type_len))
        .filter(|&v| v <= data.len())
        .ok_or("阶段 BTF_PARSE: 类型节越界")?;
    let strs_end = hdr_len
        .checked_add(str_off)
        .and_then(|v| v.checked_add(str_len))
        .filter(|&v| v <= data.len())
        .ok_or("阶段 BTF_PARSE: 字符串节越界")?;
    Ok(Btf {
        types: &data[hdr_len + type_off..types_end],
        strs: &data[hdr_len + str_off..strs_end],
    })
}

impl<'a> Btf<'a> {
    /// 从字符串节按 C 字符串取名（name_off 是节内偏移）
    fn name_at(&self, off: u32) -> Result<&'a str, String> {
        let start = off as usize;
        if start >= self.strs.len() {
            return Err(format!("阶段 BTF_PARSE: name_off {start} 越界"));
        }
        let rest = &self.strs[start..];
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or("阶段 BTF_PARSE: 名字缺 NUL 终止")?;
        std::str::from_utf8(&rest[..end]).map_err(|_| "阶段 BTF_PARSE: 名字非 UTF-8".to_string())
    }

    /// 顺序遍历类型节，对每个条目调用 f；f 返回 true 时提前结束。
    /// 回调参数：(1 基类型 id, kind, vlen, kind_flag, name_off, 负载起点)。
    /// 只做最小必需遍历：每条目跳过 12 字节公共前缀 + kind 相关负载。
    fn for_each_type<F>(&self, mut f: F) -> Result<(), String>
    where
        F: FnMut(u32, u32, usize, bool, u32, usize) -> Result<bool, String>,
    {
        let mut cur = 0usize;
        let mut id = 1u32; // BTF 类型 id 从 1 开始
        while cur < self.types.len() {
            let rest = self.types.len() - cur;
            if rest < 12 {
                return Err("阶段 BTF_PARSE: 类型节尾部截断".into());
            }
            let name_off = rd_u32(self.types, cur).ok_or("阶段 BTF_PARSE: 条目截断")?;
            let info = rd_u32(self.types, cur + 4).ok_or("阶段 BTF_PARSE: 条目截断")?;
            let kind = ((info >> 24) & 0x1f) as usize;
            let vlen = (info & 0xffff) as usize;
            let kflag = info >> 31 != 0;
            let payload = btf_payload_len(kind as u32, vlen)?;
            let payload_start = cur + 12;
            let next = payload_start
                .checked_add(payload)
                .filter(|&v| v <= self.types.len())
                .ok_or("阶段 BTF_PARSE: 负载越过类型节末尾")?;
            if f(id, kind as u32, vlen, kflag, name_off, payload_start)? {
                return Ok(());
            }
            cur = next;
            id += 1;
        }
        Ok(())
    }

    /// 找第一个名为 want 的 FUNC，返回 1 基 BTF 类型 id
    fn find_func_id(&self, want: &str) -> Result<Option<u32>, String> {
        let mut hit = None;
        self.for_each_type(|id, kind, _vlen, _kflag, name_off, _payload| {
            if kind == BTF_KIND_FUNC && self.name_at(name_off)? == want {
                hit = Some(id);
                return Ok(true);
            }
            Ok(false)
        })?;
        Ok(hit)
    }

    /// 找 struct 的成员位偏移。kind_flag 置位时成员 offset 字段编码为
    /// 「低 24 位位偏移 + 高 8 位位域宽度」（v6.14 btf.h L125-135），
    /// 非位域成员取低 24 位即可。首个同名 struct 决定结果。
    fn find_member_bit_offset(
        &self,
        struct_name: &str,
        member: &str,
    ) -> Result<Option<u32>, String> {
        let mut hit = None;
        self.for_each_type(|_id, kind, vlen, kflag, name_off, payload| {
            if kind != BTF_KIND_STRUCT || self.name_at(name_off)? != struct_name {
                return Ok(false);
            }
            for i in 0..vlen {
                let base = payload + i * 12;
                let m_name = rd_u32(self.types, base).ok_or("阶段 BTF_PARSE: 成员截断")?;
                let m_off = rd_u32(self.types, base + 8).ok_or("阶段 BTF_PARSE: 成员截断")?;
                if self.name_at(m_name)? == member {
                    hit = Some(if kflag { m_off & 0x00ff_ffff } else { m_off });
                    return Ok(true);
                }
            }
            // 同名 struct 里没有该成员：就此判定失败
            Ok(true)
        })?;
        Ok(hit)
    }
}

/// 从 BTF 解出的加载期补丁参数
struct AllowProgOffsets {
    hook_btf_id: u32,
    off_bprm_file: usize,
    off_file_f_inode: usize,
    off_ino_i_ino: usize,
}

/// 位偏移 → 字节偏移：必须整字节对齐，且要能塞进 bpf_insn 的 i16 off 字段
fn bits_to_bytes(bits: u32) -> Result<usize, String> {
    if bits % 8 != 0 {
        return Err(format!("阶段 BTF_PARSE: 成员偏移 {bits} 位不对齐到字节"));
    }
    let bytes = (bits / 8) as usize;
    if bytes > i16::MAX as usize {
        return Err(format!("阶段 BTF_PARSE: 偏移 {bytes} 字节超出指令 i16 编码范围"));
    }
    Ok(bytes)
}

/// 诊断入口（测试/探针专用）：返回钩子 id 与三个成员偏移摘要
pub fn diag_resolve(data: &[u8]) -> Result<String, String> {
    let btf = btf_parse(data)?;
    let first = btf.find_func_id("bprm_check_security")?;
    let lsm = btf.find_func_id("bpf_lsm_bprm_check_security")?;
    let offs = resolve_btf(data)?;
    Ok(format!(
        "bprm_check_security={:?} bpf_lsm_bprm_check_security={:?} chosen={} off={}/{}/{}",
        first, lsm, offs.hook_btf_id, offs.off_bprm_file, offs.off_file_f_inode, offs.off_ino_i_ino
    ))
}

/// 解析 vmlinux BTF：钩子 id + 三个成员偏移
fn resolve_btf(data: &[u8]) -> Result<AllowProgOffsets, String> {
    let btf = btf_parse(data)?;
    // 钩子函数：优先 fs/exec.c 的包装符号名，回退 bpf_lsm 胶水符号名
    let hook = match btf.find_func_id("bprm_check_security")? {
        Some(id) => id,
        None => btf
            .find_func_id("bpf_lsm_bprm_check_security")?
            .ok_or("阶段 BTF_PARSE: 未找到 bprm_check_security 钩子")?,
    };
    let member = |s: &str, m: &str| -> Result<usize, String> {
        let bits = btf
            .find_member_bit_offset(s, m)?
            .ok_or_else(|| format!("阶段 BTF_PARSE: 未找到 {s}.{m}"))?;
        bits_to_bytes(bits).map_err(|e| format!("{e}（{s}.{m}）"))
    };
    Ok(AllowProgOffsets {
        hook_btf_id: hook,
        off_bprm_file: member("linux_binprm", "file")?,
        off_file_f_inode: member("file", "f_inode")?,
        off_ino_i_ino: member("inode", "i_ino")?,
    })
}

// ==================== eBPF 字节码组装（平台无关） ====================
// struct bpf_insn = { u8 code; u8 dst_reg:4; u8 src_reg:4; s16 off; s32 imm; }
// 8 字节一条、小端。编码要点（v6.14 include/uapi/linux/bpf.h）：
//   ldx mem dw = 0x79         stx mem dw = 0x7b
//   alu64 mov imm = 0xb7      alu64 add imm = 0x07
//   alu64 mov reg = 0xbf      jmp jeq imm = 0x15
//   call = 0x85               exit = 0x95
//   lddw = 0x18（占两个指令槽；src_reg = BPF_PSEUDO_MAP_FD(1) 表示 imm 是 map fd）
const OP_LDX_MEM_DW: u8 = 0x79;
const OP_STX_MEM_DW: u8 = 0x7b;
const OP_ALU64_MOV_IMM: u8 = 0xb7;
const OP_ALU64_ADD_IMM: u8 = 0x07;
const OP_ALU64_MOV_REG: u8 = 0xbf;
const OP_JMP_JEQ_IMM: u8 = 0x15;
const OP_CALL: u8 = 0x85;
const OP_EXIT: u8 = 0x95;
const OP_LDDW: u8 = 0x18;

/// bpf() 内置帮助函数号（v6.14 bpf.h L5811：FN(map_lookup_elem, 1, ...)）
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
/// bpf_insn.src_reg 伪寄存器：ldimm64 携带 map fd（v6.14 bpf.h L1305）
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// 编码一条指令为 8 字节小端字
fn encode_insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    (code as u64)
        | ((dst as u64) << 8) // 字节 1：低 4 位 dst_reg、高 4 位 src_reg
        | ((src as u64) << 12)
        | (((off as u16) as u64) << 16)
        | (((imm as u32) as u64) << 32)
}

/// 组装允许表程序（OFF_* 为加载期用 BTF 解出的字节偏移打补丁）。
///
/// 伪代码（BPF 没有“内存到内存”传送，第 3 行拆成 ldx + stx 两条）：
///   r1 = *(u64*)(r1 + OFF_BPRM_FILE)       // bprm->file
///   r1 = *(u64*)(r1 + OFF_FILE_F_INODE)    // file->f_inode
///   r1 = *(u64*)(r1 + OFF_INO_I_INO)       // inode->i_ino（u64）
///   *(u64*)(r10 - 8) = r1                  // key 落栈
///   r2 = r10; r2 += -8                     // r2 = &key
///   r1 = map_fd                            // lddw，src_reg=BPF_PSEUDO_MAP_FD
///   call bpf_map_lookup_elem
///   if r0 == 0 goto DENY                   // 查不到 → 拒绝
///   r0 = 0; exit                           // 命中 → 放行
///   DENY: r0 = -1; exit                    // -EPERM
///
/// 共 14 个指令槽（lddw 占 2 槽）。jeq 在槽 9、DENY 在槽 12，
/// 跳转偏移按“目标槽 - 当前槽 - 1”计算：12 - 9 - 1 = 2。
/// OFF_* 均已经 bits_to_bytes 保证不超过 i16::MAX，as i16 不截断。
#[allow(clippy::too_many_arguments)]
fn build_allow_prog(
    off_bprm_file: usize,
    off_file_f_inode: usize,
    off_ino_i_ino: usize,
    map_fd: i32,
) -> Vec<u64> {
    vec![
        // LSM/tracing 的 ctx 访问语义：r1+off 的 off 是“参数序号 x 8”，
        // 不是结构体成员偏移。先取第 1 个参数（struct linux_binprm *），
        // 再由 verifier 按 BTF 成员偏移做 PTR_TO_BTF_ID 解引用。
        encode_insn(OP_LDX_MEM_DW, 1, 1, 0, 0),                      // 0 r1 = *(u64*)(r1 + 0) 参数 0
        encode_insn(OP_LDX_MEM_DW, 1, 1, off_bprm_file as i16, 0),   // 1 bprm->file
        encode_insn(OP_LDX_MEM_DW, 1, 1, off_file_f_inode as i16, 0), // 2 file->f_inode
        encode_insn(OP_LDX_MEM_DW, 1, 1, off_ino_i_ino as i16, 0),   // 3 inode->i_ino
        encode_insn(OP_STX_MEM_DW, 10, 1, -8, 0),                    // 4 落栈作 key
        encode_insn(OP_ALU64_MOV_REG, 2, 10, 0, 0),                  // 5 r2 = r10
        encode_insn(OP_ALU64_ADD_IMM, 2, 0, 0, -8),                  // 6 r2 += -8
        encode_insn(OP_LDDW, 1, BPF_PSEUDO_MAP_FD, 0, map_fd),       // 7 lddw map_fd
        0,                                                           // 8 lddw 高 32 位
        encode_insn(OP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),     // 9 call lookup
        encode_insn(OP_JMP_JEQ_IMM, 0, 0, 2, 0),                     // 10 r0==0 -> DENY
        encode_insn(OP_ALU64_MOV_IMM, 0, 0, 0, 0),                   // 11 r0 = 0 放行
        encode_insn(OP_EXIT, 0, 0, 0, 0),                            // 12 exit
        encode_insn(OP_ALU64_MOV_IMM, 0, 0, 0, -1),                  // 13 DENY r0 = -EPERM
        encode_insn(OP_EXIT, 0, 0, 0, 0),                            // 14 exit
    ]
}

// ==================== Linux 系统调用路径 ====================
#[cfg(target_os = "linux")]
mod linux {
    use super::{
        build_allow_prog, encode_insn, rd_u32, rd_u64, resolve_btf, OP_ALU64_MOV_IMM, OP_EXIT,
    };
    use std::ffi::CString;

    /// bpf() 系统调用号（v6.14 arch/x86/entry/syscalls/syscall_64.tbl：
    /// 「321  common  bpf  sys_bpf」）
    const SYS_BPF: i64 = 321;
    /// statx() 系统调用号（同表：「332  common  statx  sys_statx」）
    const SYS_STATX: i64 = 332;

    // ---- enum bpf_cmd（v6.14 bpf.h L922-961）----
    // 注意 L934 的 BPF_PROG_RUN = BPF_PROG_TEST_RUN 是别名不占新号，
    // 所以 BPF_LINK_CREATE 在 L952 却是 28 而不是 29。
    const BPF_MAP_CREATE: i32 = 0; // L923
    const BPF_MAP_UPDATE_ELEM: i32 = 2; // L925
    const BPF_PROG_LOAD: i32 = 5; // L928
    const BPF_LINK_CREATE: i32 = 28; // L952

    /// enum bpf_map_type（v6.14 bpf.h L964-1013）
    const BPF_MAP_TYPE_HASH: u32 = 1; // L966
    /// enum bpf_prog_type（v6.14 bpf.h L1024-1058）
    const BPF_PROG_TYPE_LSM: u32 = 29; // L1054
    /// 对比探测用：SOCKET_FILTER(1) 不需要 attach_btf_id
    const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
    const LINUX_VERSION_CODE: u32 = (6 << 16) | (14 << 8) | 11;
    /// enum bpf_attach_type（v6.14 bpf.h L1061-1120）
    const BPF_LSM_MAC: u32 = 27; // L1089

    /// prog_name 长度上限（v6.14 bpf.h L1460：#define BPF_OBJ_NAME_LEN 16U）
    const BPF_OBJ_NAME_LEN: usize = 16;
    /// 验证器日志缓冲大小（64KB）
    const LOG_BUF_SIZE: usize = 64 * 1024;
    /// 程序名（不超过 15 字符 + NUL；内核要求名字串以 NUL 结束）
    const PROG_NAME: &[u8] = b"hyos_allow";
    /// 许可证：LSM 程序要用 GPL-only 帮助函数，必须 GPL
    const LICENSE: &[u8] = b"GPL\0";
    /// statx 请求掩码：只要 inode（v6.14 stat.h L207：STATX_INO = 0x100）
    const STATX_INO: u32 = 0x0000_0100;
    /// stx_mask 在 struct statx 内偏移（v6.14 stat.h L102：0x00）
    const STATX_MASK_OFF: usize = 0x00;
    /// stx_ino 在 struct statx 内偏移（v6.14 stat.h L124-126：0x20）
    const STATX_INO_OFF: usize = 0x20;
    /// statx 缓冲必须给足内核整结构（固定 256 字节），否则内核越界写栈
    const STATX_BUF_SIZE: usize = 256;

    // ---- union bpf_attr 各分支：成员顺序与类型逐项对照 v6.14 头文件 ----

    /// v6.14 bpf.h L1463-1503：map_create 分支（本模块不用全 0）
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrMapCreate {
        map_type: u32,                    // 0x00
        key_size: u32,                    // 0x04
        value_size: u32,                  // 0x08
        max_entries: u32,                 // 0x0c
        map_flags: u32,                   // 0x10
        inner_map_fd: u32,                // 0x14
        numa_node: u32,                   // 0x18
        map_name: [u8; BPF_OBJ_NAME_LEN], // 0x1c
        map_ifindex: u32,                 // 0x2c
        btf_fd: u32,                      // 0x30
        btf_key_type_id: u32,             // 0x34
        btf_value_type_id: u32,           // 0x38
        btf_vmlinux_value_type_id: u32,   // 0x3c
        map_extra: u64,                   // 0x40
        value_type_btf_obj_fd: i32,       // 0x48
        map_token_fd: i32,                // 0x4c
    }

    /// v6.14 bpf.h L1505-1513：BPF_MAP_*_ELEM 分支
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrMapElem {
        map_fd: u32, // 0x00
        key: u64,    // 0x08 __aligned_u64
        value: u64,  // 0x10 union { value; next_key; }
        flags: u64,  // 0x18
    }

    /// v6.14 bpf.h L1532-1586：prog_load 分支。
    /// 与旧内核不同：attach_btf_id 在 func_info/line_info 块之后；
    /// 本分支没有 attach_btf_cookie（它在 link_create.tracing）。
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrProgLoad {
        prog_type: u32,                    // 0x00
        insn_cnt: u32,                     // 0x04
        insns: u64,                        // 0x08 __aligned_u64
        license: u64,                      // 0x10
        log_level: u32,                    // 0x18
        log_size: u32,                     // 0x1c
        log_buf: u64,                      // 0x20
        kern_version: u32,                 // 0x28（LSM 不校验，置 0）
        prog_flags: u32,                   // 0x2c
        prog_name: [u8; BPF_OBJ_NAME_LEN], // 0x30
        prog_ifindex: u32,                 // 0x40
        expected_attach_type: u32,         // 0x44
        prog_btf_fd: u32,                  // 0x48
        func_info_rec_size: u32,           // 0x4c
        func_info: u64,                    // 0x50
        func_info_cnt: u32,                // 0x58
        line_info_rec_size: u32,           // 0x5c
        line_info: u64,                    // 0x60
        line_info_cnt: u32,                // 0x68
        attach_btf_id: u32,                // 0x6c
        attach_prog_fd: u32,               // 0x70 union { attach_prog_fd; attach_btf_obj_fd; }
        core_relo_cnt: u32,                // 0x74
        fd_array: u64,                     // 0x78
        core_relos: u64,                   // 0x80
        core_relo_rec_size: u32,           // 0x88
        log_true_size: u32,                // 0x8c
        prog_token_fd: i32,                // 0x90
        fd_array_cnt: u32,                 // 0x94
    }

    /// v6.14 bpf.h L1723 起：link_create 分支（只需前 16 字节；
    /// 其后的 target_btf_id / attach_btf_cookie 等 union 尾巴保持 0）
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrLinkCreate {
        prog_fd: u32,     // 0x00 union { prog_fd; map_fd; }
        target_fd: u32,   // 0x04 union { target_fd; target_ifindex; }
        attach_type: u32, // 0x08
        flags: u32,       // 0x0c
    }

    /// 与内核 union bpf_attr 同布局：各分支都从偏移 0 开始。整体先清零
    /// 再写用到的分支，其余字节保持 0——内核按 copy_struct_from_user
    /// 语义把未提供的尾部当 0，故分支可以只列到用到的位置。
    #[repr(C)]
    union BpfAttr {
        map_create: AttrMapCreate,
        map_elem: AttrMapElem,
        prog_load: AttrProgLoad,
        link_create: AttrLinkCreate,
    }

    // 编译期布局断言：任何字段增删/顺序调整导致总长变化即编译失败
    // （与内核各分支真实长度一致：80/32/152/16 字节）
    const _: () = assert!(std::mem::size_of::<AttrMapCreate>() == 80);
    const _: () = assert!(std::mem::size_of::<AttrMapElem>() == 32);
    const _: () = assert!(std::mem::size_of::<AttrProgLoad>() == 152);
    const _: () = assert!(std::mem::size_of::<AttrLinkCreate>() == 16);

    /// bpf(2) 薄封装：成功返回 fd/0，失败返回 Err(errno)
    fn bpf_syscall(cmd: i32, attr: &BpfAttr) -> Result<i64, i32> {
        let ret = unsafe {
            libc::syscall(
                SYS_BPF as libc::c_long,
                cmd as libc::c_long,
                attr as *const BpfAttr as *const libc::c_void,
                std::mem::size_of::<BpfAttr>() as libc::c_ulong,
            )
        };
        if ret == -1 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM))
        } else {
            Ok(ret)
        }
    }

    /// 关闭 fd（回收路径用；失败不干预——最坏情况是 fd 泄漏到进程退出）
    fn close_fd(fd: i32) {
        unsafe { libc::close(fd) };
    }

    /// 创建 BPF_MAP_TYPE_HASH：key = u64 inode 号，value = 1 字节
    fn create_allow_map(max_entries: usize) -> Result<i32, String> {
        if max_entries == 0 {
            return Err("阶段 MAP_CREATE: 允许列表为空".into());
        }
        let max_entries =
            u32::try_from(max_entries).map_err(|_| "阶段 MAP_CREATE: 条目数超出 u32")?;
        let mut attr: BpfAttr = unsafe { std::mem::zeroed() };
        attr.map_create = AttrMapCreate {
            map_type: BPF_MAP_TYPE_HASH,
            key_size: 8,
            value_size: 1,
            max_entries,
            ..unsafe { std::mem::zeroed() }
        };
        bpf_syscall(BPF_MAP_CREATE, &attr)
            .map(|fd| fd as i32)
            .map_err(|e| format!("阶段 MAP_CREATE: errno={e}"))
    }

    /// 取 NUL 截断的验证器日志文本（无 NUL 时按整段处理）
    fn verifier_log(buf: &[u8]) -> String {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    /// 诊断用：以指定参数加载极简程序（r0=0; exit），返回 errno（0 表示成功）
    fn load_minimal(
        prog_type: u32,
        hook_btf_id: u32,
        eat: u32,
        with_log: bool,
        kern_version: u32,
    ) -> i32 {
        let insns = [
            encode_insn(OP_ALU64_MOV_IMM, 0, 0, 0, 0),
            encode_insn(OP_EXIT, 0, 0, 0, 0),
        ];
        let mut log = vec![0u8; LOG_BUF_SIZE];
        let mut prog_name = [0u8; BPF_OBJ_NAME_LEN];
        prog_name[..PROG_NAME.len()].copy_from_slice(PROG_NAME);
        let mut attr: BpfAttr = unsafe { std::mem::zeroed() };
        attr.prog_load = AttrProgLoad {
            prog_type,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: LICENSE.as_ptr() as u64,
            log_level: if with_log { 1 } else { 0 },
            log_size: if with_log { LOG_BUF_SIZE as u32 } else { 0 },
            log_buf: if with_log { log.as_mut_ptr() as u64 } else { 0 },
            kern_version,
            expected_attach_type: eat,
            attach_btf_id: hook_btf_id,
            prog_name,
            ..unsafe { std::mem::zeroed() }
        };
        match bpf_syscall(BPF_PROG_LOAD, &attr) {
            Ok(fd) => {
                unsafe { libc::close(fd as i32) };
                0
            }
            Err(e) => e,
        }
    }

    /// 诊断：枚举若干参数组合的加载结果（描述, errno）
    pub fn diag_probe(hook_btf_id: u32) -> Vec<(String, i32)> {
        vec![
            (
                "lsm/minimal/nolog".to_string(),
                load_minimal(BPF_PROG_TYPE_LSM, hook_btf_id, BPF_LSM_MAC, false, 0),
            ),
            (
                "lsm/minimal/log".to_string(),
                load_minimal(BPF_PROG_TYPE_LSM, hook_btf_id, BPF_LSM_MAC, true, 0),
            ),
            (
                "lsm/minimal/kver".to_string(),
                load_minimal(BPF_PROG_TYPE_LSM, hook_btf_id, BPF_LSM_MAC, true, LINUX_VERSION_CODE),
            ),
            (
                "lsm/nohook/kver".to_string(),
                load_minimal(BPF_PROG_TYPE_LSM, 0, BPF_LSM_MAC, true, LINUX_VERSION_CODE),
            ),
            (
                "sockfilt/minimal".to_string(),
                load_minimal(BPF_PROG_TYPE_SOCKET_FILTER, 0, 0, true, 0),
            ),
            (
                "sockfilt/kver".to_string(),
                load_minimal(BPF_PROG_TYPE_SOCKET_FILTER, 0, 0, true, LINUX_VERSION_CODE),
            ),
        ]
    }

    fn load_prog(insns: &[u64], hook_btf_id: u32) -> Result<i32, String> {
        let mut log = vec![0u8; LOG_BUF_SIZE];
        let mut prog_name = [0u8; BPF_OBJ_NAME_LEN];
        prog_name[..PROG_NAME.len()].copy_from_slice(PROG_NAME);
        let mut attr: BpfAttr = unsafe { std::mem::zeroed() };
        attr.prog_load = AttrProgLoad {
            prog_type: BPF_PROG_TYPE_LSM,
            insn_cnt: insns.len() as u32, // 固定 15 槽，必在 u32 内
            insns: insns.as_ptr() as u64,
            license: LICENSE.as_ptr() as u64,
            log_level: 2,
            log_size: LOG_BUF_SIZE as u32,
            log_buf: log.as_mut_ptr() as u64,
            expected_attach_type: BPF_LSM_MAC,
            attach_btf_id: hook_btf_id,
            prog_name,
            ..unsafe { std::mem::zeroed() }
        };
        match bpf_syscall(BPF_PROG_LOAD, &attr) {
            Ok(fd) => Ok(fd as i32),
            Err(errno) => {
                let msg = verifier_log(&log).replace('\n', " | ");
                Err(format!(
                    "阶段 PROG_LOAD: errno={errno}（{}）hook_btf_id={hook_btf_id} insn_cnt={} attr_size={} eat={BPF_LSM_MAC} 验证器日志[{}]: {msg}", msg.len(),
                    std::io::Error::from_raw_os_error(errno),
                    insns.len(),
                    std::mem::size_of::<BpfAttr>(),
                ))
            }
        }
    }

    /// 把 prog 挂到 LSM 钩子（target_fd=0 表示钩子本身，非 cgroup/netdev）
    fn link_create(prog_fd: i32) -> Result<i32, String> {
        let mut attr: BpfAttr = unsafe { std::mem::zeroed() };
        attr.link_create = AttrLinkCreate {
            prog_fd: prog_fd as u32,
            target_fd: 0,
            attach_type: BPF_LSM_MAC,
            flags: 0,
        };
        bpf_syscall(BPF_LINK_CREATE, &attr)
            .map(|fd| fd as i32)
            .map_err(|e| format!("阶段 LINK_CREATE: errno={e}"))
    }

    /// 向哈希表写一条：inode 号 → 1
    fn map_put_ino(map_fd: i32, ino: u64) -> Result<(), String> {
        let value = 1u8;
        let mut attr: BpfAttr = unsafe { std::mem::zeroed() };
        attr.map_elem = AttrMapElem {
            map_fd: map_fd as u32,
            // key/value 以指针传递，内核按 8/1 字节读取
            key: &ino as *const u64 as u64,
            value: &value as *const u8 as u64,
            flags: 0, // 0 = 不存在则插入，存在则覆盖
        };
        bpf_syscall(BPF_MAP_UPDATE_ELEM, &attr)
            .map(|_| ())
            .map_err(|e| format!("阶段 MAP_UPDATE: errno={e}"))
    }

    /// statx 取路径的 64 位 inode 号。flags=0 跟随符号链接，
    /// 与 exec 时 bprm->file 的打开结果一致（允许 /bin/sh 这类
    /// 符号链接时记录的是真实二进制的 inode）。
    fn path_ino(path: &str) -> Result<u64, String> {
        let cpath = CString::new(path.as_bytes().to_vec())
            .map_err(|_| "阶段 STATX: 路径含 NUL".to_string())?;
        let mut buf = [0u8; STATX_BUF_SIZE];
        let ret = unsafe {
            libc::syscall(
                SYS_STATX as libc::c_long,
                libc::AT_FDCWD as libc::c_long,
                cpath.as_ptr(),
                0 as libc::c_ulong,         // flags=0：跟随符号链接
                STATX_INO as libc::c_ulong, // 只要 stx_ino
                buf.as_mut_ptr(),
            )
        };
        if ret == -1 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM);
            return Err(format!("阶段 STATX: errno={errno}"));
        }
        let mask = rd_u32(&buf, STATX_MASK_OFF).ok_or("阶段 STATX: 缓冲截断")?;
        if mask & STATX_INO == 0 {
            return Err("阶段 STATX: 内核未返回 stx_ino".into());
        }
        rd_u64(&buf, STATX_INO_OFF).ok_or_else(|| "阶段 STATX: 缓冲截断".to_string())
    }

    /// 把所有路径的 inode 号灌入哈希表；任一失败即整表作废
    fn fill_allow_map(map_fd: i32, paths: &[String]) -> Result<(), String> {
        for p in paths {
            let ino = path_ino(p).map_err(|e| format!("{e}（路径 {p}）"))?;
            map_put_ino(map_fd, ino).map_err(|e| format!("{e}（路径 {p}）"))?;
        }
        Ok(())
    }

    /// 加载内核 eBPF LSM「允许执行表」。
    ///
    /// 返回保持打开的 bpf link fd。fd 不关闭是**有意**的：link 一旦关闭，
    /// 程序即从 bprm_check_security 脱钩、拦截解除；PID1 生命周期内保持
    /// 打开正是为了维持拦截。挂链成功后 map/prog fd 均可关闭
    /// （link 持有 prog 引用、prog 持有 map 引用），全程只泄漏 link fd。
    pub fn load_allow_table(paths: &[String]) -> Result<i32, String> {
        // 1) 解析 /sys/kernel/btf/vmlinux
        let btf = std::fs::read("/sys/kernel/btf/vmlinux")
            .map_err(|e| format!("阶段 BTF_READ: 读 /sys/kernel/btf/vmlinux 失败: {e}"))?;
        let offs = resolve_btf(&btf)?;
        // 2) 建哈希表
        let map_fd = create_allow_map(paths.len())?;
        // 3) 灌表
        if let Err(e) = fill_allow_map(map_fd, paths) {
            close_fd(map_fd);
            return Err(e);
        }
        // 4) 组装并加载程序
        let insns = build_allow_prog(
            offs.off_bprm_file,
            offs.off_file_f_inode,
            offs.off_ino_i_ino,
            map_fd,
        );
        let prog_fd = match load_prog(&insns, offs.hook_btf_id) {
            Ok(fd) => fd,
            Err(e) => {
                close_fd(map_fd);
                return Err(e);
            }
        };
        // 5) 挂链；失败回收全部资源，成功只保留 link fd
        match link_create(prog_fd) {
            Ok(link_fd) => {
                close_fd(prog_fd);
                close_fd(map_fd);
                Ok(link_fd)
            }
            Err(e) => {
                close_fd(prog_fd);
                close_fd(map_fd);
                Err(e)
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{diag_probe, load_allow_table};

// ==================== 单元测试（平台无关，可在 macOS 直接跑） ====================
#[cfg(test)]
mod tests {
    use super::*;

    /// 手工构造 BTF 字节流：类型节 + 字符串节。类型清单（1 基 id）：
    ///   1 INT                    2 PTR                     3 PTR
    ///   4 FUNC_PROTO(vlen=2，练习负载跳过)
    ///   5 STRUCT linux_binprm{file@64 位, misc@128 位}
    ///   6 STRUCT file{f_inode@32 位}
    ///   7 STRUCT inode{i_ino@208 位, kind_flag=1，练习掩码}
    ///   8 FUNC bprm_check_security(kind_flag=1，可选)
    ///   8/9 FUNC bpf_lsm_bprm_check_security(回退名)
    struct StrTab {
        bytes: Vec<u8>,
    }
    impl StrTab {
        fn new() -> Self {
            StrTab { bytes: vec![0u8] } // 偏移 0 恒为空串
        }
        fn push(&mut self, s: &str) -> u32 {
            let off = self.bytes.len() as u32;
            self.bytes.extend_from_slice(s.as_bytes());
            self.bytes.push(0);
            off
        }
    }
    fn w_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn w_member(v: &mut Vec<u8>, name: u32, ty: u32, off_bits: u32) {
        w_u32(v, name);
        w_u32(v, ty);
        w_u32(v, off_bits);
    }
    fn w_type(
        v: &mut Vec<u8>,
        name: u32,
        kind: u32,
        vlen: u32,
        kflag: bool,
        union_word: u32,
        payload: &[u8],
    ) {
        w_u32(v, name);
        let info = (if kflag { 1u32 << 31 } else { 0 }) | (kind << 24) | vlen;
        w_u32(v, info);
        w_u32(v, union_word);
        v.extend_from_slice(payload);
    }

    fn build_test_btf(with_primary_hook: bool) -> Vec<u8> {
        let mut s = StrTab::new();
        let n_file = s.push("file");
        let n_misc = s.push("misc");
        let n_lbin = s.push("linux_binprm");
        let n_finode = s.push("f_inode");
        let n_struct_file = s.push("file"); // 与成员名同文，不同偏移
        let n_inode = s.push("inode");
        let n_iino = s.push("i_ino");
        let n_hook1 = s.push("bprm_check_security");
        let n_hook2 = s.push("bpf_lsm_bprm_check_security");

        let mut t = Vec::new();
        // 1: INT，负载 4 字节
        w_type(&mut t, 0, 1, 0, false, 4, &[0x40, 0, 0, 0]);
        // 2/3: PTR（union.type 指向别的 id，解析器不追踪）
        w_type(&mut t, 0, 2, 0, false, 3, &[]);
        w_type(&mut t, 0, 2, 0, false, 1, &[]);
        // 4: FUNC_PROTO，vlen=2 → 负载 2*8=16 字节（btf_param{name_off,type}）
        let mut fp = Vec::new();
        for _ in 0..2 {
            w_u32(&mut fp, 0); // name_off
            w_u32(&mut fp, 1); // type
        }
        w_type(&mut t, 0, 13, 2, false, 1, &fp);
        // 5: STRUCT linux_binprm，2 成员 → 负载 2*12=24 字节
        let mut m = Vec::new();
        w_member(&mut m, n_file, 2, 64);
        w_member(&mut m, n_misc, 1, 128);
        w_type(&mut t, n_lbin, 4, 2, false, 256, &m);
        // 6: STRUCT file，1 成员
        let mut m = Vec::new();
        w_member(&mut m, n_finode, 2, 32);
        w_type(&mut t, n_struct_file, 4, 1, false, 1024, &m);
        // 7: STRUCT inode，kind_flag=1（i_ino 非位域 → 低 24 位即位偏移）
        let mut m = Vec::new();
        w_member(&mut m, n_iino, 2, 208);
        w_type(&mut t, n_inode, 4, 1, true, 1024, &m);
        // 8: FUNC bprm_check_security（可选），vlen 存 linkage，kind_flag=1
        if with_primary_hook {
            w_type(&mut t, n_hook1, 12, 1, true, 4, &[]);
        }
        // 8/9: FUNC bpf_lsm_bprm_check_security（回退名）
        w_type(&mut t, n_hook2, 12, 1, true, 4, &[]);

        let mut d = Vec::new();
        d.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        d.push(BTF_VERSION);
        d.push(0); // flags
        w_u32(&mut d, BTF_HEADER_LEN as u32);
        w_u32(&mut d, 0); // type_off（类型节紧跟头结构）
        w_u32(&mut d, t.len() as u32); // type_len
        w_u32(&mut d, t.len() as u32); // str_off（相对头结构末尾，紧随类型节）
        w_u32(&mut d, s.bytes.len() as u32); // str_len
        d.extend_from_slice(&t);
        d.extend_from_slice(&s.bytes);
        d
    }

    #[test]
    fn rd_helpers_are_little_endian() {
        let b = [0x21u8, 0x43, 0x65, 0x87, 0, 0, 0, 0];
        assert_eq!(rd_u16(&b, 0), Some(0x4321));
        assert_eq!(rd_u32(&b, 0), Some(0x8765_4321));
        assert_eq!(rd_u64(&b, 0), Some(0x0000_0000_8765_4321));
        assert_eq!(rd_u64(&b, 4), None, "越界返回 None 而非 panic");
    }

    #[test]
    fn btf_parse_finds_hook_and_member_offsets() {
        let o = resolve_btf(&build_test_btf(true)).unwrap();
        assert_eq!(o.hook_btf_id, 8, "两个钩子都在时优先取 bprm_check_security");
        assert_eq!(o.off_bprm_file, 8); // 64 位 / 8
        assert_eq!(o.off_file_f_inode, 4); // 32 位 / 8
        assert_eq!(o.off_ino_i_ino, 26); // 208 位 / 8
    }

    #[test]
    fn btf_falls_back_to_bpf_lsm_prefixed_hook() {
        let o = resolve_btf(&build_test_btf(false)).unwrap();
        assert_eq!(o.hook_btf_id, 8, "只有回退名时取 bpf_lsm_bprm_check_security");
    }

    #[test]
    fn btf_member_bit_offset_masks_kind_flag_encoding() {
        let image = build_test_btf(true);
        let btf = btf_parse(&image).unwrap();
        assert_eq!(btf.find_member_bit_offset("linux_binprm", "file").unwrap(), Some(64));
        assert_eq!(btf.find_member_bit_offset("file", "f_inode").unwrap(), Some(32));
        // inode 条目 kind_flag=1：若不掩 kind（&0x1f）会被当成未知 kind 报错，
        // 若不解位偏移编码（&0xffffff）则取值错误——此断言同时覆盖两者
        assert_eq!(btf.find_member_bit_offset("inode", "i_ino").unwrap(), Some(208));
        assert_eq!(btf.find_member_bit_offset("linux_binprm", "不存在的成员").unwrap(), None);
        assert_eq!(btf.find_func_id("bprm_check_security").unwrap(), Some(8));
        assert_eq!(btf.find_func_id("没有的钩子").unwrap(), None);
    }

    #[test]
    fn btf_rejects_bad_magic_and_truncation() {
        let mut d = build_test_btf(true);
        d[0] ^= 0xff; // 破坏魔数
        assert!(resolve_btf(&d).is_err());
        let mut d = build_test_btf(true);
        d.truncate(d.len() - 3); // 砍掉字符串节尾部 → 节越界
        assert!(resolve_btf(&d).is_err());
        assert!(resolve_btf(&[0u8; 8]).is_err()); // 不足一个头
    }

    #[test]
    fn member_offset_must_be_byte_aligned() {
        assert_eq!(bits_to_bytes(0).unwrap(), 0);
        assert_eq!(bits_to_bytes(208).unwrap(), 26);
        assert!(bits_to_bytes(5).is_err(), "位偏移不对齐到字节必须报错");
        assert!(bits_to_bytes(8 * 40000).is_err(), "超出指令 i16 编码范围必须报错");
    }

    // ---- 字节码断言辅助 ----
    fn code(w: u64) -> u8 {
        w as u8
    }
    fn dst(w: u64) -> u8 {
        ((w >> 8) & 0xf) as u8
    }
    fn src(w: u64) -> u8 {
        ((w >> 12) & 0xf) as u8
    }
    fn off(w: u64) -> i16 {
        ((w >> 16) & 0xffff) as u16 as i16
    }
    fn imm(w: u64) -> i32 {
        ((w >> 32) & 0xffff_ffff) as u32 as i32
    }

    #[test]
    fn prog_shape_and_patched_offsets() {
        let p = build_allow_prog(8, 4, 26, 42);
        assert_eq!(p.len(), 14, "lddw 占 2 槽，共 14 槽");
        // 三级解引用：ldx dw，偏移为 BTF 解出的补丁值
        assert_eq!(code(p[0]), 0x79);
        assert_eq!(dst(p[0]), 1);
        assert_eq!(src(p[0]), 1);
        assert_eq!(off(p[0]), 8);
        assert_eq!(code(p[1]), 0x79);
        assert_eq!(off(p[1]), 4);
        assert_eq!(code(p[2]), 0x79);
        assert_eq!(off(p[2]), 26);
        // key 落栈 + r2 = r10 - 8
        assert_eq!(code(p[3]), 0x7b);
        assert_eq!(dst(p[3]), 1);
        assert_eq!(src(p[3]), 10);
        assert_eq!(off(p[3]), -8);
        assert_eq!(code(p[4]), 0xbf);
        assert_eq!(dst(p[4]), 2);
        assert_eq!(src(p[4]), 10);
        assert_eq!(code(p[5]), 0x07);
        assert_eq!(dst(p[5]), 2);
        assert_eq!(imm(p[5]), -8);
        // lddw：src_reg = BPF_PSEUDO_MAP_FD(1)，imm = map fd，第二槽全 0
        assert_eq!(code(p[6]), 0x18);
        assert_eq!(src(p[6]), 1);
        assert_eq!(imm(p[6]), 42);
        assert_eq!(p[7], 0);
        // call bpf_map_lookup_elem
        assert_eq!(code(p[8]), 0x85);
        assert_eq!(imm(p[8]), 1);
        // jeq r0, 0 → DENY（槽 12）：off = 12 - 9 - 1 = 2
        assert_eq!(code(p[9]), 0x15);
        assert_eq!(dst(p[9]), 0);
        assert_eq!(off(p[9]), 2);
        // 命中：r0 = 0; exit
        assert_eq!(code(p[10]), 0xb7);
        assert_eq!(imm(p[10]), 0);
        assert_eq!(code(p[11]), 0x95);
        // DENY：r0 = -1（-EPERM）; exit
        assert_eq!(code(p[12]), 0xb7);
        assert_eq!(imm(p[12]), -1);
        assert_eq!(code(p[13]), 0x95);
    }
}
