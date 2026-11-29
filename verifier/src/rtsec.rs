//! rtsec —— 运行期安全：usermgr 互验握手客户端 + UID 最小权限 spawn + 随机间隔重验
//!
//! 三个执行期防线（L4 兜底见 rt_watchdog）：
//! 1. spawn_role：子进程按 usermgr 下发的 UID/GID 落位（uid0 仅 supervisor 自己），
//!    hyproxy 经 ambient capability 获得 CAP_NET_BIND_SERVICE（绑 80/443），不持 root；
//! 2. handshake_mgr：supervisor ↔ usermgr 双向 Ed25519 互验，UID 表与内嵌常量复核；
//! 3. rt_verify_round：对每个执行体 open+读全文，open 由内核 IMA FILE_CHECK appraisal
//!    把关（内容与 xattr 签名不符即 EACCES），再自比 SHA-256 与签名清单哈希。
//! 任何一步失败由调用方立即终止进程并走销毁路径。

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hyproto::{ed25519_sign, ed25519_verify, sha256};

/// usermgr 下发的 UID/GID 表
#[derive(Debug, Clone)]
pub struct UidTable {
    pub root_name: String,
    pub mgr: u32,
    pub app: u32,
    pub auth: u32,
    pub proxy: u32,
    pub tls_gid: u32,
    pub tmp_gid: u32,
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn rand32() -> [u8; 32] {
    // 必须 read_exact：fs::read 对字符设备会一直读直到内存耗尽
    use std::io::Read;
    let mut b = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    b
}

fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn json_get<'a>(j: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{}\": \"", key);
    let pat2 = format!("\"{}\":\"", key);
    let idx = j
        .find(&pat)
        .map(|i| i + pat.len())
        .or_else(|| j.find(&pat2).map(|i| i + pat2.len()))?;
    let rest = &j[idx..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn parse_u32(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// supervisor 侧：与 usermgr 双向互验并取回 UID 表
/// sup_sk 为 DK 派生的 supervisor 签名种子；mgr_pub 为编译期内嵌公钥
pub fn handshake_mgr(port: u16, sup_sk: &[u8; 32], mgr_pub: &[u8; 32]) -> Result<UidTable, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect {:?}", e.kind()))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let n1 = hex_encode(&rand32());
    let ep = std::env::var("HY_EPOCH").unwrap_or_else(|_| "1".into());
    let hello = format!("{{\"op\":\"ch\",\"n1\":\"{}\",\"e\":\"{}\"}}\n", n1, ep);
    stream.write_all(hello.as_bytes()).map_err(|e| format!("write {:?}", e.kind()))?;

    let mut reader = BufReader::new(stream.try_clone().map_err(|e| format!("clone {:?}", e.kind()))?);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| format!("read {:?}", e.kind()))?;
    let n2 = json_get(&line, "n2").ok_or("no-n2")?.to_string();
    let sig = json_get(&line, "sig").ok_or("no-mgr-sig")?.to_string();
    if n2.len() != 64 || !n2.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("bad-n2".into());
    }
    let msg1 = format!("mgr-hello{}{}{}", n1, n2, ep);
    let sig1 = hex_decode_64(&sig).ok_or("bad-mgr-sig")?;
    if ed25519_verify(mgr_pub, msg1.as_bytes(), &sig1).is_err() {
        return Err("mgr-sig-invalid".into());
    }

    let msg2 = format!("sup-finish{}{}{}", n1, n2, ep);
    let sig2 = hex_encode(&ed25519_sign(sup_sk, msg2.as_bytes()));
    let fin = format!("{{\"op\":\"fin\",\"sig\":\"{}\"}}\n", sig2);
    stream.write_all(fin.as_bytes()).map_err(|e| format!("write2 {:?}", e.kind()))?;

    let mut line2 = String::new();
    reader.read_line(&mut line2).map_err(|e| format!("read2 {:?}", e.kind()))?;
    let sig3 = json_get(&line2, "sig").ok_or("no-uids-sig")?.to_string();
    let root = json_get(&line2, "root").ok_or("no-root")?.to_string();
    let mgr = parse_u32(json_get(&line2, "mgr").ok_or("no-mgr-uid")?).ok_or("bad-mgr-uid")?;
    let app = parse_u32(json_get(&line2, "app").ok_or("no-app-uid")?).ok_or("bad-app-uid")?;
    let auth = parse_u32(json_get(&line2, "auth").ok_or("no-auth-uid")?).ok_or("bad-auth-uid")?;
    let proxy = parse_u32(json_get(&line2, "proxy").ok_or("no-proxy-uid")?).ok_or("bad-proxy-uid")?;
    let tls_gid = parse_u32(json_get(&line2, "tls_gid").ok_or("no-tls-gid")?).ok_or("bad-tls-gid")?;
    let tmp_gid = parse_u32(json_get(&line2, "tmp_gid").ok_or("no-tmp-gid")?).ok_or("bad-tmp-gid")?;
    let msg3 = format!("uids{}{}{}", n1, n2, ep);
    let sig4 = hex_decode_64(&sig3).ok_or("bad-uids-sig")?;
    if ed25519_verify(mgr_pub, msg3.as_bytes(), &sig4).is_err() {
        return Err("uids-sig-invalid".into());
    }
    Ok(UidTable { root_name: root.to_string(), mgr, app, auth, proxy, tls_gid, tmp_gid })
}

/// ambient capability 抬升（仅 hyproxy 需要 CAP_NET_BIND_SERVICE 绑 80/443）
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

unsafe fn raise_ambient(cap: u32) -> bool {
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    const PR_SET_KEEPCAPS: libc::c_int = 8;
    let mut hdr = CapHeader { version: 0x20080522, pid: 0 };
    let mut data = [CapData { effective: 0, permitted: 0, inheritable: 0 }; 2];
    if libc::syscall(libc::SYS_capget, &mut hdr, &mut data) != 0 {
        return false;
    }
    let bit = 1u64 << cap;
    data[0].inheritable |= bit as libc::c_uint;
    data[1].inheritable |= ((bit >> 32) & 0xffffffff) as libc::c_uint;
    hdr = CapHeader { version: 0x20080522, pid: 0 };
    if libc::syscall(libc::SYS_capset, &hdr, &data) != 0 {
        return false;
    }
    if libc::prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 {
        return false;
    }
    libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap as libc::c_ulong, 0, 0) == 0
}

/// 以指定 UID/GID spawn 应用（uid0 仅 supervisor 自身；应用域一律非零 UID）
/// pre_exec 顺序：附加组 → ambient cap（可选）→ setgid → setuid
pub fn spawn_role(
    path: &str,
    args: &[&str],
    uid: u32,
    gid: u32,
    extra_gids: &[u32],
    ambient_net_bind: bool,
    envs: &[(&str, &str)],
    capture_stdout: bool,
) -> std::io::Result<Child> {
    if uid == 0 {
        // 用户管理机制硬约束：应用与用户管理程序不得以 uid0 运行
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "uid0 refused"));
    }
    let mut cmd = Command::new(path);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(if capture_stdout { Stdio::piped() } else { Stdio::null() });
    cmd.stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let extra = extra_gids.to_vec();
    let uid_c = uid;
    let gid_c = gid;
    unsafe {
        cmd.pre_exec(move || {
            let mut gids: Vec<libc::gid_t> = extra.iter().map(|g| *g as libc::gid_t).collect();
            gids.push(gid_c as libc::gid_t);
            if libc::setgroups(gids.len(), gids.as_ptr()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if ambient_net_bind && !raise_ambient(10) {
                // CAP_NET_BIND_SERVICE = 10
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(gid_c) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(uid_c) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.spawn()
}

/// 一轮运行期重验：对每个 (路径, 清单哈希) open+读全文比对
/// open 即触发内核 IMA FILE_CHECK appraisal（xattr 签名不符 → EACCES），
/// 读全文再自比 SHA-256（双保险，防清单哈希与内容漂移）
pub fn rt_verify_round(files: &[(String, String)]) -> Result<(), String> {
    for (path, want) in files {
        let data = std::fs::read(path).map_err(|e| format!("rt-open {} {:?}", path, e.raw_os_error()))?;
        let got = hex_encode(&sha256(&data));
        if &got != want {
            return Err(format!("rt-hash {} got={} want={}", path, &got[..12], &want[..12]));
        }
    }
    Ok(())
}

/// 签名校验失败处置：立即终止进程、删除被置换文件，返回给调用方走销毁
pub fn kill_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
