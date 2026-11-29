//! usermgr —— HyOS 用户管理程序（进程角色 UID 的唯一权威）
//!
//! 职责（与 supervisor 互为对端，双向 Ed25519 签名挑战）：
//! 1. 启动即自检自身二进制哈希（清单哈希经环境注入），不符即退出(42) → PID1 销毁；
//! 2. 运行期持有更名 root（hyop）的 UID 表：uid0 仅授予 supervisor，任何组件
//!    （含 usermgr 自己与全部应用）不得以 uid0 运行；
//! 3. 监听 127.0.0.1:18081，对 supervisor 的握手做双向签名互验：
//!      sup → mgr : {"op":"ch","n1","e"}
//!      mgr → sup : {"op":"chok","n2","sig"=sign(mgr_sk,"mgr-hello"|n1|n2|e)}
//!      sup → mgr : {"op":"fin","sig"=sign(sup_sk,"sup-finish"|n1|n2|e)}
//!      mgr → sup : {"op":"uids",...,"sig"=sign(mgr_sk,"uids"|n1|n2|e)}
//!    任一步签名/格式不合法 → 立即退出(43) → PID1 销毁系统（宁毁勿漏）；
//! 4. 看护线程以随机间隔复核自身二进制哈希（防运行期置换）。
//!
//! 密钥隔离：mgr 种子以 8 组 XOR 份额编译进本二进制（mgrkeys.rs），hyinit 的
//! DK/WK/GIT 份额绝不进入本 crate；sup 公钥为内嵌常量。

mod mgrkeys;

use hyproto::{ed25519_sign, ed25519_verify, sha256};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const MGR_PORT: u16 = 18081;
const EXIT_SELFHASH: i32 = 42;
const EXIT_PEER: i32 = 43;

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn recombine_seed() -> [u8; 32] {
    let mut out = [0u8; 32];
    for s in mgrkeys::MGR_SEED_SH {
        for i in 0..32 {
            out[i] ^= s[i];
        }
    }
    out
}

fn mgr_sign(msg: &[u8]) -> String {
    let seed = recombine_seed();
    hex_encode(&ed25519_sign(&seed, msg))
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

/// 最小 JSON 字符串字段提取（协议字段均为 "key":"value" 形态）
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

fn self_hash_matches(expected: &str) -> bool {
    let path = std::env::var("HY_SELF_PATH").unwrap_or_else(|_| "/run/usermgr".into());
    match std::fs::read(&path) {
        Ok(data) => hex_encode(&sha256(&data)) == expected,
        Err(_) => false,
    }
}

/// 看护线程：随机间隔（40-100s）复核自身二进制哈希；不符即退出(42)
fn spawn_selfcheck(expected: String) {
    std::thread::spawn(move || loop {
        // 简单抖动：用 /dev/urandom 决定本轮间隔
        let r = rand32();
        let secs = 40 + (r[0] as u64 % 61);
        std::thread::sleep(Duration::from_secs(secs));
        if !self_hash_matches(&expected) {
            eprintln!("MGR SELFHASH FAIL (runtime)");
            std::process::exit(EXIT_SELFHASH);
        }
        eprintln!("MGR SELFCHECK OK");
    });
}

fn handshake(mut stream: TcpStream) -> Result<(), &'static str> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| "settimeout")?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|_| "clone")?);

    // 第 1 步：client-hello
    let mut line = String::new();
    let nread = reader.read_line(&mut line).map_err(|_| "read-ch")?;
    eprintln!("MGR DEBUG read {} bytes: {}", nread, line.trim());
    let n1 = json_get(&line, "n1").ok_or("no-n1")?.to_string();
    let ep = json_get(&line, "e").ok_or("no-e")?.to_string();
    if n1.len() != 64 || !n1.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("bad-n1");
    }
    if ep.len() > 10 || !ep.bytes().all(|c| c.is_ascii_digit()) {
        return Err("bad-e");
    }
    let n2 = hex_encode(&rand32());
    eprintln!("MGR DEBUG n2={}", n2);
    let msg1 = format!("mgr-hello{}{}{}", n1, n2, ep);
    eprintln!("MGR DEBUG signing");
    let resp = format!(
        "{{\"op\":\"chok\",\"n2\":\"{}\",\"sig\":\"{}\"}}\n",
        n2,
        mgr_sign(msg1.as_bytes())
    );
    stream.write_all(resp.as_bytes()).map_err(|_| "write-chok")?;
    eprintln!("MGR DEBUG sent chok n2={}", n2);

    // 第 2 步：sup 的 finish 签名（互验的关键一半）
    let mut line2 = String::new();
    reader.read_line(&mut line2).map_err(|_| "read-fin")?;
    let sig = json_get(&line2, "sig").ok_or("no-sig")?;
    let msg2 = format!("sup-finish{}{}{}", n1, n2, ep);
    let mut sig_b = [0u8; 64];
    if sig.len() != 128 {
        return Err("bad-sig-len");
    }
    for i in 0..32 {
        sig_b[i] = u8::from_str_radix(&sig[i * 2..i * 2 + 2], 16).map_err(|_| "bad-sig-hex")?;
    }
    for i in 0..32 {
        sig_b[32 + i] = u8::from_str_radix(&sig[64 + i * 2..64 + i * 2 + 2], 16).map_err(|_| "bad-sig-hex")?;
    }
    if ed25519_verify(&mgrkeys::SUP_PUB, msg2.as_bytes(), &sig_b).is_err() {
        return Err("sup-sig-invalid");
    }

    // 第 3 步：下发 UID 表（supervisor 与内嵌常量复核一致后才采用）
    let msg3 = format!("uids{}{}{}", n1, n2, ep);
    let resp2 = format!(
        "{{\"op\":\"uids\",\"root\":\"{}\",\"mgr\":\"{}\",\"app\":\"{}\",\"auth\":\"{}\",\"proxy\":\"{}\",\"tls_gid\":\"{}\",\"tmp_gid\":\"{}\",\"sig\":\"{}\"}}\n",
        mgrkeys::ROOT_NAME,
        mgrkeys::U_MGR,
        mgrkeys::U_APP,
        mgrkeys::U_AUTH,
        mgrkeys::U_PROXY,
        mgrkeys::G_TLS,
        mgrkeys::G_TMP,
        mgr_sign(msg3.as_bytes())
    );
    stream.write_all(resp2.as_bytes()).map_err(|_| "write-uids")?;
    Ok(())
}

fn main() {
    // 1) 启动自检：自身二进制必须与签名清单哈希一致
    let expected = std::env::var("HY_SELF_HASH").unwrap_or_default();
    if expected.len() != 64 || !self_hash_matches(&expected) {
        eprintln!("MGR SELFHASH FAIL (boot)");
        std::process::exit(EXIT_SELFHASH);
    }
    spawn_selfcheck(expected);

    let listener = match TcpListener::bind(("127.0.0.1", MGR_PORT)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("MGR BIND FAIL {:?}", e.raw_os_error());
            std::process::exit(EXIT_PEER);
        }
    };
    eprintln!("USERMGR UP root={} mgr_uid={}", mgrkeys::ROOT_NAME, mgrkeys::U_MGR);

    // 单客户端串行处理；supervisor 是唯一合法客户端，其他连接按协议失败退出
    for inc in listener.incoming() {
        match inc {
            Ok(s) => {
                if let Err(reason) = handshake(s) {
                    eprintln!("MGR PEER FAIL {}", reason);
                    std::process::exit(EXIT_PEER);
                }
                eprintln!("MGR HANDSHAKE OK");
            }
            Err(_) => continue,
        }
    }
}
