//! IMA 离线签名：RSA-2048 密钥/自签证书生成 + security.ima xattr 字节块产出
//!
//! 设备端内核 IMA appraisal（appraise_type=imasig）对 v6.14 的校验语义
//! （security/integrity/digsig_asymmetric.c + integrity.h）：
//! - xattr 头 signature_v2_hdr（packed，共 9 字节）：
//!   [type=0x03][version=0x02][hash_algo][keyid: u32 BE][sig_size: u16 BE]
//! - 头后紧跟裸 RSA 签名（siglen - 9 必须 == sig_size），签名为
//!   RSASSA-PKCS1-v1_5(SHA256 DigestInfo || 文件摘要)，内核 encoding = "pkcs1"
//! - 内核按 "id:%08x"（hdr.keyid）在 _ima keyring 中做尾部 4 字节偏序匹配
//!   （asymmetric_key_id_partial：key ID 以 keyid 结尾即命中）
//! - 证书的 SKID（subjectKeyIdentifier，OID 2.5.29.14）直接成为 key id[1]，
//!   故本模块令 SKID = SHA256(SPKI) 前 20 字节，keyid = SKID 末 4 字节，匹配路径确定
//!
//! keyring 供给：不走内核 .ima 限制链（restrict_link_by_digsig_builtin 拒绝自签
//! 证书），由设备验证器在运行期用 add_key 自建 "_ima" keyring 并注入证书 DER；
//! 证书文件本身位于 GRUB 已验签的加密 initramfs 内，信任链完整。

use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1v15::Signature;
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;

const RSA_BITS: usize = 2048;
/// 内核 enum hash_algo 的 SHA256（include/linux/hash_info.h：MD4=0 MD5=1 SHA1=2 RMD160=3 SHA256=4）
pub const HASH_ALGO_SHA256: u8 = 4;
/// OID 2.5.29.14 subjectKeyIdentifier
const OID_SKID: const_oid::ObjectIdentifier = const_oid::ObjectIdentifier::new_unwrap("2.5.29.14");
/// OID 2.5.29.15 keyUsage（限制链要求 digitalSignature 位）
const OID_KEYUSAGE: const_oid::ObjectIdentifier = const_oid::ObjectIdentifier::new_unwrap("2.5.29.15");
/// OID 2.5.29.35 authorityKeyIdentifier（自签证书限制链必需）
const OID_AKID: const_oid::ObjectIdentifier = const_oid::ObjectIdentifier::new_unwrap("2.5.29.35");
/// sha256WithRSAEncryption
const OID_SHA256_RSA: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// OID 2.5.4.3 commonName
const OID_CN: const_oid::ObjectIdentifier = const_oid::ObjectIdentifier::new_unwrap("2.5.4.3");
const CERT_YEARS: u64 = 10;

// ---------- 最小 DER 写助手 ----------

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let start = be.iter().position(|b| *b != 0).unwrap_or(7);
        out.push(0x80 | (8 - start) as u8);
        out.extend_from_slice(&be[start..]);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x30, &body)
}

fn oid(oid_v: &const_oid::ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, &oid_v.as_bytes())
}

fn der_uint(bytes: &[u8]) -> Vec<u8> {
    // 正整数最小编码（serial / version 用）
    let mut v = bytes.to_vec();
    while v.len() > 1 && v[0] == 0 {
        v.remove(0);
    }
    if v.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
        v.insert(0, 0);
    }
    tlv(0x02, &v)
}

fn utc_time(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

/// 生成证书的 TBSCertificate（DER），SKID 扩展显式写入
fn build_tbs(priv_key: &RsaPrivateKey, rng: &mut OsRng, skid: &[u8; 20]) -> Result<Vec<u8>, String> {
    use rsa::pkcs8::EncodePublicKey;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?;
    let nb = now.checked_sub(Duration::from_secs(86400)).unwrap_or(Duration::ZERO);
    let na = now + Duration::from_secs(CERT_YEARS * 365 * 86400);
    let utc_of = |t: Duration| -> String {
        // UTCTime：YYMMDDHHMMSSZ（适用 <2049）
        let secs = t.as_secs();
        let days = secs / 86400;
        let rem = secs % 86400;
        let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
        // civil-from-days（Howard Hinnant 算法）
        let z = days as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, m, d, h, mi, s)
    };
    let v1 = utc_time(&utc_of(nb));
    let v2 = utc_time(&utc_of(na));
    let validity = seq(&[&v1, &v2]);
    let name = seq(&[&set_of_cn()]);
    let spki_der = priv_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| e.to_string())?;
    let serial_rand = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
    let serial_bytes = serial_rand.to_be_bytes();
    let serial = der_uint(&serial_bytes[4..]);
    let sig_alg = seq(&[&oid(&OID_SHA256_RSA), &[]]);
    // Extension = SEQ{ OID, extnValue OCTET STRING( 内嵌 OCTET STRING(20) ) }
    let skid_inner = tlv(0x04, skid);
    let ext_value = tlv(0x04, &skid_inner);
    let ext_entry = seq(&[&oid(&OID_SKID), &ext_value]);
    // AKID：keyIdentifier [0] IMPLICIT = 自身 SKID；无 AKID 时内核
    // restrict_link_by_signature 直接返回 ENOKEY（builtin keyring 无法定位签名者）
    let akid_key_id = tlv(0x80, skid);
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL }
    // extnValue 内容必须是 SEQUENCE 包裹的 [0] 元素（缺 SEQUENCE 内核 EBADMSG）
    let akid_seq = seq(&[&akid_key_id]);
    let akid_ext_value = tlv(0x04, &akid_seq);
    let akid_ext_entry = seq(&[&oid(&OID_AKID), &akid_ext_value]);
    // keyUsage：BIT STRING，bit0 = digitalSignature（03 02 07 80）。
    // 内核 restrict_link_by_digsig 无 digitalSignature 位即 ENOKEY
    let ku_bits = [0x03u8, 0x02, 0x07, 0x80];
    let ku_ext_value = tlv(0x04, &ku_bits);
    let ku_ext_entry = seq(&[&oid(&OID_KEYUSAGE), &ku_ext_value]);
    let both = [
        ext_entry.as_slice(),
        akid_ext_entry.as_slice(),
        ku_ext_entry.as_slice(),
    ].concat();
    let extensions = tlv(0xA3, &tlv(0x30, &both));
    // TBSCertificate ::= SEQUENCE { version [0] INTEGER 2(v3), serial, sigAlg,
    //                                issuer, validity, subject, spki, extensions [3] }
    Ok(seq(&[
        &[0xA0, 3, 0x02, 1, 0x02][..],
        &serial,
        &sig_alg,
        &name,
        &validity,
        &name,
        &spki_der.as_bytes(),
        &extensions,
    ]))
}

fn set_of_cn() -> Vec<u8> {
    let cn = seq(&[&oid(&OID_CN), &tlv(0x0c, b"hyos-ima")]);
    tlv(0x31, &cn)
}

// ---------- 公开 API ----------

/// mkdisk ima-keygen --priv <p> --cert <c> [--cert-der <d>]
/// 产出：PKCS#8 PEM 私钥（0600）+ 自签证书 PEM（内嵌 SKID）+ 可选 DER（设备端 add_key 用）
pub fn keygen(priv_out: &Path, cert_out: &Path) -> Result<(), String> {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, RSA_BITS).map_err(|e| e.to_string())?;
    let spki = priv_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| e.to_string())?;
    let skid: [u8; 20] = Sha256::digest(spki.as_bytes())[..20].try_into().unwrap();

    let tbs = build_tbs(&priv_key, &mut rng, &skid)?;
    let signing = rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key.clone());
    let sig = signing.sign(&tbs); // sign 内部先做 SHA256(tbs)
    let cert = seq(&[
        &tbs,
        &seq(&[&oid(&OID_SHA256_RSA), &[]]),
        &tlv(0x03, &[&[0][..], &sig.to_bytes()].concat()),
    ]);

    priv_key
        .write_pkcs8_pem_file(priv_out, LineEnding::LF)
        .map_err(|e| e.to_string())?;
    std::fs::write(cert_out, pem_encode("CERTIFICATE", &cert)).map_err(|e| e.to_string())?;
    set_0600(priv_out)?;
    Ok(())
}

/// 对 content 产出完整 security.ima xattr 字节块
pub fn sign_content(priv_pem: &Path, cert_pem: &Path, content: &[u8]) -> Result<Vec<u8>, String> {
    use rsa::pkcs8::DecodePrivateKey;
    let priv_key = RsaPrivateKey::read_pkcs8_pem_file(priv_pem).map_err(|e| e.to_string())?;
    let cert = read_cert_der(cert_pem)?;
    let skid = extract_skid(&cert).ok_or("cert missing subjectKeyIdentifier")?;
    let keyid = u32::from_be_bytes(skid[16..20].try_into().unwrap());

    let signing = rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key);
    let sig_bytes = signing.sign(content).to_bytes(); // Signer::sign 内部先做 SHA256(content)
    let mut out = Vec::with_capacity(9 + sig_bytes.len());
    out.push(0x03); // EVM_IMA_XATTR_DIGSIG
    out.push(0x02); // signature_v2_hdr version
    out.push(HASH_ALGO_SHA256);
    out.extend_from_slice(&keyid.to_be_bytes());
    out.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&sig_bytes);
    Ok(out)
}

// ---------- 内部助手 ----------

fn set_0600(p: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_cert_der(p: &Path) -> Result<Vec<u8>, String> {
    let txt = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
    let start = txt.find("-----BEGIN CERTIFICATE-----").ok_or("no cert pem")?;
    let body_start = txt[start..].find('\n').map(|i| start + i + 1).ok_or("bad pem")?;
    let end = txt[body_start..]
        .find("-----END CERTIFICATE-----")
        .ok_or("no cert pem end")?;
    let b64: String = txt[body_start..body_start + end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    b64_decode(&b64)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rev = [255u8; 256];
    for (i, c) in T.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' {
            continue; // 填充
        }
        let v = rev[c as usize];
        if v == 255 {
            return Err(format!("bad base64 char {:#x} at {}", c, out.len()));
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}


fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// 证书 PEM 包装（64 字符换行）
fn pem_encode(tag: &str, der: &[u8]) -> String {
    let b64 = b64_encode(der);
    let mut body = String::with_capacity(b64.len() + b64.len() / 64 + 16);
    for chunk in b64.as_bytes().chunks(64) {
        body.push_str(std::str::from_utf8(chunk).unwrap());
        body.push('\n');
    }
    format!("-----BEGIN {}-----\n{}-----END {}-----\n", tag, body, tag)
}

/// 证书对应的 IMA keyid（SKID 末 4 字节，大端）
/// 内核按 "id:%08x" 描述符在 _ima keyring 里检索非对称密钥，
/// 设备端 add_key 的描述符必须与之一致，否则 IMA 报 unknown key。
pub fn cert_keyid(cert_pem: &Path) -> Result<u32, String> {
    let der = read_cert_der(cert_pem)?;
    let skid = extract_skid(&der).ok_or("cert missing subjectKeyIdentifier")?;
    Ok(u32::from_be_bytes(skid[16..20].try_into().unwrap()))
}

/// 从 DER 证书中提取 SKID 扩展原值（找 OID TLV 后的 extnValue 包装）
fn extract_skid(cert_der: &[u8]) -> Option<[u8; 20]> {
    let oid_content = OID_SKID.as_bytes();
    let mut needle = vec![0x06u8, oid_content.len() as u8];
    needle.extend_from_slice(oid_content);
    let mut i = 0usize;
    while i + needle.len() <= cert_der.len() {
        if &cert_der[i..i + needle.len()] == needle.as_slice() {
            let mut j = i + needle.len();
            // critical BOOLEAN(01 01 00) 可选，跳过
            if cert_der.get(j) == Some(&0x01) && cert_der.get(j + 1) == Some(&0x01) {
                j += 3;
            }
            // extnValue OCTET STRING{ OCTET STRING(20) }
            if cert_der.get(j) != Some(&0x04) {
                return None;
            }
            let _len = *cert_der.get(j + 1)?; // SKID 20 字节，单字节长度
            let inner_start = j + 2;
            if cert_der.get(inner_start) != Some(&0x04) {
                return None;
            }
            let l2 = *cert_der.get(inner_start + 1)? as usize;
            if l2 != 20 {
                return None;
            }
            let s = inner_start + 2;
            return Some(cert_der.get(s..s + 20)?.try_into().ok()?);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use rsa::RsaPublicKey;
    use super::*;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::Verifier;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("hyos-ima-test-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn keygen_sign_verify_roundtrip() {
        let d = tmpdir("rt");
        let pk = d.join("priv.pem");
        let ce = d.join("cert.pem");
        keygen(&pk, &ce).expect("keygen");
        let content = b"hyos ima test payload 123";
        let xattr = sign_content(&pk, &ce, content).expect("sign");

        // 头字节布局断言
        assert_eq!(xattr[0], 0x03);
        assert_eq!(xattr[1], 0x02);
        assert_eq!(xattr[2], HASH_ALGO_SHA256);
        let sig_size = u16::from_be_bytes([xattr[7], xattr[8]]) as usize;
        assert_eq!(xattr.len(), 9 + sig_size);
        assert_eq!(sig_size, 256); // RSA-2048

        // 公钥验签自洽（VerifyingKey 内部对 msg 先做 SHA256）
        let priv_key = RsaPrivateKey::read_pkcs8_pem_file(&pk).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let verifying = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key);
        let sig = Signature::try_from(&xattr[9..]).unwrap();
        verifying.verify(content, &sig).expect("verify");
    }

    #[test]
    fn tampered_content_fails_verify() {
        let d = tmpdir("tamper");
        let pk = d.join("priv.pem");
        let ce = d.join("cert.pem");
        keygen(&pk, &ce).unwrap();
        let xattr = sign_content(&pk, &ce, b"original").unwrap();
        let priv_key = RsaPrivateKey::read_pkcs8_pem_file(&pk).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let verifying = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key);
        let sig = Signature::try_from(&xattr[9..]).unwrap();
        assert!(verifying.verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn skid_extraction_matches_keyid() {
        let d = tmpdir("skid");
        let pk = d.join("priv.pem");
        let ce = d.join("cert.pem");
        keygen(&pk, &ce).unwrap();
        let cert = read_cert_der(&ce).unwrap();
        let skid = extract_skid(&cert).expect("skid present");
        // 头中的 keyid 必须等于 SKID 末 4 字节
        let xattr = sign_content(&pk, &ce, b"x").unwrap();
        assert_eq!(&xattr[3..7], &skid[16..20]);
    }
}
