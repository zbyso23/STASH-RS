//! Independent primitives: CRC32C (own bitwise implementation), little-endian
//! writers, hex, base64, and thin wrappers over RustCrypto / reference BLAKE3.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use hmac::Mac;
use sha2::{Digest, Sha256};

/// CRC-32C (Castagnoli, reflected polynomial 0x82F63B78), bit by bit.
pub fn crc32c(parts: &[&[u8]]) -> u32 {
    let mut c = !0u32;
    for p in parts {
        for &b in *p {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
            }
        }
    }
    !c
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
pub fn blake3(b: &[u8]) -> [u8; 32] {
    *::blake3::hash(b).as_bytes()
}
pub fn payload_hash(hash_id: u8, b: &[u8]) -> [u8; 32] {
    match hash_id {
        1 => blake3(b),
        2 => sha256(b),
        _ => panic!("hash_id {hash_id}"),
    }
}
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <hmac::Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().into()
}
pub fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out).unwrap();
    out
}
/// AES-256-GCM: returns `nonce || ciphertext || tag`.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let c = aes_gcm::Aes256Gcm::new_from_slice(key).unwrap();
    let ct = c.encrypt(aes_gcm::Nonce::from_slice(nonce), Payload { msg: plain, aad }).unwrap();
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    out
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
pub fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

/// RFC 4648 §4 base64 with padding.
pub fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        o.push(A[(n >> 18) as usize & 63] as char);
        o.push(A[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    o
}

/// Little-endian byte builder.
#[derive(Default)]
pub struct W(pub Vec<u8>);
impl W {
    pub fn b(&mut self, x: &[u8]) -> &mut Self {
        self.0.extend_from_slice(x);
        self
    }
    pub fn u8(&mut self, x: u8) -> &mut Self {
        self.0.push(x);
        self
    }
    pub fn u16(&mut self, x: u16) -> &mut Self {
        self.b(&x.to_le_bytes())
    }
    pub fn u32(&mut self, x: u32) -> &mut Self {
        self.b(&x.to_le_bytes())
    }
    pub fn u64(&mut self, x: u64) -> &mut Self {
        self.b(&x.to_le_bytes())
    }
    pub fn zeros(&mut self, n: usize) -> &mut Self {
        self.0.resize(self.0.len() + n, 0);
        self
    }
}

/// Deterministic test bytes: `(seed + 31*i) mod 256` (the Go fixtures use the same walk).
pub fn pattern(seed: u32, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((seed as usize + 31 * i) % 256) as u8).collect()
}

#[cfg(test)]
mod t {
    #[test]
    fn crc_and_b64() {
        assert_eq!(super::crc32c(&[b"123456789"]), 0xe306_9283);
        assert_eq!(super::b64(b"foobar"), "Zm9vYmFy");
        assert_eq!(super::b64(b"fooba"), "Zm9vYmE=");
        assert_eq!(super::b64(b"foob"), "Zm9vYg==");
    }
}
