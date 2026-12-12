//! HMAC and HKDF SHA-256. No AEAD or key storage in this module.
use crate::{
    core::{sha256, Sha256},
    wire::{Error, Result},
};
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(&k.map(|x| x ^ 0x36)).unwrap();
    inner.update(msg).unwrap();
    let mut outer = Sha256::new();
    outer.update(&k.map(|x| x ^ 0x5c)).unwrap();
    outer.update(&inner.finish()).unwrap();
    outer.finish()
}
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    if len > 255 * 32 {
        return Err(Error::Overflow);
    }
    let prk = hmac_sha256(salt, ikm);
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| Error::Overflow)?;
    let mut prev = Vec::new();
    for i in 1..=len.div_ceil(32) {
        let mut msg = Vec::new();
        msg.try_reserve_exact(
            prev.len()
                .checked_add(info.len())
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Overflow)?,
        )
        .map_err(|_| Error::Overflow)?;
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(i as u8);
        prev = hmac_sha256(&prk, &msg).to_vec();
        out.extend_from_slice(&prev[..(len - out.len()).min(32)]);
    }
    Ok(out)
}
pub struct Keys {
    pub frame: [u8; 32],
    pub pretrailer: [u8; 32],
    pub manifest: [u8; 32],
    pub objectid: [u8; 32],
}
pub fn derive_keys(dek: &[u8; 32], id: &[u8; 32]) -> Keys {
    let prk = hmac_sha256(id, dek);
    fn expand(prk: &[u8; 32], label: &[u8]) -> [u8; 32] {
        let mut m = label.to_vec();
        m.push(1);
        hmac_sha256(prk, &m)
    }
    Keys {
        frame: expand(&prk, b"STASH-FRAME-AEAD-R8"),
        pretrailer: expand(&prk, b"STASH-PRETRAILER-AEAD-R8"),
        manifest: expand(&prk, b"STASH-MANIFEST-AEAD-R8"),
        objectid: expand(&prk, b"STASH-OBJECT-ID-KEY-R10"),
    }
}
#[cfg(feature = "crypto-system")]
impl Drop for Keys {
    fn drop(&mut self) {
        stash_aead::cleanse(&mut self.frame);
        stash_aead::cleanse(&mut self.pretrailer);
        stash_aead::cleanse(&mut self.manifest);
        stash_aead::cleanse(&mut self.objectid);
    }
}
