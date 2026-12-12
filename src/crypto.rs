//! HMAC and HKDF SHA-256. No AEAD or key storage in this module.
use crate::{core::{sha256,Sha256},wire::{Error,Result}};
use std::ops::{Deref,DerefMut};

/// Erase this particular live allocation, not copies left in registers, old
/// allocations, caller buffers, swap, or crash dumps. Secure builds use EVP's
/// non-elidable cleanse. The scalar-only fallback is best effort.
pub(crate) fn wipe(bytes:&mut[u8]) {
    #[cfg(feature="crypto-system")]
    stash_aead::cleanse(bytes);
    #[cfg(not(feature="crypto-system"))]
    {bytes.fill(0);std::hint::black_box(bytes);}
}
struct SecretArray<const N:usize>([u8;N]);
impl<const N:usize> Drop for SecretArray<N>{fn drop(&mut self){wipe(&mut self.0);}}
/// RAII erasure for internal temporary plaintext and key derivation buffers.
/// Ownership transfer is explicit: returned Vecs must be erased by the caller.
pub(crate) struct SecretBytes(Vec<u8>);
impl SecretBytes {
    pub(crate) fn new(bytes:Vec<u8>)->Self{Self(bytes)}
    pub(crate) fn into_vec(mut self)->Vec<u8>{std::mem::take(&mut self.0)}
}
impl Deref for SecretBytes{type Target=Vec<u8>;fn deref(&self)->&Vec<u8>{&self.0}}
impl DerefMut for SecretBytes{fn deref_mut(&mut self)->&mut Vec<u8>{&mut self.0}}
impl Drop for SecretBytes{fn drop(&mut self){wipe(&mut self.0);}}

pub fn hmac_sha256(key:&[u8],msg:&[u8])->[u8;32] {
    let mut k=SecretArray([0;64]);
    if key.len()>64 {let digest=SecretArray(sha256(key));k.0[..32].copy_from_slice(&digest.0);}else{k.0[..key.len()].copy_from_slice(key);}
    let ipad=SecretArray(k.0.map(|x|x^0x36));let opad=SecretArray(k.0.map(|x|x^0x5c));
    let mut inner=Sha256::new();inner.update(&ipad.0).unwrap();inner.update(msg).unwrap();
    let digest=SecretArray(inner.finish());
    let mut outer=Sha256::new();outer.update(&opad.0).unwrap();outer.update(&digest.0).unwrap();outer.finish()
}
pub fn hkdf_sha256(ikm:&[u8],salt:&[u8],info:&[u8],len:usize)->Result<Vec<u8>> {
    if len>255*32{return Err(Error::Overflow);}
    let prk=SecretArray(hmac_sha256(salt,ikm));let mut out=SecretBytes::new(Vec::new());out.try_reserve_exact(len).map_err(|_|Error::Overflow)?;
    let mut prev=SecretArray([0u8;32]);let mut prev_len=0usize;
    for i in 1..=len.div_ceil(32){let mut msg=SecretBytes::new(Vec::new());
        msg.try_reserve_exact(prev_len.checked_add(info.len()).and_then(|n|n.checked_add(1)).ok_or(Error::Overflow)?).map_err(|_|Error::Overflow)?;
        msg.extend_from_slice(&prev.0[..prev_len]);msg.extend_from_slice(info);msg.push(i as u8);
        prev=SecretArray(hmac_sha256(&prk.0,&msg));prev_len=32;
        let take=(len-out.len()).min(32);out.extend_from_slice(&prev.0[..take]);
    }
    Ok(out.into_vec())
}
pub struct Keys {
    pub frame:[u8;32],pub pretrailer:[u8;32],pub manifest:[u8;32],pub objectid:[u8;32],
}
pub fn derive_keys(dek:&[u8;32],id:&[u8;32])->Keys{
    let prk=SecretArray(hmac_sha256(id,dek));
    fn expand(prk:&[u8;32],label:&[u8])->[u8;32]{let mut m=label.to_vec();m.push(1);hmac_sha256(prk,&m)}
    Keys{frame:expand(&prk.0,b"STASH-FRAME-AEAD-R8"),pretrailer:expand(&prk.0,b"STASH-PRETRAILER-AEAD-R8"),manifest:expand(&prk.0,b"STASH-MANIFEST-AEAD-R8"),objectid:expand(&prk.0,b"STASH-OBJECT-ID-KEY-R10")}
}
impl Drop for Keys{fn drop(&mut self){wipe(&mut self.frame);wipe(&mut self.pretrailer);wipe(&mut self.manifest);wipe(&mut self.objectid);}}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn explicit_wipe_and_ownership_transfer(){let mut b=[0xA5;64];wipe(&mut b);assert_eq!(b,[0;64]);let a=SecretBytes::new(vec![1,2,3]);assert_eq!(a.into_vec(),[1,2,3]);}
}
