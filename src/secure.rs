//! SECURE frame primitives. Encryption callers must supply durably reserved,
//! never reused nonces. This is not an archive writer or nonce allocator.
use crate::{
    core::sha256,
    crypto::{hmac_sha256, Keys},
    wire::*,
};
pub fn frame_nonce(generation: u64, blob: u8, ordinal: u64) -> Result<[u8; 12]> {
    let g = u32::try_from(generation).map_err(|_| Error::Overflow)?;
    if ordinal >= 1 << 56 {
        return Err(Error::Overflow);
    }
    let mut n = [0; 12];
    n[..4].copy_from_slice(&g.to_le_bytes());
    n[4] = blob;
    n[5..].copy_from_slice(&ordinal.to_le_bytes()[..7]);
    Ok(n)
}
pub fn manifest_nonce(generation: u64, seq: u64) -> Result<[u8; 12]> {
    let mut n = [0; 12];
    n[..4].copy_from_slice(
        &u32::try_from(generation)
            .map_err(|_| Error::Overflow)?
            .to_le_bytes(),
    );
    n[4..].copy_from_slice(&seq.to_le_bytes());
    Ok(n)
}
/// Low-level primitive: caller guarantees nonce uniqueness for this key.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    budget: usize,
) -> Result<Vec<u8>> {
    let len = plain.len().checked_add(28).ok_or(Error::Overflow)?;
    if len > budget {
        return Err(Error::Overflow);
    }
    let mut tag = [0; 16];
    let c = stash_aead::crypt(key, nonce, aad, plain, &mut tag, true).ok_or(Error::Invalid)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| Error::Overflow)?;
    out.extend_from_slice(nonce);
    out.extend_from_slice(&c);
    out.extend_from_slice(&tag);
    Ok(out)
}
pub fn open(key: &[u8; 32], aad: &[u8], stored: &[u8], budget: usize) -> Result<Vec<u8>> {
    if stored.len() > budget {
        return Err(Error::Overflow);
    }
    if stored.len() < 28 {
        return Err(Error::Truncated);
    }
    let n = stored.len();
    let mut tag = stored[n - 16..].try_into().unwrap();
    stash_aead::crypt(
        key,
        stored[..12].try_into().unwrap(),
        aad,
        &stored[12..n - 16],
        &mut tag,
        false,
    )
    .ok_or(Error::Invalid)
}
pub fn frame_aad(h: &Header, t: &MasterTrailer) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(111);
    b.extend_from_slice(&h.archive_id);
    b.extend_from_slice(&VERSION.to_le_bytes());
    b.push(h.flags);
    b.extend_from_slice(b"STFR");
    b.extend_from_slice(&t.frame_quanta.to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&t.encode()?[..64]);
    Ok(b)
}
pub fn object_id(keys: &Keys, path: &str, ver: u64) -> Result<[u8; 16]> {
    validate_path(path.as_bytes())?;
    let mut m = b"STASH-OBJECT-ID-V2".to_vec();
    m.extend_from_slice(path.as_bytes());
    m.extend_from_slice(&ver.to_le_bytes());
    Ok(hmac_sha256(&keys.objectid, &m)[..16].try_into().unwrap())
}
pub struct OpenFrame {
    pub payload: Vec<u8>,
    pub metadata: Vec<u8>,
    pub trailer: MasterTrailer,
}
/// Authenticates stored payload and metadata; payload is still compressed if codec != STORE.
pub fn open_frame(h: &Header, keys: &Keys, frame: &[u8], budget: usize) -> Result<OpenFrame> {
    if frame.len() > budget {
        return Err(Error::Overflow);
    }
    if !h.encrypted() || h.hash_id != 2 {
        return Err(Error::Unsupported);
    }
    let q = decode_prefix(frame, h)?;
    if frame.len() as u64 != u64::from(q) * QUANTUM {
        return Err(Error::Invalid);
    }
    let tail = decode_frame_tail(frame)?;
    tail.validate_context(h, q)?;
    let t = tail.trailer;
    if t.block_type == 1 {
        return Err(Error::Unsupported);
    }
    let l = layout(q, t.data_len as u64, tail.body.len() as u64)?;
    if t.group_id != 0 && l.padding_len < 112 {
        return Err(Error::Invalid);
    }
    let end = l.payload_end as usize;
    let pre = l.pretrailer_start as usize;
    if frame[end..pre].iter().any(|&b| b != 0) {
        return Err(Error::Invalid);
    }
    let stored = &frame[16..end];
    if sha256(stored) != t.hash_payload {
        return Err(Error::Invalid);
    }
    let meta = &tail.body[..tail.body.len() - 4];
    if stored[..12] != meta[..12]
        || stored[5..12] != t.frame_ordinal.to_le_bytes()[..7]
        || t.frame_ordinal >= 1 << 56
    {
        return Err(Error::Invalid);
    }
    let aad = frame_aad(h, &t)?;
    let metadata = open(&keys.pretrailer, &aad, meta, budget)?;
    let entries = decode_entries(&metadata)?;
    validate_entry_placement(&entries, &t, h)?;
    if t.block_type == 0 && object_id(keys, entries[0].path, entries[0].file_ver)? != t.object_id {
        return Err(Error::Invalid);
    }
    let payload = open(&keys.frame, &aad, stored, budget)?;
    Ok(OpenFrame {
        payload,
        metadata,
        trailer: t,
    })
}
pub fn manifest_aad(id: &[u8; 32], generation: u64, seq: u64, op: &str) -> Result<Vec<u8>> {
    let g = u32::try_from(generation).map_err(|_| Error::Overflow)?;
    if !matches!(
        op,
        "ADD_ENC"
            | "DEL_ENC"
            | "ADD_BEGIN_ENC"
            | "ADD_EXTENT_ENC"
            | "ADD_COMMIT_ENC"
            | "ADD_ABORT_ENC"
            | "LINK_MANIFEST_ENC"
    ) {
        return Err(Error::Invalid);
    }
    let mut a = id.to_vec();
    a.extend_from_slice(&VERSION.to_le_bytes());
    a.extend_from_slice(&g.to_le_bytes());
    a.extend_from_slice(&seq.to_le_bytes());
    a.extend_from_slice(&(op.len() as u32).to_le_bytes());
    a.extend_from_slice(op.as_bytes());
    Ok(a)
}
/// Authenticates an already decoded manifest envelope. JSON and prev-chain validation are separate.
pub fn open_manifest(
    keys: &Keys,
    id: &[u8; 32],
    generation: u64,
    seq: u64,
    op: &str,
    stored: &[u8],
    budget: usize,
) -> Result<Vec<u8>> {
    if stored.get(..12) != Some(&manifest_nonce(generation, seq)?) {
        return Err(Error::Invalid);
    }
    open(
        &keys.manifest,
        &manifest_aad(id, generation, seq, op)?,
        stored,
        budget,
    )
}
pub fn key_check(dek: &[u8; 32], id: &[u8; 32]) -> Result<[u8; 44]> {
    let mut b = [0; 44];
    b[..8].copy_from_slice(b"STKEYCK1");
    b[8..40].copy_from_slice(&crate::crypto::hkdf_sha256(
        dek,
        id,
        b"STASH-KEY-CHECK-R10",
        32,
    )?);
    let crc = crc32c(&[&b[..40]]);
    b[40..].copy_from_slice(&crc.to_le_bytes());
    Ok(b)
}
pub fn verify_key_check(dek: &[u8; 32], id: &[u8; 32], stored: &[u8]) -> Result<()> {
    if stored.len() != 44
        || &stored[..8] != b"STKEYCK1"
        || crc32c(&[&stored[..40]]) != u32::from_le_bytes(stored[40..].try_into().unwrap())
    {
        return Err(Error::Invalid);
    }
    let expected = key_check(dek, id)?;
    if !stash_aead::equal(&expected[8..40], &stored[8..40]) {
        return Err(Error::Invalid);
    }
    Ok(())
}
