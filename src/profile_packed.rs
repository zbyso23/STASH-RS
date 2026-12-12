//! Low-level PACKED builder for named FAST and SECURE fresh snapshots.
//! SECURE callers must have durably reserved the frame ordinal in blob 0.
use crate::{blake3::blake3, core::sha256, crypto::Keys, secure, wire::*};
pub(crate) fn build_packed(
    h: &Header,
    keys: &Keys,
    ordinal: u64,
    group_id: u32,
    entries: &[Entry<'_>],
    logical: &[u8],
    budget: usize,
) -> Result<Vec<u8>> {
    h.validate()?;
    if (h.parity_scheme == 0) != (group_id == 0)
        || !matches!(
            (h.encrypted(), h.hash_id, h.codec_id),
            (false, 1, 1) | (true, 2, 0)
        )
    {
        return Err(Error::Unsupported);
    }
    let mut need = (180usize + if group_id != 0 {112} else {0}).checked_add(logical.len()).ok_or(Error::Overflow)?;
    for e in entries {
        need = need.checked_add(e.path.len() + 26).ok_or(Error::Overflow)?;
    }
    if need > budget || need as u64 > h.max_frame_size() {
        return Err(Error::Overflow);
    }
    let body = crate::crypto::SecretBytes::new(encode_entries(entries)?);
    let compressed = if h.encrypted() {
        None
    } else {
        Some(stash_zstd::compress(logical, 1).ok_or(Error::Invalid)?)
    };
    let (codec, data) = match compressed.as_deref() {
        Some(c) if c.len() < logical.len() => (1, c),
        _ => (0, logical),
    };
    let extra = if h.encrypted() { 56 } else { 0 };
    let total = 120usize
        .checked_add(data.len())
        .and_then(|v| v.checked_add(body.len()))
        .and_then(|v| v.checked_add(extra))
        .ok_or(Error::Overflow)?;
    let q = if h.mode == 1 {
        h.max_frame_quanta
    } else {
        u32::try_from(total.div_ceil(4096)).map_err(|_| Error::Overflow)?
    };
    h.check_quanta(q)?;
    let size = usize::try_from(u64::from(q) * QUANTUM).map_err(|_| Error::Overflow)?;
    if size > budget || total.checked_add(if group_id != 0 {112} else {0}).ok_or(Error::Overflow)? > size {
        return Err(Error::Overflow);
    }
    let mut t = MasterTrailer {
        hash_id: h.hash_id,
        codec_id: codec,
        block_type: 2,
        group_id,
        group_index: 0,
        group_k: u8::from(group_id != 0),
        group_m: if group_id != 0 {h.parity_m} else {0},
        data_len: u32::try_from(data.len() + if h.encrypted() { 28 } else { 0 })
            .map_err(|_| Error::Overflow)?,
        frame_quanta: q,
        object_id: [0; 16],
        logical_offset: 0,
        logical_length: 0,
        frame_ordinal: ordinal,
        hash_payload: [0; 32],
    };
    if validate_entry_placement(entries, &t, h)? != logical.len() as u64 {
        return Err(Error::Invalid);
    }
    let (stored, meta) = if h.encrypted() {
        let aad = secure::frame_aad(h, &t)?;
        let nonce = secure::frame_nonce(h.generation_id, 0, ordinal)?;
        (
            secure::seal(&keys.frame, &nonce, &aad, data, budget)?,
            secure::seal(&keys.pretrailer, &nonce, &aad, &body, budget)?,
        )
    } else {
        (data.to_vec(), body.into_vec())
    };
    t.hash_payload = if h.encrypted() {
        sha256(&stored)
    } else {
        blake3(&stored)
    };
    let tail = encode_tail(&meta, &t)?;
    let mut f = Vec::new();
    f.try_reserve_exact(size).map_err(|_| Error::Overflow)?;
    f.resize(size, 0);
    f[..16].copy_from_slice(&encode_prefix(q)?);
    f[16..16 + stored.len()].copy_from_slice(&stored);
    f[size - tail.len()..].copy_from_slice(&tail);
    Ok(f)
}
