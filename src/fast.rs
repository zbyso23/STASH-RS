//! FAST DATA frame primitives, without archive-level publication.
use crate::{blake3::blake3, wire::*};
/// Unencrypted `object_id` (§6.5): first 16 bytes of HASH(hash_id, msg).
/// Unkeyed object_id for `hash_id` (SPEC §6.5).
pub fn identity_with(hash_id: u8, path: &str, ver: u64) -> Result<[u8; 16]> {
    validate_path(path.as_bytes())?;
    let mut msg = b"STASH-OBJECT-ID-V2".to_vec();
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(&ver.to_le_bytes());
    Ok(payload_hash(hash_id, &msg)?[..16].try_into().unwrap())
}
/// zstd level of a compression codec (§5): ZSTD_FAST 1, ZSTD_DEFAULT 3, ZSTD_DENSE 9.
pub(crate) fn zstd_level(codec_id: u8) -> Option<i32> {
    match codec_id {
        1 => Some(1),
        2 => Some(3),
        3 => Some(9),
        _ => None,
    }
}
/// `hash_payload` of §4: 1 BLAKE3, 2 SHA-256; reserved identifiers fail closed.
pub(crate) fn payload_hash(hash_id: u8, bytes: &[u8]) -> Result<[u8; 32]> {
    match hash_id {
        1 => Ok(blake3(bytes)),
        2 => Ok(crate::core::sha256(bytes)),
        _ => Err(Error::Unsupported),
    }
}
/// Compress with the header codec; STORE (0) when the codec is STORE or the
/// compressed form would not be smaller (§5.2 FAST rule, applied to every codec).
pub(crate) fn compress_for(codec_id: u8, data: &[u8]) -> Result<(u8, Option<Vec<u8>>)> {
    if codec_id == 0 {
        return Ok((0, None));
    }
    let level = zstd_level(codec_id).ok_or(Error::Unsupported)?;
    let c = stash_zstd::compress(data, level).ok_or(Error::Invalid)?;
    Ok(if c.len() < data.len() { (codec_id, Some(c)) } else { (0, None) })
}
/// Decode a stored payload of trailer codec `codec_id`.
pub(crate) fn decode_codec(codec_id: u8, payload: &[u8], logical_length: u64, max_frame: u64) -> Result<Vec<u8>> {
    match codec_id {
        0 => Ok(payload.to_vec()),
        1..=3 => stash_zstd::decode(
            payload,
            usize::try_from(logical_length).map_err(|_| Error::Overflow)?,
            usize::try_from(max_frame).map_err(|_| Error::Overflow)?,
        )
        .ok_or(Error::Invalid),
        _ => Err(Error::Unsupported),
    }
}
pub fn build_fast_data(
    h: &Header,
    path: &str,
    ver: u64,
    offset: u64,
    ordinal: u64,
    data: &[u8],
    budget: u64,
) -> Result<Vec<u8>> {
    h.validate()?;
    if h.encrypted() || h.parity_scheme != 0 {
        return Err(Error::Unsupported);
    }
    if data.len() as u64 > h.max_frame_size() || data.len() as u64 > budget {
        return Err(Error::Overflow);
    }
    let (codec, compressed) = compress_for(h.codec_id, data)?;
    let payload = compressed.as_deref().unwrap_or(data);
    let body = encode_entries(&[Entry {
        path,
        offset,
        length: data.len() as u64,
        file_ver: ver,
    }])?;
    let total = 120 + payload.len() as u64 + body.len() as u64;
    let q = if h.mode == 1 {
        h.max_frame_quanta
    } else {
        u32::try_from(total.div_ceil(QUANTUM)).map_err(|_| Error::Overflow)?
    };
    h.check_quanta(q)?;
    let size = u64::from(q) * QUANTUM;
    if total > size || size > budget {
        return Err(Error::Overflow);
    }
    let t = MasterTrailer {
        hash_id: h.hash_id,
        codec_id: codec,
        block_type: 0,
        group_id: 0,
        group_index: 0,
        group_k: 0,
        group_m: 0,
        data_len: u32::try_from(payload.len()).map_err(|_| Error::Overflow)?,
        frame_quanta: q,
        object_id: identity_with(h.hash_id, path, ver)?,
        logical_offset: offset,
        logical_length: data.len() as u64,
        frame_ordinal: ordinal,
        hash_payload: payload_hash(h.hash_id, payload)?,
    };
    t.validate(h, q)?;
    let tail = encode_tail(&body, &t)?;
    let n = usize::try_from(size).map_err(|_| Error::Overflow)?;
    let mut b = Vec::new();
    b.try_reserve_exact(n).map_err(|_| Error::Overflow)?;
    b.resize(n, 0);
    b[..16].copy_from_slice(&encode_prefix(q)?);
    b[16..16 + payload.len()].copy_from_slice(payload);
    b[n - tail.len()..].copy_from_slice(&tail);
    Ok(b)
}
/// Verify and decode DATA or PACKED stored bytes (including compression).
pub fn decode_fast_member(h: &Header, frame: &[u8], budget: u64) -> Result<Vec<u8>> {
    if frame.len() as u64 > budget {
        return Err(Error::Overflow);
    }
    let p = parse_plain_frame(frame, h)?;
    if h.encrypted() || !matches!(p.trailer.block_type, 0 | 2) {
        return Err(Error::Unsupported);
    }
    if p.logical_length > budget || p.logical_length > h.max_frame_size() {
        return Err(Error::Overflow);
    }
    if payload_hash(h.hash_id, p.payload)? != p.trailer.hash_payload {
        return Err(Error::Invalid);
    }
    if p.trailer.block_type == 0
        && identity_with(h.hash_id, p.entries[0].path, p.entries[0].file_ver)? != p.trailer.object_id
    {
        return Err(Error::Invalid);
    }
    decode_codec(p.trailer.codec_id, p.payload, p.logical_length, h.max_frame_size())
}
pub fn decode_fast_data(h: &Header, frame: &[u8], budget: u64) -> Result<Vec<u8>> {
    if frame.len() as u64 > budget {
        return Err(Error::Overflow);
    }
    if decode_frame_tail(frame)?.trailer.block_type != 0 {
        return Err(Error::Unsupported);
    }
    decode_fast_member(h, frame, budget)
}
