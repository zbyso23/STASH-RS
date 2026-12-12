//! FAST DATA frame primitives, without archive-level publication.
use crate::{blake3::blake3, wire::*};
pub(crate) fn identity(path: &str, ver: u64) -> Result<[u8; 16]> {
    validate_path(path.as_bytes())?;
    let mut msg = b"STASH-OBJECT-ID-V2".to_vec();
    msg.extend_from_slice(path.as_bytes());
    msg.extend_from_slice(&ver.to_le_bytes());
    Ok(blake3(&msg)[..16].try_into().unwrap())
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
    if h.hash_id != 1 || h.codec_id != 1 || h.encrypted() || h.parity_scheme != 0 {
        return Err(Error::Unsupported);
    }
    if data.len() as u64 > h.max_frame_size() || data.len() as u64 > budget {
        return Err(Error::Overflow);
    }
    let compressed = stash_zstd::compress(data, 1).ok_or(Error::Invalid)?;
    let (codec, payload) = if compressed.len() < data.len() {
        (1, compressed.as_slice())
    } else {
        (0, data)
    };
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
        hash_id: 1,
        codec_id: codec,
        block_type: 0,
        group_id: 0,
        group_index: 0,
        group_k: 0,
        group_m: 0,
        data_len: u32::try_from(payload.len()).map_err(|_| Error::Overflow)?,
        frame_quanta: q,
        object_id: identity(path, ver)?,
        logical_offset: offset,
        logical_length: data.len() as u64,
        frame_ordinal: ordinal,
        hash_payload: blake3(payload),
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
    if h.hash_id != 1 || h.encrypted() || !matches!(p.trailer.block_type, 0 | 2) {
        return Err(Error::Unsupported);
    }
    if p.logical_length > budget || p.logical_length > h.max_frame_size() {
        return Err(Error::Overflow);
    }
    if blake3(p.payload) != p.trailer.hash_payload {
        return Err(Error::Invalid);
    }
    if p.trailer.block_type == 0
        && identity(p.entries[0].path, p.entries[0].file_ver)? != p.trailer.object_id
    {
        return Err(Error::Invalid);
    }
    match p.trailer.codec_id {
        0 => Ok(p.payload.to_vec()),
        1..=3 => stash_zstd::decode(
            p.payload,
            usize::try_from(p.logical_length).map_err(|_| Error::Overflow)?,
            usize::try_from(h.max_frame_size()).map_err(|_| Error::Overflow)?,
        )
        .ok_or(Error::Invalid),
        _ => Err(Error::Unsupported),
    }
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
