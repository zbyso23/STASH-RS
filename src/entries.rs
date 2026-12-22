//! Bounded plaintext entry lists (also plaintext inside authenticated envelopes).
use crate::wire::{decode_path_len, encode_path_len, validate_path, Error, Result};
pub const MAX_PACKED_ENTRIES: usize = 65535;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    pub path: &'a str,
    pub offset: u64,
    pub length: u64,
    pub file_ver: u64,
}
/// Borrow paths directly from input; bound the entry count before allocation.
/// `bytes` excludes outer CRC, or is already authenticated AEAD plaintext.
pub fn decode_entries(bytes: &[u8]) -> Result<Vec<Entry<'_>>> {
    let count =
        u32::from_le_bytes(bytes.get(..4).ok_or(Error::Truncated)?.try_into().unwrap()) as usize;
    let mut rest = &bytes[4..];
    if count > MAX_PACKED_ENTRIES || count > rest.len() / 26 {
        return Err(Error::Invalid);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| Error::Overflow)?;
    for _ in 0..count {
        let (len, used) = decode_path_len(rest)?;
        rest = &rest[used..];
        let len = usize::from(len);
        let entry = rest.get(..len + 24).ok_or(Error::Truncated)?;
        let path = validate_path(&entry[..len])?;
        let fields = &entry[len..];
        entries.push(Entry {
            path,
            offset: u64::from_le_bytes(fields[..8].try_into().unwrap()),
            length: u64::from_le_bytes(fields[8..16].try_into().unwrap()),
            file_ver: u64::from_le_bytes(fields[16..24].try_into().unwrap()),
        });
        rest = &rest[len + 24..];
    }
    if !rest.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(entries)
}
pub fn encode_entries(entries: &[Entry<'_>]) -> Result<Vec<u8>> {
    if entries.len() > MAX_PACKED_ENTRIES {
        return Err(Error::Invalid);
    }
    let mut len = 4usize;
    for e in entries {
        validate_path(e.path.as_bytes())?;
        let (_, n) = encode_path_len(e.path.len() as u16)?;
        len = len
            .checked_add(n + e.path.len() + 24)
            .ok_or(Error::Overflow)?;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| Error::Overflow)?;
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        let (b, n) = encode_path_len(e.path.len() as u16)?;
        out.extend_from_slice(&b[..n]);
        out.extend_from_slice(e.path.as_bytes());
        out.extend_from_slice(&e.offset.to_le_bytes());
        out.extend_from_slice(&e.length.to_le_bytes());
        out.extend_from_slice(&e.file_ver.to_le_bytes());
    }
    Ok(out)
}
/// Verify entry count and logical placement, before allocating/decompressing
/// payload data. DATA object_id hash/key verification is a separate RS.2 step.
/// Encrypted entries must already have been authenticated and decrypted.
pub fn validate_entry_placement(
    entries: &[Entry<'_>],
    t: &crate::wire::MasterTrailer,
    h: &crate::wire::Header,
) -> Result<u64> {
    t.validate(h, t.frame_quanta)?;
    if entries.len() > MAX_PACKED_ENTRIES {
        return Err(Error::Invalid);
    }
    match t.block_type {
        0 => {
            if entries.len() != 1 {
                return Err(Error::Invalid);
            }
            let e = entries[0];
            validate_path(e.path.as_bytes())?;
            if e.offset != t.logical_offset || e.length != t.logical_length {
                return Err(Error::Invalid);
            }
            Ok(e.length)
        }
        1 => {
            if !entries.is_empty() {
                return Err(Error::Invalid);
            }
            Ok(0)
        }
        2 => {
            if entries.is_empty() {
                return Err(Error::Invalid);
            }
            let mut end = 0u64;
            let mut prev: Option<&str> = None;
            for e in entries {
                validate_path(e.path.as_bytes())?;
                if prev.is_some_and(|p| p.as_bytes() >= e.path.as_bytes()) || e.offset != end {
                    return Err(Error::Invalid);
                }
                end = end.checked_add(e.length).ok_or(Error::Overflow)?;
                if end > h.max_frame_size() {
                    return Err(Error::Invalid);
                }
                prev = Some(e.path)
            }
            if t.codec_id == 0 && u64::from(t.data_len) != end + if h.encrypted() { 28 } else { 0 }
            {
                return Err(Error::Invalid);
            }
            Ok(end)
        }
        _ => Err(Error::Invalid),
    }
}

/// Structurally checked plaintext frame. Payload bytes are NOT hash-verified,
/// decompressed or authenticated. This is a borrowed, in-memory wire API;
/// streaming resource limits and object identity belong to the archive layer.
#[derive(Debug)]
pub struct PlainWireFrame<'a> {
    pub trailer: crate::wire::MasterTrailer,
    pub payload: &'a [u8],
    pub entries: Vec<Entry<'a>>,
    pub logical_length: u64,
}
/// Validate prefix, physical size, outer CRC, context, zero padding and entries
/// as one operation. Encrypted DATA/PACKED cannot enter the plaintext parser.
pub fn parse_plain_frame<'a>(
    frame: &'a [u8],
    h: &crate::wire::Header,
) -> Result<PlainWireFrame<'a>> {
    use crate::wire::{decode_frame_tail, decode_prefix, layout, QUANTUM};
    let q = decode_prefix(frame, h)?;
    if frame.len() as u64 != u64::from(q) * QUANTUM {
        return Err(Error::Invalid);
    }
    let tail = decode_frame_tail(frame)?;
    tail.validate_context(h, q)?;
    if h.encrypted() && tail.trailer.block_type != 1 {
        return Err(Error::Unsupported);
    }
    let l = layout(q, u64::from(tail.trailer.data_len), tail.body.len() as u64)?;
    if tail.trailer.group_id != 0 && tail.trailer.block_type != 1 && l.padding_len < 112 {
        return Err(Error::Invalid);
    }
    let payload_end = usize::try_from(l.payload_end).map_err(|_| Error::Overflow)?;
    let pre_start = usize::try_from(l.pretrailer_start).map_err(|_| Error::Overflow)?;
    if frame[payload_end..pre_start].iter().fold(0, |a, b| a | b) != 0 {
        return Err(Error::Invalid);
    }
    let entries = decode_entries(&tail.body[..tail.body.len() - 4])?;
    let logical_length = validate_entry_placement(&entries, &tail.trailer, h)?;
    Ok(PlainWireFrame {
        trailer: tail.trailer,
        payload: &frame[16..payload_end],
        entries,
        logical_length,
    })
}
