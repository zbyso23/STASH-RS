//! Fixed trailer and bounded reverse parsing. CRC must precede semantic trust.
use crate::wire::{crc32c, layout, Error, Header, Result, MAX_QUANTA, QUANTUM};
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}
fn u64le(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().unwrap())
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterTrailer {
    pub hash_id: u8,
    pub codec_id: u8,
    pub block_type: u8,
    pub group_id: u32,
    pub group_index: u8,
    pub group_k: u8,
    pub group_m: u8,
    pub data_len: u32,
    pub frame_quanta: u32,
    pub object_id: [u8; 16],
    pub logical_offset: u64,
    pub logical_length: u64,
    pub frame_ordinal: u64,
    pub hash_payload: [u8; 32],
}
impl MasterTrailer {
    fn identifiers(&self) -> Result<()> {
        if !(1..=2).contains(&self.hash_id) || self.codec_id > 3 {
            return Err(Error::Unsupported);
        }
        if self.block_type > 2 {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 96 {
            return Err(Error::Invalid);
        }
        if &b[..4] != b"STSH" {
            return Err(Error::Magic);
        }
        if b[7] != 0 || b[15] != 0 {
            return Err(Error::Invalid);
        }
        let t = Self {
            hash_id: b[4],
            codec_id: b[5],
            block_type: b[6],
            group_id: u32le(&b[8..12]),
            group_index: b[12],
            group_k: b[13],
            group_m: b[14],
            data_len: u32le(&b[16..20]),
            frame_quanta: u32le(&b[20..24]),
            object_id: b[24..40].try_into().unwrap(),
            logical_offset: u64le(&b[40..48]),
            logical_length: u64le(&b[48..56]),
            frame_ordinal: u64le(&b[56..64]),
            hash_payload: b[64..96].try_into().unwrap(),
        };
        t.identifiers()?;
        Ok(t)
    }
    pub fn encode(&self) -> Result<[u8; 96]> {
        self.identifiers()?;
        let mut b = [0; 96];
        b[..4].copy_from_slice(b"STSH");
        b[4..7].copy_from_slice(&[self.hash_id, self.codec_id, self.block_type]);
        b[8..12].copy_from_slice(&self.group_id.to_le_bytes());
        b[12..15].copy_from_slice(&[self.group_index, self.group_k, self.group_m]);
        b[16..20].copy_from_slice(&self.data_len.to_le_bytes());
        b[20..24].copy_from_slice(&self.frame_quanta.to_le_bytes());
        b[24..40].copy_from_slice(&self.object_id);
        b[40..48].copy_from_slice(&self.logical_offset.to_le_bytes());
        b[48..56].copy_from_slice(&self.logical_length.to_le_bytes());
        b[56..64].copy_from_slice(&self.frame_ordinal.to_le_bytes());
        b[64..].copy_from_slice(&self.hash_payload);
        Ok(b)
    }
    /// Validate fields against a validated archive header and prefix quanta.
    pub fn validate(&self, h: &Header, q: u32) -> Result<()> {
        self.identifiers()?;
        h.check_quanta(q)?;
        let size = u64::from(q) * QUANTUM;
        if self.hash_id != h.hash_id
            || self.frame_quanta != q
            || u64::from(self.data_len) > size - 124
        {
            return Err(Error::Invalid);
        }
        if self.block_type == 0 {
            if self.logical_length == 0 && self.logical_offset != 0 {
                return Err(Error::Invalid);
            }
            self.logical_offset
                .checked_add(self.logical_length)
                .ok_or(Error::Overflow)?;
            if self.object_id == [0; 16]
                || self.logical_offset % QUANTUM != 0
                || self.logical_length > h.max_frame_size()
            {
                return Err(Error::Invalid);
            }
            if self.codec_id == 0
                && u64::from(self.data_len)
                    != self.logical_length + if h.encrypted() { 28 } else { 0 }
            {
                return Err(Error::Invalid);
            }
        } else if self.object_id != [0; 16] || self.logical_offset != 0 || self.logical_length != 0
        {
            return Err(Error::Invalid);
        }
        if self.block_type == 1
            && (self.codec_id != 0 || u64::from(self.data_len) != size - 124 || self.group_id == 0)
        {
            return Err(Error::Invalid);
        }
        if self.group_id == 0 {
            if self.group_index != 0 || self.group_k != 0 || self.group_m != 0 {
                return Err(Error::Invalid);
            }
        } else if h.parity_scheme == 0
            || self.group_k == 0
            || self.group_k > h.parity_k
            || self.group_m != h.parity_m
            || u16::from(self.group_index) >= u16::from(self.group_k) + u16::from(self.group_m)
            || (self.block_type == 1) != (self.group_index >= self.group_k)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
pub fn outer_crc(body: &[u8], len: u32, trailer: &[u8]) -> u32 {
    crc32c(&[body, &len.to_le_bytes(), trailer])
}
/// Number of trailing bytes needed; no allocation. Caller controls read budget.
pub fn tail_len(last: &[u8], size: u64) -> Result<usize> {
    if last.len() < 100
        || size < QUANTUM
        || size > u64::from(MAX_QUANTA) * QUANTUM
        || size % QUANTUM != 0
    {
        return Err(Error::Invalid);
    }
    let len = u64::from(u32le(&last[last.len() - 100..last.len() - 96]));
    if len < 8 || len > size - 116 {
        return Err(Error::Invalid);
    }
    usize::try_from(len + 100).map_err(|_| Error::Overflow)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTail<'a> {
    pub body: &'a [u8],
    pub trailer: MasterTrailer,
}
pub fn decode_tail(tail: &[u8], size: u64) -> Result<FrameTail<'_>> {
    if tail.len() as u64 > size {
        return Err(Error::Invalid);
    }
    let need = tail_len(tail, size)?;
    if tail.len() < need {
        return Err(Error::Truncated);
    }
    let n = tail.len();
    let body = &tail[n - need..n - 100];
    let trailer = &tail[n - 96..];
    let end = body.len() - 4;
    if outer_crc(&body[..end], body.len() as u32, trailer) != u32le(&body[end..]) {
        return Err(Error::Crc);
    }
    let t = MasterTrailer::decode(trailer)?;
    layout(
        (size / QUANTUM) as u32,
        u64::from(t.data_len),
        body.len() as u64,
    )?;
    Ok(FrameTail { body, trailer: t })
}
pub fn decode_frame_tail(frame: &[u8]) -> Result<FrameTail<'_>> {
    decode_tail(frame, frame.len() as u64)
}
/// Encode the stored tail without inventing or authenticating AEAD ciphertext.
/// `body` excludes the outer CRC; semantic checks requiring the archive header
/// are performed separately by `FrameTail::validate_context`.
pub fn encode_tail(body: &[u8], trailer: &MasterTrailer) -> Result<Vec<u8>> {
    let len = body.len().checked_add(4).ok_or(Error::Overflow)?;
    let len32 = u32::try_from(len).map_err(|_| Error::Overflow)?;
    if len < 8 {
        return Err(Error::Invalid);
    }
    layout(
        trailer.frame_quanta,
        u64::from(trailer.data_len),
        u64::from(len32),
    )?;
    let t = trailer.encode()?;
    let crc = outer_crc(body, len32, &t);
    let total = len.checked_add(100).ok_or(Error::Overflow)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|_| Error::Overflow)?;
    out.extend_from_slice(body);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len32.to_le_bytes());
    out.extend_from_slice(&t);
    Ok(out)
}
impl FrameTail<'_> {
    /// Verify header/prefix agreement, PARITY geometry and encrypted envelope
    /// minimum size. This is not payload hash or AEAD authentication.
    pub fn validate_context(&self, h: &Header, q: u32) -> Result<()> {
        self.trailer.validate(h, q)?;
        let l = layout(q, u64::from(self.trailer.data_len), self.body.len() as u64)?;
        if self.body.len() < 8 {
            return Err(Error::Invalid);
        }
        if self.trailer.block_type == 1 {
            if self.body.len() != 8 || self.body[..4] != [0; 4] || l.padding_len != 0 {
                return Err(Error::Invalid);
            }
        } else if h.encrypted() && (self.body.len() < 36 || self.trailer.data_len < 28) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
