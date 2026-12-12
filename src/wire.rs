//! R11 wire primitives; no allocation during parsing.
pub const VERSION: u16 = 6;
pub const QUANTUM: u64 = 4096;
pub const MAX_QUANTA: u32 = 0x100000;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Magic,
    LegacyVersion,
    Unsupported,
    Invalid,
    Crc,
    Overflow,
}
pub type Result<T> = std::result::Result<T, Error>;
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().expect("fixed slice"))
}
// Compile-time slicing-by-8 Castagnoli tables. No unsafe, runtime setup,
// CPU feature dependency, or external crate. Reflected polynomial.
const fn crc_tables() -> [[u32;256];8] {
    let mut t=[[0u32;256];8];
    let mut i=0;
    while i<256 {let mut c=i as u32;let mut j=0;while j<8{c=(c>>1)^(0x82f63b78 & 0u32.wrapping_sub(c&1));j+=1;}t[0][i]=c;i+=1;}
    let mut k=1;
    while k<8 {let mut i=0;while i<256{let c=t[k-1][i];t[k][i]=(c>>8)^t[0][(c&255) as usize];i+=1;}k+=1;}
    t
}
static CRC_TABLES:[[u32;256];8]=crc_tables();
/// Incremental Castagnoli CRC, with no allocation.
#[derive(Debug, Clone, Copy)]
pub struct Crc32c(u32);
impl Default for Crc32c {
    fn default() -> Self {
        Self::new()
    }
}
impl Crc32c {
    pub const fn new() -> Self {
        Self(!0)
    }
    pub fn update(&mut self, bytes: &[u8]) {
        let t=&CRC_TABLES;
        let mut chunks=bytes.chunks_exact(8);
        for b in &mut chunks {
            let a=self.0 ^ u32::from_le_bytes([b[0],b[1],b[2],b[3]]);
            self.0=t[7][(a&255) as usize]^t[6][((a>>8)&255) as usize]^t[5][((a>>16)&255) as usize]^t[4][(a>>24) as usize]^t[3][b[4] as usize]^t[2][b[5] as usize]^t[1][b[6] as usize]^t[0][b[7] as usize];
        }
        for &b in chunks.remainder(){self.0=(self.0>>8)^t[0][((self.0^u32::from(b))&255) as usize];}
    }
    pub const fn finish(&self) -> u32 {
        !self.0
    }
}
pub fn crc32c(parts: &[&[u8]]) -> u32 {
    let mut c = Crc32c::new();
    for p in parts {
        c.update(p);
    }
    c.finish()
}
/// Compute CRC with a four-byte field treated as zero, without copying.
pub fn crc_with_zero_field(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or(Error::Overflow)?;
    if end > bytes.len() {
        return Err(Error::Truncated);
    }
    Ok(crc32c(&[&bytes[..offset], &[0; 4], &bytes[end..]]))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub mode: u8,
    pub hash_id: u8,
    pub codec_id: u8,
    pub parity_scheme: u8,
    pub parity_k: u8,
    pub parity_m: u8,
    pub blob_count: u8,
    pub flags: u8,
    pub max_frame_quanta: u32,
    pub generation_id: u64,
    pub archive_id: [u8; 32],
}
impl Header {
    pub fn same_archive(&self, other: &Self) -> bool {
        let mut a = self.clone();
        a.generation_id = other.generation_id;
        a == *other
    }
    pub fn max_frame_size(&self) -> u64 {
        u64::from(self.max_frame_quanta) * QUANTUM
    }
    pub fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    pub fn validate(&self) -> Result<()> {
        if self.mode > 1
            || !(1..=2).contains(&self.hash_id)
            || self.codec_id > 3
            || self.parity_scheme > 2
        {
            return Err(Error::Unsupported);
        }
        if self.blob_count == 0
            || self.flags & !1 != 0
            || !(1..=MAX_QUANTA).contains(&self.max_frame_quanta)
        {
            return Err(Error::Invalid);
        }
        let (k, m) = (self.parity_k, self.parity_m);
        let valid = match self.parity_scheme {
            0 => k == 0 && m == 0,
            1 => k > 0 && m == 1,
            2 => k > 0 && m > 0,
            _ => false,
        };
        if !valid
            || (self.parity_scheme != 0
                && (self.blob_count < 2 || u16::from(k) + u16::from(m) > 256))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let prefix = b.get(..6).ok_or(Error::Truncated)?;
        if &prefix[..4] != b"STSH" {
            return Err(Error::Magic);
        }
        if (2..=5).contains(&u16::from_le_bytes(prefix[4..6].try_into().unwrap())) {
            return Err(Error::LegacyVersion);
        }
        if prefix[4..6] != VERSION.to_le_bytes() {
            return Err(Error::Unsupported);
        }
        let b = b.get(..64).ok_or(Error::Truncated)?;
        if b[14..16] != [64, 0] || b[28..32] != [0; 4] {
            return Err(Error::Invalid);
        }
        let h = Self {
            mode: b[6],
            hash_id: b[7],
            codec_id: b[8],
            parity_scheme: b[9],
            parity_k: b[10],
            parity_m: b[11],
            blob_count: b[12],
            flags: b[13],
            max_frame_quanta: u32le(&b[16..20]),
            generation_id: u64::from_le_bytes(b[20..28].try_into().unwrap()),
            archive_id: b[32..64].try_into().unwrap(),
        };
        h.validate()?;
        Ok(h)
    }
    pub fn encode(&self) -> Result<[u8; 64]> {
        self.validate()?;
        let mut b = [0; 64];
        b[..4].copy_from_slice(b"STSH");
        b[4..6].copy_from_slice(&VERSION.to_le_bytes());
        b[6..14].copy_from_slice(&[
            self.mode,
            self.hash_id,
            self.codec_id,
            self.parity_scheme,
            self.parity_k,
            self.parity_m,
            self.blob_count,
            self.flags,
        ]);
        b[14] = 64;
        b[16..20].copy_from_slice(&self.max_frame_quanta.to_le_bytes());
        b[20..28].copy_from_slice(&self.generation_id.to_le_bytes());
        b[32..].copy_from_slice(&self.archive_id);
        Ok(b)
    }
    pub fn check_quanta(&self, q: u32) -> Result<()> {
        self.validate()?;
        if q == 0 || q > self.max_frame_quanta || (self.mode == 1 && q != self.max_frame_quanta) {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
}
pub fn encode_prefix(q: u32) -> Result<[u8; 16]> {
    if !(1..=MAX_QUANTA).contains(&q) {
        return Err(Error::Invalid);
    }
    let mut b = [0; 16];
    b[..4].copy_from_slice(b"STFR");
    b[4..8].copy_from_slice(&q.to_le_bytes());
    let c = crc32c(&[&b[..8], &b[12..]]);
    b[8..12].copy_from_slice(&c.to_le_bytes());
    Ok(b)
}
pub fn decode_prefix(b: &[u8], h: &Header) -> Result<u32> {
    let b = b.get(..16).ok_or(Error::Truncated)?;
    if &b[..4] != b"STFR" {
        return Err(Error::Magic);
    }
    if u32le(&b[8..12]) != crc32c(&[&b[..8], &b[12..]]) {
        return Err(Error::Crc);
    }
    if b[12..] != [0; 4] {
        return Err(Error::Invalid);
    }
    let q = u32le(&b[4..8]);
    h.check_quanta(q)?;
    Ok(q)
}
pub fn frame_end(off: u64, q: u32, limit: u64) -> Result<u64> {
    if off < 64 || (off - 64) % QUANTUM != 0 || !(1..=MAX_QUANTA).contains(&q) {
        return Err(Error::Invalid);
    }
    let end = off
        .checked_add(u64::from(q) * QUANTUM)
        .ok_or(Error::Overflow)?;
    if end > limit {
        return Err(Error::Truncated);
    }
    Ok(end)
}
pub fn fixed_slot(n: u64, h: &Header) -> Result<u64> {
    h.validate()?;
    if h.mode != 1 {
        return Err(Error::Invalid);
    }
    n.checked_mul(u64::from(h.max_frame_quanta) * QUANTUM)
        .and_then(|v| v.checked_add(64))
        .ok_or(Error::Overflow)
}
#[derive(Debug, PartialEq, Eq)]
pub struct Layout {
    pub payload_start: u64,
    pub pretrailer_len: u64,
    pub frame_size: u64,
    pub payload_end: u64,
    pub padding_len: u64,
    pub pretrailer_start: u64,
    pub trailer_start: u64,
}
pub fn layout(q: u32, data: u64, pre: u64) -> Result<Layout> {
    if !(1..=MAX_QUANTA).contains(&q) {
        return Err(Error::Invalid);
    }
    let size = u64::from(q) * QUANTUM;
    let used = 116u64
        .checked_add(data)
        .and_then(|v| v.checked_add(pre))
        .ok_or(Error::Overflow)?;
    if used > size {
        return Err(Error::Invalid);
    }
    Ok(Layout {
        payload_start: 16,
        pretrailer_len: pre,
        frame_size: size,
        payload_end: 16 + data,
        padding_len: size - used,
        pretrailer_start: size - 100 - pre,
        trailer_start: size - 96,
    })
}
pub fn encode_path_len(n: u16) -> Result<([u8; 2], usize)> {
    if !(1..=4096).contains(&n) {
        return Err(Error::Invalid);
    }
    if n < 128 {
        Ok(([n as u8, 0], 1))
    } else {
        Ok(([(n as u8 & 127) | 128, (n >> 7) as u8], 2))
    }
}
pub fn decode_path_len(b: &[u8]) -> Result<(u16, usize)> {
    let a = *b.first().ok_or(Error::Truncated)?;
    if a == 0 {
        return Err(Error::Invalid);
    }
    if a < 128 {
        return Ok((u16::from(a), 1));
    }
    let z = *b.get(1).ok_or(Error::Truncated)?;
    let n = u16::from(a & 127) | (u16::from(z) << 7);
    if z == 0 || z >= 128 || n > 4096 {
        return Err(Error::Invalid);
    }
    Ok((n, 2))
}

pub fn on_frame_grid(off: u64) -> bool {
    off >= 64 && (off - 64) % QUANTUM == 0
}
pub fn parity_shard_len(q: u32) -> Result<u64> {
    if !(1..=MAX_QUANTA).contains(&q) {
        return Err(Error::Invalid);
    }
    Ok(u64::from(q) * QUANTUM - 124)
}

pub use crate::tail::*;

pub use crate::records::*;

pub use crate::canonpath::{validate_path,validate_go_compatible_path};
pub use crate::entries::*;
