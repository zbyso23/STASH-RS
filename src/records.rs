//! Root, allocator and index wire records. No heap allocation in codecs.
use crate::wire::{crc_with_zero_field, on_frame_grid, Error, Header, Result, VERSION};
fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes(b.try_into().unwrap())
}
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap())
}
fn u64le(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().unwrap())
}
fn record(b: &[u8], magic: &[u8; 8]) -> Result<()> {
    if b.len() != 64 {
        return Err(Error::Invalid);
    }
    if &b[..8] != magic {
        return Err(Error::Magic);
    }
    Ok(())
}
fn version(b: &[u8]) -> Result<()> {
    if u16le(&b[8..10]) != VERSION {
        return Err(Error::Unsupported);
    }
    Ok(())
}
fn check_crc(b: &[u8], off: usize) -> Result<()> {
    if crc_with_zero_field(b, off)? != u32le(&b[off..off + 4]) {
        return Err(Error::Crc);
    }
    Ok(())
}
fn init(magic: &[u8; 8]) -> [u8; 64] {
    let mut b = [0; 64];
    b[..8].copy_from_slice(magic);
    b[8..10].copy_from_slice(&VERSION.to_le_bytes());
    b
}
const ROOT: &[u8; 8] = b"STROOT8\0";
const ALLOC: &[u8; 8] = b"STALLOC\0";
const INDEX: &[u8; 8] = b"STIDX8\0\0";
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub generation_id: u64,
    pub archive_id: [u8; 32],
}
impl Root {
    pub fn decode(b: &[u8]) -> Result<Self> {
        record(b, ROOT)?;
        check_crc(b, 56)?;
        version(b)?;
        if u16le(&b[10..12]) != 64 || b[52..56] != [0; 4] || b[60..64] != [0; 4] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            generation_id: u64le(&b[12..20]),
            archive_id: b[20..52].try_into().unwrap(),
        })
    }
    pub fn encode(&self) -> [u8; 64] {
        let mut b = init(ROOT);
        b[10] = 64;
        b[12..20].copy_from_slice(&self.generation_id.to_le_bytes());
        b[20..52].copy_from_slice(&self.archive_id);
        let c = crc_with_zero_field(&b, 56).unwrap();
        b[56..60].copy_from_slice(&c.to_le_bytes());
        b
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocState {
    pub kind: u8,
    pub blob_ordinal: u8,
    pub generation_id: u64,
    pub reserved_through: u64,
    pub archive_id: [u8; 32],
}
impl AllocState {
    pub fn validate(&self) -> Result<()> {
        if self.kind > 4 {
            return Err(Error::Unsupported);
        }
        if (self.kind == 3 && self.blob_ordinal == 255)
            || (self.kind != 3 && self.blob_ordinal != 0)
            || (self.kind < 2 && self.generation_id != 0)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        record(b, ALLOC)?;
        check_crc(b, 12)?;
        version(b)?;
        let a = Self {
            kind: b[10],
            blob_ordinal: b[11],
            generation_id: u64le(&b[16..24]),
            reserved_through: u64le(&b[24..32]),
            archive_id: b[32..64].try_into().unwrap(),
        };
        a.validate()?;
        Ok(a)
    }
    pub fn encode(&self) -> Result<[u8; 64]> {
        self.validate()?;
        let mut b = init(ALLOC);
        b[10] = self.kind;
        b[11] = self.blob_ordinal;
        b[16..24].copy_from_slice(&self.generation_id.to_le_bytes());
        b[24..32].copy_from_slice(&self.reserved_through.to_le_bytes());
        b[32..64].copy_from_slice(&self.archive_id);
        let c = crc_with_zero_field(&b, 12)?;
        b[12..16].copy_from_slice(&c.to_le_bytes());
        Ok(b)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexHeader {
    pub generation_id: u64,
    pub archive_id: [u8; 32],
    pub blob_ordinal: u8,
    pub hash_id: u8,
    pub record_count: u64,
}
impl IndexHeader {
    fn validate(&self) -> Result<()> {
        if self.blob_ordinal == 255 || !(1..=2).contains(&self.hash_id) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        record(b, INDEX)?;
        version(b)?;
        if u16le(&b[10..12]) != 64 || u16le(&b[54..56]) != 64 {
            return Err(Error::Invalid);
        }
        let x = Self {
            generation_id: u64le(&b[12..20]),
            archive_id: b[20..52].try_into().unwrap(),
            blob_ordinal: b[52],
            hash_id: b[53],
            record_count: u64le(&b[56..64]),
        };
        x.validate()?;
        Ok(x)
    }
    pub fn encode(&self) -> Result<[u8; 64]> {
        self.validate()?;
        let mut b = init(INDEX);
        b[10] = 64;
        b[12..20].copy_from_slice(&self.generation_id.to_le_bytes());
        b[20..52].copy_from_slice(&self.archive_id);
        b[52] = self.blob_ordinal;
        b[53] = self.hash_id;
        b[54] = 64;
        b[56..64].copy_from_slice(&self.record_count.to_le_bytes());
        Ok(b)
    }
    pub fn file_size(&self) -> Result<u64> {
        self.record_count
            .checked_mul(64)
            .and_then(|n| n.checked_add(64))
            .ok_or(Error::Overflow)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRecord {
    pub frame_hash: [u8; 32],
    pub physical_offset: u64,
    pub frame_quanta: u32,
    pub block_type: u8,
    pub frame_ordinal: u64,
}
impl IndexRecord {
    pub fn decode(b: &[u8], h: &Header) -> Result<Self> {
        if b.len() != 64 || b[44] > 2 || b[45..48] != [0; 3] || b[56..64] != [0; 8] {
            return Err(Error::Invalid);
        }
        let r = Self {
            frame_hash: b[..32].try_into().unwrap(),
            physical_offset: u64le(&b[32..40]),
            frame_quanta: u32le(&b[40..44]),
            block_type: b[44],
            frame_ordinal: u64le(&b[48..56]),
        };
        if !on_frame_grid(r.physical_offset) {
            return Err(Error::Invalid);
        }
        h.check_quanta(r.frame_quanta)?;
        Ok(r)
    }
    pub fn encode(&self) -> Result<[u8; 64]> {
        if self.block_type > 2 {
            return Err(Error::Invalid);
        }
        let mut b = [0; 64];
        b[..32].copy_from_slice(&self.frame_hash);
        b[32..40].copy_from_slice(&self.physical_offset.to_le_bytes());
        b[40..44].copy_from_slice(&self.frame_quanta.to_le_bytes());
        b[44] = self.block_type;
        b[48..56].copy_from_slice(&self.frame_ordinal.to_le_bytes());
        Ok(b)
    }
}
impl AllocState {
    /// Maximum size of one durable reservation extension (§2.1.3.1).
    pub fn max_reservation_block(&self) -> Result<u64> {
        self.validate()?;
        Ok(if self.kind == 0 || self.kind == 4 {
            1 << 8
        } else {
            1 << 16
        })
    }
    /// Conservative re-initialization skip (§2.1.3.4), not an implicit repair.
    pub fn reinit_skip(&self) -> Result<u64> {
        self.validate()?;
        Ok(if self.kind == 0 || self.kind == 4 {
            1 << 16
        } else {
            1 << 32
        })
    }
}
impl IndexHeader {
    /// Check identity, exact file size and physical count bound before reading
    /// or allocating records. Ordering/duplicates/actual frames remain RS.4.
    pub fn validate_for_blob(
        &self,
        h: &Header,
        ordinal: u8,
        blob_size: u64,
        index_size: u64,
    ) -> Result<()> {
        h.validate()?;
        self.validate()?;
        if ordinal >= h.blob_count
            || self.generation_id != h.generation_id
            || self.archive_id != h.archive_id
            || self.hash_id != h.hash_id
            || self.blob_ordinal != ordinal
            || blob_size < 64
            || self.record_count > (blob_size - 64) / 4096
            || self.file_size()? != index_size
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
