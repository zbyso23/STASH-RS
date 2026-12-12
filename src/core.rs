//! BASELINE SHA-256, STORE frames and bounded blob I/O.
use crate::wire::*;
use std::io::{Read, Seek, SeekFrom};
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
fn compress(s: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (i, b) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes(b.try_into().unwrap());
    }
    for i in 16..64 {
        let a = w[i - 15];
        let b = w[i - 2];
        w[i] = w[i - 16]
            .wrapping_add(a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3))
            .wrapping_add(w[i - 7])
            .wrapping_add(b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10));
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
    for i in 0..64 {
        let t = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let u = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t);
        d = c;
        c = b;
        b = a;
        a = t.wrapping_add(u);
    }
    for (x, y) in s.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *x = x.wrapping_add(y);
    }
}
/// Incremental SHA-256 with a fixed 64-byte input buffer.
pub struct Sha256 {
    state: [u32; 8],
    pending: [u8; 64],
    used: usize,
    len: u64,
}
impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}
impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            pending: [0; 64],
            used: 0,
            len: 0,
        }
    }
    pub fn update(&mut self, mut bytes: &[u8]) -> Result<()> {
        self.len = self
            .len
            .checked_add(bytes.len() as u64)
            .filter(|n| *n <= u64::MAX / 8)
            .ok_or(Error::Overflow)?;
        if self.used != 0 {
            let n = bytes.len().min(64 - self.used);
            self.pending[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
            if self.used == 64 {
                compress(&mut self.state, &self.pending);
                self.used = 0;
            } else {
                return Ok(());
            }
        }
        let mut chunks = bytes.chunks_exact(64);
        for b in &mut chunks {
            compress(&mut self.state, b);
        }
        let r = chunks.remainder();
        self.pending[..r.len()].copy_from_slice(r);
        self.used = r.len();
        Ok(())
    }
    pub fn finish(mut self) -> [u8; 32] {
        let mut tail = [0u8; 128];
        tail[..self.used].copy_from_slice(&self.pending[..self.used]);
        tail[self.used] = 128;
        let n = if self.used < 56 { 64 } else { 128 };
        tail[n - 8..n].copy_from_slice(&(self.len * 8).to_be_bytes());
        for b in tail[..n].chunks_exact(64) {
            compress(&mut self.state, b);
        }
        let mut out = [0; 32];
        for (b, v) in out.chunks_exact_mut(4).zip(self.state) {
            b.copy_from_slice(&v.to_be_bytes());
        }
        out
    }
}
/// One-shot wrapper for addressable buffers (bounded by SHA-256 length limit).
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes)
        .expect("SHA-256 message must be shorter than 2^64 bits");
    h.finish()
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn object_id(path: &str, ver: u64) -> Result<[u8; 16]> {
    validate_path(path.as_bytes())?;
    let mut b = b"STASH-OBJECT-ID-V2".to_vec();
    b.extend(path.as_bytes());
    b.extend(ver.to_le_bytes());
    Ok(sha256(&b)[..16].try_into().unwrap())
}
pub fn verify_store<'a>(b: &'a [u8], h: &Header) -> Result<PlainWireFrame<'a>> {
    let p = parse_plain_frame(b, h)?;
    if h.hash_id != 2 || p.trailer.codec_id != 0 || h.encrypted() {
        return Err(Error::Unsupported);
    }
    if sha256(p.payload) != p.trailer.hash_payload {
        return Err(Error::Invalid);
    }
    if p.trailer.block_type == 0 {
        let e = p.entries[0];
        if object_id(e.path, e.file_ver)? != p.trailer.object_id {
            return Err(Error::Invalid);
        }
    }
    Ok(p)
}
pub fn build_data(
    h: &Header,
    path: &str,
    ver: u64,
    offset: u64,
    ordinal: u64,
    payload: &[u8],
    budget: u64,
) -> Result<Vec<u8>> {
    h.validate()?;
    if h.hash_id != 2 || h.codec_id != 0 || h.encrypted() || h.parity_scheme != 0 {
        return Err(Error::Unsupported);
    }
    let len = u32::try_from(payload.len()).map_err(|_| Error::Overflow)?;
    let body = encode_entries(&[Entry {
        path,
        offset,
        length: u64::from(len),
        file_ver: ver,
    }])?;
    let total = 16u64 + u64::from(len) + body.len() as u64 + 104;
    let q = if h.mode == 1 {
        h.max_frame_quanta
    } else {
        u32::try_from(total.div_ceil(QUANTUM)).map_err(|_| Error::Overflow)?
    };
    h.check_quanta(q)?;
    let size = u64::from(q) * QUANTUM;
    if size > budget {
        return Err(Error::Overflow);
    }
    let t = MasterTrailer {
        hash_id: 2,
        codec_id: 0,
        block_type: 0,
        group_id: 0,
        group_index: 0,
        group_k: 0,
        group_m: 0,
        data_len: len,
        frame_quanta: q,
        object_id: object_id(path, ver)?,
        logical_offset: offset,
        logical_length: u64::from(len),
        frame_ordinal: ordinal,
        hash_payload: sha256(payload),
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
pub struct BlobReader<R> {
    reader: R,
    pub header: Header,
    budget: u64,
    size: u64,
}
impl<R: Read + Seek> BlobReader<R> {
    pub fn open(mut reader: R, budget: u64) -> Result<Self> {
        let size = reader
            .seek(SeekFrom::End(0))
            .map_err(|_| Error::Truncated)?;
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|_| Error::Truncated)?;
        let mut b = [0; 64];
        reader.read_exact(&mut b).map_err(|_| Error::Truncated)?;
        let header = Header::decode(&b)?;
        if header.max_frame_size() > budget {
            return Err(Error::Overflow);
        }
        Ok(Self {
            reader,
            header,
            budget,
            size,
        })
    }
    pub fn read_at(&mut self, offset: u64) -> Result<Vec<u8>> {
        if !on_frame_grid(offset) {
            return Err(Error::Invalid);
        }
        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(|_| Error::Truncated)?;
        let mut prefix = [0; 16];
        self.reader
            .read_exact(&mut prefix)
            .map_err(|_| Error::Truncated)?;
        let q = decode_prefix(&prefix, &self.header)?;
        let n = u64::from(q) * QUANTUM;
        if n > self.budget {
            return Err(Error::Overflow);
        }
        frame_end(offset, q, self.size)?;
        let n = usize::try_from(n).map_err(|_| Error::Overflow)?;
        let mut b = Vec::new();
        b.try_reserve_exact(n).map_err(|_| Error::Overflow)?;
        b.resize(n, 0);
        b[..16].copy_from_slice(&prefix);
        self.reader
            .read_exact(&mut b[16..])
            .map_err(|_| Error::Truncated)?;
        verify_store(&b, &self.header)?;
        Ok(b)
    }
}
impl<R: Read + Seek> BlobReader<R> {
    pub fn scan_index(&mut self, max_records: usize) -> Result<Vec<IndexRecord>> {
        let mut out = Vec::new();
        let mut offset = 64;
        while offset < self.size {
            if out.len() >= max_records {
                return Err(Error::Overflow);
            }
            let b = self.read_at(offset)?;
            let t = verify_store(&b, &self.header)?.trailer;
            out.try_reserve(1).map_err(|_| Error::Overflow)?;
            out.push(IndexRecord {
                frame_hash: t.hash_payload,
                physical_offset: offset,
                frame_quanta: t.frame_quanta,
                block_type: t.block_type,
                frame_ordinal: t.frame_ordinal,
            });
            offset = offset.checked_add(b.len() as u64).ok_or(Error::Overflow)?;
        }
        out.sort_unstable_by_key(|r| (r.frame_hash, r.physical_offset));
        Ok(out)
    }
}
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};
fn invalid(_: Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unsupported STASH data",
    )
}
fn durable_new(path: &Path, b: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(b)?;
    f.sync_all()
}
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < '\u{20}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
/// Linux fresh-generation writer only. No append, reopening for writes or recovery.
/// Inputs are borrowed whole objects; frame buffers are bounded at 64 MiB.
pub fn create_snapshot(dir: &Path, max_quanta: u32, objects: &[(&str, &[u8])]) -> io::Result<()> {
    if !(2..=16384).contains(&max_quanta) || objects.len() > 65535 {
        return Err(invalid(Error::Invalid));
    }
    let mut paths = std::collections::BTreeSet::new();
    for (p, _) in objects {
        validate_path(p.as_bytes()).map_err(invalid)?;
        if !paths.insert(*p) {
            return Err(invalid(Error::Invalid));
        }
    }
    let mut id = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    let h = Header {
        mode: 0,
        hash_id: 2,
        codec_id: 0,
        parity_scheme: 0,
        parity_k: 0,
        parity_m: 0,
        blob_count: 1,
        flags: 0,
        max_frame_quanta: max_quanta,
        generation_id: 0,
        archive_id: id,
    };
    fs::create_dir(dir)?;
    let g = dir.join("generation-0000000000000000");
    fs::create_dir(dir.join("alloc"))?;
    fs::create_dir(&g)?;
    for d in ["alloc", "frames", "index", "submanifests"] {
        fs::create_dir(g.join(d))?;
    }
    for (path, kind, limit) in [
        (dir.join("alloc/generation.alloc"), 0, 1),
        (dir.join("alloc/filever.alloc"), 1, objects.len() as u64 + 1),
    ] {
        durable_new(
            &path,
            &AllocState {
                kind,
                blob_ordinal: 0,
                generation_id: 0,
                reserved_through: limit,
                archive_id: id,
            }
            .encode()
            .map_err(invalid)?,
        )?;
    }
    sync_dir(&dir.join("alloc"))?;
    let bp = g.join("frames/blob-00.stash");
    let mut blob = OpenOptions::new().write(true).create_new(true).open(&bp)?;
    blob.write_all(&h.encode().map_err(invalid)?)?;
    let mut manifest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(g.join("manifest.jsonl"))?;
    let mut ordinal = 0u64;
    for (i, (path, data)) in objects.iter().enumerate() {
        let ver = i as u64 + 1;
        let body = encode_entries(&[Entry {
            path,
            offset: 0,
            length: 0,
            file_ver: ver,
        }])
        .map_err(invalid)?;
        let capacity = h.max_frame_size() as usize - 120 - body.len();
        let chunk = capacity / 4096 * 4096;
        let mut offset = 0usize;
        let mut line = format!(
            "{{\"seq\":\"{ver}\",\"op\":\"ADD\",\"path\":{},\"file_ver\":\"{ver}\",\"loc\":[",
            json_string(path)
        );
        loop {
            let remaining = data.len() - offset;
            let n = if remaining <= capacity {
                remaining
            } else {
                chunk
            };
            if n == 0 && remaining > 0 {
                return Err(invalid(Error::Invalid));
            }
            let payload = &data[offset..offset + n];
            let b = build_data(
                &h,
                path,
                ver,
                offset as u64,
                ordinal,
                payload,
                h.max_frame_size(),
            )
            .map_err(invalid)?;
            ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| invalid(Error::Overflow))?;
            if ordinal > 1000000 {
                return Err(invalid(Error::Overflow));
            }
            blob.write_all(&b)?;
            if offset != 0 {
                line.push(',')
            }
            line.push_str(&format!(
                "[0,\"{}\",\"{offset}\",\"{n}\"]",
                hex(&sha256(payload))
            ));
            if line.len() > 1048574 {
                return Err(invalid(Error::Overflow));
            }
            offset += n;
            if offset == data.len() {
                break;
            }
        }
        line.push_str("]}\n");
        blob.sync_all()?;
        manifest.write_all(line.as_bytes())?;
        manifest.sync_all()?;
    }
    blob.sync_all()?;
    manifest.sync_all()?;
    let mut reader = BlobReader::open(File::open(&bp)?, h.max_frame_size()).map_err(invalid)?;
    let records = reader.scan_index(1000000).map_err(invalid)?;
    let mut idx = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(g.join("index/blob-00.idx"))?;
    idx.write_all(
        &IndexHeader {
            generation_id: 0,
            archive_id: id,
            blob_ordinal: 0,
            hash_id: 2,
            record_count: records.len() as u64,
        }
        .encode()
        .map_err(invalid)?,
    )?;
    for r in records {
        idx.write_all(&r.encode().map_err(invalid)?)?;
    }
    idx.sync_all()?;
    for d in ["alloc", "frames", "index", "submanifests"] {
        sync_dir(&g.join(d))?;
    }
    sync_dir(&g)?;
    sync_dir(dir)?;
    durable_new(
        &dir.join("root.tmp"),
        &Root {
            generation_id: 0,
            archive_id: id,
        }
        .encode(),
    )?;
    fs::rename(dir.join("root.tmp"), dir.join("root.current"))?;
    sync_dir(dir)?;
    if let Some(parent) = dir.parent() {
        sync_dir(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?;
    }
    Ok(())
}
