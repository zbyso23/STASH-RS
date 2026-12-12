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
    if size > budget || total > size {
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
/// Construct a plaintext STORE PACKED frame from canonical sorted entries.
pub fn build_packed(h: &Header, ordinal: u64, entries: &[Entry<'_>], payload: &[u8], budget: u64) -> Result<Vec<u8>> {
    h.validate()?;
    if h.hash_id != 2 || h.codec_id != 0 || h.encrypted() || h.parity_scheme != 0 { return Err(Error::Unsupported); }
    if entries.is_empty() || entries.len() > 65535 { return Err(Error::Invalid); }
    let mut total_bound = 124u64.checked_add(payload.len() as u64).ok_or(Error::Overflow)?;
    for e in entries {
        validate_path(e.path.as_bytes())?;
        let (_, n) = encode_path_len(e.path.len() as u16)?;
        total_bound = total_bound.checked_add((n + e.path.len() + 24) as u64).ok_or(Error::Overflow)?;
        if total_bound > budget || total_bound > h.max_frame_size() { return Err(Error::Overflow); }
    }
    let body = encode_entries(entries)?;
    let len = u32::try_from(payload.len()).map_err(|_| Error::Overflow)?;
    let total = 120u64 + u64::from(len) + body.len() as u64;
    let q = if h.mode == 1 { h.max_frame_quanta } else { u32::try_from(total.div_ceil(QUANTUM)).map_err(|_| Error::Overflow)? };
    h.check_quanta(q)?;
    let size = u64::from(q) * QUANTUM;
    if size > budget || total > size { return Err(Error::Overflow); }
    let t = MasterTrailer { hash_id:2, codec_id:0, block_type:2, group_id:0, group_index:0, group_k:0, group_m:0, data_len:len, frame_quanta:q, object_id:[0;16], logical_offset:0, logical_length:0, frame_ordinal:ordinal, hash_payload:sha256(payload) };
    validate_entry_placement(entries,&t,h)?;
    let tail=encode_tail(&body,&t)?;
    let n=usize::try_from(size).map_err(|_| Error::Overflow)?;
    let mut b=Vec::new(); b.try_reserve_exact(n).map_err(|_| Error::Overflow)?; b.resize(n,0);
    b[..16].copy_from_slice(&encode_prefix(q)?); b[16..16+payload.len()].copy_from_slice(payload); b[n-tail.len()..].copy_from_slice(&tail);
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
/// A validated physical frame. Resync candidates have unverified provenance
/// (integrity hashes are not authentication); overlapping candidates are conflicts.
#[derive(Debug)]
pub struct RecoveryFrame {
    pub record: IndexRecord,
    pub resync_candidate: bool,
    pub overlap_conflict: bool,
}
#[derive(Debug)]
pub struct RecoveryScan {
    pub frames: Vec<RecoveryFrame>,
    /// Half-open physical byte ranges not covered by a validated frame.
    pub damaged: Vec<(u64,u64)>,
    /// First offset not probed, if a configured work/record limit stopped the scan.
    pub unscanned_from: Option<u64>,
    /// Conservative charged bytes: full candidate frame size plus prefix probes.
    pub resync_work_bytes: u64,
}
impl<R: Read + Seek> BlobReader<R> {
    fn prefix_size_at(&mut self, offset:u64) -> Result<u64> {
        self.reader.seek(SeekFrom::Start(offset)).map_err(|_| Error::Truncated)?;
        let mut b=[0;16]; self.reader.read_exact(&mut b).map_err(|_| Error::Truncated)?;
        let q=decode_prefix(&b,&self.header)?;
        frame_end(offset,q,self.size)?;
        Ok(u64::from(q)*QUANTUM)
    }
    /// Read-only recovery inventory (§11.2.1), VARIABLE plaintext SHA-256/STORE,
    /// no parity. After a fault probe every grid position, including the inside
    /// of valid candidates. Never claim these bytes are committed objects.
    pub fn scan_recovery(&mut self,max_records:usize,max_resync_work:u64)->Result<RecoveryScan>{
        let h=&self.header;
        if h.mode!=0 || h.hash_id!=2 || h.codec_id!=0 || h.encrypted() || h.parity_scheme!=0 {return Err(Error::Unsupported);}
        let mut report=RecoveryScan{frames:Vec::new(),damaged:Vec::new(),unscanned_from:None,resync_work_bytes:0};
        let mut off=64u64; let mut covered=off; let mut resync=false;
        let mut active:Vec<(usize,u64)>=Vec::new();
        while off<self.size {
            if report.frames.len()>=max_records {report.unscanned_from=Some(off);break;}
            if resync {
                let left=max_resync_work-report.resync_work_bytes;
                if left<16 {report.unscanned_from=Some(off);break;}
                report.resync_work_bytes+=16;
                match self.prefix_size_at(off) {
                    Ok(n)=>{if n>max_resync_work-report.resync_work_bytes {report.unscanned_from=Some(off);break;} report.resync_work_bytes+=n;},
                    Err(_)=>{off=off.checked_add(QUANTUM).ok_or(Error::Overflow)?;continue;}
                }
            }
            match self.read_at(off){
                Ok(b)=>{
                    let t=decode_frame_tail(&b)?.trailer;
                    let end=off.checked_add(b.len() as u64).ok_or(Error::Overflow)?;
                    if off>covered {report.damaged.try_reserve(1).map_err(|_| Error::Overflow)?;report.damaged.push((covered,off));}
                    covered=covered.max(end);
                    active.retain(|&(_,e)|e>off);
                    let conflict=!active.is_empty();
                    for &(i,_) in &active {report.frames[i].overlap_conflict=true;}
                    let i=report.frames.len();
                    report.frames.try_reserve(1).map_err(|_| Error::Overflow)?;
                    report.frames.push(RecoveryFrame{record:IndexRecord{frame_hash:t.hash_payload,physical_offset:off,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal},resync_candidate:resync,overlap_conflict:conflict});
                    if resync {active.try_reserve(1).map_err(|_| Error::Overflow)?;active.push((i,end));off=off.checked_add(QUANTUM).ok_or(Error::Overflow)?;} else {off=end;}
                },
                Err(Error::Overflow)=>return Err(Error::Overflow),
                Err(_)=>{resync=true;off=off.checked_add(QUANTUM).ok_or(Error::Overflow)?;}
            }
        }
        let scanned=report.unscanned_from.unwrap_or(self.size).min(self.size);
        if covered<scanned {report.damaged.try_reserve(1).map_err(|_| Error::Overflow)?;report.damaged.push((covered,scanned));}
        Ok(report)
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
/// Write a complete immutable version and return its bounded canonical ADD
/// line. No manifest mutation until caller flushes the referenced frames.
fn write_object(h:&Header,blobs:&mut [File],path:&str,ver:u64,seq:u64,length:u64,data:&mut dyn Read,ordinals:&mut [u64],records:&mut usize,max_records:usize)->io::Result<String>{
    validate_path(path.as_bytes()).map_err(invalid)?;
    let body=encode_entries(&[Entry{path,offset:0,length:0,file_ver:ver}]).map_err(invalid)?;
    let capacity=usize::try_from(h.max_frame_size()).map_err(|_|invalid(Error::Overflow))?.checked_sub(120+body.len()).ok_or_else(||invalid(Error::Overflow))?;
    let chunk=capacity/4096*4096;
    if length>capacity as u64 && chunk==0{return Err(invalid(Error::Invalid));}
    let extent_count=if length<=capacity as u64{1}else{(length-capacity as u64).div_ceil(chunk as u64)+1};
    if extent_count>max_records.saturating_sub(*records) as u64{return Err(invalid(Error::Overflow));}
    let mut offset=0u64;
    let mut line=format!("{{\"seq\":\"{seq}\",\"op\":\"ADD\",\"path\":{},\"file_ver\":\"{ver}\",\"loc\":[",json_string(path));
    loop{
        let remaining=length-offset;
        let n=if remaining<=capacity as u64{remaining as usize}else{chunk};
        let mut payload=Vec::new();payload.try_reserve_exact(n).map_err(|_|invalid(Error::Overflow))?;payload.resize(n,0);data.read_exact(&mut payload)?;
        let which=*records%blobs.len();
        let ordinal=&mut ordinals[which];
        let b=build_data(h,path,ver,offset,*ordinal,&payload,h.max_frame_size()).map_err(invalid)?;
        *ordinal=ordinal.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
        *records=records.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
        let digest=decode_frame_tail(&b).map_err(invalid)?.trailer.hash_payload;
        if offset!=0{line.push(',');}
        line.push_str(&format!("[{which},\"{}\",\"{offset}\",\"{n}\"]",hex(&digest)));
        if line.len()>1048574{return Err(invalid(Error::Overflow));}
        blobs[which].write_all(&b)?;
        offset+=n as u64;
        if offset==length{if data.read(&mut[0;1])?!=0{return Err(invalid(Error::Invalid));}break;}
    }
    line.push_str("]}\n");Ok(line)
}
/// Linux fresh-generation writer only. No append, reopening for writes or recovery.
/// Inputs are borrowed whole objects; frame buffers are bounded at 64 MiB.
pub fn create_snapshot(dir: &Path, max_quanta: u32, objects: &[(&str, &[u8])]) -> io::Result<()> {
    let mut readers: Vec<&[u8]> = objects.iter().map(|(_,b)| *b).collect();
    let mut inputs: Vec<(&str,u64,&mut dyn Read)> = objects.iter().zip(readers.iter_mut()).map(|((p,b),r)| (*p,b.len() as u64,r as &mut dyn Read)).collect();
    create_snapshot_stream(dir,max_quanta,&mut inputs,2*u64::from(max_quanta)*QUANTUM,1000000)
}
/// Sized streaming input. Frame/payload buffers together bounded by buffer_budget;
/// index records and manifest metadata have separate count/line limits.
pub fn create_snapshot_stream(dir: &Path, max_quanta: u32, objects: &mut [(&str,u64,&mut dyn Read)], buffer_budget:u64, max_records:usize) -> io::Result<()> {
    create_snapshot_stream_multi(dir,max_quanta,1,objects,buffer_budget,max_records)
}
/// Multi-blob fresh BASELINE snapshot; distribute extents round-robin.
pub fn create_snapshot_stream_multi(dir:&Path,max_quanta:u32,blob_count:u8,objects:&mut [(&str,u64,&mut dyn Read)],buffer_budget:u64,max_records:usize)->io::Result<()> {
    if blob_count==0 || !(2..=16384).contains(&max_quanta) || objects.len() > 65535 || 2*u64::from(max_quanta)*QUANTUM > buffer_budget || max_records == 0 || max_records > 1000000 {
        return Err(invalid(Error::Invalid));
    }
    let mut paths = std::collections::BTreeSet::new();
    for (p, _, _) in objects.iter() {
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
        blob_count,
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
    let mut blobs=Vec::new();
    let hb=h.encode().map_err(invalid)?;
    for i in 0..blob_count{let mut b=OpenOptions::new().write(true).create_new(true).open(g.join(format!("frames/blob-{i:02X}.stash")))?;b.write_all(&hb)?;blobs.push(b);}
    let mut manifest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(g.join("manifest.jsonl"))?;
    let mut ordinals = vec![0u64;usize::from(blob_count)];
    let mut records_written=0usize;
    for (i, (path, length, data)) in objects.iter_mut().enumerate() {
        let ver = i as u64 + 1;
        let line=write_object(&h,&mut blobs,path,ver,ver,*length,*data,&mut ordinals,&mut records_written,max_records)?;
        for b in &blobs{b.sync_all()?;}
        manifest.write_all(line.as_bytes())?;
        manifest.sync_all()?;
    }
    for b in &blobs{b.sync_all()?;}
    manifest.sync_all()?;
    let mut remaining=max_records;
    for i in 0..blob_count{
        let mut reader=BlobReader::open(File::open(g.join(format!("frames/blob-{i:02X}.stash")))?,h.max_frame_size()).map_err(invalid)?;
        let records=reader.scan_index(remaining).map_err(invalid)?;remaining-=records.len();
        let mut idx=OpenOptions::new().write(true).create_new(true).open(g.join(format!("index/blob-{i:02X}.idx")))?;
        idx.write_all(&IndexHeader{generation_id:0,archive_id:id,blob_ordinal:i,hash_id:2,record_count:records.len() as u64}.encode().map_err(invalid)?)?;
        for r in records{idx.write_all(&r.encode().map_err(invalid)?)?;}
        idx.sync_all()?;
    }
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

/// Observed ordering boundaries for deterministic fault injection. A returned
/// error after ManifestAppended leaves commit visibility indeterminate.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum AppendStage{VersionReserved,FramesDurable,ManifestAppended,ManifestDurable}
/// Append one immutable version to a clean, quiescent single-generation
/// STANDARD BASELINE archive. No tail repair, transaction spilling or compaction.
/// The index is allowed to lag, and readers rebuild it from frames.
pub fn append_snapshot(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize)->io::Result<u64>{
    append_snapshot_observed(dir,path,length,data,buffer_budget,max_records,|_|Ok(()))
}
pub fn append_snapshot_observed(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize,mut observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    validate_path(path.as_bytes()).map_err(invalid)?;
    if max_records==0||max_records>1000000{return Err(invalid(Error::Overflow));}
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    let mut inspected=crate::baseline::inspect_append(dir,buffer_budget/2,max_records).map_err(invalid)?;
    let h=&inspected.header;
    if h.max_frame_size()>64*1024*1024{return Err(invalid(Error::Overflow));}
    // This subset never creates optional manifest/frame/group allocators. A
    // writer using them must not be silently reopened with derived counters.
    if fs::read_dir(inspected.generation.join("alloc"))?.next().is_some(){return Err(invalid(Error::Unsupported));}
    for e in fs::read_dir(dir)?{let e=e?;let name=e.file_name();let n=name.to_string_lossy();if e.file_type()?.is_dir()&&n.starts_with("generation-")&&n!="generation-0000000000000000"{return Err(invalid(Error::Unsupported));}}
    let read_alloc=|name:&str,kind:u8|->io::Result<AllocState>{
        let mut file=File::open(dir.join("alloc").join(name))?;let mut b=[0;64];file.read_exact(&mut b)?;
        if file.read(&mut[0;1])?!=0{return Err(invalid(Error::Invalid));}
        let a=AllocState::decode(&b).map_err(invalid)?;
        if a.kind!=kind||a.archive_id!=h.archive_id||a.generation_id!=0{return Err(invalid(Error::Invalid));}Ok(a)
    };
    let ga=read_alloc("generation.alloc",0)?;if ga.reserved_through<=h.generation_id{return Err(invalid(Error::Invalid));}
    let mut va=read_alloc("filever.alloc",1)?;
    if va.reserved_through==0||inspected.max_ver.is_some_and(|v|v>=va.reserved_through){return Err(invalid(Error::Invalid));}
    let ver=va.reserved_through;
    va.reserved_through=ver.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
    let seq=inspected.last_seq.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
    let ap=dir.join("alloc");let tmp=ap.join("filever.alloc.tmp");
    match fs::remove_file(&tmp){Ok(())=>{},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
    durable_new(&tmp,&va.encode().map_err(invalid)?)?;fs::rename(&tmp,ap.join("filever.alloc"))?;sync_dir(&ap)?;
    observe(AppendStage::VersionReserved)?;
    let mut blobs=Vec::new();for i in 0..h.blob_count{blobs.push(OpenOptions::new().append(true).open(inspected.generation.join(format!("frames/blob-{i:02X}.stash")))?);}
    let line=write_object(h,&mut blobs,path,ver,seq,length,data,&mut inspected.next_ordinals,&mut inspected.records,max_records)?;
    for b in &blobs{b.sync_all()?;}observe(AppendStage::FramesDurable)?;
    let mut manifest=OpenOptions::new().append(true).open(inspected.generation.join("manifest.jsonl"))?;
    manifest.write_all(line.as_bytes())?;observe(AppendStage::ManifestAppended)?;
    manifest.sync_all()?;observe(AppendStage::ManifestDurable)?;
    drop(lock);Ok(ver)
}

/// Explicit STANDARD manifest-only repair. Refuses damaged blobs, invalid complete
/// records, unsupported modes, and lock contention. Does not repair allocators.
/// Requires exclusive access by cooperating writers; returns removed byte count.
pub fn repair_manifest_tail(dir:&Path, frame_budget:u64, max_records:usize)->io::Result<u64>{
    if max_records==0 || max_records>1000000 || frame_budget>64*1024*1024 {return Err(invalid(Error::Overflow));}
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    let (path,end)=crate::baseline::inspect_manifest_tail(dir,frame_budget,max_records).map_err(invalid)?;
    let f=OpenOptions::new().read(true).write(true).open(path)?;
    let len=f.metadata()?.len();let removed=len.checked_sub(end).ok_or_else(||invalid(Error::Invalid))?;
    if removed!=0 {f.set_len(end)?;f.sync_all()?;}
    drop(lock);Ok(removed)
}
