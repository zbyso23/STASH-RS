//! BASELINE SHA-256, STORE frames and bounded blob I/O.
use crate::wire::*;
use std::io::{Read, Seek, SeekFrom};
const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ShaBackend { Scalar, ShaNi }
impl ShaBackend {
 pub fn available(self)->bool {match self {Self::Scalar=>true,Self::ShaNi=>{
 #[cfg(feature="hw-accel")] {stash_sha_ni::available()}
 #[cfg(not(feature="hw-accel"))] {false}
 }}}
 pub fn best()->Self {if Self::ShaNi.available(){Self::ShaNi}else{Self::Scalar}}
}
fn compress(backend:ShaBackend,state:&mut [u32;8],blocks:&[u8]) {
 debug_assert_eq!(blocks.len()%64,0);
 #[cfg(feature="hw-accel")] if backend==ShaBackend::ShaNi && stash_sha_ni::compress(state,blocks){return;}
 let _=backend; scalar(state,blocks);
}
#[inline(always)] fn small0(x:u32)->u32 { x.rotate_right(7)^x.rotate_right(18)^(x>>3) }
#[inline(always)] fn small1(x:u32)->u32 { x.rotate_right(17)^x.rotate_right(19)^(x>>10) }
#[inline(always)] fn big0(x:u32)->u32 { x.rotate_right(2)^x.rotate_right(13)^x.rotate_right(22) }
#[inline(always)] fn big1(x:u32)->u32 { x.rotate_right(6)^x.rotate_right(11)^x.rotate_right(25) }
fn scalar(state: &mut [u32;8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let mut w = [0u32;16];
        for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) { *word = u32::from_be_bytes(bytes.try_into().unwrap()); }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h] = *state;
        macro_rules! round { ($a:ident,$b:ident,$c:ident,$d:ident,$e:ident,$f:ident,$g:ident,$h:ident,$i:literal) => {{
            if $i >= 16 { w[$i & 15] = w[$i & 15].wrapping_add(small0(w[($i+1)&15])).wrapping_add(w[($i+9)&15]).wrapping_add(small1(w[($i+14)&15])); }
            let t1 = $h.wrapping_add(big1($e)).wrapping_add($g ^ ($e & ($f ^ $g))).wrapping_add(K[$i]).wrapping_add(w[$i&15]);
            let t2 = big0($a).wrapping_add(($a & $b) | ($c & ($a | $b)));
            $d = $d.wrapping_add(t1); $h = t1.wrapping_add(t2);
        }}; }
        round!(a,b,c,d,e,f,g,h,0);
        round!(h,a,b,c,d,e,f,g,1);
        round!(g,h,a,b,c,d,e,f,2);
        round!(f,g,h,a,b,c,d,e,3);
        round!(e,f,g,h,a,b,c,d,4);
        round!(d,e,f,g,h,a,b,c,5);
        round!(c,d,e,f,g,h,a,b,6);
        round!(b,c,d,e,f,g,h,a,7);
        round!(a,b,c,d,e,f,g,h,8);
        round!(h,a,b,c,d,e,f,g,9);
        round!(g,h,a,b,c,d,e,f,10);
        round!(f,g,h,a,b,c,d,e,11);
        round!(e,f,g,h,a,b,c,d,12);
        round!(d,e,f,g,h,a,b,c,13);
        round!(c,d,e,f,g,h,a,b,14);
        round!(b,c,d,e,f,g,h,a,15);
        round!(a,b,c,d,e,f,g,h,16);
        round!(h,a,b,c,d,e,f,g,17);
        round!(g,h,a,b,c,d,e,f,18);
        round!(f,g,h,a,b,c,d,e,19);
        round!(e,f,g,h,a,b,c,d,20);
        round!(d,e,f,g,h,a,b,c,21);
        round!(c,d,e,f,g,h,a,b,22);
        round!(b,c,d,e,f,g,h,a,23);
        round!(a,b,c,d,e,f,g,h,24);
        round!(h,a,b,c,d,e,f,g,25);
        round!(g,h,a,b,c,d,e,f,26);
        round!(f,g,h,a,b,c,d,e,27);
        round!(e,f,g,h,a,b,c,d,28);
        round!(d,e,f,g,h,a,b,c,29);
        round!(c,d,e,f,g,h,a,b,30);
        round!(b,c,d,e,f,g,h,a,31);
        round!(a,b,c,d,e,f,g,h,32);
        round!(h,a,b,c,d,e,f,g,33);
        round!(g,h,a,b,c,d,e,f,34);
        round!(f,g,h,a,b,c,d,e,35);
        round!(e,f,g,h,a,b,c,d,36);
        round!(d,e,f,g,h,a,b,c,37);
        round!(c,d,e,f,g,h,a,b,38);
        round!(b,c,d,e,f,g,h,a,39);
        round!(a,b,c,d,e,f,g,h,40);
        round!(h,a,b,c,d,e,f,g,41);
        round!(g,h,a,b,c,d,e,f,42);
        round!(f,g,h,a,b,c,d,e,43);
        round!(e,f,g,h,a,b,c,d,44);
        round!(d,e,f,g,h,a,b,c,45);
        round!(c,d,e,f,g,h,a,b,46);
        round!(b,c,d,e,f,g,h,a,47);
        round!(a,b,c,d,e,f,g,h,48);
        round!(h,a,b,c,d,e,f,g,49);
        round!(g,h,a,b,c,d,e,f,50);
        round!(f,g,h,a,b,c,d,e,51);
        round!(e,f,g,h,a,b,c,d,52);
        round!(d,e,f,g,h,a,b,c,53);
        round!(c,d,e,f,g,h,a,b,54);
        round!(b,c,d,e,f,g,h,a,55);
        round!(a,b,c,d,e,f,g,h,56);
        round!(h,a,b,c,d,e,f,g,57);
        round!(g,h,a,b,c,d,e,f,58);
        round!(f,g,h,a,b,c,d,e,59);
        round!(e,f,g,h,a,b,c,d,60);
        round!(d,e,f,g,h,a,b,c,61);
        round!(c,d,e,f,g,h,a,b,62);
        round!(b,c,d,e,f,g,h,a,63);
        for (s, v) in state.iter_mut().zip([a,b,c,d,e,f,g,h]) { *s = s.wrapping_add(v); }
    }
}

/// Incremental SHA-256 with a fixed 64-byte input buffer.
#[derive(Clone)]
pub struct Sha256 {
    backend: ShaBackend,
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
    pub fn new() -> Self { Self::init(ShaBackend::best()) }
    pub fn new_scalar()->Self {Self::init(ShaBackend::Scalar)}
    pub fn with_backend(backend:ShaBackend)->Option<Self>{backend.available().then(||Self::init(backend))}
    pub fn backend(&self)->ShaBackend{self.backend}
    fn init(backend:ShaBackend)->Self {
        Self { backend,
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
                compress(self.backend, &mut self.state, &self.pending);
                self.used = 0;
            } else {
                return Ok(());
            }
        }
        let full=bytes.len() & !63;
        if full!=0 {compress(self.backend,&mut self.state,&bytes[..full]);}
        let r=&bytes[full..];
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
        compress(self.backend,&mut self.state,&tail[..n]);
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
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[usize::from(x >> 4)] as char);
        s.push(D[usize::from(x & 15)] as char);
    }
    s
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
    /// bytes read ahead of a sequential walk, their offset, and where the last
    /// frame ended
    ahead: Vec<u8>,
    ahead_at: u64,
    last_end: u64,
}
const READ_AHEAD: u64 = 128 << 10;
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
            ahead: Vec::new(),
            ahead_at: 0,
            last_end: 0,
        })
    }
    pub fn read_at(&mut self, offset: u64) -> Result<Vec<u8>> {
        self.read_at_bounded(offset, self.budget)
    }
    pub(crate) fn read_at_bounded(&mut self, offset: u64, budget: u64) -> Result<Vec<u8>> {
        let b=self.read_raw_at_bounded(offset,budget)?;
        verify_store(&b,&self.header)?;
        Ok(b)
    }
    /// Internal bounded physical read. Callers must fully verify before using bytes.
    pub(crate) fn read_raw_at_bounded(&mut self, offset: u64, budget: u64) -> Result<Vec<u8>> {
        if !on_frame_grid(offset) {
            return Err(Error::Invalid);
        }
        // committed bytes never change, so what was read ahead stays valid
        let have = |s: &Self| offset >= s.ahead_at && offset + QUANTUM <= s.ahead_at + s.ahead.len() as u64;
        if !have(self) && self.size.saturating_sub(offset) >= QUANTUM {
            let n = if offset == self.last_end { READ_AHEAD.min(self.size - offset) } else { QUANTUM };
            self.ahead.resize(n as usize, 0);
            self.ahead_at = offset;
            if self.reader.seek(SeekFrom::Start(offset)).and_then(|_| self.reader.read_exact(&mut self.ahead)).is_err() {
                self.ahead.clear();
                return Err(Error::Truncated);
            }
        }
        if !have(self) {
            return Err(Error::Truncated);
        }
        let ahead = &self.ahead[(offset - self.ahead_at) as usize..];
        let prefix = &ahead[..16];
        let q = decode_prefix(prefix, &self.header)?;
        let n = u64::from(q) * QUANTUM;
        if n > self.budget.min(budget) {
            return Err(Error::Overflow);
        }
        frame_end(offset, q, self.size)?;
        let n = usize::try_from(n).map_err(|_| Error::Overflow)?;
        let mut b = Vec::new();
        b.try_reserve_exact(n).map_err(|_| Error::Overflow)?;
        let k = n.min(ahead.len());
        b.extend_from_slice(&ahead[..k]);
        if k < n {
            b.resize(n, 0);
            self.reader
                .seek(SeekFrom::Start(offset + k as u64))
                .and_then(|_| self.reader.read_exact(&mut b[k..]))
                .map_err(|_| Error::Truncated)?;
        }
        self.last_end = offset + n as u64;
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
/// Result of a streaming scan (frames went to the callback).
#[derive(Debug)]
pub struct RecoveryScanSummary {
    pub frames: usize,
    pub damaged: Vec<(u64,u64)>,
    pub unscanned_from: Option<u64>,
    pub resync_work_bytes: u64,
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
    /// Read-only recovery inventory (§11.2.1), plaintext SHA-256/STORE. After a fault probe every grid position, including the inside
    /// of valid candidates. Never claim these bytes are committed objects.
    pub fn scan_recovery(&mut self,max_records:usize,max_resync_work:u64)->Result<RecoveryScan>{
        let h=&self.header;
        if h.hash_id!=2 || h.codec_id!=0 || h.encrypted() {return Err(Error::Unsupported);}
        self.scan_recovery_with(max_records,max_resync_work,|h,b|Ok(verify_store(b,h)?.trailer))
    }
    /// Shared recovery scanner, with profile-specific full verification.
    pub(crate) fn scan_recovery_with(&mut self,max_records:usize,max_resync_work:u64,verify:impl FnMut(&Header,&[u8])->Result<MasterTrailer>)->Result<RecoveryScan>{
        let mut frames=Vec::new();
        let sum=self.scan_recovery_each(max_records,max_resync_work,verify,|f,_,_|{frames.try_reserve(1).map_err(|_| Error::Overflow)?;frames.push(f);Ok(())})?;
        frames.sort_by_key(|f:&RecoveryFrame|f.record.physical_offset);
        Ok(RecoveryScan{frames,damaged:sum.damaged,unscanned_from:sum.unscanned_from,resync_work_bytes:sum.resync_work_bytes})
    }
    /// P3: streaming raw scan (§11.2.1). Each validated frame is passed to `emit`
    /// once its overlap status is final, with its trailer and, when emitted at
    /// once (outside a resynchronized region), its bytes. Only resynchronization
    /// candidates whose end lies ahead of the scan position are held back.
    pub(crate) fn scan_recovery_each(&mut self,max_records:usize,max_resync_work:u64,mut verify:impl FnMut(&Header,&[u8])->Result<MasterTrailer>,mut emit:impl FnMut(RecoveryFrame,&MasterTrailer,Option<&[u8]>)->Result<()>)->Result<RecoveryScanSummary>{
        let h=&self.header;
        let mut sum=RecoveryScanSummary{frames:0,damaged:Vec::new(),unscanned_from:None,resync_work_bytes:0};
        let step=if h.mode==1 {h.max_frame_size()} else {QUANTUM};
        let mut off=64u64; let mut covered=off; let mut resync=false;
        let mut pending:Vec<(RecoveryFrame,MasterTrailer,u64)>=Vec::new();
        while off<self.size {
            // pending candidates that end at or before the scan position are final
            let mut k=0;while k<pending.len(){if pending[k].2<=off{let (f,t,_)=pending.swap_remove(k);emit(f,&t,None)?;}else{k+=1;}}
            if sum.frames>=max_records {sum.unscanned_from=Some(off);break;}
            if resync {
                let left=max_resync_work-sum.resync_work_bytes;
                if left<16 {sum.unscanned_from=Some(off);break;}
                sum.resync_work_bytes+=16;
                match self.prefix_size_at(off) {
                    Ok(n)=>{if n>max_resync_work-sum.resync_work_bytes {sum.unscanned_from=Some(off);break;} sum.resync_work_bytes+=n;},
                    Err(_)=>{off=off.checked_add(step).ok_or(Error::Overflow)?;continue;}
                }
            }
            let candidate=self.read_raw_at_bounded(off,self.budget).and_then(|b|{let t=verify(&self.header,&b)?;Ok((b,t))});
            match candidate{
                Ok((b,t))=>{
                    let end=off.checked_add(b.len() as u64).ok_or(Error::Overflow)?;
                    if off>covered {sum.damaged.try_reserve(1).map_err(|_| Error::Overflow)?;sum.damaged.push((covered,off));}
                    covered=covered.max(end);
                    let mut conflict=false;
                    for p in pending.iter_mut(){if p.2>off{p.0.overlap_conflict=true;conflict=true;}}
                    let f=RecoveryFrame{record:IndexRecord{frame_hash:t.hash_payload,physical_offset:off,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal},resync_candidate:resync,overlap_conflict:conflict};
                    sum.frames+=1;
                    if resync {pending.try_reserve(1).map_err(|_| Error::Overflow)?;pending.push((f,t,end));off=off.checked_add(step).ok_or(Error::Overflow)?;} else {emit(f,&t,Some(&b))?;off=end;}
                },
                Err(Error::Overflow)=>return Err(Error::Overflow),
                Err(_)=>{resync=true;off=off.checked_add(step).ok_or(Error::Overflow)?;}
            }
        }
        for (f,t,_) in pending.drain(..){emit(f,&t,None)?;}
        let scanned=sum.unscanned_from.unwrap_or(self.size).min(self.size);
        if covered<scanned {sum.damaged.try_reserve(1).map_err(|_| Error::Overflow)?;sum.damaged.push((covered,scanned));}
        Ok(sum)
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
pub(crate) fn json_string(s: &str) -> String {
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
fn object_geometry(h:&Header,path:&str,ver:u64,length:u64)->io::Result<(usize,usize,u64)>{
    validate_path(path.as_bytes()).map_err(invalid)?;
    let body=encode_entries(&[Entry{path,offset:0,length:0,file_ver:ver}]).map_err(invalid)?;
    let capacity=usize::try_from(h.max_frame_size()).map_err(|_|invalid(Error::Overflow))?.checked_sub(120+body.len()).ok_or_else(||invalid(Error::Overflow))?;
    let chunk=capacity/4096*4096;
    if length>capacity as u64 && chunk==0{return Err(invalid(Error::Invalid));}
    let extent_count=if length<=capacity as u64{1}else{(length-capacity as u64).div_ceil(chunk as u64)+1};
    Ok((capacity,chunk,extent_count))
}
fn write_object_extents(h:&Header,blobs:&mut [File],path:&str,ver:u64,length:u64,data:&mut dyn Read,ordinals:&mut [u64],records:&mut usize,max_records:usize,mut emit:impl FnMut(String)->io::Result<()>)->io::Result<()>{
    let (capacity,chunk,extent_count)=object_geometry(h,path,ver,length)?;
    if extent_count>max_records.saturating_sub(*records) as u64{return Err(invalid(Error::Overflow));}
    let mut offset=0u64;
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
        emit(format!("[{which},\"{}\",\"{offset}\",\"{n}\"]",hex(&digest)))?;
        blobs[which].write_all(&b)?;
        offset+=n as u64;
        if offset==length{if data.read(&mut[0;1])?!=0{return Err(invalid(Error::Invalid));}break;}
    }
    Ok(())
}
fn write_object(h:&Header,blobs:&mut [File],path:&str,ver:u64,seq:u64,length:u64,data:&mut dyn Read,ordinals:&mut [u64],records:&mut usize,max_records:usize)->io::Result<String>{
    let mut line=format!("{{\"seq\":\"{seq}\",\"op\":\"ADD\",\"path\":{},\"file_ver\":\"{ver}\",\"loc\":[",json_string(path));
    let mut first=true;
    write_object_extents(h,blobs,path,ver,length,data,ordinals,records,max_records,|tuple|{
        if !first{line.push(',');}first=false;line.push_str(&tuple);
        if line.len()>1048574{return Err(invalid(Error::Overflow));}Ok(())
    })?;line.push_str("]}\n");Ok(line)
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
    create_baseline_layout(dir,max_quanta,blob_count,objects,buffer_budget,max_records,false,None)
}
pub fn create_snapshot_stream_linked(dir:&Path,max_quanta:u32,blob_count:u8,objects:&mut [(&str,u64,&mut dyn Read)],buffer_budget:u64,max_records:usize)->io::Result<()> {
    create_baseline_layout(dir,max_quanta,blob_count,objects,buffer_budget,max_records,true,None)
}
/// Explicit packed fresh snapshot. Oversize batches fall back to streaming DATA.
pub fn create_packed_snapshot(dir:&Path,max_quanta:u32,objects:&[(&str,&[u8])],buffer_budget:u64,max_records:usize)->io::Result<()> {
    let mut sorted=objects.to_vec();sorted.sort_by_key(|x|x.0);
    let mut readers:Vec<_>=sorted.iter().map(|x|x.1).collect();
    let mut inputs:Vec<_>=sorted.iter().zip(readers.iter_mut()).map(|((p,b),r)|(*p,b.len() as u64,r as &mut dyn Read)).collect();
    create_baseline_layout(dir,max_quanta,1,&mut inputs,buffer_budget,max_records,false,Some(&sorted))
}
fn create_baseline_layout(dir:&Path,max_quanta:u32,blob_count:u8,objects:&mut [(&str,u64,&mut dyn Read)],buffer_budget:u64,max_records:usize,linked:bool,packed:Option<&[(&str,&[u8])]>) -> io::Result<()> {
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
    if objects.len().checked_add(usize::from(linked)).ok_or_else(||invalid(Error::Overflow))?>max_records{return Err(invalid(Error::Overflow));}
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
    // Preflight all physical/manifest/extent counts before consuming input or
    // creating the archive. PACKED batches are deterministic sorted ranges.
    const FRESH_BATCH:usize=256;
    struct Plan{start:usize,end:usize,packed:bool,extents:usize,lines:usize}
    let mut plans=Vec::new();let mut i=0usize;let mut frames=0usize;let mut locs=0usize;let mut lines=usize::from(linked);
    while i<objects.len(){
        let mut j=i;let mut used=124u64;
        if packed.is_some(){while j<objects.len(){let (p,n,_)=&objects[j];let overhead=24+p.len()+encode_path_len(p.len() as u16).map_err(invalid)?.1;
            let Some(next)=used.checked_add(*n).and_then(|v|v.checked_add(overhead as u64)) else{break};if next>h.max_frame_size(){break;}used=next;j+=1;}}
        let plan=if j>i{Plan{start:i,end:j,packed:true,extents:j-i,lines:j-i}}
            else{let (p,n,_)=&objects[i];let count=usize::try_from(object_geometry(&h,p,i as u64+1,*n)?.2).map_err(|_|invalid(Error::Overflow))?;
                Plan{start:i,end:i+1,packed:false,extents:count,lines:if count>FRESH_BATCH{count.div_ceil(FRESH_BATCH)+2}else{1}}};
        frames=frames.checked_add(if plan.packed{1}else{plan.extents}).ok_or_else(||invalid(Error::Overflow))?;
        locs=locs.checked_add(plan.extents).ok_or_else(||invalid(Error::Overflow))?;lines=lines.checked_add(plan.lines).ok_or_else(||invalid(Error::Overflow))?;
        if frames>max_records||locs>max_records||lines>max_records{return Err(invalid(Error::Overflow));}
        i=plan.end;plans.push(plan);
    }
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
        .open(g.join(if linked{"submanifests/initial.jsonl"}else{"manifest.jsonl"}))?;
    let mut ordinals = vec![0u64;usize::from(blob_count)];
    let mut records_written=0usize;let mut seq=1+u64::from(linked);
    for plan in plans {
        if plan.packed {
            let items=packed.ok_or_else(||invalid(Error::Invalid))?;let mut payload=Vec::new();let mut entries=Vec::new();
            for i in plan.start..plan.end{let (path,b)=items[i];entries.push(Entry{path,offset:payload.len() as u64,length:b.len() as u64,file_ver:i as u64+1});payload.extend_from_slice(b);}
            let which=records_written%blobs.len();let frame=build_packed(&h,ordinals[which],&entries,&payload,buffer_budget/2).map_err(invalid)?;
            ordinals[which]+=1;records_written+=1;
            let hash=hex(&decode_frame_tail(&frame).map_err(invalid)?.trailer.hash_payload);blobs[which].write_all(&frame)?;blobs[which].sync_all()?;
            for i in plan.start..plan.end{let (path,length,_)=&objects[i];let ver=i+1;writeln!(manifest,"{{\"seq\":\"{seq}\",\"op\":\"ADD\",\"path\":{},\"file_ver\":\"{ver}\",\"loc\":[[{which},\"{hash}\",\"0\",\"{length}\"]]}}",json_string(path))?;seq+=1;}
        }else{
            let (path,length,data)=&mut objects[plan.start];let ver=plan.start as u64+1;
            if plan.extents>FRESH_BATCH {
                let mut random=[0u8;16];File::open("/dev/urandom")?.read_exact(&mut random)?;let tx=hex(&random);
                let begin=seq;seq+=1;
                let scratch=g.join(format!(".tx-{tx}.tmp"));let mut spool=OpenOptions::new().read(true).write(true).create_new(true).open(&scratch)?;fs::remove_file(&scratch)?;
                let mut batch=Vec::<String>::new();let mut batches=0usize;let mut count=0usize;
                let mut flush=|batch:&mut Vec<String>|->io::Result<()> {writeln!(spool,"{{\"seq\":\"{seq}\",\"op\":\"ADD_EXTENT\",\"tx_id\":\"{tx}\",\"extent_sequence\":{batches},\"loc\":[{}]}}",batch.join(","))?;seq+=1;batches+=1;batch.clear();Ok(())};
                // Stage transaction metadata off-manifest until every referenced frame is durable.
                write_object_extents(&h,&mut blobs,path,ver,*length,*data,&mut ordinals,&mut records_written,max_records,|tuple|{count+=1;batch.push(tuple);if batch.len()==FRESH_BATCH{flush(&mut batch)?;}Ok(())})?;
                if !batch.is_empty(){flush(&mut batch)?;}drop(flush);
                if count!=plan.extents||batches+2!=plan.lines{return Err(invalid(Error::Invalid));}
                for b in &blobs{b.sync_all()?;}writeln!(manifest,"{{\"seq\":\"{begin}\",\"op\":\"ADD_BEGIN\",\"tx_id\":\"{tx}\",\"path\":{},\"file_ver\":\"{ver}\"}}",json_string(path))?;spool.seek(SeekFrom::Start(0))?;io::copy(&mut spool,&mut manifest)?;writeln!(manifest,"{{\"seq\":\"{seq}\",\"op\":\"ADD_COMMIT\",\"tx_id\":\"{tx}\",\"extent_record_count\":{batches},\"extent_count\":{count}}}")?;seq+=1;
            }else{
                let line=write_object(&h,&mut blobs,path,ver,seq,*length,*data,&mut ordinals,&mut records_written,max_records)?;
                for b in &blobs{b.sync_all()?;}manifest.write_all(line.as_bytes())?;seq+=1;
            }
        }
        manifest.sync_all()?;
    }
    for b in &blobs{b.sync_all()?;}
    manifest.sync_all()?;
    if records_written!=frames||seq-1!=lines as u64{return Err(invalid(Error::Invalid));}
    if linked{
        sync_dir(&g.join("submanifests"))?;let mut hash=Sha256::new();let mut f=File::open(g.join("submanifests/initial.jsonl"))?;let mut b=[0u8;16384];let mut count=0usize;
        loop{let n=f.read(&mut b)?;if n==0{break;}hash.update(&b[..n]).map_err(invalid)?;count+=b[..n].iter().filter(|&&c|c==10).count();}
        if count!=lines-1{return Err(invalid(Error::Invalid));}let hash=hex(&hash.finish());
        durable_new(&g.join("manifest.jsonl"),format!("{{\"seq\":\"1\",\"op\":\"LINK_MANIFEST\",\"path\":\"submanifests/initial.jsonl\",\"hash_id\":2,\"hash\":\"{hash}\",\"lines\":\"{count}\"}}\n").as_bytes())?;
    }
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
pub enum AppendStage{VersionReserved,FramesDurable,TransactionStaged,ManifestAppended,ManifestDurable}
/// Append one immutable version to a clean, quiescent single-generation
/// STANDARD BASELINE archive. No tail repair, transaction spilling or compaction.
/// The index is allowed to lag, and readers rebuild it from frames.
pub fn append_snapshot(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize)->io::Result<u64>{
    append_snapshot_observed(dir,path,length,data,buffer_budget,max_records,|_|Ok(()))
}
pub fn append_snapshot_observed(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize,observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    append_impl(dir,path,length,data,buffer_budget,max_records,None,false,observe)
}
/// Append a transaction with at most `batch_size` extents in each manifest record.
pub fn append_transaction(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize,batch_size:usize)->io::Result<u64>{
    append_transaction_observed(dir,path,length,data,buffer_budget,max_records,batch_size,|_|Ok(()))
}
pub fn append_transaction_observed(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize,batch_size:usize,observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    if !(1..=4096).contains(&batch_size){return Err(invalid(Error::Overflow));}
    append_impl(dir,path,length,data,buffer_budget,max_records,Some(batch_size),false,observe)
}
/// Explicit opt-in graph-aware append; legacy append keeps its single-manifest contract.
pub fn append_linked_snapshot(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize,batch_size:Option<usize>)->io::Result<u64>{
 if batch_size.is_some_and(|n|!(1..=4096).contains(&n)){return Err(invalid(Error::Overflow));}
 append_impl(dir,path,length,data,buffer_budget,max_records,batch_size,true,|_|Ok(()))
}
fn append_impl(dir:&Path,path:&str,length:u64,data:&mut dyn Read,buffer_budget:u64,max_records:usize,batch_size:Option<usize>,linked:bool,mut observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    validate_path(path.as_bytes()).map_err(invalid)?;
    if max_records==0||max_records>1000000{return Err(invalid(Error::Overflow));}
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    let mut inspected=crate::baseline::inspect_append_graph_mode(dir,buffer_budget/2,max_records,false,linked).map_err(invalid)?;
    let header=inspected.header.clone();let h=&header;
    if h.max_frame_size()>64*1024*1024{return Err(invalid(Error::Overflow));}
    // This subset never creates optional manifest/frame/group allocators. A
    // writer using them must not be silently reopened with derived counters.
    if fs::read_dir(inspected.generation.join("alloc"))?.next().is_some(){return Err(invalid(Error::Unsupported));}
    let read_alloc=|name:&str,kind:u8|->io::Result<AllocState>{
        let mut file=File::open(dir.join("alloc").join(name))?;let mut b=[0;64];file.read_exact(&mut b)?;
        if file.read(&mut[0;1])?!=0{return Err(invalid(Error::Invalid));}
        let a=AllocState::decode(&b).map_err(invalid)?;
        if a.kind!=kind||a.archive_id!=h.archive_id||a.generation_id!=if kind<2{0}else{h.generation_id}{return Err(invalid(Error::Invalid));}Ok(a)
    };
    let ga=read_alloc("generation.alloc",0)?;if ga.reserved_through<=h.generation_id{return Err(invalid(Error::Invalid));}
    let mut va=read_alloc("filever.alloc",1)?;
    if va.reserved_through==0||inspected.max_ver.is_some_and(|v|v>=va.reserved_through){return Err(invalid(Error::Invalid));}
    let ver=va.reserved_through;
    va.reserved_through=ver.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
    let (_,_,extents)=object_geometry(h,path,ver,length)?;
    let extents=usize::try_from(extents).map_err(|_|invalid(Error::Overflow))?;
    let new_lines=match batch_size {Some(n)=>extents.div_ceil(n).checked_add(2).ok_or_else(||invalid(Error::Overflow))?,None=>1};
    let required=inspected.open.len().checked_add(new_lines).ok_or_else(||invalid(Error::Overflow))?;
    if required>max_records.saturating_sub(inspected.manifest_records)||extents>max_records.saturating_sub(inspected.extent_records)||extents>max_records.saturating_sub(inspected.records){return Err(invalid(Error::Overflow));}
    inspected.last_seq.checked_add(required as u64).ok_or_else(||invalid(Error::Overflow))?;
    close_open_transactions(&mut inspected)?;
    let seq=inspected.last_seq.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
    let ap=dir.join("alloc");let tmp=ap.join("filever.alloc.tmp");
    match fs::remove_file(&tmp){Ok(())=>{},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
    durable_new(&tmp,&va.encode().map_err(invalid)?)?;fs::rename(&tmp,ap.join("filever.alloc"))?;sync_dir(&ap)?;
    observe(AppendStage::VersionReserved)?;
    let mut blobs=Vec::new();for i in 0..h.blob_count{blobs.push(OpenOptions::new().append(true).open(inspected.generation.join(format!("frames/blob-{i:02X}.stash")))?);}
    if let Some(batch_size)=batch_size {
        let mut random=[0u8;16];File::open("/dev/urandom")?.read_exact(&mut random)?;let tx=hex(&random);
        // Unlinked scratch file: no persistent staging artifact on process exit.
        let scratch=inspected.generation.join(format!(".tx-{tx}.tmp"));
        let mut spool=OpenOptions::new().read(true).write(true).create_new(true).open(&scratch)?;
        fs::remove_file(&scratch)?;
        let mut batch=Vec::<String>::new();let mut batches=0u32;let mut count=0u32;let mut current=seq;
        let mut flush=|batch:&mut Vec<String>|->io::Result<()> {
            current=current.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
            writeln!(spool,"{{\"seq\":\"{current}\",\"op\":\"ADD_EXTENT\",\"tx_id\":\"{tx}\",\"extent_sequence\":{batches},\"loc\":[{}]}}",batch.join(","))?;
            batches=batches.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;batch.clear();Ok(())
        };
        write_object_extents(h,&mut blobs,path,ver,length,data,&mut inspected.next_ordinals,&mut inspected.records,max_records,|tuple|{
            count=count.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;batch.push(tuple);if batch.len()==batch_size{flush(&mut batch)?;}Ok(())
        })?;
        if !batch.is_empty(){flush(&mut batch)?;}
        let terminal=current.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
        for b in &blobs{b.sync_all()?;}observe(AppendStage::FramesDurable)?;
        spool.seek(SeekFrom::Start(0))?;
        let mut manifest=OpenOptions::new().append(true).open(inspected.generation.join("manifest.jsonl"))?;
        writeln!(manifest,"{{\"seq\":\"{seq}\",\"op\":\"ADD_BEGIN\",\"tx_id\":\"{tx}\",\"path\":{},\"file_ver\":\"{ver}\"}}",json_string(path))?;
        io::copy(&mut spool,&mut manifest)?;
        if let Err(e)=observe(AppendStage::TransactionStaged){
            writeln!(manifest,"{{\"seq\":\"{terminal}\",\"op\":\"ADD_ABORT\",\"tx_id\":\"{tx}\"}}")?;manifest.sync_all()?;return Err(e);
        }
        writeln!(manifest,"{{\"seq\":\"{terminal}\",\"op\":\"ADD_COMMIT\",\"tx_id\":\"{tx}\",\"extent_record_count\":{batches},\"extent_count\":{count}}}")?;
        observe(AppendStage::ManifestAppended)?;manifest.sync_all()?;observe(AppendStage::ManifestDurable)?;
    }else{
        let line=write_object(h,&mut blobs,path,ver,seq,length,data,&mut inspected.next_ordinals,&mut inspected.records,max_records)?;
        for b in &blobs{b.sync_all()?;}observe(AppendStage::FramesDurable)?;
        let mut manifest=OpenOptions::new().append(true).open(inspected.generation.join("manifest.jsonl"))?;
        manifest.write_all(line.as_bytes())?;observe(AppendStage::ManifestAppended)?;
        manifest.sync_all()?;observe(AppendStage::ManifestDurable)?;
    }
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

fn close_open_transactions(inspected:&mut crate::baseline::AppendInspection)->io::Result<()> {
 if inspected.open.is_empty(){return Ok(());}
 let mut f=OpenOptions::new().append(true).open(inspected.generation.join("manifest.jsonl"))?;
 for id in &inspected.open {inspected.last_seq=inspected.last_seq.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;writeln!(f,"{{\"seq\":\"{}\",\"op\":\"ADD_ABORT\",\"tx_id\":\"{}\"}}",inspected.last_seq,id)?;}
 f.sync_all()?;inspected.open.clear();Ok(())
}
/// Logical DEL; immutable frame bytes remain untouched.
pub fn delete_object(dir:&Path,path:&str,budget:u64,max_records:usize)->io::Result<()> {delete_impl(dir,path,budget,max_records,false)}
pub fn delete_linked_object(dir:&Path,path:&str,budget:u64,max_records:usize)->io::Result<()> {delete_impl(dir,path,budget,max_records,true)}
fn delete_impl(dir:&Path,path:&str,budget:u64,max_records:usize,linked:bool)->io::Result<()> {
 validate_path(path.as_bytes()).map_err(invalid)?;
 let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
 lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
 let mut inspected=crate::baseline::inspect_append_graph_mode(dir,budget,max_records,false,linked).map_err(invalid)?;
 let ver=*inspected.live.get(path).ok_or_else(||invalid(Error::Invalid))?;
 let required=inspected.open.len().checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
 if required>max_records.saturating_sub(inspected.manifest_records){return Err(invalid(Error::Overflow));}
 inspected.last_seq.checked_add(required as u64).ok_or_else(||invalid(Error::Overflow))?;
 close_open_transactions(&mut inspected)?;
 let seq=inspected.last_seq.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;
 let mut f=OpenOptions::new().append(true).open(inspected.generation.join("manifest.jsonl"))?;
 writeln!(f,"{{\"seq\":\"{seq}\",\"op\":\"DEL\",\"path\":{},\"file_ver\":\"{ver}\"}}",json_string(path))?;f.sync_all()?;Ok(())
}

/// Fresh parity-protected snapshot with multi-extent objects. Whole-object
/// inputs are borrowed; group buffers are bounded, metadata separately limited.
/// Reject configurations unable to tolerate one blob loss.
pub fn create_parity_snapshot(dir:&Path,h:Header,objects:&[(&str,&[u8])],budget:usize)->io::Result<()> {
    create_parity_snapshot_impl(dir,h,objects,budget,false)
}
/// Explicit PACKED parity snapshot; when the batch cannot fit, use DATA.
pub fn create_packed_parity_snapshot(dir:&Path,h:Header,objects:&[(&str,&[u8])],budget:usize)->io::Result<()> {
    let mut sorted=objects.to_vec();sorted.sort_by_key(|x|x.0);create_parity_snapshot_impl(dir,h,&sorted,budget,true)
}
fn create_parity_snapshot_impl(dir:&Path,mut h:Header,objects:&[(&str,&[u8])],budget:usize,packed:bool)->io::Result<()> {
    use crate::recovery::{build_data_group,build_packed_group,DataMember};
    h.generation_id=0;File::open("/dev/urandom")?.read_exact(&mut h.archive_id)?;
    h.validate().map_err(invalid)?;
    if h.parity_scheme==0||h.hash_id!=2||h.codec_id!=0||h.encrypted()||objects.is_empty(){return Err(invalid(Error::Unsupported));}
    let k=h.parity_k as usize;let m=h.parity_m as usize;
    if (k+m).div_ceil(h.blob_count as usize)>m{return Err(invalid(Error::Invalid));}
    let q=h.max_frame_quanta;let size=usize::try_from(h.max_frame_size()).map_err(|_|invalid(Error::Overflow))?;
    let shard=usize::try_from(parity_shard_len(q).map_err(invalid)?).map_err(|_|invalid(Error::Overflow))?;
    if size.checked_add(shard).and_then(|v|v.checked_mul(k+m)).ok_or_else(||invalid(Error::Overflow))?>budget{return Err(invalid(Error::Overflow));}
    if objects.len()>65535{return Err(invalid(Error::Overflow));}
    let mut paths=std::collections::BTreeSet::new();
    let mut packed_entries=Vec::new();let mut packed_size=0usize;let mut packed_body=4usize;
    for (i,(p,b)) in objects.iter().enumerate(){validate_path(p.as_bytes()).map_err(invalid)?;if !paths.insert(*p){return Err(invalid(Error::Invalid));}
        if packed{packed_entries.push(Entry{path:p,offset:packed_size as u64,length:b.len() as u64,file_ver:i as u64+1});packed_size=packed_size.checked_add(b.len()).ok_or_else(||invalid(Error::Overflow))?;packed_body=packed_body.checked_add(p.len()+24+encode_path_len(p.len() as u16).map_err(invalid)?.1).ok_or_else(||invalid(Error::Overflow))?;}}
    let packed=packed&&packed_size.checked_add(packed_body).and_then(|v|v.checked_add(232)).is_some_and(|v|v<=size)&&size.checked_add(shard).and_then(|v|v.checked_mul(1+m)).and_then(|v|v.checked_add(packed_size)).is_some_and(|v|v<=budget);
    let mut parts=Vec::new();
    if !packed{for (i,(p,b)) in objects.iter().enumerate() {
        let ver=i as u64+1;
        let body=encode_entries(&[Entry{path:p,offset:0,length:0,file_ver:ver}]).map_err(invalid)?;
        let cap=size.checked_sub(body.len()+232).ok_or_else(||invalid(Error::Overflow))?;
        let chunk=cap/4096*4096;
        if b.len()>cap && chunk==0{return Err(invalid(Error::Overflow));}
        let mut off=0;
        let mut count=0;
        loop {
            let n=if b.len()-off<=cap{b.len()-off}else{chunk};
            if parts.len()>=1_000_000 || count>=4096{return Err(invalid(Error::Overflow));}
            parts.push(DataMember{path:p,file_ver:ver,offset:off as u64,ordinal:0,payload:&b[off..off+n]});
            count+=1;off+=n;if off==b.len(){break;}
        }
    }}
    let groups=if packed{1}else{parts.len().div_ceil(k)};
    if groups>=u32::MAX as usize{return Err(invalid(Error::Overflow));}
    let mut locations=vec![String::new();objects.len()];
    fs::create_dir(dir)?;
    let g=dir.join("generation-0000000000000000");fs::create_dir(dir.join("alloc"))?;fs::create_dir(&g)?;
    for d in ["alloc","frames","index","submanifests"]{fs::create_dir(g.join(d))?;}
    for (p,kind,limit) in [(dir.join("alloc/generation.alloc"),0,1),(dir.join("alloc/filever.alloc"),1,objects.len() as u64+1),(g.join("alloc/groups.alloc"),4,groups as u64+1)]{
        durable_new(&p,&AllocState{kind,blob_ordinal:0,generation_id:0,reserved_through:limit,archive_id:h.archive_id}.encode().map_err(invalid)?)?;
    }
    sync_dir(&dir.join("alloc"))?;sync_dir(&g.join("alloc"))?;sync_dir(&g)?;sync_dir(dir)?;
    let mut blobs=Vec::new();let hb=h.encode().map_err(invalid)?;
    for i in 0..h.blob_count{let mut b=OpenOptions::new().write(true).create_new(true).open(g.join(format!("frames/blob-{i:02X}.stash")))?;b.write_all(&hb)?;blobs.push(b);}
    let mut manifest=OpenOptions::new().write(true).create_new(true).open(g.join("manifest.jsonl"))?;
    let mut ord=0u64;
    if packed{
        let mut payload=Vec::new();for (_,b) in objects{payload.extend_from_slice(b);}
        let po:Vec<_>=(1..=m as u64).collect();let built=build_packed_group(&h,1,q,0,&packed_entries,&payload,&po,budget).map_err(invalid)?;
        for (f,&b) in built.frames.iter().zip(&built.blobs){blobs[b as usize].write_all(f)?;}
        let hash=hex(&sha256(&payload));for (i,(_,b)) in objects.iter().enumerate(){locations[i]=format!("[0,\"{hash}\",\"0\",\"{}\"]",b.len());}
    }else{for (gi,chunk) in parts.chunks_mut(k).enumerate(){
        for d in chunk.iter_mut(){d.ordinal=ord;ord+=1;}
        let parity_ord:Vec<_>=(ord..ord+m as u64).collect();ord+=m as u64;
        let built=build_data_group(&h,gi as u32+1,q,chunk,&parity_ord,budget).map_err(invalid)?;
        for (f,&b) in built.frames.iter().zip(&built.blobs){blobs[b as usize].write_all(f)?;}
        for (i,d) in chunk.iter().enumerate(){let loc=&mut locations[d.file_ver as usize-1];if !loc.is_empty(){loc.push(',');}loc.push_str(&format!("[{},\"{}\",\"{}\",\"{}\"]",built.blobs[i],hex(&sha256(d.payload)),d.offset,d.payload.len()));}
    }}
    for b in &blobs{b.sync_all()?;}sync_dir(&g.join("frames"))?;
    for (i,((path,_),loc)) in objects.iter().zip(&locations).enumerate(){let v=i+1;let line=format!("{{\"seq\":\"{v}\",\"op\":\"ADD\",\"path\":{},\"file_ver\":\"{v}\",\"loc\":[{loc}]}}\n",json_string(path));if line.len()>1048576{return Err(invalid(Error::Overflow));}manifest.write_all(line.as_bytes())?;}
    manifest.sync_all()?;
    for i in 0..h.blob_count{let mut r=BlobReader::open(File::open(g.join(format!("frames/blob-{i:02X}.stash")))?,h.max_frame_size()).map_err(invalid)?;let records=r.scan_index(if packed{1+m}else{parts.len()+groups*m}).map_err(invalid)?;let mut idx=OpenOptions::new().write(true).create_new(true).open(g.join(format!("index/blob-{i:02X}.idx")))?;idx.write_all(&IndexHeader{generation_id:0,archive_id:h.archive_id,blob_ordinal:i,hash_id:2,record_count:records.len() as u64}.encode().map_err(invalid)?)?;for r in records{idx.write_all(&r.encode().map_err(invalid)?)?;}idx.sync_all()?;}
    for d in ["alloc","frames","index","submanifests"]{sync_dir(&g.join(d))?;}sync_dir(&g)?;sync_dir(dir)?;
    durable_new(&dir.join("root.tmp"),&Root{generation_id:0,archive_id:h.archive_id}.encode())?;fs::rename(dir.join("root.tmp"),dir.join("root.current"))?;sync_dir(dir)?;
    if let Some(parent)=dir.parent(){sync_dir(if parent.as_os_str().is_empty(){Path::new(".")}else{parent})?;}Ok(())
}

/// Clean, single-generation, unencrypted parity append. The caller owns input
/// bytes. Indexes may lag; readers scan the immutable physical frames.
pub fn append_parity_snapshot(dir:&Path,path:&str,data:&[u8],budget:usize,max_records:usize)->io::Result<u64>{
    append_parity_snapshot_observed(dir,path,data,budget,max_records,|_|Ok(()))
}
pub fn append_parity_snapshot_observed(dir:&Path,path:&str,data:&[u8],budget:usize,max_records:usize,observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    append_parity_impl(dir,path,ParityInput::Slice(data),budget,max_records,None,observe)
}
/// Bounded streaming parity append. Each group is built from at most k input
/// buffers; transaction locations are staged on an unlinked scratch file.
pub fn append_parity_transaction(dir:&Path,path:&str,length:u64,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize)->io::Result<u64>{
    append_parity_transaction_observed(dir,path,length,reader,budget,max_records,batch_size,|_|Ok(()))
}
pub fn append_parity_transaction_observed(dir:&Path,path:&str,length:u64,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize,observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    if !(1..=4096).contains(&batch_size){return Err(invalid(Error::Overflow));}
    let length=usize::try_from(length).map_err(|_|invalid(Error::Overflow))?;
    append_parity_impl(dir,path,ParityInput::Stream{length,reader},budget,max_records,Some(batch_size),observe)
}
enum ParityInput<'a>{Slice(&'a [u8]),Stream{length:usize,reader:&'a mut dyn Read}}
impl ParityInput<'_>{fn length(&self)->usize{match self{Self::Slice(b)=>b.len(),Self::Stream{length,..}=>*length}}}
fn append_parity_impl(dir:&Path,path:&str,mut input:ParityInput<'_>,budget:usize,max_records:usize,batch_size:Option<usize>,mut observe:impl FnMut(AppendStage)->io::Result<()>)->io::Result<u64>{
    use crate::recovery::{build_data_group,DataMember};
    use std::borrow::Cow;
    validate_path(path.as_bytes()).map_err(invalid)?;
    if !(1..=1_000_000).contains(&max_records){return Err(invalid(Error::Overflow));}
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    let mut inspected=crate::baseline::inspect_append_mode(dir,(budget/2) as u64,max_records,true).map_err(invalid)?;
    let h=inspected.header.clone();
    let g=inspected.generation.clone();
    let k=h.parity_k as usize;let m=h.parity_m as usize;
    if (k+m).div_ceil(h.blob_count as usize)>m || h.max_frame_size()>64*1024*1024{return Err(invalid(Error::Unsupported));}
    for e in fs::read_dir(g.join("alloc"))?{let n=e?.file_name();if n!="groups.alloc" && n!="groups.alloc.tmp"{return Err(invalid(Error::Unsupported));}}
    let read_alloc=|p:&Path,kind:u8|->io::Result<AllocState>{
        let mut f=File::open(p)?;let mut b=[0;64];f.read_exact(&mut b)?;if f.read(&mut[0;1])?!=0{return Err(invalid(Error::Invalid));}
        let a=AllocState::decode(&b).map_err(invalid)?;if a.kind!=kind||a.archive_id!=h.archive_id||a.generation_id!=if kind<2{0}else{h.generation_id}{return Err(invalid(Error::Invalid));}Ok(a)
    };
    let ap=dir.join("alloc");let vp=ap.join("filever.alloc");let gp=g.join("alloc/groups.alloc");
    let ga=read_alloc(&ap.join("generation.alloc"),0)?;
    let mut va=read_alloc(&vp,1)?;let mut gr=read_alloc(&gp,4)?;
    if ga.reserved_through<=h.generation_id || va.reserved_through==0 || gr.reserved_through==0 || inspected.max_ver.is_some_and(|v|v>=va.reserved_through) || u64::from(inspected.max_group)>=gr.reserved_through{return Err(invalid(Error::Invalid));}
    let ver=va.reserved_through;let first=gr.reserved_through;
    let q=h.max_frame_quanta;let size=usize::try_from(h.max_frame_size()).map_err(|_|invalid(Error::Overflow))?;
    let slen=usize::try_from(parity_shard_len(q).map_err(invalid)?).map_err(|_|invalid(Error::Overflow))?;
    if size.checked_add(slen).and_then(|v|v.checked_mul(k+m)).ok_or_else(||invalid(Error::Overflow))?>budget{return Err(invalid(Error::Overflow));}
    if matches!(&input,ParityInput::Stream{..})&&size.checked_add(slen).and_then(|v|v.checked_mul(k+m)).and_then(|v|v.checked_add(size.checked_mul(k)?)).ok_or_else(||invalid(Error::Overflow))?>budget{return Err(invalid(Error::Overflow));}
    let body=encode_entries(&[Entry{path,offset:0,length:0,file_ver:ver}]).map_err(invalid)?;
    let cap=size.checked_sub(body.len()+232).ok_or_else(||invalid(Error::Overflow))?;let chunk=cap/4096*4096;
    let length=input.length();if length>cap && chunk==0{return Err(invalid(Error::Overflow));}
    let parts=if length<=cap{1}else{(length-cap).div_ceil(chunk)+1};
    if batch_size.is_none()&&parts>4096{return Err(invalid(Error::Overflow));}
    let groups=parts.div_ceil(k);let end=first.checked_add(groups as u64).ok_or_else(||invalid(Error::Overflow))?;
    if end>u64::from(u32::MAX)+1{return Err(invalid(Error::Overflow));}
    let physical=parts.checked_add(groups.checked_mul(m).ok_or_else(||invalid(Error::Overflow))?).ok_or_else(||invalid(Error::Overflow))?;
    let batches=batch_size.map_or(0,|n|parts.div_ceil(n));
    let lines=if batch_size.is_some(){batches.checked_add(2).ok_or_else(||invalid(Error::Overflow))?}else{1};
    let required=inspected.open.len().checked_add(lines).ok_or_else(||invalid(Error::Overflow))?;
    if physical>max_records.saturating_sub(inspected.records)||parts>max_records.saturating_sub(inspected.extent_records)||required>max_records.saturating_sub(inspected.manifest_records){return Err(invalid(Error::Overflow));}
    let terminal=inspected.last_seq.checked_add(required as u64).ok_or_else(||invalid(Error::Overflow))?;
    let seq=terminal-(lines as u64-1);
    let mut ord=inspected.next_ordinals.iter().copied().max().unwrap_or(0);
    ord.checked_add(physical as u64).ok_or_else(||invalid(Error::Overflow))?;
    // Stage bounded manifest batches before committing any new version.
    let mut tx=String::new();let mut spool=None;
    if batch_size.is_some(){let mut random=[0u8;16];File::open("/dev/urandom")?.read_exact(&mut random)?;tx=hex(&random);let name=g.join(format!(".tx-{tx}.tmp"));let f=OpenOptions::new().read(true).write(true).create_new(true).open(&name)?;fs::remove_file(name)?;spool=Some(f);}
    let replace=|p:&Path,a:&AllocState|->io::Result<()>{let tmp=p.with_extension("alloc.tmp");match fs::remove_file(&tmp){Ok(())=>{},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)};durable_new(&tmp,&a.encode().map_err(invalid)?)?;fs::rename(tmp,p)?;sync_dir(p.parent().ok_or_else(||invalid(Error::Invalid))?)};
    close_open_transactions(&mut inspected)?;
    va.reserved_through=ver.checked_add(1).ok_or_else(||invalid(Error::Overflow))?;replace(&vp,&va)?;
    while gr.reserved_through<end {gr.reserved_through=end.min(gr.reserved_through+256);replace(&gp,&gr)?;}
    observe(AppendStage::VersionReserved)?;
    let mut blobs=Vec::new();for i in 0..h.blob_count{blobs.push(OpenOptions::new().append(true).open(g.join(format!("frames/blob-{i:02X}.stash")))?);}
    let mut loc=Vec::new();let mut offset=0usize;let mut written=0usize;let mut batch_index=0usize;
    let mut flush=|loc:&mut Vec<String>|->io::Result<()> {
        let f=spool.as_mut().ok_or_else(||invalid(Error::Invalid))?;
        let s=seq.checked_add(batch_index as u64+1).ok_or_else(||invalid(Error::Overflow))?;
        writeln!(f,"{{\"seq\":\"{s}\",\"op\":\"ADD_EXTENT\",\"tx_id\":\"{tx}\",\"extent_sequence\":{batch_index},\"loc\":[{}]}}",loc.join(","))?;
        batch_index+=1;loc.clear();Ok(())
    };
    for gi in 0..groups {
        let n=(parts-written).min(k);let mut payloads:Vec<(usize,Cow<'_,[u8]>)>=Vec::with_capacity(n);
        match &mut input {
            ParityInput::Slice(data)=>for _ in 0..n{let len=if length-offset<=cap{length-offset}else{chunk};payloads.push((offset,Cow::Borrowed(&data[offset..offset+len])));offset+=len;},
            ParityInput::Stream{reader,..}=>for _ in 0..n{let len=if length-offset<=cap{length-offset}else{chunk};let mut bytes=vec![0;len];reader.read_exact(&mut bytes)?;payloads.push((offset,Cow::Owned(bytes)));offset+=len;},
        }
        let members:Vec<_>=payloads.iter().map(|(off,payload)|{let d=DataMember{path,file_ver:ver,offset:*off as u64,ordinal:ord,payload};ord+=1;d}).collect();
        let po:Vec<_>=(ord..ord+m as u64).collect();ord+=m as u64;
        let group=build_data_group(&h,(first+gi as u64) as u32,q,&members,&po,budget).map_err(invalid)?;
        for (f,&b) in group.frames.iter().zip(&group.blobs){blobs[b as usize].write_all(f)?;}
        for (i,d) in members.iter().enumerate(){let digest=decode_frame_tail(&group.frames[i]).map_err(invalid)?.trailer.hash_payload;loc.push(format!("[{},\"{}\",\"{}\",\"{}\"]",group.blobs[i],hex(&digest),d.offset,d.payload.len()));if batch_size.is_some_and(|n|loc.len()==n){flush(&mut loc)?;}}
        written+=n;
    }
    if let ParityInput::Stream{reader,..}=&mut input{if reader.read(&mut[0;1])?!=0{return Err(invalid(Error::Invalid));}}
    if offset!=length||written!=parts{return Err(invalid(Error::Invalid));}
    if batch_size.is_some()&&!loc.is_empty(){flush(&mut loc)?;}
    drop(flush);
    for f in &blobs{f.sync_all()?;}observe(AppendStage::FramesDurable)?;
    let mut manifest=OpenOptions::new().append(true).open(g.join("manifest.jsonl"))?;
    if let Some(mut f)=spool {
        if batch_index!=batches{return Err(invalid(Error::Invalid));}f.seek(SeekFrom::Start(0))?;
        writeln!(manifest,"{{\"seq\":\"{seq}\",\"op\":\"ADD_BEGIN\",\"tx_id\":\"{tx}\",\"path\":{},\"file_ver\":\"{ver}\"}}",json_string(path))?;
        io::copy(&mut f,&mut manifest)?;
        if let Err(e)=observe(AppendStage::TransactionStaged){writeln!(manifest,"{{\"seq\":\"{terminal}\",\"op\":\"ADD_ABORT\",\"tx_id\":\"{tx}\"}}")?;manifest.sync_all()?;return Err(e);}
        writeln!(manifest,"{{\"seq\":\"{terminal}\",\"op\":\"ADD_COMMIT\",\"tx_id\":\"{tx}\",\"extent_record_count\":{batches},\"extent_count\":{parts}}}")?;
    }else{
        let line=format!("{{\"seq\":\"{seq}\",\"op\":\"ADD\",\"path\":{},\"file_ver\":\"{ver}\",\"loc\":[{}]}}\n",json_string(path),loc.join(","));
        if line.len()>1048576{return Err(invalid(Error::Overflow));}manifest.write_all(line.as_bytes())?;
    }
    observe(AppendStage::ManifestAppended)?;manifest.sync_all()?;observe(AppendStage::ManifestDurable)?;Ok(ver)
}

pub use crate::baseline::repair_blob_tail;
