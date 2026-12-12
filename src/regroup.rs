//! Rewriting live members during compaction (§13.7.1, §8; Go compactor
//! `addRegroup` / `addRepack`): live DATA members and wholly live PACKED
//! members of a group that cannot be copied whole get new frames in new
//! groups of equal frame size (the compressed bytes are kept, an encrypted
//! member is sealed again with a fresh nonce of the destination); the live
//! objects of a partly dead PACKED frame are packed into new PACKED frames.
use crate::{
    crypto::{Keys, SecretBytes},
    entries::{decode_entries, encode_entries, parse_plain_frame, validate_entry_placement, Entry, MAX_PACKED_ENTRIES},
    profile_recovery::{build_regroup, seal_member, RegroupMember},
    secure::open_frame,
    wire::{decode_frame_tail, Header, MasterTrailer, QUANTUM},
};
use std::{collections::BTreeMap, io};

macro_rules! err {
    () => {
        |e| err_at(e, line!())
    };
}
fn err_at(e: crate::wire::Error, line: u32) -> io::Error {
    if std::env::var_os("STASH_RS_TRACE").is_some() {
        eprintln!("stash-rs trace: {e:?} at src/regroup.rs:{line}");
    }
    err(e)
}
fn err(e: crate::wire::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("compaction rewrite: {e:?}"))
}

/// A source frame taken apart: trailer, stored payload in the clear (still
/// compressed), plaintext entry metadata and its entries (path, file_ver,
/// offset, length).
pub(crate) struct Part {
    pub t: MasterTrailer,
    pub plain: SecretBytes,
    pub body: SecretBytes,
    pub entries: Vec<(String, u64, u64, u64)>,
}
pub(crate) fn frame_parts(h: &Header, keys: &Keys, raw: &[u8], frame_budget: usize) -> io::Result<Part> {
    if h.encrypted() {
        let o = open_frame(h, keys, raw, frame_budget).map_err(err!())?;
        let body = SecretBytes::new(o.metadata);
        let entries = decode_entries(&body).map_err(err!())?.iter().map(|e| (e.path.to_string(), e.file_ver, e.offset, e.length)).collect();
        Ok(Part { t: o.trailer, plain: SecretBytes::new(o.payload), body, entries })
    } else {
        let tail = decode_frame_tail(raw).map_err(err!())?;
        let pf = parse_plain_frame(raw, h).map_err(err!())?;
        let entries = pf.entries.iter().map(|e| (e.path.to_string(), e.file_ver, e.offset, e.length)).collect();
        Ok(Part { t: pf.trailer, plain: SecretBytes::new(pf.payload.to_vec()), body: SecretBytes::new(tail.body[..tail.body.len() - 4].to_vec()), entries })
    }
}
/// The logical (decompressed) payload of a PACKED part.
pub(crate) fn packed_logical(h: &Header, p: &Part) -> io::Result<SecretBytes> {
    let e: Vec<Entry> = p.entries.iter().map(|(path, v, o, l)| Entry { path, file_ver: *v, offset: *o, length: *l }).collect();
    let n = validate_entry_placement(&e, &p.t, h).map_err(err!())?;
    Ok(SecretBytes::new(crate::fast::decode_codec(p.t.codec_id, &p.plain, n, h.max_frame_size()).map_err(err!())?))
}

/// Where a rewritten frame goes: destination blob, frame bytes, its trailer,
/// and the manifest locations it now holds: (path, file_ver, loc offset).
pub(crate) type Sink<'a> = dyn FnMut(u8, Vec<u8>, &MasterTrailer, &[(String, u64, u64)]) -> io::Result<()> + 'a;

pub(crate) struct Rewriter<'k> {
    dest: Header,
    keys: &'k Keys,
    /// next free ordinal per destination blob (from the source reservations)
    pub next_ord: Vec<u64>,
    /// next free group id
    pub gid: u64,
    /// durable reservations of the destination (§2.1.3.1): a value is handed
    /// out, and a frame sealed with it (§15.6 step 3), only below these
    pub ord_limit: Vec<u64>,
    pub gid_limit: u64,
    g: std::path::PathBuf,
    budget: usize,
    pending: BTreeMap<u32, Vec<(RegroupMember, Vec<(String, u64, u64)>, bool)>>,
    pack: Vec<(String, u64, SecretBytes)>,
    pack_need: usize,
    rr: usize,
    pub rewritten: usize,
    pub repacked: usize,
}
impl<'k> Rewriter<'k> {
    /// `next_ord`/`gid`: the first values the destination may use (above every
    /// copied identifier, §7); `g`: the destination generation directory.
    pub fn new(dest: &Header, keys: &'k Keys, next_ord: Vec<u64>, gid: u64, budget: usize, g: &std::path::Path) -> Self {
        Self { dest: dest.clone(), keys, ord_limit: next_ord.clone(), gid_limit: gid, g: g.to_path_buf(), next_ord, gid, budget, pending: BTreeMap::new(), pack: vec![], pack_need: 0, rr: 0, rewritten: 0, repacked: 0 }
    }
    /// Reservation blocks: kind 3 at most 2^16, kind 4 at most 2^8 per replacement.
    fn take_ord(&mut self, b: u8) -> io::Result<u64> {
        let i = b as usize;
        let o = self.next_ord[i];
        if o >= self.ord_limit[i] {
            let limit = o.checked_add(4096).ok_or_else(|| err(crate::wire::Error::Overflow))?;
            crate::sweep::write_alloc(&self.g, &self.dest, 3, b, limit)?;
            self.ord_limit[i] = limit;
        }
        self.next_ord[i] += 1;
        Ok(o)
    }
    fn take_gid(&mut self) -> io::Result<u32> {
        let g = self.gid.max(1);
        if g >= self.gid_limit {
            let limit = g.checked_add(256).ok_or_else(|| err(crate::wire::Error::Overflow))?;
            crate::sweep::write_alloc(&self.g, &self.dest, 4, 0, limit)?;
            self.gid_limit = limit;
        }
        self.gid = g + 1;
        u32::try_from(g).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "group ids exhausted"))
    }
    fn parity(&self) -> bool {
        self.dest.parity_scheme != 0
    }
    /// A live DATA member, or a wholly live PACKED member, of a group that is
    /// not copied whole.
    pub fn regroup(&mut self, p: Part, sink: &mut Sink) -> io::Result<()> {
        let keys = p.entries.iter().map(|(path, v, o, _)| (path.clone(), *v, if p.t.block_type == 2 { 0 } else { *o })).collect();
        self.queue(RegroupMember { trailer: p.t, plain: p.plain, body: p.body, ordinal: 0 }, keys, false, sink)
    }
    fn queue(&mut self, m: RegroupMember, keys: Vec<(String, u64, u64)>, repack: bool, sink: &mut Sink) -> io::Result<()> {
        if !self.parity() {
            // no parity: a single frame, blobs in turn
            let b = (self.rr % self.dest.blob_count as usize) as u8;
            self.rr += 1;
            let mut t = m.trailer.clone();
            (t.group_id, t.group_index, t.group_k, t.group_m) = (0, 0, 0, 0);
            t.frame_ordinal = self.take_ord(b)?;
            let f = seal_member(&self.dest, Some(self.keys), b, t, &m.plain, &m.body, self.budget).map_err(err!())?;
            let t = decode_frame_tail(&f).map_err(err!())?.trailer;
            self.rewritten += usize::from(!repack);
            return sink(b, f, &t, &keys);
        }
        let q = m.trailer.frame_quanta;
        let v = self.pending.entry(q).or_default();
        v.push((m, keys, repack));
        if v.len() >= self.dest.parity_k as usize {
            let batch = self.pending.remove(&q).unwrap();
            self.write_group(q, batch, sink)?;
        }
        Ok(())
    }
    fn write_group(&mut self, q: u32, mut batch: Vec<(RegroupMember, Vec<(String, u64, u64)>, bool)>, sink: &mut Sink) -> io::Result<()> {
        let (k, m, blobs) = (batch.len(), self.dest.parity_m as usize, self.dest.blob_count as usize);
        let mut ords = Vec::with_capacity(k + m);
        for j in 0..k + m {
            ords.push(self.take_ord((j % blobs) as u8)?);
        }
        for (i, x) in batch.iter_mut().enumerate() {
            x.0.ordinal = ords[i];
        }
        let id = self.take_gid()?;
        let data: Vec<RegroupMember> = batch.iter().map(|x| RegroupMember { trailer: x.0.trailer.clone(), plain: SecretBytes::new(x.0.plain.to_vec()), body: SecretBytes::new(x.0.body.to_vec()), ordinal: x.0.ordinal }).collect();
        let budget = self.budget.max(usize::try_from(self.dest.max_frame_size()).unwrap_or(usize::MAX));
        let built = build_regroup(&self.dest, Some(self.keys), id, q, &data, &ords[k..], budget).map_err(err!())?;
        self.rewritten += batch.iter().filter(|x| !x.2).count();
        for (j, (f, &b)) in built.frames.into_iter().zip(&built.blobs).enumerate() {
            let t = decode_frame_tail(&f).map_err(err!())?.trailer;
            let keys: &[(String, u64, u64)] = batch.get(j).map_or(&[], |x| &x.1);
            sink(b, f, &t, keys)?;
        }
        Ok(())
    }
    /// One live object of a partly dead PACKED frame.
    pub fn repack(&mut self, path: String, ver: u64, bytes: SecretBytes, sink: &mut Sink) -> io::Result<()> {
        let add = path.len() + 26 + bytes.len();
        if !self.pack.is_empty() && (self.pack_need + add > self.pack_capacity() || self.pack.len() >= MAX_PACKED_ENTRIES) {
            self.flush_pack(sink)?;
        }
        self.pack_need += add;
        self.pack.push((path, ver, bytes));
        self.repacked += 1;
        Ok(())
    }
    /// Uncompressed bound: 120 B fixed, AEAD tags, parity padding (§7.2).
    fn pack_capacity(&self) -> usize {
        let over = 120 + if self.dest.encrypted() { 56 } else { 0 } + if self.parity() { 112 } else { 0 };
        usize::try_from(self.dest.max_frame_size()).unwrap_or(usize::MAX).saturating_sub(over)
    }
    fn flush_pack(&mut self, sink: &mut Sink) -> io::Result<()> {
        if self.pack.is_empty() {
            return Ok(());
        }
        let mut items = std::mem::take(&mut self.pack);
        // §8: the entries of a PACKED frame are sorted by path
        items.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        self.pack_need = 0;
        let mut logical = SecretBytes::new(Vec::new());
        let mut entries = Vec::with_capacity(items.len());
        for (p, v, b) in &items {
            let off = logical.len() as u64;
            logical.extend_from_slice(b);
            entries.push(Entry { path: p, offset: off, length: b.len() as u64, file_ver: *v });
        }
        let body = SecretBytes::new(encode_entries(&entries).map_err(err!())?);
        let (codec, compressed) = crate::fast::compress_for(self.dest.codec_id, &logical).map_err(err!())?;
        let plain = SecretBytes::new(compressed.unwrap_or_else(|| logical.to_vec()));
        let total = 120 + plain.len() + body.len() + if self.dest.encrypted() { 56 } else { 0 } + if self.parity() { 112 } else { 0 };
        let q = if self.dest.mode == 1 { self.dest.max_frame_quanta } else { u32::try_from(total.div_ceil(QUANTUM as usize)).map_err(|_| err(crate::wire::Error::Overflow))?.max(1) };
        let t = MasterTrailer {
            hash_id: self.dest.hash_id,
            codec_id: codec,
            block_type: 2,
            group_id: 0,
            group_index: 0,
            group_k: 0,
            group_m: 0,
            data_len: 0,
            frame_quanta: q,
            object_id: [0; 16],
            logical_offset: 0,
            logical_length: 0,
            frame_ordinal: 0,
            hash_payload: [0; 32],
        };
        let keys = items.iter().map(|(p, v, _)| (p.clone(), *v, 0)).collect();
        // a repacked frame counts as repacked objects, not as a rewritten frame
        self.queue(RegroupMember { trailer: t, plain, body, ordinal: 0 }, keys, true, sink)
    }
    /// Write what is queued: the last PACKED frame and the short groups.
    pub fn finish(&mut self, sink: &mut Sink) -> io::Result<()> {
        self.flush_pack(sink)?;
        let pending = std::mem::take(&mut self.pending);
        for (q, batch) in pending {
            self.write_group(q, batch, sink)?;
        }
        Ok(())
    }
}
