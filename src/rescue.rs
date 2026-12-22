//! P2 raw disaster recovery (SPEC §11), mirroring Go `internal/recovery`:
//! object versions are rebuilt from the blob files alone — frames validated
//! one by one, damaged regions skipped by resynchronization (§11.2.1), lost
//! DATA/PACKED members rebuilt from parity (§7.3, §11.6) — and a surviving
//! manifest only labels what was found (§11.2.2). Nothing is written to the
//! archive. Keyless scans of encrypted archives group DATA extents by the
//! opaque `object_id` (§6.5, §15.10).
//!
//! Working state is held in memory in this milestone (P3 makes it streamable).
use crate::{
    archive::{self, Archive, CreateOptions, Limits},
    core::BlobReader,
    crypto::{derive_keys, Keys},
    profiles::{Codecs, ProfileParity},
    wire::*,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// Where an extent's frame came from; the order is the preference when the
/// same extent was found more than once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Scanned,
    Resynced,
    Rebuilt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameLoc {
    Blob { blob: u8, offset: u64 },
    /// a reconstructed frame in the scratch spool file (P3)
    Rebuilt { offset: u64, len: u64 },
}

#[derive(Debug, Clone)]
pub struct Extent {
    pub offset: u64,
    pub length: u64,
    pub source: Source,
    loc: FrameLoc,
    hash: [u8; 32],
    candidate: bool,
}

/// One recovered object version (path, file_ver).
#[derive(Debug, Clone, Default)]
pub struct Version {
    pub path: String,
    pub file_ver: u64,
    /// keyless scan of an encrypted archive: grouped by `object_id`
    pub opaque: bool,
    pub object_id: [u8; 16],
    pub packed: bool,
    pub end: u64,
    pub extents: Vec<Extent>,
    pub gaps: Vec<(u64, u64)>,
    pub complete: bool,
    pub length_known: bool,
    pub length: u64,
    pub unverified: bool,
    pub committed: bool,
    pub current: bool,
    pub conflict: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BlobReport {
    pub ordinal: u8,
    pub error: Option<String>,
    pub frames: usize,
    pub damaged_regions: usize,
    pub damaged_bytes: u64,
    pub candidates: usize,
    pub unscanned: bool,
}
#[derive(Debug, Clone, Default)]
pub struct GroupReport {
    pub total: usize,
    pub intact: usize,
    pub degraded: usize,
    pub unrecoverable: usize,
    pub conflicting: usize,
    pub rebuilt_frames: usize,
}
#[derive(Debug, Clone, Default)]
pub struct ManifestReport {
    pub loaded: bool,
    pub records: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RecoverOptions {
    pub key: Option<[u8; 32]>,
    pub generation: Option<u64>,
    pub no_manifest: bool,
    /// generation the Generation Anchor names (a HARDENED archive)
    pub anchored: Option<u64>,
    /// directory for scratch files (rebuilt frames); default: system temp
    pub work_dir: Option<PathBuf>,
}

/// Raw-recovery state (P3: in kvtab tables and a scratch spool, bounded memory).
pub struct Recovery {
    pub generation: u64,
    /// the generation is the one `root.current` names; of a HARDENED archive, the
    /// one its anchor names (§11.8: anything else is non-authoritative)
    pub authoritative: bool,
    pub keyless: bool,
    pub header: Header,
    pub manifest: ManifestReport,
    pub blobs: Vec<BlobReport>,
    pub groups: GroupReport,
    pub opaque_packed: usize,
    gen_dir: PathBuf,
    keys: Option<Keys>,
    key: Option<[u8; 32]>,
    budget: usize,
    /// version key → flags; extent key → extent (see `vkey`)
    meta: crate::kvtab::Table,
    ext: crate::kvtab::Table,
    committed: crate::kvtab::Table,
    live: Option<crate::baseline::profile_json::ObjectMap>,
    spool: Option<(File, PathBuf)>,
    n_versions: u64,
}
impl Drop for Recovery {
    fn drop(&mut self) {
        if let Some((_, p)) = &self.spool {
            let _ = std::fs::remove_file(p);
        }
    }
}
/// `path NUL file_ver(BE) object_id`: prefix-free (paths contain no NUL), in
/// Go's listing order (path, then version; opaque versions, path "", first).
fn vkey(path: &str, ver: u64, oid: &[u8; 16]) -> Vec<u8> {
    let mut k = path.as_bytes().to_vec();
    k.push(0);
    k.extend_from_slice(&ver.to_be_bytes());
    k.extend_from_slice(oid);
    k
}
fn enc_extent(e: &Extent, packed: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(70);
    v.extend_from_slice(&e.length.to_le_bytes());
    match e.loc {
        FrameLoc::Blob { blob, offset } => { v.push(0); v.push(blob); v.extend_from_slice(&offset.to_le_bytes()); v.extend_from_slice(&0u64.to_le_bytes()); }
        FrameLoc::Rebuilt { offset, len } => { v.push(1); v.push(0); v.extend_from_slice(&offset.to_le_bytes()); v.extend_from_slice(&len.to_le_bytes()); }
    }
    v.extend_from_slice(&e.hash);
    v.push(u8::from(e.candidate));
    v.push(u8::from(packed));
    v
}
fn dec_extent(offset: u64, source: u8, v: &[u8]) -> io::Result<(Extent, bool)> {
    if v.len() != 60 { return Err(io::Error::new(io::ErrorKind::InvalidData, "recovery table: bad extent")); }
    let n = |a: usize| u64::from_le_bytes(v[a..a + 8].try_into().unwrap());
    let loc = if v[8] == 0 { FrameLoc::Blob { blob: v[9], offset: n(10) } } else { FrameLoc::Rebuilt { offset: n(10), len: n(18) } };
    let source = match source { 0 => Source::Scanned, 1 => Source::Resynced, _ => Source::Rebuilt };
    Ok((Extent { offset, length: n(0), source, loc, hash: v[26..58].try_into().unwrap(), candidate: v[58] != 0 }, v[59] != 0))
}

/// "No such file or directory (os error 2)" -> "no such file or directory" (Go wording).
fn go_style(e: &str) -> String {
    let e = e.split(" (os error").next().unwrap_or(e);
    let mut c = e.chars();
    c.next().map(|f| f.to_lowercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

fn invalid(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
}

/// Structure and stored-hash check of an encrypted DATA/PACKED frame without
/// the key (no authentication is possible, §15.10).
fn verify_keyless(h: &Header, frame: &[u8]) -> Result<MasterTrailer> {
    let q = decode_prefix(frame, h)?;
    if frame.len() as u64 != u64::from(q) * QUANTUM {
        return Err(Error::Invalid);
    }
    let tail = decode_frame_tail(frame)?;
    tail.validate_context(h, q)?;
    let t = tail.trailer;
    let l = layout(q, u64::from(t.data_len), tail.body.len() as u64)?;
    let stored = frame.get(16..l.payload_end as usize).ok_or(Error::Invalid)?;
    let digest = match h.hash_id {
        1 => crate::blake3::blake3(stored),
        2 => crate::core::sha256(stored),
        _ => return Err(Error::Unsupported),
    };
    if digest != t.hash_payload {
        return Err(Error::Invalid);
    }
    Ok(t)
}

pub(crate) struct Parsed {
    pub(crate) t: MasterTrailer,
    pub(crate) entries: Vec<(String, u64, u64, u64)>, // path, file_ver, offset, length
}

pub(crate) fn parse(h: &Header, keys: Option<&Keys>, frame: &[u8], budget: usize) -> Result<Parsed> {
    let t = decode_frame_tail(frame)?.trailer;
    if t.block_type == 1 {
        return Ok(Parsed { t, entries: vec![] });
    }
    let entries = if h.encrypted() {
        match keys {
            None => vec![],
            Some(k) => {
                let o = crate::secure::open_frame(h, k, frame, budget)?;
                decode_entries(&o.metadata)?.iter().map(|e| (e.path.to_string(), e.file_ver, e.offset, e.length)).collect()
            }
        }
    } else {
        parse_plain_frame(frame, h)?.entries.iter().map(|e| (e.path.to_string(), e.file_ver, e.offset, e.length)).collect()
    };
    Ok(Parsed { t, entries })
}

/// Decoded logical payload (decrypted, decompressed) of a complete, verified frame.
fn decode_payload(h: &Header, keys: Option<&Keys>, frame: &[u8], budget: usize) -> Result<Vec<u8>> {
    if h.encrypted() {
        let k = keys.ok_or(Error::Invalid)?;
        let o = crate::secure::open_frame(h, k, frame, budget)?;
        let entries = decode_entries(&o.metadata)?;
        let logical = if o.trailer.block_type == 0 { o.trailer.logical_length } else { validate_entry_placement(&entries, &o.trailer, h)? };
        crate::fast::decode_codec(o.trailer.codec_id, &o.payload, logical, h.max_frame_size())
    } else {
        crate::fast::decode_fast_member(h, frame, budget as u64)
    }
}

fn read_frame(f: &mut File, offset: u64, h: &Header) -> io::Result<Vec<u8>> {
    f.seek(SeekFrom::Start(offset))?;
    let mut p = [0u8; 16];
    f.read_exact(&mut p)?;
    let q = decode_prefix(&p, h).map_err(invalid)?;
    let mut b = vec![0u8; (u64::from(q) * QUANTUM) as usize];
    b[..16].copy_from_slice(&p);
    f.read_exact(&mut b[16..])?;
    Ok(b)
}

/// Scan one generation (Go `recovery.Scan`).
pub fn recover(dir: &Path, o: &RecoverOptions, limits: Limits) -> io::Result<Recovery> {
    // generation: explicit, else root.current, else the newest on disk
    let root = archive::info(dir).ok();
    let (generation, authoritative) = match (o.generation.or(o.anchored), &root) {
        (Some(g), r) => (g, r.as_ref().is_some_and(|r| r.generation == g)),
        (None, Some(r)) => (r.generation, true),
        (None, None) => (*archive::generations(dir)?.last().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no generation directory"))?, false),
    };
    let authoritative = match o.anchored {
        Some(a) => a == generation,
        None => authoritative && !crate::hardened::is_hardened(dir)?,
    };
    let gen_dir = archive::gen_dir(dir, generation);
    let budget = limits.budget.max(64 << 20);
    let h = archive::first_header(&gen_dir).map_err(|e| io::Error::new(e.kind(), format!("archive header of {}: {e}", gen_dir.display())))?;
    if h.generation_id != generation {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archive header names another generation"));
    }
    if h.encrypted() {
        if let Some(k) = &o.key {
            let mut kc = [0u8; 44];
            File::open(dir.join("key.check"))?.read_exact(&mut kc)?;
            crate::secure::verify_key_check(k, &h.archive_id, &kc).map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "wrong key: key.check does not match"))?;
        }
    }
    let keys = match (&o.key, h.encrypted()) {
        (Some(k), true) => Some(derive_keys(k, &h.archive_id)),
        _ => None,
    };
    let keyless = h.encrypted() && keys.is_none();
    let cfg = crate::profiles::scratch_cfg(budget);
    let mut rc = Recovery {
        generation,
        authoritative,
        keyless,
        header: h.clone(),
        manifest: ManifestReport::default(),
        blobs: (0..h.blob_count).map(|b| BlobReport { ordinal: b, ..Default::default() }).collect(),
        groups: GroupReport::default(),
        opaque_packed: 0,
        gen_dir: gen_dir.clone(),
        keys,
        key: o.key,
        budget,
        meta: crate::kvtab::Table::new(cfg.clone())?,
        ext: crate::kvtab::Table::new(cfg.clone())?,
        committed: crate::kvtab::Table::memory(),
        live: None,
        spool: None,
        n_versions: 0,
    };
    let mut readers = vec![];
    for b in 0..h.blob_count {
        let p = gen_dir.join(format!("frames/blob-{b:02X}.stash"));
        match File::open(&p).map_err(|e| e.to_string()).and_then(|f| BlobReader::open(f, h.max_frame_size()).map_err(|e| format!("{e:?}"))) {
            Ok(r) if r.header == h => readers.push((b, r)),
            Ok(_) => rc.blobs[b as usize].error = Some("archive header differs from the other blobs".into()),
            Err(e) => rc.blobs[b as usize].error = Some(format!("open generation-{generation:016X}/frames/blob-{b:02X}.stash: {}", go_style(&e))),
        }
    }
    // manifest labels (§11.2.2), before the scan so frames can be labelled as found
    if o.no_manifest {
    } else if keyless {
        rc.manifest.error = Some("key required".into());
    } else {
        let dummy;
        let k = match &rc.keys {
            Some(k) => k,
            None => {
                dummy = derive_keys(&[0; 32], &h.archive_id);
                &dummy
            }
        };
        let labels = crate::baseline::profile_json::manifest_labels(&gen_dir, &h, k, budget, limits.max_records);
        rc.manifest.records = labels.records;
        rc.committed = labels.committed;
        match labels.live {
            Some(l) => {
                rc.manifest.loaded = true;
                rc.live = Some(l);
            }
            None => rc.manifest.error = Some(format!("{:?}", labels.error.unwrap_or(Error::Invalid))),
        }
    }
    // streaming scan: every frame verified once, recorded into the tables
    let mut groups = crate::kvtab::Table::new(cfg.clone())?; // gid → q k m conflict, members
    let mut left = limits.max_records;
    let mut work = u64::MAX / 4;
    for (b, r) in readers.iter_mut() {
        let b = *b;
        let keys_copy = o.key.filter(|_| h.encrypted()).map(|k| derive_keys(&k, &h.archive_id));
        let kref = keys_copy.as_ref();
        let mut deferred = Vec::new(); // resynchronization candidates: re-read after the scan
        let mut ncand = 0usize;
        let mut err: Option<io::Error> = None;
        let sum = {
            let rcm = &mut rc;
            let groups = &mut groups;
            r.scan_recovery_each(left, work, |h, f| {
                let t = decode_frame_tail(f)?.trailer;
                if keyless && t.block_type != 1 { verify_keyless(h, f) } else { crate::profile_recovery::verify_member(h, kref, f, budget) }
            }, |f, t, bytes| {
                if err.is_some() { return Ok(()); }
                if f.resync_candidate { ncand += 1; }
                match bytes {
                    Some(raw) => if let Err(e) = rcm.record_frame(groups, b, &f, t, raw) { err = Some(e); },
                    None => deferred.push((f, t.clone())),
                }
                Ok(())
            }).map_err(invalid)?
        };
        if let Some(e) = err { return Err(e); }
        for (f, t) in deferred {
            let raw = r.read_raw_at_bounded(f.record.physical_offset, h.max_frame_size()).map_err(invalid)?;
            rc.record_frame(&mut groups, b, &f, &t, &raw)?;
        }
        left -= sum.frames;
        work -= sum.resync_work_bytes;
        let rep = &mut rc.blobs[b as usize];
        rep.frames = sum.frames;
        rep.damaged_regions = sum.damaged.len();
        rep.damaged_bytes = sum.damaged.iter().map(|(a, z)| z - a).sum();
        rep.unscanned = sum.unscanned_from.is_some();
        rep.candidates = ncand;
    }
    // parity groups (§11.6): classify, rebuild lost DATA/PACKED members into the spool
    let scratch = o.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    let mut batch = Vec::new();
    for x in groups.iter(&[])? {
        let (k, v) = x?;
        batch.push((u32::from_be_bytes(k[..4].try_into().unwrap()), v));
        if batch.len() >= 1024 { rc.groups_batch(&mut batch, &mut readers, &scratch)?; }
    }
    rc.groups_batch(&mut batch, &mut readers, &scratch)?;
    Ok(rc)
}

/// Group table value: quanta(4) k(1) m(1) conflict(1), then per member
/// present(1) blob(1) offset(8) candidate(1).
fn group_value(q: u32, k: u8, m: u8) -> Vec<u8> {
    let mut v = q.to_le_bytes().to_vec();
    v.extend_from_slice(&[k, m, 0]);
    v.resize(7 + (k as usize + m as usize) * 11, 0);
    v
}

impl Recovery {
    fn spool_frame(&mut self, raw: &[u8]) -> io::Result<FrameLoc> {
        if self.spool.is_none() {
            let mut n = [0u8; 8];
            File::open("/dev/urandom")?.read_exact(&mut n)?;
            let p = std::env::temp_dir().join(format!("stash-recover-{}-{}.spool", std::process::id(), n.iter().map(|b| format!("{b:02x}")).collect::<String>()));
            let mut o = std::fs::OpenOptions::new();
            o.read(true).write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            self.spool = Some((o.open(&p)?, p));
        }
        let (f, _) = self.spool.as_mut().unwrap();
        let off = f.seek(SeekFrom::End(0))?;
        f.write_all(raw)?;
        Ok(FrameLoc::Rebuilt { offset: off, len: raw.len() as u64 })
    }

    /// Record one validated frame: group membership and the extents it holds.
    fn record_frame(&mut self, groups: &mut crate::kvtab::Table, b: u8, f: &crate::core::RecoveryFrame, t: &MasterTrailer, raw: &[u8]) -> io::Result<()> {
        if t.group_id != 0 {
            let key = t.group_id.to_be_bytes();
            let mut v = groups.get(&key)?.unwrap_or_else(|| group_value(t.frame_quanta, t.group_k, t.group_m));
            let i = 7 + t.group_index as usize * 11;
            if u32::from_le_bytes(v[..4].try_into().unwrap()) != t.frame_quanta || v[4] != t.group_k || v[5] != t.group_m || f.overlap_conflict || i + 11 > v.len() || v[i] != 0 {
                v[6] = 1;
            } else {
                v[i] = 1;
                v[i + 1] = b;
                v[i + 2..i + 10].copy_from_slice(&f.record.physical_offset.to_le_bytes());
                v[i + 10] = u8::from(f.resync_candidate);
            }
            groups.put(&key, &v)?;
        }
        let source = if f.resync_candidate { Source::Resynced } else { Source::Scanned };
        self.add_extents(FrameLoc::Blob { blob: b, offset: f.record.physical_offset }, source, f.resync_candidate, f.overlap_conflict, raw)
    }

    fn add_extents(&mut self, loc: FrameLoc, source: Source, candidate: bool, conflict: bool, raw: &[u8]) -> io::Result<()> {
        let h = &self.header;
        let Ok(p) = parse(h, self.keys.as_ref(), raw, self.budget) else { return Ok(()) };
        if p.t.block_type == 1 {
            return Ok(());
        }
        let mut items: Vec<(Vec<u8>, u64, u64, bool)> = vec![]; // vkey, offset, length, packed
        if self.keyless {
            if p.t.block_type == 2 {
                self.opaque_packed += 1;
                return Ok(());
            }
            items.push((vkey("", 0, &p.t.object_id), p.t.logical_offset, p.t.logical_length, false));
        } else {
            for (path, ver, off, len) in &p.entries {
                if p.t.block_type == 2 { items.push((vkey(path, *ver, &[0; 16]), 0, *len, true)); } else { items.push((vkey(path, *ver, &[0; 16]), *off, *len, false)); }
            }
        }
        for (vk, off, len, packed) in items {
            let mut m = self.meta.get(&vk)?.unwrap_or_default();
            if m.is_empty() {
                m = vec![0, u8::from(self.keyless)];
                m.extend_from_slice(&p.t.object_id);
                self.n_versions += 1;
            }
            if conflict {
                m[0] = 1;
            } else {
                let e = Extent { offset: off, length: len, source, loc, hash: p.t.hash_payload, candidate };
                let mut k = vk.clone();
                k.extend_from_slice(&off.to_be_bytes());
                k.push(source as u8);
                // identical duplicates keep the first frame found; different frames for
                // one place are a conflict (§11.2.1, §17.5)
                match self.ext.get(&k)? {
                    None => self.ext.put(&k, &enc_extent(&e, packed))?,
                    Some(v) => {
                        let (first, was_packed) = dec_extent(off, source as u8, &v)?;
                        if (first.hash, first.length, was_packed) != (e.hash, len, packed) { m[0] = 1; }
                    }
                }
            }
            self.meta.put(&vk, &m)?;
        }
        Ok(())
    }

    fn groups_batch(&mut self, batch: &mut Vec<(u32, Vec<u8>)>, readers: &mut [(u8, BlobReader<File>)], scratch: &Path) -> io::Result<()> {
        for (id, v) in batch.drain(..) {
            self.groups.total += 1;
            let (q, k, m) = (u32::from_le_bytes(v[..4].try_into().unwrap()), v[4] as usize, v[5] as usize);
            if v[6] != 0 {
                self.groups.conflicting += 1;
                continue;
            }
            let members: Vec<Option<crate::recovery::MemberLocation>> = (0..k + m).map(|i| {
                let a = 7 + i * 11;
                (v[a] != 0).then(|| crate::recovery::MemberLocation { blob: v[a + 1], offset: u64::from_le_bytes(v[a + 2..a + 10].try_into().unwrap()), resync_candidate: v[a + 10] != 0 })
            }).collect();
            if members.iter().all(Option::is_some) { self.groups.intact += 1; continue; }
            if !members[..k].iter().any(Option::is_none) { self.groups.degraded += 1; continue; }
            let g = crate::recovery::DiscoveredGroup { id, quanta: q, k, m, members, conflict: false };
            let staged = if self.keyless { Err(Error::Invalid) } else {
                crate::profile_recovery::recover_profile_discovered_staged(&self.header, self.keys.as_ref(), &g, readers, scratch, 1 << 20, self.budget)
            };
            match staged {
                Ok(frames) if !frames.is_empty() => {
                    self.groups.degraded += 1;
                    let cand = g.members.iter().flatten().any(|m| m.resync_candidate);
                    for mut s in frames {
                        if s.index >= g.k { continue; }
                        let mut raw = vec![];
                        s.frame.seek(SeekFrom::Start(0))?;
                        s.frame.read_to_end(&mut raw)?;
                        let loc = self.spool_frame(&raw)?;
                        self.groups.rebuilt_frames += 1;
                        self.add_extents(loc, Source::Rebuilt, cand || s.unverified_provenance, false, &raw)?;
                    }
                }
                _ => self.groups.unrecoverable += 1,
            }
        }
        Ok(())
    }

    /// Every version found, streamed in listing order; `f` returns false to stop.
    pub fn for_each(&self, mut f: impl FnMut(Version) -> io::Result<bool>) -> io::Result<()> {
        for x in self.meta.iter(&[])? {
            let (vk, m) = x?;
            let z = vk.iter().position(|b| *b == 0).ok_or_else(|| invalid(Error::Invalid))?;
            let path = String::from_utf8(vk[..z].to_vec()).map_err(|_| invalid(Error::Invalid))?;
            let ver = u64::from_be_bytes(vk[z + 1..z + 9].try_into().unwrap());
            let mut v = Version { path, file_ver: ver, opaque: m[1] != 0, object_id: m[2..18].try_into().unwrap(), conflict: m[0] != 0, ..Default::default() };
            for e in self.ext.scan_prefix(&vk)? {
                let (k, val) = e?;
                let off = u64::from_be_bytes(k[vk.len()..vk.len() + 8].try_into().unwrap());
                let (ext, packed) = dec_extent(off, k[vk.len() + 8], &val)?;
                if packed { if !v.extents.is_empty() && !v.packed { v.conflict = true; } v.packed = true; } else if v.packed { v.conflict = true; }
                v.extents.push(ext);
            }
            if !v.opaque {
                if let Some(n) = self.committed.get(&crate::baseline::profile_json::label_key(&v.path, ver))? {
                    v.committed = true;
                    v.length_known = true;
                    v.length = u64::from_le_bytes(n[..8].try_into().unwrap());
                }
                if let Some(l) = &self.live {
                    v.current = l.version(&v.path)? == Some(ver);
                }
            }
            finish(&mut v);
            if !f(v)? { break; }
        }
        Ok(())
    }

    /// Go `Default`, streamed: the current complete versions when the whole
    /// manifest loaded; otherwise, per path, the complete version with the
    /// highest file_ver (possibly deleted or superseded: raw recovery cannot know).
    pub fn for_each_default(&self, mut f: impl FnMut(Version) -> io::Result<bool>) -> io::Result<()> {
        if self.manifest.loaded {
            return self.for_each(|v| if v.current && v.complete { f(v) } else { Ok(true) });
        }
        let mut best: Option<Version> = None;
        let mut go = true;
        self.for_each(|v| {
            if v.opaque || !v.complete { return Ok(true); }
            if let Some(b) = &best {
                if b.path != v.path {
                    go = f(best.take().unwrap())?;
                    if !go { return Ok(false); }
                }
            }
            best = Some(v);
            Ok(true)
        })?;
        if go { if let Some(b) = best { f(b)?; } }
        Ok(())
    }
}

/// Sort extents, drop duplicates (scanned over resynced over rebuilt), find
/// gaps and overlaps, label provenance (Go `finish`).
fn finish(v: &mut Version) {
    v.extents.sort_by(|a, b| (a.offset, a.source).cmp(&(b.offset, b.source)));
    let mut ex: Vec<Extent> = vec![];
    for e in v.extents.drain(..) {
        if let Some(last) = ex.last() {
            if last.offset == e.offset {
                // two different frames claim the same place: neither is chosen, unless
                // the other one is only a resync candidate, which may be forged (§11.2.1)
                if last.length != e.length || last.hash != e.hash && (last.source == e.source || e.source != Source::Resynced) {
                    v.conflict = true;
                }
                continue;
            }
        }
        ex.push(e);
    }
    if v.packed && ex.len() > 1 {
        v.conflict = true;
    }
    let mut at = 0u64;
    for e in &ex {
        if e.offset < at {
            v.conflict = true;
        } else if e.offset > at {
            v.gaps.push((at, e.offset - at));
        }
        at = at.max(e.offset + e.length);
        if e.source != Source::Scanned && (e.source == Source::Resynced || e.candidate) && !v.committed {
            v.unverified = true;
        }
    }
    v.end = at;
    if v.length_known && v.length > at {
        v.gaps.push((at, v.length - at));
    }
    if v.length_known && v.length < at {
        v.conflict = true;
    }
    v.complete = v.gaps.is_empty() && !v.conflict && !ex.is_empty();
    v.extents = ex;
}

#[derive(Debug, Default)]
pub struct SalvageResult {
    pub written: usize,
    pub bytes: u64,
    pub failed: Vec<(String, String)>,
}

impl Recovery {
    fn frame_bytes(&self, loc: FrameLoc, files: &mut BTreeMap<u8, File>) -> io::Result<Vec<u8>> {
        match loc {
            FrameLoc::Blob { blob, offset } => {
                if let std::collections::btree_map::Entry::Vacant(e) = files.entry(blob) {
                    e.insert(File::open(self.gen_dir.join(format!("frames/blob-{blob:02X}.stash")))?);
                }
                read_frame(files.get_mut(&blob).unwrap(), offset, &self.header)
            }
            FrameLoc::Rebuilt { offset, len } => {
                let (f, _) = self.spool.as_ref().ok_or_else(|| invalid(Error::Invalid))?;
                let mut b = vec![0u8; usize::try_from(len).map_err(|_| invalid(Error::Overflow))?];
                let mut f = f;
                f.seek(SeekFrom::Start(offset))?;
                f.read_exact(&mut b)?;
                Ok(b)
            }
        }
    }

    /// Every version found (materialized; `for_each` streams).
    pub fn all(&self) -> Vec<Version> {
        let mut v = vec![];
        let _ = self.for_each(|x| { v.push(x); Ok(true) });
        v
    }
    pub fn n_versions(&self) -> usize {
        self.n_versions as usize
    }

    /// Go `Default` (materialized; `for_each_default` streams).
    pub fn default_selection(&self) -> Vec<Version> {
        let mut v = vec![];
        let _ = self.for_each_default(|x| { v.push(x); Ok(true) });
        v
    }

    fn payload_of(&self, v: &Version, e: &Extent, files: &mut BTreeMap<u8, File>) -> io::Result<Vec<u8>> {
        if v.opaque {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "keyless recovery cannot decrypt"));
        }
        let frame = self.frame_bytes(e.loc, files)?;
        let p = parse(&self.header, self.keys.as_ref(), &frame, self.budget).map_err(invalid)?;
        if p.t.hash_payload != e.hash {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "frame changed since the scan"));
        }
        let payload = decode_payload(&self.header, self.keys.as_ref(), &frame, self.budget).map_err(invalid)?;
        for (path, ver, off, len) in p.entries {
            if path != v.path || ver != v.file_ver {
                continue;
            }
            if p.t.block_type == 2 {
                return payload.get(off as usize..(off + len) as usize).map(<[u8]>::to_vec).ok_or_else(|| invalid(Error::Invalid));
            }
            if off == e.offset {
                return Ok(payload);
            }
        }
        Err(io::Error::new(io::ErrorKind::InvalidData, "entry not in frame"))
    }

    /// Write a complete version in logical order.
    pub fn extract(&self, v: &Version, w: &mut dyn Write) -> io::Result<()> {
        if !v.complete {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("incomplete version: {} v{}", v.path, v.file_ver)));
        }
        let mut files = BTreeMap::new();
        for e in &v.extents {
            w.write_all(&self.payload_of(v, e, &mut files)?)?;
        }
        Ok(())
    }

    fn salvage_target(&self, dst: &Path, limits: Limits) -> io::Result<archive::ArchiveWriter> {
        if self.keyless {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "salvage of an encrypted archive needs the key"));
        }
        let h = &self.header;
        let o = CreateOptions {
            codecs: Codecs { hash_id: h.hash_id, codec_id: h.codec_id, encrypted: h.encrypted() },
            fixed: h.mode == 1,
            blobs: h.blob_count,
            max_frame_size: h.max_frame_size(),
            parity: (h.parity_scheme != 0).then_some(ProfileParity { scheme: h.parity_scheme, k: h.parity_k, m: h.parity_m }),
        };
        if dst.exists() && std::fs::read_dir(dst)?.next().is_some() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "salvage target is not empty"));
        }
        let _ = std::fs::remove_dir(dst);
        let (a, _) = Archive::create(dst, o, self.key, limits)?;
        a.writer()
    }

    fn salvage_one(&self, w: &mut archive::ArchiveWriter, v: &Version, res: &mut SalvageResult) {
        let mut r = VersionReader { rc: self, v, next: 0, buf: vec![], pos: 0, files: BTreeMap::new() };
        match w.put_stream(&v.path, &mut r) {
            Ok(_) => {
                res.written += 1;
                res.bytes += v.end;
            }
            Err(e) => res.failed.push((v.path.clone(), e.to_string())),
        }
    }

    /// Create a new archive in `dst` with the scanned archive's parameters and
    /// write the selected versions into it as new versions of their paths.
    pub fn salvage(&self, dst: &Path, sel: &[Version], limits: Limits) -> io::Result<SalvageResult> {
        let mut w = self.salvage_target(dst, limits)?;
        let mut res = SalvageResult::default();
        for v in sel {
            self.salvage_one(&mut w, v, &mut res);
        }
        w.close()?;
        Ok(res)
    }

    /// `salvage` of the default selection, streamed (P3).
    pub fn salvage_default(&self, dst: &Path, limits: Limits) -> io::Result<SalvageResult> {
        let mut w = self.salvage_target(dst, limits)?;
        let mut res = SalvageResult::default();
        self.for_each_default(|v| { self.salvage_one(&mut w, &v, &mut res); Ok(true) })?;
        w.close()?;
        Ok(res)
    }
}

/// Streams a complete version extent by extent (salvage input).
struct VersionReader<'a> {
    rc: &'a Recovery,
    v: &'a Version,
    next: usize,
    buf: Vec<u8>,
    pos: usize,
    files: BTreeMap<u8, File>,
}
impl Read for VersionReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.v.complete {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "incomplete version"));
        }
        while self.pos == self.buf.len() {
            let Some(e) = self.v.extents.get(self.next) else { return Ok(0) };
            self.buf = self.rc.payload_of(self.v, e, &mut self.files)?;
            self.pos = 0;
            self.next += 1;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
