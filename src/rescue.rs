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
    Rebuilt { slot: usize },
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
    /// directory for scratch files (rebuilt frames); default: system temp
    pub work_dir: Option<PathBuf>,
}

pub struct Recovery {
    pub generation: u64,
    /// the generation is the one `root.current` names
    pub authoritative: bool,
    pub keyless: bool,
    pub header: Header,
    pub manifest: ManifestReport,
    pub blobs: Vec<BlobReport>,
    pub groups: GroupReport,
    pub opaque_packed: usize,
    versions: Vec<Version>,
    gen_dir: PathBuf,
    keys: Option<Keys>,
    key: Option<[u8; 32]>,
    rebuilt: Vec<File>,
    budget: usize,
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

struct Parsed {
    t: MasterTrailer,
    entries: Vec<(String, u64, u64, u64)>, // path, file_ver, offset, length
}

fn parse(h: &Header, keys: Option<&Keys>, frame: &[u8], budget: usize) -> Result<Parsed> {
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
    let (generation, authoritative) = match (o.generation, &root) {
        (Some(g), r) => (g, r.as_ref().is_some_and(|r| r.generation == g)),
        (None, Some(r)) => (r.generation, true),
        (None, None) => (*archive::generations(dir)?.last().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no generation directory"))?, false),
    };
    let gen_dir = archive::gen_dir(dir, generation);
    let budget = limits.budget.max(64 << 20);
    // header: the first blob whose header decodes
    let mut header = None;
    for b in 0..=254u8 {
        let Ok(mut f) = File::open(gen_dir.join(format!("frames/blob-{b:02X}.stash"))) else { continue };
        let mut hb = [0u8; 64];
        if f.read_exact(&mut hb).is_ok() {
            if let Ok(h) = Header::decode(&hb) {
                header = Some(h);
                break;
            }
        }
    }
    let h = header.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("archive header of {}: no readable blob", gen_dir.display())))?;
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
    let mut blobs: Vec<BlobReport> = (0..h.blob_count).map(|b| BlobReport { ordinal: b, ..Default::default() }).collect();
    let mut readers = vec![];
    for b in 0..h.blob_count {
        let p = gen_dir.join(format!("frames/blob-{b:02X}.stash"));
        match File::open(&p).map_err(|e| e.to_string()).and_then(|f| BlobReader::open(f, h.max_frame_size()).map_err(|e| format!("{e:?}"))) {
            Ok(r) if r.header == h => readers.push((b, r)),
            Ok(_) => blobs[b as usize].error = Some("archive header differs from the other blobs".into()),
            Err(e) => blobs[b as usize].error = Some(format!("open generation-{generation:016X}/frames/blob-{b:02X}.stash: {}", go_style(&e))),
        }
    }
    let mut rc = Recovery {
        generation,
        authoritative,
        keyless,
        header: h.clone(),
        manifest: ManifestReport::default(),
        blobs,
        groups: GroupReport::default(),
        opaque_packed: 0,
        versions: vec![],
        gen_dir: gen_dir.clone(),
        keys,
        key: o.key,
        rebuilt: vec![],
        budget,
    };
    if readers.is_empty() {
        return Ok(rc);
    }
    let kref = rc.keys.as_ref();
    let disc = crate::recovery::discover_with(&mut readers, limits.max_records, u64::MAX / 4, |h, f| {
        let t = decode_frame_tail(f)?.trailer;
        if keyless && t.block_type != 1 {
            verify_keyless(h, f)
        } else {
            crate::profile_recovery::verify_member(h, kref, f, budget)
        }
    })
    .map_err(invalid)?;

    // frames found by the scan
    struct Found {
        loc: FrameLoc,
        source: Source,
        candidate: bool,
        conflict: bool,
    }
    let mut found: Vec<Found> = vec![];
    for (b, scan) in &disc.scans {
        let r = &mut rc.blobs[*b as usize];
        r.frames = scan.frames.len();
        r.damaged_regions = scan.damaged.len();
        r.damaged_bytes = scan.damaged.iter().map(|(a, z)| z - a).sum();
        r.candidates = scan.frames.iter().filter(|f| f.resync_candidate).count();
        r.unscanned = scan.unscanned_from.is_some();
        for f in &scan.frames {
            found.push(Found {
                loc: FrameLoc::Blob { blob: *b, offset: f.record.physical_offset },
                source: if f.resync_candidate { Source::Resynced } else { Source::Scanned },
                candidate: f.resync_candidate,
                conflict: f.overlap_conflict,
            });
        }
    }

    // parity groups (§11.6): classify, rebuild lost DATA/PACKED members
    let scratch = o.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    for g in disc.groups.values() {
        rc.groups.total += 1;
        if g.conflict {
            rc.groups.conflicting += 1;
            continue;
        }
        let missing: Vec<usize> = (0..g.members.len()).filter(|i| g.members[*i].is_none()).collect();
        if missing.is_empty() {
            rc.groups.intact += 1;
            continue;
        }
        let missing_data = missing.iter().any(|i| *i < g.k);
        if !missing_data {
            rc.groups.degraded += 1;
            continue;
        }
        let staged = if keyless {
            Err(Error::Invalid)
        } else {
            crate::profile_recovery::recover_profile_discovered_staged(&h, rc.keys.as_ref(), g, &mut readers, &scratch, 1 << 20, budget)
        };
        match staged {
            Ok(frames) if !frames.is_empty() => {
                rc.groups.degraded += 1;
                let cand = g.members.iter().flatten().any(|m| m.resync_candidate);
                for s in frames {
                    if s.index >= g.k {
                        continue;
                    }
                    let slot = rc.rebuilt.len();
                    rc.rebuilt.push(s.frame);
                    rc.groups.rebuilt_frames += 1;
                    found.push(Found { loc: FrameLoc::Rebuilt { slot }, source: Source::Rebuilt, candidate: cand || s.unverified_provenance, conflict: false });
                }
            }
            _ => rc.groups.unrecoverable += 1,
        }
    }

    // manifest labels (§11.2.2)
    let mut committed = BTreeMap::new();
    let mut live = None;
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
        committed = labels.committed;
        match labels.live {
            Some(l) => {
                rc.manifest.loaded = true;
                live = Some(l);
            }
            None => rc.manifest.error = Some(format!("{:?}", labels.error.unwrap_or(Error::Invalid))),
        }
    }

    // extents of every frame (§11.4, §11.5)
    let mut map: BTreeMap<(String, u64, [u8; 16]), Version> = BTreeMap::new();
    let mut files: BTreeMap<u8, File> = BTreeMap::new();
    for f in found {
        let frame = match rc.frame_bytes(f.loc, &mut files) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let Ok(p) = parse(&h, rc.keys.as_ref(), &frame, budget) else { continue };
        if p.t.block_type == 1 {
            continue;
        }
        let ext = |offset: u64, length: u64| Extent { offset, length, source: f.source, loc: f.loc, hash: p.t.hash_payload, candidate: f.candidate };
        if keyless {
            if p.t.block_type == 2 {
                rc.opaque_packed += 1;
                continue;
            }
            let v = map.entry((String::new(), 0, p.t.object_id)).or_insert_with(|| Version { opaque: true, object_id: p.t.object_id, ..Default::default() });
            if f.conflict {
                v.conflict = true;
            } else {
                v.extents.push(ext(p.t.logical_offset, p.t.logical_length));
            }
            continue;
        }
        for (path, ver, off, len) in &p.entries {
            let v = map.entry((path.clone(), *ver, [0; 16])).or_insert_with(|| Version { path: path.clone(), file_ver: *ver, ..Default::default() });
            if f.conflict {
                v.conflict = true;
                continue;
            }
            if p.t.block_type == 2 {
                if !v.extents.is_empty() && !v.packed {
                    v.conflict = true;
                }
                v.packed = true;
                v.extents.push(ext(0, *len));
            } else {
                if v.packed {
                    v.conflict = true;
                }
                v.extents.push(ext(*off, *len));
            }
        }
    }
    for (_, mut v) in map {
        if !v.opaque {
            if let Some(n) = committed.get(&(v.path.clone(), v.file_ver)) {
                v.committed = true;
                v.length_known = true;
                v.length = *n;
            }
            if let Some(l) = &live {
                v.current = l.get(&v.path) == Some(&v.file_ver);
            }
        }
        finish(&mut v);
        rc.versions.push(v);
    }
    Ok(rc)
}

/// Sort extents, drop duplicates (scanned over resynced over rebuilt), find
/// gaps and overlaps, label provenance (Go `finish`).
fn finish(v: &mut Version) {
    v.extents.sort_by(|a, b| (a.offset, a.source).cmp(&(b.offset, b.source)));
    let mut ex: Vec<Extent> = vec![];
    for e in v.extents.drain(..) {
        if let Some(last) = ex.last() {
            if last.offset == e.offset {
                if last.length != e.length {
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
            FrameLoc::Rebuilt { slot } => {
                let mut f = &self.rebuilt[slot];
                f.seek(SeekFrom::Start(0))?;
                let mut b = vec![];
                f.read_to_end(&mut b)?;
                Ok(b)
            }
        }
    }

    /// Every version found: by path, then file_ver (opaque ones first).
    pub fn all(&self) -> &[Version] {
        &self.versions
    }
    pub fn n_versions(&self) -> usize {
        self.versions.len()
    }

    /// Go `Default`: the current complete versions when the whole manifest
    /// loaded; otherwise, per path, the complete version with the highest
    /// file_ver (possibly deleted or superseded: raw recovery cannot know).
    pub fn default_selection(&self) -> Vec<&Version> {
        if self.manifest.loaded {
            return self.versions.iter().filter(|v| v.current && v.complete).collect();
        }
        let mut best: BTreeMap<&str, &Version> = BTreeMap::new();
        for v in self.versions.iter().filter(|v| v.complete && !v.opaque) {
            best.insert(&v.path, v);
        }
        best.into_values().collect()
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

    /// Create a new archive in `dst` with the scanned archive's parameters and
    /// write the selected versions into it as new versions of their paths.
    pub fn salvage(&self, dst: &Path, sel: &[&Version], limits: Limits) -> io::Result<SalvageResult> {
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
        let mut res = SalvageResult::default();
        for v in sel {
            let mut r = VersionReader { rc: self, v, next: 0, buf: vec![], pos: 0, files: BTreeMap::new() };
            match a.put_stream(&v.path, &mut r) {
                Ok(_) => {
                    res.written += 1;
                    res.bytes += v.end;
                }
                Err(e) => res.failed.push((v.path.clone(), e.to_string())),
            }
        }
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
