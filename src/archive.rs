//! S2.3 unified archive API. A thin layer over the tested profile engine:
//! codecs come from wire fields, BASELINE uses the same writer (with every
//! allocator kind of §2.1.3), reads use `UnifiedSnapshot::open_detected`.
//!
//! Scope: STANDARD policy. A HARDENED archive (`policy.hardened`) is refused
//! with `ErrorKind::Unsupported` before any read or write (no silent downgrade,
//! §15A.2); HARDENED support is roadmap milestone S2.6.
use crate::{
    core::BlobReader,
    profiles::{self, Codecs, EmptyArchive, Profile, ProfileParity},
    unified_vfs::UnifiedSnapshot,
    wire::{Header, Root},
};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

/// Resource settings for archive-scale operations (cooperative bounds, not RSS).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Per-operation working budget in bytes (frames, groups, metadata).
    pub budget: usize,
    /// Maximum manifest/index records considered (a sanity limit; P3 removed the
    /// fixed 1,000,000 ceiling: archive-scale state is kept in kvtab tables).
    pub max_records: usize,
    /// Extents per transaction batch on append.
    pub batch: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self { budget: 256 << 20, max_records: usize::MAX >> 1, batch: 256 }
    }
}

/// Creation options mirroring Go `stash create`.
#[derive(Debug, Clone, Copy)]
pub struct CreateOptions {
    pub codecs: Codecs,
    pub fixed: bool,
    pub blobs: u8,
    pub max_frame_size: u64,
    pub parity: Option<ProfileParity>,
}
impl Default for CreateOptions {
    fn default() -> Self {
        Self { codecs: Profile::Baseline.codecs(), fixed: false, blobs: 4, max_frame_size: 4 << 20, parity: None }
    }
}

/// Archive parameters readable without a key.
#[derive(Debug, Clone)]
pub struct Info {
    pub archive_id: [u8; 32],
    pub generation: u64,
    pub generations: Vec<u64>,
    pub header: Header,
    pub hardened: bool,
}
impl Info {
    pub fn profile(&self) -> Profile {
        Profile::of_header(&self.header)
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

/// Generation ids of well-formed `generation-XXXXXXXXXXXXXXXX` directories (§2.1).
pub fn generations(dir: &Path) -> io::Result<Vec<u64>> {
    let mut out = vec![];
    for e in fs::read_dir(dir)? {
        let n = e?.file_name();
        let Some(n) = n.to_str() else { continue };
        if let Some(hex) = n.strip_prefix("generation-") {
            if hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)) {
                out.push(u64::from_str_radix(hex, 16).map_err(|_| invalid("generation name"))?);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

pub fn gen_dir(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("generation-{id:016X}"))
}

/// The Archive Header of the first blob of a generation that has a readable
/// one (every blob carries the same header, §2.2; a lost blob 00 is repairable).
pub fn first_header(gen: &Path) -> io::Result<Header> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no blob with a readable archive header");
    for b in 0..=254u8 {
        let mut hb = [0u8; 64];
        match File::open(gen.join(format!("frames/blob-{b:02X}.stash"))).and_then(|mut f| f.read_exact(&mut hb)) {
            Ok(()) => match Header::decode(&hb) {
                Ok(h) => return Ok(h),
                Err(_) => last = io::Error::new(io::ErrorKind::InvalidData, "invalid archive header"),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Header and generation facts; no key needed.
pub fn info(dir: &Path) -> io::Result<Info> {
    let mut rb = [0u8; 64];
    File::open(dir.join("root.current"))?.read_exact(&mut rb)?;
    let root = Root::decode(&rb).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid root.current"))?;
    let header = first_header(&gen_dir(dir, root.generation_id))?;
    if header.archive_id != root.archive_id || header.generation_id != root.generation_id {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archive header does not match root.current"));
    }
    Ok(Info {
        archive_id: root.archive_id,
        generation: root.generation_id,
        generations: generations(dir)?,
        header,
        hardened: dir.join("policy.hardened").exists(),
    })
}

/// An open STANDARD archive. Every call reopens the current state (cooperative
/// writer lock per mutation), like the Go CLI's one-command-per-process use.
pub struct Archive {
    dir: PathBuf,
    profile: Profile,
    key: [u8; 32],
    limits: Limits,
}

impl Archive {
    /// Create an empty archive. Returns the archive and whether blob-loss-tolerant
    /// parity placement is possible (§7.4 requires reporting when it is not).
    pub fn create(dir: &Path, o: CreateOptions, key: Option<[u8; 32]>, limits: Limits) -> io::Result<(Self, bool)> {
        if o.codecs.encrypted != key.is_some() {
            return Err(invalid(if o.codecs.encrypted { "an encrypted archive needs a key" } else { "a key was given for an unencrypted archive" }));
        }
        if o.max_frame_size % 4096 != 0 || o.max_frame_size < 8192 {
            return Err(invalid("frame size must be a multiple of 4096 and at least 8K"));
        }
        let quanta = u32::try_from(o.max_frame_size / 4096).map_err(|_| invalid("frame size"))?;
        let tolerant = o.parity.is_none_or(|p| profiles::blob_loss_tolerant(o.blobs, p));
        let profile = Profile::of_codecs(o.codecs);
        let key = key.unwrap_or([0; 32]);
        profiles::create_profile_empty(dir, profile, &key, EmptyArchive { max_frame_quanta: quanta, fixed: o.fixed, blob_count: o.blobs, parity: o.parity }, limits.budget)?;
        Ok((Self { dir: dir.to_path_buf(), profile, key, limits }, tolerant))
    }

    /// Open an existing archive. The key is required exactly when the header
    /// says ENCRYPTED; it is checked against `key.check` by the first read.
    pub fn open(dir: &Path, key: Option<[u8; 32]>, limits: Limits) -> io::Result<Self> {
        let i = info(dir)?;
        if i.hardened {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "HARDENED archive: not supported by stash-rs yet (refusing instead of downgrading to STANDARD)"));
        }
        if i.header.encrypted() && key.is_none() {
            return Err(invalid("the archive is encrypted: a key is needed (-key-file or STASH_KEY)"));
        }
        Ok(Self { dir: dir.to_path_buf(), profile: i.profile(), key: key.unwrap_or([0; 32]), limits })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// A read-only snapshot of the current generation.
    pub fn snapshot(&self) -> io::Result<UnifiedSnapshot> {
        UnifiedSnapshot::open_detected(&self.dir, &self.key, self.limits.budget, self.limits.max_records)
    }

    /// Store one object of exactly `length` bytes; returns its `file_ver`.
    /// Store one object of exactly `length` bytes; returns its `file_ver`.
    pub fn put(&self, path: &str, length: u64, reader: &mut dyn Read) -> io::Result<u64> {
        profiles::append_profile_transaction(&self.dir, self.profile, &self.key, path, length, reader, self.limits.budget, self.limits.max_records, self.limits.batch)
    }

    /// Store one object from a stream of unknown length (Go `PutReader`).
    pub fn put_stream(&self, path: &str, reader: &mut dyn Read) -> io::Result<u64> {
        profiles::append_profile_stream(&self.dir, self.profile, &self.key, path, reader, self.limits.budget, self.limits.max_records, self.limits.batch)
    }

    /// A writer session for many operations with one cold start (Go `OpenWriter`).
    pub fn writer(&self) -> io::Result<ArchiveWriter> {
        Ok(ArchiveWriter { w: profiles::ProfileWriter::open(&self.dir, self.profile, &self.key, self.limits.budget, self.limits.max_records, self.limits.batch)? })
    }

    pub fn delete(&self, path: &str) -> io::Result<()> {
        profiles::delete_profile(&self.dir, self.profile, &self.key, path, self.limits.budget, self.limits.max_records)
    }

    /// Copy live data into a new generation and switch to it. Unless `keep_old`,
    /// the previous generation is then collected (Go `stash compact` default).
    pub fn compact(&self, keep_old: bool) -> io::Result<(crate::sweep::StagedGeneration, Vec<u64>)> {
        let staged = profiles::compact_profile(&self.dir, self.profile, &self.key, self.limits.budget, self.limits.max_records)?;
        let removed = if keep_old { vec![] } else { self.gc()? };
        Ok((staged, removed))
    }

    /// Remove every older generation that GC may collect; returns removed ids.
    pub fn gc(&self) -> io::Result<Vec<u64>> {
        let cur = info(&self.dir)?.generation;
        let mut removed = vec![];
        for g in generations(&self.dir)? {
            if g < cur {
                profiles::collect_profile_generation(&self.dir, self.profile, &self.key, g, self.limits.budget, self.limits.max_records)?;
                removed.push(g);
            }
        }
        Ok(removed)
    }

    /// Read every live object and raw-scan every blob of the current generation.
    pub fn verify(&self) -> io::Result<VerifyReport> {
        let mut rep = VerifyReport::default();
        match self.snapshot() {
            Err(e) => rep.open_error = Some(e.to_string()),
            Ok(mut s) => {
                for o in s.list() {
                    let mut sink = Counter(0);
                    match s.read_range(&o.path, 0, o.length, &mut sink) {
                        Ok(()) if sink.0 == o.length => {
                            rep.versions += 1;
                            rep.bytes += sink.0;
                        }
                        Ok(()) => rep.failed.push((o.path, "short read".into())),
                        Err(e) => rep.failed.push((o.path, e.to_string())),
                    }
                }
            }
        }
        let i = info(&self.dir)?;
        let g = gen_dir(&self.dir, i.generation);
        let keys = i.header.encrypted().then(|| crate::crypto::derive_keys(&self.key, &i.archive_id));
        let mut readers = vec![];
        for b in 0..i.header.blob_count {
            let p = g.join(format!("frames/blob-{b:02X}.stash"));
            match File::open(&p).map_err(|e| e.to_string()).and_then(|f| BlobReader::open(f, i.header.max_frame_size()).map_err(|e| format!("{e:?}"))) {
                Ok(r) => readers.push((b, r)),
                Err(e) => rep.blobs.push(BlobReport { ordinal: b, frames: 0, damaged: vec![], unscanned_from: None, error: Some(e) }),
            }
        }
        if !readers.is_empty() {
            let budget = self.limits.budget.max(i.header.max_frame_size() as usize * 4);
            match crate::profile_recovery::discover_profile(&mut readers, keys.as_ref(), self.limits.max_records, u64::MAX / 4, budget) {
                Ok(d) => {
                    for (b, scan) in d.scans {
                        rep.blobs.push(BlobReport { ordinal: b, frames: scan.frames.len(), damaged: scan.damaged, unscanned_from: scan.unscanned_from, error: None });
                    }
                    for grp in d.groups.values() {
                        rep.groups.total += 1;
                        let missing = grp.members.iter().filter(|m| m.is_none()).count();
                        if grp.conflict {
                            rep.groups.conflicting += 1;
                        } else if missing == 0 {
                            rep.groups.healthy += 1;
                        } else if missing <= grp.m {
                            rep.groups.degraded += 1;
                        } else {
                            rep.groups.unrecoverable += 1;
                        }
                    }
                }
                Err(e) => rep.scan_error = Some(format!("{e:?}")),
            }
        }
        rep.blobs.sort_by_key(|b| b.ordinal);
        Ok(rep)
    }
}

/// Writer session; call `close` to write the indexes (otherwise they lag, which
/// readers handle by a verified scan).
pub struct ArchiveWriter {
    w: profiles::ProfileWriter,
}
impl ArchiveWriter {
    pub fn put(&mut self, path: &str, length: u64, reader: &mut dyn Read) -> io::Result<u64> {
        self.w.put(path, length, reader)
    }
    pub fn put_stream(&mut self, path: &str, reader: &mut dyn Read) -> io::Result<u64> {
        self.w.put_stream(path, reader)
    }
    pub fn delete(&mut self, path: &str) -> io::Result<()> {
        self.w.delete(path)
    }
    pub fn close(self) -> io::Result<()> {
        self.w.close()
    }
}

struct Counter(u64);
impl io::Write for Counter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct BlobReport {
    pub ordinal: u8,
    pub frames: usize,
    pub damaged: Vec<(u64, u64)>,
    pub unscanned_from: Option<u64>,
    pub error: Option<String>,
}
#[derive(Debug, Default)]
pub struct GroupCounts {
    pub total: usize,
    pub healthy: usize,
    pub degraded: usize,
    pub unrecoverable: usize,
    pub conflicting: usize,
}
#[derive(Debug, Default)]
pub struct VerifyReport {
    pub versions: u64,
    pub bytes: u64,
    pub failed: Vec<(String, String)>,
    pub blobs: Vec<BlobReport>,
    pub groups: GroupCounts,
    pub open_error: Option<String>,
    pub scan_error: Option<String>,
}
impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.failed.is_empty()
            && self.open_error.is_none()
            && self.scan_error.is_none()
            && self.blobs.iter().all(|b| b.error.is_none() && b.damaged.is_empty() && b.unscanned_from.is_none())
            && self.groups.total == self.groups.healthy
    }
}
