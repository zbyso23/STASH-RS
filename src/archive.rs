//! S2.3 unified archive API. A thin layer over the tested profile engine:
//! codecs come from wire fields, BASELINE uses the same writer (with every
//! allocator kind of §2.1.3), reads use `UnifiedSnapshot::open_detected`.
//!
//! A HARDENED archive is opened only with its Generation Anchor, never silently
//! as STANDARD (§15A.2); every change to it goes through the anchor.
use crate::{
    recovery::DiscoveredGroup,
    hardened::{self, GenerationAnchor, Policy, PolicyError},
    core::BlobReader,
    profiles::{self, Codecs, EmptyArchive, Profile, ProfileParity},
    unified_vfs::UnifiedSnapshot,
    wire::{Header, MasterTrailer, Root},
};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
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
    info_at(dir, root)
}
fn info_at(dir: &Path, root: Root) -> io::Result<Info> {
    let header = first_header(&gen_dir(dir, root.generation_id))?;
    if header.archive_id != root.archive_id || header.generation_id != root.generation_id {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archive header does not match root.current"));
    }
    Ok(Info {
        archive_id: root.archive_id,
        generation: root.generation_id,
        generations: generations(dir)?,
        header,
        hardened: crate::hardened::is_hardened(dir)?,
    })
}

/// How to open an archive.
#[derive(Clone, Default)]
pub struct OpenOptions {
    pub key: Option<[u8; 32]>,
    pub limits: Limits,
    /// the Generation Anchor of a HARDENED archive (§2.1.2)
    pub anchor: Option<Arc<dyn GenerationAnchor>>,
    pub policy: Policy,
    /// a writer keeps manifest records beyond the anchored length, after complete
    /// validation, instead of dropping them (§10.4.1): an operator decision
    pub adopt_unanchored: bool,
    /// a writer continues from the anchored reservations when the local Allocator
    /// State lies below them (§2.1.3.5): an operator decision after review
    pub acknowledge_allocator_rollback: bool,
}

/// An open archive. Every call reopens the current state (cooperative
/// writer lock per mutation), like the Go CLI's one-command-per-process use.
pub struct Archive {
    dir: PathBuf,
    profile: Profile,
    key: [u8; 32],
    limits: Limits,
    /// opened without the key of an encrypted archive: health records only
    keyless: bool,
    anchor: Option<Arc<dyn GenerationAnchor>>,
    adopt_unanchored: bool,
    acknowledge_allocator_rollback: bool,
    /// the anchored state last verified completely because `root.current` did
    /// not name it
    verified: Mutex<Option<crate::anchor::Anchor>>,
}

/// A path whose version an Emergency Pruning gave up (§13.9, R11-1): a lookup
/// fails with this instead of "not found" until the path gets a new version
/// or is deleted (which acknowledges the loss).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unrecoverable {
    pub path: String,
    pub file_ver: u64,
    pub pruned_into: u64,
}
impl std::fmt::Display for Unrecoverable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: version {} is UNRECOVERABLE: an emergency prune into generation {} gave it up (record {}; restore it from another copy, or delete the path to acknowledge)", self.path, self.file_ver, self.pruned_into, crate::health::prune_name(self.pruned_into, false))
    }
}
impl std::error::Error for Unrecoverable {}

impl Archive {
    /// Create an empty archive. Returns the archive and whether blob-loss-tolerant
    /// parity placement is possible (§7.4 requires reporting when it is not).
    pub fn create(dir: &Path, o: CreateOptions, key: Option<[u8; 32]>, limits: Limits) -> io::Result<(Self, bool)> {
        Self::create_with(dir, o, key, limits, None)
    }

    /// `create`, HARDENED with an anchor (§2.1.2.1): generation 0 durable, the
    /// policy marker, the anchor's first state, then `root.current`.
    pub fn create_with(dir: &Path, o: CreateOptions, key: Option<[u8; 32]>, limits: Limits, anchor: Option<Arc<dyn GenerationAnchor>>) -> io::Result<(Self, bool)> {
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
        profiles::create_profile_empty_with(dir, profile, &key, EmptyArchive { max_frame_quanta: quanta, fixed: o.fixed, blob_count: o.blobs, parity: o.parity }, limits.budget, &mut |root| {
            if let Some(a) = &anchor {
                crate::failpoint::hit("create.policy");
                hardened::write_policy(dir, &root.archive_id)?;
                crate::failpoint::hit("create.anchor");
                a.create(&hardened::capture(dir, root)?)?;
                crate::failpoint::hit("create.root");
            }
            Ok(())
        })?;
        Ok((Self { dir: dir.to_path_buf(), profile, key, limits, keyless: false, anchor, adopt_unanchored: false, acknowledge_allocator_rollback: false, verified: Mutex::new(None) }, tolerant))
    }

    /// Open an existing archive. The key is required exactly when the header
    /// says ENCRYPTED; it is checked against `key.check` by the first read.
    /// A HARDENED archive needs `open_with` and its anchor.
    pub fn open(dir: &Path, key: Option<[u8; 32]>, limits: Limits) -> io::Result<Self> {
        Self::open_with(dir, OpenOptions { key, limits, ..Default::default() })
    }

    /// Open under the expected security policy. With an anchor this is the
    /// authoritative open (§11.8); every later read checks the anchor again.
    pub fn open_with(dir: &Path, o: OpenOptions) -> io::Result<Self> {
        Self::open_impl(dir, o, false)
    }

    /// Open an encrypted archive without its key, for its health records only
    /// (sealed lines then read as "sealed"; Go `stash health` without a key).
    pub fn open_keyless_for_health(dir: &Path) -> io::Result<Self> {
        Self::open_keyless_for_health_with(dir, OpenOptions::default())
    }
    pub fn open_keyless_for_health_with(dir: &Path, o: OpenOptions) -> io::Result<Self> {
        Self::open_impl(dir, OpenOptions { key: None, ..o }, true)
    }

    fn open_impl(dir: &Path, o: OpenOptions, health_only: bool) -> io::Result<Self> {
        hardened::check_policy(dir, o.anchor.as_deref(), o.policy)?;
        let i = match &o.anchor {
            Some(a) => {
                let at = hardened::resolve(dir, a.as_ref())?;
                info_at(dir, at.root).map_err(|e| hardened::rollback(format!("anchored generation {}: {e}", at.anchored.generation_id)))?
            }
            None => info(dir)?,
        };
        let keyless = i.header.encrypted() && o.key.is_none();
        if keyless && !health_only {
            return Err(invalid("the archive is encrypted: a key is needed (-key-file or STASH_KEY)"));
        }
        let ar = Self { dir: dir.to_path_buf(), profile: i.profile(), key: o.key.unwrap_or([0; 32]), limits: o.limits, keyless, anchor: o.anchor, adopt_unanchored: o.adopt_unanchored, acknowledge_allocator_rollback: o.acknowledge_allocator_rollback, verified: Mutex::new(None) };
        ar.info()?; // a generation the root does not name is verified now
        Ok(ar)
    }

    /// The anchored state. When `root.current` does not name it (a crash before
    /// the root was written, §2.1.2.1, §13.6.1), the generation is verified
    /// completely first; the root itself is installed by a writer, not here.
    /// The caller holds the snapshot gate.
    fn resolve(&self, a: &dyn GenerationAnchor) -> io::Result<hardened::Resolved> {
        let at = hardened::resolve(&self.dir, a)?;
        if at.root_current || self.verified.lock().map_err(|_| invalid("poisoned"))?.as_ref() == Some(&at.anchored) {
            return Ok(at);
        }
        let g = at.anchored.generation_id;
        let bad = |m: String| hardened::rollback(format!("anchored generation {g} is missing or does not verify: {m}"));
        if self.keyless {
            return Err(invalid(&format!("root.current does not name the anchored generation {g}, and verifying it needs the key")));
        }
        let snap = self.open_prefix(&at).map_err(|e| bad(e.to_string()))?;
        let rep = self.verify_snapshot(Ok(snap), info_at(&self.dir, at.root.clone()).map_err(|e| bad(e.to_string()))?)?;
        if !rep.ok() {
            return Err(bad(format!("verification found damage ({} failed paths, groups {:?})", rep.failed_count, rep.groups)));
        }
        *self.verified.lock().map_err(|_| invalid("poisoned"))? = Some(at.anchored.clone());
        Ok(at)
    }
    fn open_prefix(&self, at: &hardened::Resolved) -> io::Result<UnifiedSnapshot> {
        Ok(UnifiedSnapshot::Advanced(profiles::ProfileSnapshot::open_prefix(&self.dir, at, self.profile, &self.key, self.limits.budget, self.limits.max_records)?))
    }

    /// Facts about the current generation: the anchored one under HARDENED.
    fn info(&self) -> io::Result<Info> {
        match &self.anchor {
            Some(a) => {
                let _gate = crate::leases::snapshot_gate(&self.dir)?;
                info_at(&self.dir, self.resolve(a.as_ref())?.root)
            }
            None => {
                hardened::check_policy(&self.dir, None, Policy::Auto)?;
                info(&self.dir)
            }
        }
    }

    /// The anchor side of a mutation, once `root.current` names the anchored
    /// generation; `None` for a STANDARD archive.
    fn binding(&self) -> io::Result<Option<hardened::Binding>> {
        if self.keyless {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the archive is encrypted: a key is needed"));
        }
        let Some(a) = &self.anchor else {
            hardened::check_policy(&self.dir, None, Policy::Auto)?;
            return Ok(None);
        };
        self.complete_root(a.as_ref())?;
        Ok(Some(hardened::Binding { anchor: a.clone(), adopt_unanchored: self.adopt_unanchored, acknowledge_allocator_rollback: self.acknowledge_allocator_rollback }))
    }
    /// The binding of a mutation other than a writer session: unanchored records
    /// the operator adopts are validated and anchored by a session first.
    fn settled_binding(&self) -> io::Result<Option<hardened::Binding>> {
        let b = self.binding()?;
        if b.is_some() && self.adopt_unanchored {
            self.writer()?.close()?;
        }
        Ok(b.map(|b| hardened::Binding { adopt_unanchored: false, ..b }))
    }

    /// Complete an interrupted creation or switch (§2.1.2.1, §13.6.1): when
    /// `root.current` does not name the anchored generation, verify that
    /// generation completely and install its root.
    fn complete_root(&self, a: &dyn GenerationAnchor) -> io::Result<()> {
        let _lock = crate::sweep::gate(&self.dir)?;
        let at = self.resolve(a)?;
        if at.root_current { Ok(()) } else { hardened::install_root(&self.dir, &at) }
    }

    fn health_keys(&self, h: &Header) -> io::Result<Option<crate::health::HealthKeys>> {
        if h.encrypted() && !self.keyless { Ok(Some(crate::health::HealthKeys::derive(&self.key, &h.archive_id)?)) } else { Ok(None) }
    }

    /// EMERGENCY_PRUNE records (sorted by target generation) and the names of
    /// health metadata this implementation does not know (§13.9: their parity
    /// protection is unknown).
    pub fn prune_records(&self) -> io::Result<(Vec<crate::health::PruneRecord>, Vec<String>)> {
        let i = self.info()?;
        let k = self.health_keys(&i.header)?;
        crate::health::records(&self.dir, &i.archive_id, k.as_ref(), i.header.encrypted())
    }

    /// The detail lines of a record (needs the key when encrypted).
    pub fn prune_details(&self, rec: &crate::health::PruneRecord, f: impl FnMut(crate::health::PruneDetail) -> io::Result<()>) -> io::Result<()> {
        let i = self.info()?;
        let k = self.health_keys(&i.header)?;
        if i.header.encrypted() && k.is_none() {
            return Ok(());
        }
        crate::health::details(&self.dir, rec, &i.archive_id, k.as_ref(), f)
    }

    /// The UNRECOVERABLE marker standing for `path` while it has no live version.
    pub fn lookup_unrecoverable(&self, path: &str) -> io::Result<Option<Unrecoverable>> {
        let i = self.info()?;
        let k = self.health_keys(&i.header)?;
        let m = crate::health::Markers::open(&self.dir, i.generation, false)?;
        if !m.has_index() {
            return Ok(None);
        }
        if self.snapshot()?.stat(path).is_some() {
            return Ok(None);
        }
        Ok(m.lookup(k.as_ref(), path)?.map(|(file_ver, pruned_into)| Unrecoverable { path: path.to_string(), file_ver, pruned_into }))
    }

    /// Number of standing UNRECOVERABLE markers (shadowed ones included).
    pub fn unrecoverable_count(&self) -> io::Result<u64> {
        let i = self.info()?;
        Ok(crate::health::Markers::open(&self.dir, i.generation, false)?.count())
    }

    /// Paths whose version a committed prune gave up and that were neither
    /// written nor deleted since (Go `Unrecoverable`).
    pub fn unrecoverable(&self, mut f: impl FnMut(Unrecoverable) -> bool) -> io::Result<()> {
        let i = self.info()?;
        let k = self.health_keys(&i.header)?;
        let m = crate::health::Markers::open(&self.dir, i.generation, false)?;
        if m.count() == 0 {
            return Ok(());
        }
        let snap = self.snapshot()?;
        let (recs, _) = self.prune_records()?;
        let mut go = true;
        for rec in recs.iter().filter(|r| r.committed) {
            if !go {
                break;
            }
            crate::health::details(&self.dir, rec, &i.archive_id, k.as_ref(), |d| {
                if !go || d.kind != "object" {
                    return Ok(());
                }
                if let Some((ver, into)) = m.lookup(k.as_ref(), &d.path)? {
                    if ver == d.file_ver && into == rec.to && snap.stat(&d.path).is_none() {
                        go = f(Unrecoverable { path: d.path, file_ver: ver, pruned_into: into });
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// A read-only snapshot of the current generation.
    pub fn snapshot(&self) -> io::Result<UnifiedSnapshot> {
        if let Some(a) = &self.anchor {
            let _gate = crate::leases::snapshot_gate(&self.dir)?;
            return self.open_prefix(&self.resolve(a.as_ref())?);
        }
        UnifiedSnapshot::open_detected(&self.dir, &self.key, self.limits.budget, self.limits.max_records)
    }

    /// Store one object of exactly `length` bytes; returns its `file_ver`.
    /// Store one object of exactly `length` bytes; returns its `file_ver`.
    pub fn put(&self, path: &str, length: u64, reader: &mut dyn Read) -> io::Result<u64> {
        if self.anchor.is_some() {
            return self.session(|w| w.put(path, length, reader));
        }
        profiles::append_profile_transaction(&self.dir, self.profile, &self.key, path, length, reader, self.limits.budget, self.limits.max_records, self.limits.batch)
    }

    /// Store one object from a stream of unknown length (Go `PutReader`).
    pub fn put_stream(&self, path: &str, reader: &mut dyn Read) -> io::Result<u64> {
        if self.anchor.is_some() {
            return self.session(|w| w.put_stream(path, reader));
        }
        profiles::append_profile_stream(&self.dir, self.profile, &self.key, path, reader, self.limits.budget, self.limits.max_records, self.limits.batch)
    }

    /// A writer session for many operations with one cold start (Go `OpenWriter`).
    /// The open settles prepared health records by the root.
    pub fn writer(&self) -> io::Result<ArchiveWriter> {
        let binding = self.binding()?;
        let w = profiles::ProfileWriter::open_bound(&self.dir, self.profile, &self.key, self.limits.budget, self.limits.max_records, self.limits.batch, binding.as_ref())?;
        let generation = w.header().generation_id;
        crate::health::settle(&self.dir, generation)?;
        let markers = crate::health::Markers::open(&self.dir, generation, true)?;
        let hk = self.health_keys(w.header())?;
        Ok(ArchiveWriter { w, markers, hk })
    }
    /// One operation in a session of its own.
    fn session<T>(&self, f: impl FnOnce(&mut ArchiveWriter) -> io::Result<T>) -> io::Result<T> {
        let mut w = self.writer()?;
        let r = f(&mut w)?;
        w.close()?;
        Ok(r)
    }

    pub fn delete(&self, path: &str) -> io::Result<()> {
        if self.anchor.is_some() {
            return self.session(|w| w.delete(path));
        }
        profiles::delete_profile(&self.dir, self.profile, &self.key, path, self.limits.budget, self.limits.max_records)
    }

    /// Copy live data into a new generation and switch to it. Unless `keep_old`,
    /// the previous generation is then collected (Go `stash compact` default).
    pub fn compact(&self, keep_old: bool) -> io::Result<(crate::sweep::StagedGeneration, Vec<u64>)> {
        let (staged, _, removed) = self.compact_with(keep_old, None)?;
        Ok((staged, removed))
    }

    /// Compaction, optionally an Emergency Pruning (§13.9) that gives up the
    /// committed data that can be neither found nor rebuilt.
    pub fn compact_with(&self, keep_old: bool, prune: Option<&profiles::PruneAuth>) -> io::Result<(crate::sweep::StagedGeneration, Option<crate::health::PruneReport>, Vec<u64>)> {
        let binding = self.settled_binding()?;
        self.drop_aborted(binding.as_ref())?;
        let (staged, report) = profiles::compact_profile_bound(&self.dir, self.profile, &self.key, self.limits.budget, self.limits.max_records, binding.as_ref(), prune)?;
        let removed = if keep_old { vec![] } else { self.gc()? };
        Ok((staged, report, removed))
    }

    /// Online compaction (SPEC §13.2–§13.5): the Sweep runs without the writer
    /// gate, `during` may write; writes after the Mark are merged at the
    /// freeze. Returns the staged generation and the number of delta paths.
    pub fn compact_online(&self, keep_old: bool, during: impl FnMut() -> io::Result<()>) -> io::Result<(crate::sweep::StagedGeneration, usize, Vec<u64>)> {
        let binding = self.settled_binding()?;
        self.drop_aborted(binding.as_ref())?;
        let r = profiles::compact_profile_online_bound(&self.dir, self.profile, &self.key, self.limits.budget, self.limits.max_records, binding.as_ref(), during)?;
        crate::health::settle(&self.dir, r.staged.generation_id)?;
        let removed = if keep_old { vec![] } else { self.gc()? };
        Ok((r.staged, r.delta, removed))
    }

    /// Conservative re-initialization of missing or corrupt Allocator State
    /// files (SPEC §2.1.3.4); returns the log lines (empty: nothing to do).
    pub fn reinit_allocators(&self) -> io::Result<Vec<String>> {
        let binding = self.binding()?;
        profiles::reinit_allocators_bound(&self.dir, self.profile, &self.key, self.limits.budget, self.limits.max_records, binding.as_ref())
    }

    /// Attempts that crashed before their switch go before a new one starts: once
    /// a later generation is current they look like retired ones.
    fn drop_aborted(&self, binding: Option<&hardened::Binding>) -> io::Result<()> {
        let cur = self.info()?.generation;
        crate::health::settle(&self.dir, cur)?;
        for g in generations(&self.dir)?.into_iter().filter(|g| *g > cur) {
            crate::sweep::collect_aborted(&self.dir, binding, g)?;
        }
        Ok(())
    }

    /// Remove every older generation that GC may collect; returns removed ids.
    pub fn gc(&self) -> io::Result<Vec<u64>> {
        let binding = self.settled_binding()?;
        let binding = binding.as_ref();
        let cur = self.info()?.generation;
        let mut removed = crate::sweep::collect_retired(&self.dir, binding)?;
        for g in generations(&self.dir)? {
            let out = if g < cur {
                profiles::collect_profile_generation_bound(&self.dir, self.profile, &self.key, binding, g, self.limits.budget, self.limits.max_records)?
            } else if g > cur {
                crate::sweep::collect_aborted(&self.dir, binding, g)?
            } else {
                continue;
            };
            // a pinned generation is kept silently (Go); one whose retirement
            // cannot be proven is kept too and reported by `gc_report`
            if out == crate::sweep::GcOutcome::Collected {
                removed.push(g);
            }
        }
        if !removed.is_empty() {
            crate::health::settle(&self.dir, cur)?;
        }
        Ok(removed)
    }

    /// Read every live object and raw-scan every blob of the current generation.
    pub fn verify(&self) -> io::Result<VerifyReport> {
        // a policy violation is an error, not damage of the archive
        let (snap, i) = match &self.anchor {
            Some(a) => {
                let _gate = crate::leases::snapshot_gate(&self.dir)?;
                let at = self.resolve(a.as_ref())?;
                (self.open_prefix(&at), info_at(&self.dir, at.root)?)
            }
            None => (self.snapshot(), self.info()?),
        };
        self.verify_snapshot(snap, i)
    }
    fn verify_snapshot(&self, snapshot: io::Result<UnifiedSnapshot>, i: Info) -> io::Result<VerifyReport> {
        let mut rep = VerifyReport::default();
        let mut live = None;
        let mut snap = None;
        match snapshot {
            Err(e) => rep.open_error = Some(e.to_string()),
            Ok(mut s) => {
                live = s.live_locations(self.limits.budget)?;
                // the live versions in path order, a bounded number at a time
                let mut next = String::new();
                loop {
                    let mut batch = vec![];
                    s.walk_from(&next, "", |o| {
                        if o.path != next { batch.push(o); }
                        Ok(batch.len() < 4096)
                    })?;
                    let Some(last) = batch.last() else { break };
                    next = last.path.clone();
                    for o in batch {
                        let mut sink = Counter(0);
                        let r = s.read_verified(&o.path, o.length, &mut sink);
                        rep.versions += 1;
                        rep.bytes += sink.0;
                        match r {
                            Ok(()) if sink.0 == o.length => {}
                            Ok(()) => rep.fail(o.path, "short read".into()),
                            Err(e) => rep.fail(o.path, e.to_string()),
                        }
                    }
                }
                rep.repairs = s.repairs();
                snap = Some(s);
            }
        }
        self.verify_frames(&i, live.as_ref(), snap.as_ref(), &mut rep)?;
        Ok(rep)
    }
    /// Raw scan of every blob and classification of every parity group. What is
    /// known of the groups is in a scratch table, not in memory.
    fn verify_frames(&self, i: &Info, live: Option<&crate::kvtab::Table>, snap: Option<&UnifiedSnapshot>, rep: &mut VerifyReport) -> io::Result<()> {
        use crate::par::At;
        let g = gen_dir(&self.dir, i.generation);
        let h = &i.header;
        let max = h.max_frame_size();
        let keys = h.encrypted().then(|| crate::crypto::derive_keys(&self.key, &i.archive_id));
        let mut files = vec![];
        for b in 0..h.blob_count {
            let r = File::open(g.join(format!("frames/blob-{b:02X}.stash"))).map_err(|e| e.to_string()).and_then(|f| match BlobReader::open(At::new(&f), max) {
                Ok(r) if r.header == *h => Ok(f),
                Ok(_) => Err("another archive header".into()),
                Err(e) => Err(format!("{e:?}")),
            });
            match r {
                Ok(f) => files.push((b, f)),
                Err(e) => rep.blobs.push(BlobReport { ordinal: b, error: Some(e), ..Default::default() }),
            }
        }
        let budget = self.limits.budget.max(max as usize * 6);
        let threads = crate::par::threads(self.limits.budget, max as usize * 6);
        let groups = Mutex::new(crate::kvtab::Table::new(profiles::scratch_cfg(self.limits.budget))?);
        let scans = crate::par::map(&files, threads, || Ok(()), |_, (b, f)| {
            let mut r = BlobReader::open(At::new(f), max).map_err(|e| broken(format!("{e:?}")))?;
            let mut out = BlobReport { ordinal: *b, ..Default::default() };
            let mut batch = vec![];
            let mut fail = None;
            let flush = |batch: &mut Vec<(MasterTrailer, u64, bool)>, state: u8| -> io::Result<()> {
                let mut held = vec![];
                for (t, ..) in batch.iter() {
                    held.push(match live { Some(l) if t.block_type != 1 => l.contains(&live_key(*b, &t.hash_payload))?, _ => false });
                }
                let mut tab = groups.lock().unwrap_or_else(|e| e.into_inner());
                for ((t, off, overlap), held) in batch.drain(..).zip(held) {
                    SeenGroup::add(&mut tab, &t, *b, off, overlap, held, state)?;
                }
                Ok(())
            };
            let scan = r.scan_recovery_each(self.limits.max_records, u64::MAX / 4, |h, f| crate::profile_recovery::verify_member(h, keys.as_ref(), f, budget), |f, t, _| {
                out.frames += 1;
                out.candidates += usize::from(f.resync_candidate);
                if t.group_id != 0 && fail.is_none() {
                    batch.push((t.clone(), f.record.physical_offset, f.overlap_conflict));
                    if batch.len() >= 1024 { fail = flush(&mut batch, SeenGroup::VALID).err(); }
                }
                Ok(())
            });
            if let Some(e) = fail { return Err(e); }
            flush(&mut batch, SeenGroup::VALID)?;
            let scan = match scan { Ok(s) => s, Err(e) => return Ok((out, Some(format!("{e:?}")))) };
            // members whose payload is damaged but whose tail still names the group
            if h.parity_scheme != 0 {
                let size = f.metadata()?.len();
                for &(mut at, end) in &scan.damaged {
                    while at < end {
                        let Some(t) = crate::parity_read::tail_at(f, h, at, size)? else { break };
                        let next = at + u64::from(t.frame_quanta) * crate::wire::QUANTUM;
                        if t.group_id != 0 { batch.push((t, at, false)); }
                        if batch.len() >= 1024 { flush(&mut batch, SeenGroup::TAIL)?; }
                        at = next;
                    }
                }
                flush(&mut batch, SeenGroup::TAIL)?;
            }
            out.damaged = scan.damaged;
            out.unscanned_from = scan.unscanned_from;
            Ok((out, None))
        })?;
        // an incomplete scan cannot establish the absence of duplicate members
        let incomplete = scans.iter().any(|(b, _)| b.unscanned_from.is_some());
        for (b, e) in scans {
            rep.blobs.push(b);
            if e.is_some() { rep.scan_error = e; }
        }
        rep.blobs.sort_by_key(|b| b.ordinal);
        if rep.scan_error.is_some() {
            return Ok(());
        }
        let groups = groups.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut whole = vec![];
        let check = |whole: &mut Vec<DiscoveredGroup>, rep: &mut VerifyReport| -> io::Result<()> {
            let open = || files.iter().map(|(b, f)| Ok((*b, BlobReader::open(At::new(f), max).map_err(|e| broken(format!("{e:?}")))?))).collect::<io::Result<Vec<_>>>();
            let r = crate::par::map(whole, threads, open, |readers: &mut Vec<(u8, BlobReader<At<'_>>)>, g| crate::recovery::parity_matches(h, g, readers, budget / threads).map_err(|e| broken(format!("group {}: {e:?}", g.id))))?;
            whole.clear();
            for ok in r { if ok { rep.groups.healthy += 1 } else { rep.groups.inconsistent += 1 } }
            Ok(())
        };
        for x in groups.iter(&[])? {
            let (key, v) = x?;
            let s = SeenGroup(v);
            let grp = s.group(u32::from_be_bytes(key[..4].try_into().unwrap()));
            rep.groups.total += 1;
            let missing = grp.members.iter().filter(|m| m.is_none()).count();
            // SPEC_ADDON A7: an incomplete group no live extent refers to (never committed,
            // e.g. a crash between DATA and PARITY frames, SPEC §17.6, or dead) protects
            // nothing; it is counted, not reported as damage. A live member lost whole
            // leaves no trace among the survivors: the group is also held when a live read
            // above rebuilt a frame of it, or when some live extent stayed unreadable and
            // it lacks a data member.
            if grp.conflict || incomplete {
                rep.groups.conflicting += 1;
            } else if missing == 0 {
                whole.push(grp);
                if whole.len() >= 512 { check(&mut whole, rep)?; }
            } else if live.is_some() && !s.held() && !snap.map_or(Ok(false), |s| s.repaired_group(grp.id))? && (rep.failed_count == 0 || s.all_data_known()) {
                rep.groups.unreferenced += 1;
            } else if missing <= grp.m {
                rep.groups.degraded += 1;
            } else {
                rep.groups.unrecoverable += 1;
            }
        }
        check(&mut whole, rep)
    }
}

fn broken(m: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

/// What `verify` found of a parity group: quanta(4) k m flags, then per member
/// state, blob, offset(8). A member is VALID, or known only by its frame TAIL.
struct SeenGroup(Vec<u8>);
impl SeenGroup {
    const HEAD: usize = 7;
    const STEP: usize = 10;
    const VALID: u8 = 1;
    const TAIL: u8 = 2;
    const CONFLICT: u8 = 1;
    /// a member holds a live extent
    const HELD: u8 = 2;
    fn add(tab: &mut crate::kvtab::Table, t: &MasterTrailer, blob: u8, off: u64, overlap: bool, held: bool, state: u8) -> io::Result<()> {
        let key = t.group_id.to_be_bytes();
        let mut head = t.frame_quanta.to_be_bytes().to_vec();
        head.extend_from_slice(&[t.group_k, t.group_m]);
        let mut v = match tab.get(&key)? {
            Some(v) => v,
            None => {
                let mut v = head.clone();
                v.resize(Self::HEAD + Self::STEP * (usize::from(t.group_k) + usize::from(t.group_m)), 0);
                v
            }
        };
        let i = Self::HEAD + Self::STEP * usize::from(t.group_index);
        if held { v[6] |= Self::HELD; }
        if overlap || v[..6] != head[..] || v.get(i) != Some(&0) {
            v[6] |= Self::CONFLICT;
        } else {
            v[i] = state;
            v[i + 1] = blob;
            v[i + 2..i + 10].copy_from_slice(&off.to_be_bytes());
        }
        tab.put(&key, &v)
    }
    fn held(&self) -> bool {
        self.0[6] & Self::HELD != 0
    }
    fn members(&self) -> impl Iterator<Item = &[u8]> {
        self.0[Self::HEAD..].chunks_exact(Self::STEP)
    }
    fn all_data_known(&self) -> bool {
        self.members().take(usize::from(self.0[4])).all(|m| m[0] != 0)
    }
    /// The group with its valid members.
    fn group(&self, id: u32) -> DiscoveredGroup {
        DiscoveredGroup {
            id,
            quanta: u32::from_be_bytes(self.0[..4].try_into().unwrap()),
            k: self.0[4].into(),
            m: self.0[5].into(),
            members: self.members().map(|m| (m[0] == Self::VALID).then(|| crate::recovery::MemberLocation { blob: m[1], offset: u64::from_be_bytes(m[2..].try_into().unwrap()), resync_candidate: false })).collect(),
            conflict: self.0[6] & Self::CONFLICT != 0,
        }
    }
}

/// Writer session; call `close` to write the indexes (otherwise they lag, which
/// readers handle by a verified scan).
pub struct ArchiveWriter {
    w: profiles::ProfileWriter,
    markers: crate::health::Markers,
    hk: Option<crate::health::HealthKeys>,
}
impl ArchiveWriter {
    /// Blobs SEALED at open (SPEC §10.4.2, SPEC_ADDON A7.3): not written to.
    pub fn sealed(&self) -> Vec<u8> {
        self.w.sealed()
    }
    /// Manifest bytes beyond the anchored length found at the open of a HARDENED
    /// archive: (truncated, adopted).
    pub fn unanchored(&self) -> (u64, u64) {
        self.w.unanchored()
    }
    /// Store one object; a small one (up to `pack_max`) goes into a PACKED
    /// frame like Go `Put` (SPEC §8).
    pub fn put(&mut self, path: &str, length: u64, reader: &mut dyn Read) -> io::Result<u64> {
        if length > 0 && length <= self.w.pack_max(path) as u64 {
            let mut b = Vec::with_capacity(length as usize);
            reader.take(length).read_to_end(&mut b)?;
            if b.len() as u64 != length {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{path}: shorter than its length")));
            }
            return Ok(self.w.put_packed(vec![(path.to_string(), b)])?[0]);
        }
        self.w.put(path, length, reader)
    }
    /// The largest object of `path` stored PACKED (Go `packMax`).
    pub fn pack_max(&self, path: &str) -> usize {
        self.w.pack_max(path)
    }
    /// Store small objects together in PACKED frames, one group commit
    /// (Go group commit of concurrent `Put`s); versions in input order.
    pub fn put_batch(&mut self, items: Vec<(String, Vec<u8>)>) -> io::Result<Vec<u64>> {
        self.w.put_packed(items)
    }
    pub fn put_stream(&mut self, path: &str, reader: &mut dyn Read) -> io::Result<u64> {
        self.w.put_stream(path, reader)
    }
    /// Delete the live version; for a path without one whose version an
    /// Emergency Pruning gave up, durably acknowledge the loss (§13.9).
    pub fn delete(&mut self, path: &str) -> io::Result<()> {
        // a stopped writer must not acknowledge a loss either
        self.w.check()?;
        match self.w.delete(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && self.markers.lookup(self.hk.as_ref(), path)?.is_some() => self.markers.clear(self.hk.as_ref(), path),
            r => r,
        }
    }
    pub fn close(self) -> io::Result<()> {
        self.w.close()
    }
}

/// Key of `UnifiedSnapshot::live_locations`.
fn live_key(blob: u8, hash: &[u8; 32]) -> Vec<u8> {
    let mut k = vec![blob];
    k.extend_from_slice(hash);
    k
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
    /// frames found by resynchronization behind damage (SPEC §11.2.1)
    pub candidates: usize,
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
    /// complete groups whose PARITY does not match the DATA/PACKED members
    pub inconsistent: usize,
    /// incomplete groups without a live extent (SPEC_ADDON A7): not damage
    pub unreferenced: usize,
}
#[derive(Debug, Default)]
pub struct VerifyReport {
    /// live versions examined, the `failed` ones included
    pub versions: u64,
    pub bytes: u64,
    /// paths that could not be read and why: the first `MAX_FAILED`, all in `failed_count`
    pub failed: Vec<(String, String)>,
    pub failed_count: u64,
    pub blobs: Vec<BlobReport>,
    pub groups: GroupCounts,
    /// live extents read through parity (never written back, SPEC §7.3.1)
    pub repairs: crate::parity_read::RepairStats,
    pub open_error: Option<String>,
    pub scan_error: Option<String>,
}
impl VerifyReport {
    pub const MAX_FAILED: usize = 1000;
    fn fail(&mut self, path: String, why: String) {
        self.failed_count += 1;
        if self.failed.len() < Self::MAX_FAILED { self.failed.push((path, why)); }
    }
    pub fn ok(&self) -> bool {
        self.failed_count == 0
            && self.open_error.is_none()
            && self.scan_error.is_none()
            && self.blobs.iter().all(|b| b.error.is_none() && b.damaged.is_empty() && b.unscanned_from.is_none())
            && self.groups.total == self.groups.healthy + self.groups.unreferenced
    }
}

// ---- operator actions on the security policy (SPEC §2.1.2.1, §13.6.1)

/// What an operator action changed. Record it outside the archive (§2.1.2.1);
/// `Display` gives one line with the time and the operator.
#[must_use = "SPEC §2.1.2.1: record the action outside the archive"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAction {
    pub action: PolicyChange,
    pub archive_id: [u8; 32],
    pub operator: String,
    /// RFC 3339, UTC
    pub time: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyChange {
    /// `resumed`: the anchor already held exactly this state (an interrupted enrollment)
    Enrolled { state: crate::anchor::Anchor, resumed: bool },
    /// `checked`: the archive was compared with its anchor first
    Left { checked: bool },
    Authorized { from: u64, state: crate::anchor::Anchor },
}
impl std::fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex = crate::core::hex;
        write!(f, "{} stash: archive {} by {:?}: ", self.time, hex(&self.archive_id), self.operator)?;
        match &self.action {
            PolicyChange::Enrolled { state: s, resumed } => write!(f, "HARDENED enrollment{}: generation {}, manifest {} bytes, digest {}", if *resumed { " (resumed)" } else { "" }, s.generation_id, s.manifest_length, hex(&s.manifest_digest)),
            PolicyChange::Left { checked } => write!(f, "left HARDENED policy{}", if *checked { "" } else { ", not checked against the generation anchor" }),
            PolicyChange::Authorized { from, state: s } => write!(f, "anchor advanced from generation {from} to local generation {}, manifest {} bytes, digest {}", s.generation_id, s.manifest_length, hex(&s.manifest_digest)),
        }
    }
}
fn operator_action(action: PolicyChange, archive_id: [u8; 32], operator: &str) -> PolicyAction {
    PolicyAction { action, archive_id, operator: operator.to_string(), time: crate::health::now_rfc3339() }
}
fn need_operator(operator: &str) -> io::Result<()> {
    if operator.trim().is_empty() { Err(invalid("an operator name is required")) } else { Ok(()) }
}

/// The archive that `root.current` names, whatever its policy: only to verify
/// its local state for an operator action. The caller holds the writer lock.
fn verify_local_state(dir: &Path, key: Option<[u8; 32]>, limits: Limits) -> io::Result<(hardened::Resolved, VerifyReport)> {
    let at = hardened::local_state(dir)?;
    let i = info_at(dir, at.root.clone())?;
    if i.header.encrypted() != key.is_some() {
        return Err(invalid(if key.is_none() { "the archive is encrypted: a key is needed (-key-file or STASH_KEY)" } else { "a key was given for an unencrypted archive" }));
    }
    let ar = Archive { dir: dir.to_path_buf(), profile: i.profile(), key: key.unwrap_or([0; 32]), limits, keyless: false, anchor: None, adopt_unanchored: false, acknowledge_allocator_rollback: false, verified: Mutex::new(None) };
    let snap = ar.open_prefix(&at)?;
    let rep = ar.verify_snapshot(Ok(snap), i)?;
    Ok((at, rep))
}

/// Make a STANDARD archive HARDENED (§2.1.2.1): trust on first use of the
/// current generation after its complete verification, then the anchor's first
/// state, then the policy marker. No archive byte changes. An anchor that holds
/// exactly the verified state is an interrupted enrollment and is completed; any
/// other existing state is refused.
pub fn enroll(dir: &Path, key: Option<[u8; 32]>, limits: Limits, anchor: &dyn GenerationAnchor, operator: &str) -> io::Result<PolicyAction> {
    need_operator(operator)?;
    if hardened::is_hardened(dir)? {
        return Err(invalid("the archive is HARDENED already"));
    }
    // a writer's cold start: allocators valid, torn tails and open transactions settled
    let mut w = Archive::open(dir, key, limits)?.writer()?;
    w.w.settle()?;
    w.close()?;
    let _lock = crate::sweep::gate(dir)?;
    hardened::check_policy(dir, None, Policy::Auto)?;
    let (at, rep) = verify_local_state(dir, key, limits)?;
    if !rep.ok() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the archive does not verify; repair it (compact) before enrolling"));
    }
    let state = at.anchored;
    crate::failpoint::hit("enroll.anchor");
    let resumed = match anchor.create(&state) {
        Ok(()) => false,
        Err(crate::anchor::AnchorError::Exists) if anchor.load(&state.archive_id)? == state => true,
        Err(crate::anchor::AnchorError::Exists) => {
            return Err(PolicyError::AnchorRequired("the anchor already holds another state of this archive: it was HARDENED before, or it was changed since an interrupted enrollment. Review it, then remove that state or, if root.current names a newer generation, authorize it first".into()).into());
        }
        Err(e) => return Err(e.into()),
    };
    crate::failpoint::hit("enroll.policy");
    hardened::write_policy(dir, &state.archive_id)?;
    Ok(operator_action(PolicyChange::Enrolled { state: state.clone(), resumed }, state.archive_id, operator))
}

/// Make a HARDENED archive STANDARD again (§2.1.2.1). The anchor's state stays:
/// removing it is up to the operator. With `o.anchor` the archive is opened
/// against it first (an interrupted switch is completed, unanchored records are
/// dropped or adopted, rolled back allocators are refused). Without it nothing
/// is checked: for an anchor that is lost for good.
pub fn leave_hardened(dir: &Path, o: OpenOptions, operator: &str) -> io::Result<PolicyAction> {
    need_operator(operator)?;
    if !hardened::is_hardened(dir)? {
        return Err(invalid("the archive is not HARDENED"));
    }
    let checked = o.anchor.is_some();
    if checked {
        let ar = Archive::open_with(dir, o)?;
        let b = ar.settled_binding()?;
        let _lock = crate::sweep::gate(dir)?;
        hardened::under_gate(dir, b.as_ref())?;
        let id = info(dir)?.archive_id;
        hardened::remove_policy(dir)?;
        return Ok(operator_action(PolicyChange::Left { checked }, id, operator));
    }
    let _lock = crate::sweep::gate(dir)?;
    let id = info(dir)?.archive_id;
    hardened::remove_policy(dir)?;
    Ok(operator_action(PolicyChange::Left { checked }, id, operator))
}

/// The authorized recovery flow of §13.6.1 for a `root.current` that names a
/// generation beyond the anchor: verify that generation completely, then advance
/// the anchor to it. Only an operator who knows why the anchor lags may decide it.
pub fn authorize_transition(dir: &Path, key: Option<[u8; 32]>, limits: Limits, anchor: &dyn GenerationAnchor, operator: &str) -> io::Result<PolicyAction> {
    need_operator(operator)?;
    let _lock = crate::sweep::gate(dir)?;
    let id = info(dir)?;
    let previous = anchor.load(&id.archive_id)?;
    if id.generation <= previous.generation_id {
        return Err(invalid("root.current does not lead the generation anchor: there is nothing to authorize"));
    }
    let (at, rep) = verify_local_state(dir, key, limits)?;
    if !rep.ok() {
        return Err(hardened::rollback(format!("local generation {} does not verify", id.generation)));
    }
    crate::failpoint::hit("authorize.anchor");
    anchor.advance(&previous, &at.anchored)?;
    Ok(operator_action(PolicyChange::Authorized { from: previous.generation_id, state: at.anchored.clone() }, id.archive_id, operator))
}
