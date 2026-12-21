//! Generation Anchor (SPEC §2.1.2): the external, monotonic compare-and-advance
//! state per `archive_id` that HARDENED policy needs. It lives outside the
//! archive's storage, so rolling the archive back cannot roll the anchor back
//! with it. It is not part of the wire format; the file provider uses the
//! format, names and locks of the Go reference, so both can share one directory.
use crate::{
    core::{hex, sha256},
    wire::{crc32c, Root},
};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

/// A provider reports every failure that is not a definite answer as
/// `Unavailable`, so an outage is never mistaken for "no anchor".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    /// `create`: the archive has an anchor already
    Exists,
    NotFound,
    /// `advance`: the stored state is not the expected one
    Stale,
    /// `advance`: the new state does not advance the stored one
    NotNewer,
    /// a state that no archive can have (never stored)
    Invalid,
    Unavailable(String),
}
impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists => f.write_str("generation anchor already exists for this archive"),
            Self::NotFound => f.write_str("no generation anchor for this archive"),
            Self::Stale => f.write_str("stale generation anchor update (compare-and-advance failed)"),
            Self::NotNewer => f.write_str("generation anchor update does not advance"),
            Self::Invalid => f.write_str("invalid generation anchor state"),
            Self::Unavailable(e) => write!(f, "generation anchor unavailable: {e}"),
        }
    }
}
impl std::error::Error for AnchorError {}
impl From<AnchorError> for io::Error {
    fn from(e: AnchorError) -> Self {
        let kind = match e {
            AnchorError::Exists => io::ErrorKind::AlreadyExists,
            AnchorError::NotFound => io::ErrorKind::NotFound,
            AnchorError::Unavailable(_) => io::ErrorKind::ConnectionRefused,
            _ => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, e)
    }
}
type Result<T> = std::result::Result<T, AnchorError>;
fn down(e: impl fmt::Display) -> AnchorError {
    AnchorError::Unavailable(e.to_string())
}

/// What the anchor stores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub archive_id: [u8; 32],
    pub generation_id: u64,
    /// SHA-256 of the exact 64 `root.current` bytes
    pub root_digest: [u8; 32],
    pub manifest_length: u64,
    /// SHA-256 of `manifest.jsonl[0..manifest_length]`
    pub manifest_digest: [u8; 32],
    /// `(allocator kind, blob)` -> `reserved_through`; encrypted archives only (§2.1.3.5)
    pub reservations: BTreeMap<(u8, u8), u64>,
}

const MAGIC: &[u8; 8] = b"STANCHOR";
const FIXED: usize = 8 + 32 + 8 + 32 + 8 + 32 + 4;
/// kinds 0, 2 and 4, and kind 3 for each of at most 255 blobs
const MAX_RESERVATIONS: usize = 258;

impl Anchor {
    fn valid(&self) -> bool {
        self.root_digest == sha256(&Root { archive_id: self.archive_id, generation_id: self.generation_id }.encode())
            && self.reservations.len() <= MAX_RESERVATIONS
            && self.reservations.keys().all(|&(kind, blob)| matches!(kind, 0 | 2 | 3 | 4) && blob != 255 && (kind == 3 || blob == 0))
    }

    /// Whether `next` is a valid advance (§2.1.2): a greater `(generation_id,
    /// manifest_length)`, or an equal pair with greater reservations. The
    /// reservations of one generation, and the generation allocator across
    /// generations, never decrease.
    pub fn validate_advance(&self, next: &Self) -> Result<()> {
        if !next.valid() {
            return Err(AnchorError::Invalid);
        }
        let same_generation = next.generation_id == self.generation_id;
        let bound = self.reservations.keys().eq(next.reservations.keys())
            && self.reservations.iter().all(|(k, v)| (!same_generation && k.0 != 0) || next.reservations[k] >= *v);
        let newer = if !same_generation {
            next.generation_id > self.generation_id
        } else if next.manifest_length != self.manifest_length {
            next.manifest_length > self.manifest_length
        } else {
            next.manifest_digest == self.manifest_digest && next.reservations != self.reservations
        };
        if self.archive_id == next.archive_id && bound && newer { Ok(()) } else { Err(AnchorError::NotNewer) }
    }

    /// The stored bytes, identical to the Go reference: magic, fields,
    /// reservation count, reservations by (kind, blob), CRC32C.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !self.valid() {
            return Err(AnchorError::Invalid);
        }
        let mut v = MAGIC.to_vec();
        v.extend_from_slice(&self.archive_id);
        v.extend_from_slice(&self.generation_id.to_le_bytes());
        v.extend_from_slice(&self.root_digest);
        v.extend_from_slice(&self.manifest_length.to_le_bytes());
        v.extend_from_slice(&self.manifest_digest);
        v.extend_from_slice(&(self.reservations.len() as u32).to_le_bytes());
        for (&(kind, blob), n) in &self.reservations {
            v.extend_from_slice(&[kind, blob]);
            v.extend_from_slice(&n.to_le_bytes());
        }
        let crc = crc32c(&[&v]);
        v.extend_from_slice(&crc.to_le_bytes());
        Ok(v)
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        let id_at = |i: usize| -> [u8; 32] { b[i..i + 32].try_into().unwrap() };
        if b.len() < FIXED + 4 || &b[..8] != MAGIC || b[b.len() - 4..] != crc32c(&[&b[..b.len() - 4]]).to_le_bytes() {
            return Err(AnchorError::Invalid);
        }
        let n = u32::from_le_bytes(b[120..124].try_into().unwrap()) as usize;
        if n > MAX_RESERVATIONS || b.len() != FIXED + n * 10 + 4 {
            return Err(AnchorError::Invalid);
        }
        let mut reservations = BTreeMap::new();
        for i in 0..n {
            let at = FIXED + i * 10;
            if reservations.insert((b[at], b[at + 1]), u64_at(at + 2)).is_some() {
                return Err(AnchorError::Invalid);
            }
        }
        let a = Self { archive_id: id_at(8), generation_id: u64_at(40), root_digest: id_at(48), manifest_length: u64_at(80), manifest_digest: id_at(88), reservations };
        // one state has one encoding: compare-and-advance compares states
        if a.encode()? != b { Err(AnchorError::Invalid) } else { Ok(a) }
    }
}

/// A provider (§2.1.2). It must be safe for concurrent use and durable before
/// it reports success, and it must reside outside the archive's rollback domain.
pub trait GenerationAnchor: Send + Sync {
    /// Store the first state of an archive; `Exists` when there is one.
    fn create(&self, initial: &Anchor) -> Result<()>;
    fn load(&self, archive_id: &[u8; 32]) -> Result<Anchor>;
    /// Replace `previous` by `next` atomically.
    fn advance(&self, previous: &Anchor, next: &Anchor) -> Result<()>;
}

/// The reference provider: `<hex archive_id>.anchor` in a directory that must
/// lie on storage the archive's storage cannot roll back.
#[derive(Debug)]
pub struct FileAnchor {
    dir: PathBuf,
}
/// How long another holder of the lock is waited for.
const LOCK_WAIT: Duration = Duration::from_secs(30);

impl FileAnchor {
    /// Creates the directory if needed.
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).map_err(down)?;
        Ok(Self { dir: dir.canonicalize().map_err(down)? })
    }
    fn path(&self, id: &[u8; 32], suffix: &str) -> PathBuf {
        self.dir.join(format!("{}.anchor{suffix}", hex(id)))
    }
    fn lock(&self, id: &[u8; 32]) -> Result<File> {
        let f = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(self.path(id, ".lock")).map_err(down)?;
        let start = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(fs::TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => std::thread::sleep(Duration::from_millis(2)),
                Err(e) => return Err(down(e)),
            }
        }
    }
    fn read(&self, id: &[u8; 32]) -> Result<Anchor> {
        let p = self.path(id, "");
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(down("the anchor is not a regular file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(AnchorError::NotFound),
            Err(e) => return Err(down(e)),
        }
        let mut b = Vec::new();
        File::open(&p).and_then(|f| f.take((FIXED + MAX_RESERVATIONS * 10 + 5) as u64).read_to_end(&mut b)).map_err(down)?;
        // a damaged anchor is an outage, never "no anchor"
        let a = Anchor::decode(&b).map_err(|_| down("the anchor state is damaged"))?;
        if a.archive_id != *id {
            return Err(down("the anchor file names another archive"));
        }
        Ok(a)
    }
    fn write(&self, a: &Anchor) -> Result<()> {
        let bytes = a.encode()?;
        let run = || -> io::Result<()> {
            let mut r = [0u8; 8];
            File::open("/dev/urandom")?.read_exact(&mut r)?;
            let tmp = self.path(&a.archive_id, &format!(".tmp-{}", hex(&r)));
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let done = f.write_all(&bytes).and_then(|()| f.sync_all()).and_then(|()| fs::rename(&tmp, self.path(&a.archive_id, "")));
            if done.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            done?;
            File::open(&self.dir)?.sync_all()
        };
        run().map_err(down)
    }
}
impl GenerationAnchor for FileAnchor {
    fn create(&self, a: &Anchor) -> Result<()> {
        let _lock = self.lock(&a.archive_id)?;
        match self.read(&a.archive_id) {
            Err(AnchorError::NotFound) => self.write(a),
            Ok(_) => Err(AnchorError::Exists),
            Err(e) => Err(e),
        }
    }
    fn load(&self, id: &[u8; 32]) -> Result<Anchor> {
        let _lock = self.lock(id)?;
        self.read(id)
    }
    fn advance(&self, previous: &Anchor, next: &Anchor) -> Result<()> {
        let _lock = self.lock(&previous.archive_id)?;
        if self.read(&previous.archive_id)? != *previous {
            return Err(AnchorError::Stale);
        }
        previous.validate_advance(next)?;
        self.write(next)
    }
}

/// An in-process provider for tests: it is lost with the process.
#[derive(Debug, Default)]
pub struct MemoryAnchor(Mutex<Memory>);
#[derive(Debug, Default)]
struct Memory {
    states: BTreeMap<[u8; 32], Anchor>,
    down: bool,
    advances: usize,
}
impl MemoryAnchor {
    fn with<T>(&self, f: impl FnOnce(&mut Memory) -> Result<T>) -> Result<T> {
        let mut m = self.0.lock().map_err(down)?;
        if m.down { Err(down("simulated outage")) } else { f(&mut m) }
    }
    /// Simulate an outage.
    pub fn set_unavailable(&self, v: bool) {
        self.0.lock().unwrap().down = v;
    }
    /// Store a state unconditionally (simulates an anchor that was rolled back).
    pub fn set(&self, a: Anchor) {
        self.0.lock().unwrap().states.insert(a.archive_id, a);
    }
    /// Successful advances so far.
    pub fn advances(&self) -> usize {
        self.0.lock().unwrap().advances
    }
}
impl GenerationAnchor for MemoryAnchor {
    fn create(&self, a: &Anchor) -> Result<()> {
        self.with(|m| {
            if !a.valid() {
                return Err(AnchorError::Invalid);
            }
            if m.states.contains_key(&a.archive_id) {
                return Err(AnchorError::Exists);
            }
            m.states.insert(a.archive_id, a.clone());
            Ok(())
        })
    }
    fn load(&self, id: &[u8; 32]) -> Result<Anchor> {
        self.with(|m| m.states.get(id).cloned().ok_or(AnchorError::NotFound))
    }
    fn advance(&self, previous: &Anchor, next: &Anchor) -> Result<()> {
        self.with(|m| {
            if m.states.get(&previous.archive_id).ok_or(AnchorError::NotFound)? != previous {
                return Err(AnchorError::Stale);
            }
            previous.validate_advance(next)?;
            m.states.insert(next.archive_id, next.clone());
            m.advances += 1;
            Ok(())
        })
    }
}
