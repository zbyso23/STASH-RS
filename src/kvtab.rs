//! P3: bounded-memory sorted key-value table (Go `internal/kvtab`, SPEC §16.1:
//! archive-scale collections must be streamable). An in-memory delta over
//! immutable sorted run files in scratch space, merged size-tiered. A run is
//! written and read only by the process that created it, so its sparse block
//! index stays in memory; every block is authenticated with keyed BLAKE3 under
//! a random per-table key: bytes changed in scratch space are an error, never
//! state. Without a scratch directory everything stays in memory.
//!
//! Scratch files are not encrypted (as in the Go reference): they hold the same
//! metadata as the manifest being processed and are removed when the table is
//! dropped. Put the scratch directory on storage with the archive's protection.
use std::{
    collections::{BTreeMap, HashMap},
    hash::BuildHasher,
    sync::{Arc, Mutex},
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read, Write},
    ops::Bound,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub const MAX_KEY: usize = 8 << 10;
pub const MAX_VALUE: usize = 256 << 10;
const BLOCK_TARGET: usize = 4 << 10;
const MAC_SIZE: usize = 16;
const ENTRY_OVERHEAD: usize = 64;
const TOMBSTONE: u32 = u32::MAX;
const FAN: usize = 4;

static SESSIONS: AtomicU64 = AtomicU64::new(0);

/// Table configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// in-memory delta (bytes, with a per-entry overhead) before a flush
    pub mem_limit: usize,
    /// directory for run files; `None`: memory only
    pub scratch: Option<PathBuf>,
}
impl Default for Config {
    fn default() -> Self {
        Self { mem_limit: 16 << 20, scratch: None }
    }
}

fn tampered() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "kvtab: scratch file changed or damaged")
}

struct Block {
    first: Vec<u8>,
    offset: u64,
    len: u32,
}
struct Run {
    id: u64,
    path: PathBuf,
    file: File,
    blocks: Vec<Block>,
    entries: u64,
    /// bloom filter over the run's keys (about 10 bits per key, 7 probes)
    bloom: Vec<u64>,
}
const BLOOM_K: u64 = 7;
fn bloom_bits(entries: u64) -> u64 {
    (entries * 10).max(64).next_power_of_two()
}
fn bloom_probe(h: u64, i: u64, bits: u64) -> (usize, u64) {
    let h2 = h.rotate_left(32) | 1;
    let b = h.wrapping_add(i.wrapping_mul(h2)) & (bits - 1);
    ((b / 64) as usize, 1u64 << (b % 64))
}
type Decoded = Arc<Vec<(Vec<u8>, Option<Vec<u8>>)>>;
/// LRU of decoded blocks (Go kvtab `Cache`), bounded in bytes.
#[derive(Default)]
struct Cache {
    map: HashMap<(u64, usize), (Decoded, u64, usize)>,
    order: BTreeMap<u64, (u64, usize)>,
    tick: u64,
    bytes: usize,
    max: usize,
}
impl Cache {
    fn get(&mut self, k: (u64, usize)) -> Option<Decoded> {
        let t = self.tick + 1;
        let e = self.map.get_mut(&k)?;
        self.order.remove(&e.1);
        e.1 = t;
        self.tick = t;
        self.order.insert(t, k);
        Some(e.0.clone())
    }
    fn put(&mut self, k: (u64, usize), d: Decoded, size: usize) {
        if size > self.max {
            return;
        }
        self.tick += 1;
        if let Some(old) = self.map.insert(k, (d, self.tick, size)) {
            self.order.remove(&old.1);
            self.bytes -= old.2;
        }
        self.order.insert(self.tick, k);
        self.bytes += size;
        while self.bytes > self.max {
            let Some((_, victim)) = self.order.pop_first() else { break };
            if let Some(v) = self.map.remove(&victim) {
                self.bytes -= v.2;
            }
        }
    }
    fn drop_run(&mut self, id: u64) {
        let keys: Vec<_> = self.map.keys().filter(|k| k.0 == id).copied().collect();
        for k in keys {
            if let Some(v) = self.map.remove(&k) {
                self.order.remove(&v.1);
                self.bytes -= v.2;
            }
        }
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// A sorted key-value table; `put` of an existing key replaces it.
pub struct Table {
    cfg: Config,
    key: [u8; 32],
    sess: String,
    mem: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    mem_bytes: usize,
    runs: Vec<Run>, // oldest first
    next_id: u64,
    /// sticky failure: a table whose scratch failed is not used again
    failed: bool,
    hasher: std::collections::hash_map::RandomState,
    cache: Mutex<Cache>,
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

impl Table {
    pub fn new(cfg: Config) -> io::Result<Self> {
        let s: [u8; 6] = random()?;
        let n = SESSIONS.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            key: random()?,
            sess: format!("{}-{n}-{}", std::process::id(), s.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            cfg,
            mem: BTreeMap::new(),
            mem_bytes: 0,
            runs: vec![],
            next_id: 1,
            failed: false,
            hasher: std::collections::hash_map::RandomState::new(),
            cache: Mutex::new(Cache { max: 0, ..Default::default() }),
        }.with_cache())
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with_cache(self) -> Self {
        // decoded blocks of the runs: a quarter of the delta budget, 1..32 MiB
        self.cache().max = (self.cfg.mem_limit / 4).clamp(1 << 20, 32 << 20);
        self
    }

    /// An in-memory table (no scratch).
    pub fn memory() -> Self {
        Self::new(Config { mem_limit: usize::MAX, scratch: None }).expect("urandom")
    }

    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("kvtab: table unusable after a scratch failure"));
        }
        Ok(())
    }

    pub fn put(&mut self, key: &[u8], val: &[u8]) -> io::Result<()> {
        if key.len() > MAX_KEY || val.len() > MAX_VALUE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "kvtab: key or value too large"));
        }
        self.set(key, Some(val.to_vec()))
    }

    pub fn delete(&mut self, key: &[u8]) -> io::Result<()> {
        if key.len() > MAX_KEY {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "kvtab: key too large"));
        }
        // a key only in memory and in no run can be dropped outright
        if self.runs.is_empty() {
            if let Some(old) = self.mem.remove(key) {
                self.mem_bytes -= key.len() + old.map_or(0, |v| v.len()) + ENTRY_OVERHEAD;
            }
            return Ok(());
        }
        self.set(key, None)
    }

    fn set(&mut self, key: &[u8], val: Option<Vec<u8>>) -> io::Result<()> {
        self.check()?;
        let add = key.len() + val.as_ref().map_or(0, |v| v.len()) + ENTRY_OVERHEAD;
        match self.mem.insert(key.to_vec(), val) {
            Some(old) => self.mem_bytes = self.mem_bytes - (key.len() + old.map_or(0, |v| v.len()) + ENTRY_OVERHEAD) + add,
            None => self.mem_bytes += add,
        }
        if self.mem_bytes > self.cfg.mem_limit && self.cfg.scratch.is_some() {
            self.flush()?;
        }
        Ok(())
    }

    /// Value of `key`, newest first: memory, then runs newest to oldest.
    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.check()?;
        if let Some(v) = self.mem.get(key) {
            return Ok(v.clone());
        }
        for r in self.runs.iter().rev() {
            if let Some(v) = self.run_get(r, key)? {
                return Ok(v);
            }
        }
        Ok(None)
    }

    pub fn contains(&self, key: &[u8]) -> io::Result<bool> {
        Ok(self.get(key)?.is_some())
    }

    /// Bytes held in memory by the delta (the bounded part).
    pub fn mem_bytes(&self) -> usize {
        self.mem_bytes
    }
    pub fn runs(&self) -> usize {
        self.runs.len()
    }

    fn mac(&self, id: u64, off: u64, payload: &[u8]) -> [u8; MAC_SIZE] {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&id.to_le_bytes());
        h.update(&off.to_le_bytes());
        h.update(payload);
        h.finalize().as_bytes()[..MAC_SIZE].try_into().unwrap()
    }

    fn read_block(&self, r: &Run, b: &Block) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; b.len as usize];
        // positional: a table is read by several threads
        #[cfg(unix)]
        std::os::unix::fs::FileExt::read_exact_at(&r.file, &mut buf, b.offset).map_err(|_| tampered())?;
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let _one = self.cache();
            let mut f = &r.file;
            f.seek(SeekFrom::Start(b.offset))?;
            f.read_exact(&mut buf).map_err(|_| tampered())?;
        }
        let n = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        if n + 4 + MAC_SIZE != buf.len() {
            return Err(tampered());
        }
        let (payload, mac) = buf[4..].split_at(n);
        if self.mac(r.id, b.offset, payload) != mac {
            return Err(tampered());
        }
        buf.truncate(4 + n);
        buf.drain(..4);
        Ok(buf)
    }

    fn may_contain(&self, r: &Run, key: &[u8]) -> bool {
        let bits = (r.bloom.len() * 64) as u64;
        let h = self.hasher.hash_one(key);
        (0..BLOOM_K).all(|i| {
            let (w, m) = bloom_probe(h, i, bits);
            r.bloom[w] & m != 0
        })
    }

    fn block(&self, r: &Run, i: usize) -> io::Result<Decoded> {
        if let Some(d) = self.cache().get((r.id, i)) {
            return Ok(d);
        }
        let b = &r.blocks[i];
        let d: Decoded = Arc::new(decode_records(&self.read_block(r, b)?)?);
        self.cache().put((r.id, i), d.clone(), b.len as usize * 2);
        Ok(d)
    }

    fn run_get(&self, r: &Run, key: &[u8]) -> io::Result<Option<Option<Vec<u8>>>> {
        if !self.may_contain(r, key) {
            return Ok(None);
        }
        let i = r.blocks.partition_point(|b| b.first.as_slice() <= key);
        if i == 0 {
            return Ok(None);
        }
        let d = self.block(r, i - 1)?;
        match d.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
            Ok(j) => Ok(Some(d[j].1.clone())),
            Err(_) => Ok(None),
        }
    }

    /// Write the delta as a new run, then merge similar-sized newest runs.
    pub fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        if self.mem.is_empty() || self.cfg.scratch.is_none() {
            return Ok(());
        }
        let mem = std::mem::take(&mut self.mem);
        self.mem_bytes = 0;
        let id = self.take_id();
        let r = self.write_run(id, mem.into_iter().map(Ok));
        match r {
            Ok(run) => self.runs.push(run),
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        }
        while self.runs.len() >= FAN {
            let n = self.runs.len();
            let newest = &self.runs[n - FAN..];
            let max_new = newest.iter().map(|r| r.entries).max().unwrap_or(0);
            let older = if n > FAN { self.runs[n - FAN - 1].entries } else { u64::MAX };
            // size-tiered: merge when the newest FAN runs are not larger than the next older
            if max_new > older {
                break;
            }
            let all = n == FAN;
            let id = self.take_id();
            let merged = {
                let srcs: Vec<&Run> = self.runs[n - FAN..].iter().collect();
                let it = MergeIter::new(self, None, srcs, !all)?;
                self.write_run(id, it)
            };
            match merged {
                Ok(run) => {
                    for r in &self.runs[n - FAN..] {
                        self.cache().drop_run(r.id);
                    }
                    self.runs.truncate(n - FAN);
                    self.runs.push(run);
                }
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    fn write_run(&self, id: u64, items: impl Iterator<Item = io::Result<(Vec<u8>, Option<Vec<u8>>)>>) -> io::Result<Run> {
        let dir = self.cfg.scratch.clone().ok_or_else(|| io::Error::other("kvtab: no scratch"))?;
        let path = dir.join(format!("kv-{}-{id}.sst", self.sess));
        let mut o = OpenOptions::new();
        o.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let file = o.open(&path)?;
        let mut w = BufWriter::new(file.try_clone()?);
        let mut blocks: Vec<Block> = vec![];
        let mut entries = 0u64;
        let mut off = 0u64;
        let mut payload: Vec<u8> = Vec::with_capacity(BLOCK_TARGET * 2);
        let mut first: Option<Vec<u8>> = None;
        let mut hashes: Vec<u64> = Vec::new();
        let emit = |payload: &mut Vec<u8>, first: &mut Option<Vec<u8>>, w: &mut BufWriter<File>, blocks: &mut Vec<Block>, off: &mut u64| -> io::Result<()> {
            if payload.is_empty() {
                return Ok(());
            }
            let mac = self.mac(id, *off, payload);
            w.write_all(&(payload.len() as u32).to_le_bytes())?;
            w.write_all(payload)?;
            w.write_all(&mac)?;
            let len = (4 + payload.len() + MAC_SIZE) as u32;
            blocks.push(Block { first: first.take().unwrap(), offset: *off, len });
            *off += u64::from(len);
            payload.clear();
            Ok(())
        };
        for item in items {
            let (k, v) = item?;
            if first.is_none() {
                first = Some(k.clone());
            }
            payload.extend_from_slice(&(k.len() as u32).to_le_bytes());
            payload.extend_from_slice(&v.as_ref().map_or(TOMBSTONE, |v| v.len() as u32).to_le_bytes());
            payload.extend_from_slice(&k);
            if let Some(v) = &v {
                payload.extend_from_slice(v);
            }
            entries += 1;
            hashes.push(self.hasher.hash_one(&k));
            if payload.len() >= BLOCK_TARGET {
                emit(&mut payload, &mut first, &mut w, &mut blocks, &mut off)?;
            }
        }
        emit(&mut payload, &mut first, &mut w, &mut blocks, &mut off)?;
        w.flush()?;
        drop(w);
        let bits = bloom_bits(entries);
        let mut bloom = vec![0u64; (bits / 64) as usize];
        for h in hashes {
            for i in 0..BLOOM_K {
                let (w, m) = bloom_probe(h, i, bits);
                bloom[w] |= m;
            }
        }
        Ok(Run { id, path, file, blocks, entries, bloom })
    }

    /// Iterator over live keys >= `start`, in key order (snapshot of the table:
    /// the borrow keeps it unchanged).
    pub fn iter(&self, start: &[u8]) -> io::Result<Iter<'_>> {
        self.check()?;
        let srcs: Vec<&Run> = self.runs.iter().collect();
        Ok(Iter { inner: MergeIter::new(self, Some(start), srcs, false)? })
    }

    /// Iterator over live keys with the given prefix.
    pub fn scan_prefix<'a>(&'a self, prefix: &'a [u8]) -> io::Result<impl Iterator<Item = io::Result<(Vec<u8>, Vec<u8>)>> + 'a> {
        Ok(self.iter(prefix)?.take_while(move |r| r.as_ref().map_or(true, |(k, _)| k.starts_with(prefix))))
    }

    /// Number of live keys (a full scan).
    pub fn count(&self) -> io::Result<u64> {
        let mut n = 0;
        for r in self.iter(&[])? {
            r?;
            n += 1;
        }
        Ok(n)
    }
}

fn decode_records(p: &[u8]) -> io::Result<Vec<(Vec<u8>, Option<Vec<u8>>)>> {
    let mut out = vec![];
    let mut i = 0;
    while i < p.len() {
        if i + 8 > p.len() {
            return Err(tampered());
        }
        let kl = u32::from_le_bytes(p[i..i + 4].try_into().unwrap()) as usize;
        let vl = u32::from_le_bytes(p[i + 4..i + 8].try_into().unwrap());
        i += 8;
        if i + kl > p.len() {
            return Err(tampered());
        }
        let k = p[i..i + kl].to_vec();
        i += kl;
        let v = if vl == TOMBSTONE {
            None
        } else {
            let vl = vl as usize;
            if i + vl > p.len() {
                return Err(tampered());
            }
            let v = p[i..i + vl].to_vec();
            i += vl;
            Some(v)
        };
        out.push((k, v));
    }
    Ok(out)
}

/// Cursor over one run, block by block.
struct RunCursor<'a> {
    run: &'a Run,
    block: usize,
    buf: std::vec::IntoIter<(Vec<u8>, Option<Vec<u8>>)>,
    head: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

/// Newest-wins k-way merge of the memory delta and runs.
struct MergeIter<'a> {
    table: &'a Table,
    mem: Option<std::collections::btree_map::Range<'a, Vec<u8>, Option<Vec<u8>>>>,
    mem_head: Option<(Vec<u8>, Option<Vec<u8>>)>,
    cursors: Vec<RunCursor<'a>>, // index = age: higher = newer
    keep_tombstones: bool,
    err: bool,
}

impl<'a> MergeIter<'a> {
    fn new(table: &'a Table, start: Option<&[u8]>, runs: Vec<&'a Run>, keep_tombstones: bool) -> io::Result<Self> {
        let with_mem = start.is_some();
        let start = start.unwrap_or(&[]);
        let mut cursors = vec![];
        for r in runs {
            let mut b = r.blocks.partition_point(|x| x.first.as_slice() <= start);
            b = b.saturating_sub(1);
            let mut c = RunCursor { run: r, block: b, buf: Vec::new().into_iter(), head: None };
            if !r.blocks.is_empty() {
                c.buf = table.block(r, b)?.as_ref().clone().into_iter();
                c.block = b + 1;
            }
            let mut c = c;
            Self::advance_cursor(table, &mut c)?;
            while c.head.as_ref().is_some_and(|(k, _)| k.as_slice() < start) {
                Self::advance_cursor(table, &mut c)?;
            }
            cursors.push(c);
        }
        let mut mem = with_mem.then(|| table.mem.range::<[u8], _>((Bound::Included(start), Bound::Unbounded)));
        let mem_head = mem.as_mut().and_then(|m| m.next().map(|(k, v)| (k.clone(), v.clone())));
        Ok(Self { table, mem, mem_head, cursors, keep_tombstones, err: false })
    }

    fn advance_cursor(table: &Table, c: &mut RunCursor<'a>) -> io::Result<()> {
        loop {
            if let Some(x) = c.buf.next() {
                c.head = Some(x);
                return Ok(());
            }
            if c.block >= c.run.blocks.len() {
                c.head = None;
                return Ok(());
            }
            c.buf = table.block(c.run, c.block)?.as_ref().clone().into_iter();
            c.block += 1;
        }
    }

    fn step(&mut self) -> io::Result<Option<(Vec<u8>, Option<Vec<u8>>)>> {
        // smallest key; the newest source wins (memory, then the newest run)
        let mut min: Option<Vec<u8>> = self.mem_head.as_ref().map(|(k, _)| k.clone());
        for c in &self.cursors {
            if let Some((k, _)) = &c.head {
                if min.as_ref().is_none_or(|m| k < m) {
                    min = Some(k.clone());
                }
            }
        }
        let Some(key) = min else { return Ok(None) };
        let mut val: Option<Option<Vec<u8>>> = None;
        if self.mem_head.as_ref().is_some_and(|(k, _)| *k == key) {
            val = Some(self.mem_head.take().unwrap().1);
            self.mem_head = self.mem.as_mut().and_then(|m| m.next().map(|(k, v)| (k.clone(), v.clone())));
        }
        for i in (0..self.cursors.len()).rev() {
            if self.cursors[i].head.as_ref().is_some_and(|(k, _)| *k == key) {
                let (_, v) = self.cursors[i].head.take().unwrap();
                if val.is_none() {
                    val = Some(v);
                }
                Self::advance_cursor(self.table, &mut self.cursors[i])?;
            }
        }
        Ok(Some((key, val.unwrap())))
    }
}

impl Iterator for MergeIter<'_> {
    type Item = io::Result<(Vec<u8>, Option<Vec<u8>>)>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.err {
            return None;
        }
        loop {
            match self.step() {
                Ok(None) => return None,
                Ok(Some((k, None))) if !self.keep_tombstones => {
                    let _ = k;
                    continue;
                }
                Ok(Some(x)) => return Some(Ok(x)),
                Err(e) => {
                    self.err = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// Live entries in key order.
pub struct Iter<'a> {
    inner: MergeIter<'a>,
}
impl Iterator for Iter<'_> {
    type Item = io::Result<(Vec<u8>, Vec<u8>)>;
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|r| r.map(|(k, v)| (k, v.expect("tombstones are skipped"))))
    }
}

/// Remove run files left in `dir` by an interrupted session (Go `CleanScratch`).
pub fn clean_scratch(dir: &Path) -> io::Result<usize> {
    let mut n = 0;
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("kv-") && name.ends_with(".sst") && fs::remove_file(e.path()).is_ok() {
            n += 1;
        }
    }
    Ok(n)
}
