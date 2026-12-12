//! P5: Emergency Pruning health metadata (SPEC §13.9), byte-compatible with the
//! Go reference (`internal/archive/prune.go`, `lost.go`), so either
//! implementation reads the other's records and UNRECOVERABLE markers.
//!
//! * `health/prune-<to>.prepared.jsonl` is written before the switch and
//!   renamed to `health/prune-<to>.jsonl` after it; a writer open settles a
//!   prepared record by the root (to == root: committed; to > root: aborted).
//!   One JSON object per line: header, event, extent/object/group details, then
//!   `{"end":{"lines":N,"sha256":...}}` over every byte before it. In an
//!   encrypted archive the lines between header and trailer are sealed
//!   (AES-256-GCM, key HKDF(DEK, archive_id, "STASH-HEALTH-AEAD-R10")).
//! * `health/unrecoverable-<gen>.idx`: "STUNREC2", generation, count, records
//!   (digest[32] file_ver[8] pruned_into[8], LE) sorted by digest, SHA-256.
//! * `health/cleared-<gen>.log`: acknowledgements by delete: digest[32] crc32c[4].
//!
//! The path digest is HMAC-SHA-256(path) under HKDF(DEK, archive_id,
//! "STASH-HEALTH-MAC-R10") when encrypted, SHA-256("STASH-UNRECOVERABLE"||path)
//! otherwise.
use crate::{core::sha256, crypto::hkdf_sha256, wire::crc32c};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub const HEALTH_DIR: &str = "health";
pub const MAX_PRUNE_TEXT: usize = 4096;
const MAX_LINE: usize = 1 << 20;
const MAGIC: &[u8; 8] = b"STUNREC2";
const REC: u64 = 48;
const HDR: u64 = 24;

fn corrupt(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

/// Health keys of an encrypted archive.
pub struct HealthKeys {
    aead: [u8; 32],
    mac: [u8; 32],
}
impl HealthKeys {
    pub fn derive(dek: &[u8; 32], archive_id: &[u8; 32]) -> io::Result<Self> {
        let a = hkdf_sha256(dek, archive_id, b"STASH-HEALTH-AEAD-R10", 32).map_err(|_| corrupt("hkdf"))?;
        let m = hkdf_sha256(dek, archive_id, b"STASH-HEALTH-MAC-R10", 32).map_err(|_| corrupt("hkdf"))?;
        Ok(Self { aead: a.try_into().unwrap(), mac: m.try_into().unwrap() })
    }
}

/// Digest under which an UNRECOVERABLE marker names a path.
pub fn path_digest(k: Option<&HealthKeys>, path: &str) -> [u8; 32] {
    match k {
        Some(k) => crate::crypto::hmac_sha256(&k.mac, path.as_bytes()),
        None => {
            let mut m = b"STASH-UNRECOVERABLE".to_vec();
            m.extend_from_slice(path.as_bytes());
            sha256(&m)
        }
    }
}

fn health_aad(archive_id: &[u8; 32], to: u64, line: u64) -> Vec<u8> {
    let mut b = b"STASH-HEALTH".to_vec();
    b.extend_from_slice(archive_id);
    b.extend_from_slice(&to.to_be_bytes());
    b.extend_from_slice(&line.to_be_bytes());
    b
}

pub fn prune_name(to: u64, prepared: bool) -> String {
    if prepared { format!("{HEALTH_DIR}/prune-{to:016x}.prepared.jsonl") } else { format!("{HEALTH_DIR}/prune-{to:016x}.jsonl") }
}
fn parse_prune_name(n: &str) -> Option<(u64, bool)> {
    let rest = n.strip_prefix("prune-")?;
    let (rest, prepared) = match rest.strip_suffix(".prepared.jsonl") {
        Some(r) => (r, true),
        None => (rest.strip_suffix(".jsonl")?, false),
    };
    if rest.len() != 16 || !rest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return None;
    }
    Some((u64::from_str_radix(rest, 16).ok()?, prepared))
}
/// Generation of a per-generation health file (marker index, cleared log).
fn health_gen(n: &str) -> Option<u64> {
    for (pre, suf) in [("unrecoverable-", ".idx"), ("cleared-", ".log")] {
        if let Some(h) = n.strip_prefix(pre).and_then(|r| r.strip_suffix(suf)) {
            if h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                return u64::from_str_radix(h, 16).ok();
            }
        }
    }
    None
}
pub fn lost_index_name(gen: u64) -> String {
    format!("{HEALTH_DIR}/unrecoverable-{gen:016x}.idx")
}
pub fn cleared_name(gen: u64) -> String {
    format!("{HEALTH_DIR}/cleared-{gen:016x}.log")
}

fn sync_dir(p: &Path) -> io::Result<()> {
    File::open(p)?.sync_all()
}

/// Write `name` (relative to `dir`) through a temporary file, fsync, rename,
/// fsync the directory.
fn replace_stream(dir: &Path, name: &str, fill: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
    let path = dir.join(name);
    let parent = path.parent().unwrap().to_path_buf();
    let mut rnd = [0u8; 6];
    File::open("/dev/urandom")?.read_exact(&mut rnd)?;
    let tmp = parent.join(format!("{}.tmp-{}", path.file_name().unwrap().to_string_lossy(), rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let r = (|| {
        let f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let mut w = io::BufWriter::new(&f);
        fill(&mut w)?;
        w.flush()?;
        drop(w);
        f.sync_all()?;
        crate::failpoint::hit("health.write");
        fs::rename(&tmp, &path)?;
        sync_dir(&parent)
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

// ---- records

/// What an Emergency Pruning gave up (Go `PruneReport`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub record: String,
    pub lost_extents: u64,
    pub lost_versions: u64,
    pub superseded_versions: u64,
    pub unrecoverable_groups: u64,
    pub rebuilt_groups: u64,
    pub regrouped_members: u64,
    pub unavailable_blobs: Vec<u8>,
}
/// A record read back (Go `PruneRecord`).
#[derive(Debug, Clone, Default)]
pub struct PruneRecord {
    pub report: PruneReport,
    pub from: u64,
    pub to: u64,
    pub time: String,
    pub operator: String,
    pub reason: String,
    pub committed: bool,
    /// encrypted archive read without the key: only the counts are known
    pub sealed: bool,
}
/// One detail line (Go `PruneDetail`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneDetail {
    pub kind: String,
    pub path: String,
    pub file_ver: u64,
    pub offset: u64,
    pub blob: u8,
    pub hash: String,
    pub status: String,
    pub group_id: u32,
    pub k: u64,
    pub m: u64,
    pub present: u64,
    pub held_live: bool,
    pub regrouped: u64,
    pub dest: String,
}
fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}
impl PruneDetail {
    /// Go `json.Marshal` of PruneDetail (field order, omitempty).
    fn json(&self) -> String {
        let mut f = vec![format!("\"kind\":{}", q(&self.kind))];
        if !self.path.is_empty() { f.push(format!("\"path\":{}", q(&self.path))); }
        if self.file_ver != 0 { f.push(format!("\"file_ver\":{}", self.file_ver)); }
        if self.offset != 0 { f.push(format!("\"offset\":{}", self.offset)); }
        if self.blob != 0 { f.push(format!("\"blob\":{}", self.blob)); }
        if !self.hash.is_empty() { f.push(format!("\"hash\":{}", q(&self.hash))); }
        if !self.status.is_empty() { f.push(format!("\"status\":{}", q(&self.status))); }
        if self.group_id != 0 { f.push(format!("\"group_id\":{}", self.group_id)); }
        if self.k != 0 { f.push(format!("\"k\":{}", self.k)); }
        if self.m != 0 { f.push(format!("\"m\":{}", self.m)); }
        if self.present != 0 { f.push(format!("\"present\":{}", self.present)); }
        if self.held_live { f.push("\"held_live\":true".into()); }
        if self.regrouped != 0 { f.push(format!("\"regrouped\":{}", self.regrouped)); }
        if !self.dest.is_empty() { f.push(format!("\"dest\":{}", q(&self.dest))); }
        format!("{{{}}}", f.join(","))
    }
    fn parse(v: &serde_json::Value) -> Self {
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        PruneDetail {
            kind: s("kind"), path: s("path"), file_ver: n("file_ver"), offset: n("offset"), blob: n("blob") as u8, hash: s("hash"),
            status: s("status"), group_id: n("group_id") as u32, k: n("k"), m: n("m"), present: n("present"),
            held_live: v.get("held_live").and_then(|x| x.as_bool()).unwrap_or(false), regrouped: n("regrouped"), dest: s("dest"),
        }
    }
}

/// Write the prepared EMERGENCY_PRUNE record (§13.9 steps 1-4) durably.
#[allow(clippy::too_many_arguments)]
pub fn write_prepared(dir: &Path, archive_id: &[u8; 32], keys: Option<&HealthKeys>, from: u64, to: u64, r: &PruneReport, operator: &str, reason: &str, time: &str, details: &mut dyn Iterator<Item = io::Result<PruneDetail>>) -> io::Result<()> {
    fs::create_dir_all(dir.join(HEALTH_DIR))?;
    sync_dir(dir)?;
    replace_stream(dir, &prune_name(to, true), |out| {
        let mut sum = blake3_free_sha();
        let mut lines = 0u64;
        let mut emit = |out: &mut dyn Write, sum: &mut Sha, b: String, seal_it: bool| -> io::Result<()> {
            let b = match (seal_it, keys) {
                (true, Some(k)) => {
                    let mut nonce = [0u8; 12];
                    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
                    let st = crate::secure::seal(&k.aead, &nonce, &health_aad(archive_id, to, lines), b.as_bytes(), MAX_LINE * 2).map_err(|_| corrupt("seal"))?;
                    format!("{{\"sealed\":\"{}\"}}", st.iter().map(|x| format!("{x:02x}")).collect::<String>())
                }
                _ => b,
            };
            if b.len() + 1 > MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("emergency prune refused: a health record line would be {} bytes, over the {MAX_LINE} a reader accepts", b.len() + 1)));
            }
            lines += 1;
            let l = format!("{b}\n");
            sum.update(l.as_bytes());
            out.write_all(l.as_bytes())
        };
        let mut hdr = format!("{{\"stash_health\":1,\"event\":\"EMERGENCY_PRUNE\",\"from_generation\":{from},\"to_generation\":{to},\"encrypted\":{},\"lost_extents\":{},\"lost_versions\":{}", keys.is_some(), r.lost_extents, r.lost_versions);
        if r.superseded_versions != 0 { hdr += &format!(",\"superseded_versions\":{}", r.superseded_versions); }
        hdr += &format!(",\"unrecoverable_groups\":{},\"rebuilt_groups\":{},\"regrouped_members\":{}", r.unrecoverable_groups, r.rebuilt_groups, r.regrouped_members);
        if !r.unavailable_blobs.is_empty() { hdr += &format!(",\"unavailable_blobs\":[{}]", r.unavailable_blobs.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")); }
        hdr += "}";
        emit(out, &mut sum, hdr, false)?;
        emit(out, &mut sum, format!("{{\"kind\":\"event\",\"operator\":{},\"reason\":{},\"time\":{}}}", q(operator), q(reason), q(time)), true)?;
        for d in details {
            emit(out, &mut sum, d?.json(), true)?;
        }
        out.write_all(format!("{{\"end\":{{\"lines\":{lines},\"sha256\":\"{}\"}}}}\n", sum.hex()).as_bytes())
    })
}

/// Incremental SHA-256 (the crate's own implementation).
struct Sha(crate::core::Sha256);
fn blake3_free_sha() -> Sha {
    Sha(crate::core::Sha256::new())
}
impl Sha {
    fn update(&mut self, b: &[u8]) {
        let _ = self.0.update(b);
    }
    fn hex(self) -> String {
        self.0.finish().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Settle prepared records by the root (a writer open). Returns the number of
/// committed records and the names this implementation does not know.
pub fn settle(dir: &Path, root: u64) -> io::Result<(usize, Vec<String>)> {
    let hd = dir.join(HEALTH_DIR);
    let ents = match fs::read_dir(&hd) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, vec![])),
        Err(e) => return Err(e),
    };
    let (mut committed, mut foreign, mut changed) = (0, vec![], false);
    let mut names: Vec<String> = ents.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
    names.sort();
    for n in names {
        if let Some(g) = health_gen(&n) {
            if g > root || (g < root && !dir.join(format!("generation-{g:016X}")).exists()) {
                fs::remove_file(hd.join(&n))?;
                changed = true;
            }
            continue;
        }
        match parse_prune_name(&n) {
            None if n.contains(".tmp-") => {
                let _ = fs::remove_file(hd.join(&n));
                changed = true;
            }
            None => foreign.push(n),
            Some((_, false)) => committed += 1,
            Some((to, true)) if to == root => {
                fs::rename(dir.join(prune_name(to, true)), dir.join(prune_name(to, false)))?;
                committed += 1;
                changed = true;
            }
            Some((to, true)) if to > root => {
                fs::remove_file(dir.join(prune_name(to, true)))?;
                changed = true;
            }
            Some(_) => foreign.push(n),
        }
    }
    if changed {
        sync_dir(&hd)?;
    }
    Ok((committed, foreign))
}

/// Stream a record after checking its trailer: `fn(line_index, json, sealed)`.
fn read_record(path: &Path, archive_id: &[u8; 32], keys: Option<&HealthKeys>, to: u64, mut f: impl FnMut(u64, serde_json::Value, bool) -> io::Result<()>) -> io::Result<()> {
    // trailer first: nothing unverified is reported
    let mut sum = blake3_free_sha();
    let mut lines = 0u64;
    let mut last: Option<String> = None;
    let mut r = BufReader::with_capacity(1 << 16, File::open(path)?);
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = r.read_line(&mut buf)?;
        if n == 0 { break; }
        if n > MAX_LINE || !buf.ends_with('\n') { return Err(corrupt(format!("health record {}: bad line", path.display()))); }
        if let Some(l) = last.take() { sum.update(l.as_bytes()); lines += 1; }
        last = Some(buf.clone());
    }
    let end: serde_json::Value = serde_json::from_str(last.as_deref().unwrap_or("")).map_err(|_| corrupt(format!("health record {} is damaged", path.display())))?;
    let e = end.get("end").ok_or_else(|| corrupt(format!("health record {} is damaged", path.display())))?;
    if e.get("lines").and_then(|x| x.as_u64()) != Some(lines) || e.get("sha256").and_then(|x| x.as_str()) != Some(sum.hex().as_str()) {
        return Err(corrupt(format!("health record {} is damaged", path.display())));
    }
    r.seek(SeekFrom::Start(0))?;
    for i in 0..lines {
        buf.clear();
        r.read_line(&mut buf)?;
        let v: serde_json::Value = serde_json::from_str(&buf).map_err(|_| corrupt(format!("health record {}: bad line {i}", path.display())))?;
        if i == 0 {
            f(0, v, false)?;
            continue;
        }
        match v.get("sealed").and_then(|x| x.as_str()) {
            Some(hexs) => match keys {
                None => f(i, serde_json::Value::Null, true)?,
                Some(k) => {
                    let st: Vec<u8> = (0..hexs.len() / 2).map(|j| u8::from_str_radix(&hexs[2 * j..2 * j + 2], 16)).collect::<Result<_, _>>().map_err(|_| corrupt("sealed line"))?;
                    let pt = crate::secure::open(&k.aead, &health_aad(archive_id, to, i), &st, MAX_LINE * 2).map_err(|_| corrupt(format!("health record {} line {i}: authentication failed", path.display())))?;
                    f(i, serde_json::from_slice(&pt).map_err(|_| corrupt("sealed line"))?, false)?;
                }
            },
            None => {
                if keys.is_some() { return Err(corrupt(format!("health record {} line {i} not sealed", path.display()))); }
                f(i, v, false)?;
            }
        }
    }
    Ok(())
}

/// Every record (sorted by target generation) and the foreign names.
pub fn records(dir: &Path, archive_id: &[u8; 32], keys: Option<&HealthKeys>, encrypted: bool) -> io::Result<(Vec<PruneRecord>, Vec<String>)> {
    let hd = dir.join(HEALTH_DIR);
    let ents = match fs::read_dir(&hd) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((vec![], vec![])),
        Err(e) => return Err(e),
    };
    let mut names: Vec<String> = ents.filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned())).collect();
    names.sort();
    let (mut out, mut foreign) = (vec![], vec![]);
    for n in names {
        if health_gen(&n).is_some() { continue; }
        let Some((to, prepared)) = parse_prune_name(&n) else {
            if !n.contains(".tmp-") { foreign.push(n); }
            continue;
        };
        let mut rec = PruneRecord { to, committed: !prepared, ..Default::default() };
        rec.report.record = prune_name(to, prepared);
        let use_keys = if encrypted { keys } else { None };
        read_record(&hd.join(&n), archive_id, use_keys, to, |i, v, sealed| {
            let num = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
            if i == 0 {
                if v.get("stash_health").and_then(|x| x.as_u64()) != Some(1) || v.get("event").and_then(|x| x.as_str()) != Some("EMERGENCY_PRUNE") {
                    return Err(corrupt(format!("health record {n}: unknown header")));
                }
                rec.from = num("from_generation");
                if num("to_generation") != to { return Err(corrupt(format!("health record {n} names generation {}", num("to_generation")))); }
                rec.report.lost_extents = num("lost_extents");
                rec.report.lost_versions = num("lost_versions");
                rec.report.superseded_versions = num("superseded_versions");
                rec.report.unrecoverable_groups = num("unrecoverable_groups");
                rec.report.rebuilt_groups = num("rebuilt_groups");
                rec.report.regrouped_members = num("regrouped_members");
                rec.report.unavailable_blobs = v.get("unavailable_blobs").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect()).unwrap_or_default();
            } else if i == 1 {
                if sealed { rec.sealed = true; return Ok(()); }
                if v.get("kind").and_then(|x| x.as_str()) != Some("event") { return Err(corrupt(format!("health record {n}: bad event line"))); }
                let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                rec.operator = s("operator");
                rec.reason = s("reason");
                rec.time = s("time");
            }
            Ok(())
        })?;
        out.push(rec);
    }
    out.sort_by_key(|r| r.to);
    Ok((out, foreign))
}

/// Stream the detail lines of a record.
pub fn details(dir: &Path, rec: &PruneRecord, archive_id: &[u8; 32], keys: Option<&HealthKeys>, mut f: impl FnMut(PruneDetail) -> io::Result<()>) -> io::Result<()> {
    read_record(&dir.join(&rec.report.record), archive_id, keys, rec.to, |i, v, sealed| {
        if i < 2 || sealed { return Ok(()); }
        f(PruneDetail::parse(&v))
    })
}

// ---- UNRECOVERABLE markers

/// Marker set of one generation: index (binary search on disk) and the
/// acknowledged digests (kvtab, bounded memory).
pub struct Markers {
    dir: PathBuf,
    gen: u64,
    idx: Option<(File, u64)>,
    cleared: Option<crate::kvtab::Table>,
    n_cleared: u64,
    clog: Option<(File, u64)>,
    dir_synced: bool,
}

/// A committed (or, for gen itself, prepared) prune into a generation <= gen.
fn committed_prune_up_to(dir: &Path, gen: u64) -> io::Result<Option<u64>> {
    let ents = match fs::read_dir(dir.join(HEALTH_DIR)) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for e in ents {
        if let Some((to, prepared)) = parse_prune_name(&e?.file_name().to_string_lossy()) {
            if (to < gen && !prepared) || to == gen {
                return Ok(Some(to));
            }
        }
    }
    Ok(None)
}

impl Markers {
    pub fn open(dir: &Path, gen: u64, writer: bool) -> io::Result<Self> {
        let mut s = Markers { dir: dir.to_path_buf(), gen, idx: None, cleared: None, n_cleared: 0, clog: None, dir_synced: false };
        match File::open(dir.join(lost_index_name(gen))) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // fail closed: after a committed prune every generation has an index
                if let Some(to) = committed_prune_up_to(dir, gen)? {
                    return Err(corrupt(format!("UNRECOVERABLE marker index missing although an emergency prune committed: {} (the prune into generation {to} recorded losses; restore the file from a copy of the archive)", lost_index_name(gen))));
                }
                return Ok(s);
            }
            Err(e) => return Err(e),
            Ok(f) => {
                let n = check_index(&f, gen).map_err(|e| corrupt(format!("{}: {e}", lost_index_name(gen))))?;
                s.idx = Some((f, n));
            }
        }
        let cp = dir.join(cleared_name(gen));
        let cf = if writer { OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&cp) } else { File::open(&cp) };
        let cf = match cf {
            Err(e) if e.kind() == io::ErrorKind::NotFound && !writer => return Ok(s),
            r => r?,
        };
        let size = cf.metadata()?.len();
        let mut r = BufReader::new(&cf);
        let mut rec = [0u8; 36];
        let mut off = 0u64;
        while r.read_exact(&mut rec).is_ok() {
            if u32::from_le_bytes(rec[32..].try_into().unwrap()) != crc32c(&[&rec[..32]]) {
                if off + 36 < size { return Err(corrupt(format!("{} damaged at {off}", cleared_name(gen)))); }
                break; // a torn last record
            }
            s.ack(rec[..32].try_into().unwrap())?;
            off += 36;
        }
        drop(r);
        if writer {
            if off < size {
                cf.set_len(off)?;
                cf.sync_all()?;
            }
            s.clog = Some((cf, off));
        }
        Ok(s)
    }

    fn ack(&mut self, d: [u8; 32]) -> io::Result<()> {
        let t = self.cleared.get_or_insert_with(|| crate::kvtab::Table::new(crate::kvtab::Config { mem_limit: 256 << 10, scratch: Some(std::env::temp_dir()) }).expect("urandom"));
        if !t.contains(&d)? {
            t.put(&d, &[])?;
            self.n_cleared += 1;
        }
        Ok(())
    }
    fn acked(&self, d: &[u8; 32]) -> io::Result<bool> {
        match &self.cleared { Some(t) => t.contains(d), None => Ok(false) }
    }

    fn find(&self, d: &[u8; 32]) -> io::Result<Option<(u64, u64)>> {
        let Some((f, n)) = &self.idx else { return Ok(None) };
        let (mut lo, mut hi) = (0u64, *n);
        let mut rec = [0u8; REC as usize];
        while lo < hi {
            let mid = (lo + hi) / 2;
            read_at(f, &mut rec, HDR + mid * REC)?;
            match rec[..32].cmp(&d[..]) {
                std::cmp::Ordering::Equal => return Ok(Some((u64::from_le_bytes(rec[32..40].try_into().unwrap()), u64::from_le_bytes(rec[40..48].try_into().unwrap())))),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        Ok(None)
    }

    /// The standing marker of `path`: (file_ver, pruned_into).
    pub fn lookup(&self, k: Option<&HealthKeys>, path: &str) -> io::Result<Option<(u64, u64)>> {
        if self.idx.is_none() { return Ok(None); }
        let d = path_digest(k, path);
        match self.find(&d)? {
            Some(x) if !self.acked(&d)? => Ok(Some(x)),
            _ => Ok(None),
        }
    }

    /// Durably acknowledge the loss of `path` (a delete of an UNRECOVERABLE path).
    pub fn clear(&mut self, k: Option<&HealthKeys>, path: &str) -> io::Result<()> {
        let d = path_digest(k, path);
        if self.acked(&d)? { return Ok(()); }
        let (f, end) = self.clog.as_mut().ok_or_else(|| corrupt("markers not writable"))?;
        let mut rec = d.to_vec();
        rec.extend_from_slice(&crc32c(&[&d]).to_le_bytes());
        let undo = |f: &mut File, end: u64, e: io::Error| -> io::Error { let _ = f.set_len(end); let _ = f.sync_all(); e };
        f.seek(SeekFrom::Start(*end))?;
        if let Err(e) = f.write_all(&rec).and_then(|_| f.sync_all()) { return Err(undo(f, *end, e)); }
        if !self.dir_synced {
            if let Err(e) = sync_dir(&self.dir.join(HEALTH_DIR)) { let end = *end; return Err(undo(f, end, e)); }
            self.dir_synced = true;
        }
        *end += 36;
        self.ack(d)
    }

    /// Standing markers in digest order: (digest, file_ver, pruned_into).
    pub fn each(&self, mut f: impl FnMut([u8; 32], u64, u64) -> io::Result<()>) -> io::Result<()> {
        let Some((file, n)) = &self.idx else { return Ok(()) };
        let mut r = BufReader::with_capacity(1 << 16, file);
        r.seek(SeekFrom::Start(HDR))?;
        let mut rec = [0u8; REC as usize];
        for _ in 0..*n {
            r.read_exact(&mut rec)?;
            let d: [u8; 32] = rec[..32].try_into().unwrap();
            if self.acked(&d)? { continue; }
            f(d, u64::from_le_bytes(rec[32..40].try_into().unwrap()), u64::from_le_bytes(rec[40..48].try_into().unwrap()))?;
        }
        Ok(())
    }

    /// The record of a digest, acknowledged or not: (file_ver, pruned_into).
    pub fn find_digest(&self, d: &[u8; 32]) -> io::Result<Option<(u64, u64)>> {
        self.find(d)
    }
    /// Number of standing markers.
    pub fn count(&self) -> u64 {
        self.idx.as_ref().map_or(0, |i| i.1) - self.n_cleared
    }
    pub fn has_index(&self) -> bool {
        self.idx.is_some()
    }
    pub fn generation(&self) -> u64 {
        self.gen
    }
}

fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_exact_at(buf, off)
    }
    #[cfg(not(unix))]
    {
        let mut f = f;
        f.seek(SeekFrom::Start(off))?;
        f.read_exact(buf)
    }
}

fn check_index(f: &File, gen: u64) -> io::Result<u64> {
    let size = f.metadata()?.len();
    if size < HDR + 32 { return Err(corrupt("marker index truncated")); }
    let mut hdr = [0u8; HDR as usize];
    read_at(f, &mut hdr, 0)?;
    if &hdr[..8] != MAGIC { return Err(corrupt("marker index magic")); }
    if u64::from_le_bytes(hdr[8..16].try_into().unwrap()) != gen { return Err(corrupt("marker index of another generation")); }
    let n = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    if n > (size - HDR - 32) / REC || size != HDR + n * REC + 32 { return Err(corrupt("marker index header")); }
    let mut h = Sha(crate::core::Sha256::new());
    let mut r = BufReader::with_capacity(1 << 16, f);
    r.seek(SeekFrom::Start(0))?;
    let mut left = size - 32;
    let mut buf = vec![0u8; 1 << 16];
    let mut prev: Option<[u8; 32]> = None;
    let mut pos = 0u64;
    while left > 0 {
        let k = (left.min(buf.len() as u64)) as usize;
        r.read_exact(&mut buf[..k])?;
        h.update(&buf[..k]);
        // sortedness of the records in this chunk
        let mut i = 0usize;
        while i < k {
            let abs = pos + i as u64;
            if abs >= HDR && (abs - HDR) % REC == 0 && abs + 32 <= HDR + n * REC {
                if abs + 32 > pos + k as u64 { break; }
                let d: [u8; 32] = buf[i..i + 32].try_into().unwrap();
                if prev.is_some_and(|p| p >= d) { return Err(corrupt("marker index not sorted")); }
                prev = Some(d);
                i += REC as usize;
            } else {
                i += 1;
            }
        }
        pos += k as u64;
        left -= k as u64;
    }
    let mut sum = [0u8; 32];
    read_at(f, &mut sum, size - 32)?;
    if h.0.finish() != sum { return Err(corrupt("marker index digest")); }
    Ok(n)
}

/// Write the marker index of `gen` from records in digest order.
pub fn write_index(dir: &Path, gen: u64, n: u64, recs: &mut dyn Iterator<Item = io::Result<([u8; 32], u64, u64)>>) -> io::Result<()> {
    fs::create_dir_all(dir.join(HEALTH_DIR))?;
    replace_stream(dir, &lost_index_name(gen), |out| {
        let mut h = Sha(crate::core::Sha256::new());
        let mut hdr = MAGIC.to_vec();
        hdr.extend_from_slice(&gen.to_le_bytes());
        hdr.extend_from_slice(&n.to_le_bytes());
        out.write_all(&hdr)?;
        h.update(&hdr);
        let mut written = 0u64;
        for r in recs {
            let (d, ver, g) = r?;
            let mut rec = d.to_vec();
            rec.extend_from_slice(&ver.to_le_bytes());
            rec.extend_from_slice(&g.to_le_bytes());
            out.write_all(&rec)?;
            h.update(&rec);
            written += 1;
        }
        if written != n { return Err(corrupt(format!("marker index: {written} records, expected {n}"))); }
        out.write_all(&h.0.finish())
    })
}

/// Current UTC time as RFC 3339 with nanoseconds (Go `time.RFC3339Nano`).
pub fn now_rfc3339() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil from days (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mm = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mm <= 2 { y + 1 } else { y };
    let mut frac = format!("{:09}", d.subsec_nanos());
    while frac.ends_with('0') { frac.pop(); }
    let frac = if frac.is_empty() { String::new() } else { format!(".{frac}") };
    format!("{y:04}-{mm:02}-{dd:02}T{:02}:{:02}:{:02}{frac}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}
