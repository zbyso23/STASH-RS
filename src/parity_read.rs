//! Reads through parity (SPEC §7.3, §7.4, §11.6): an extent whose frame is
//! missing or damaged is rebuilt from the other members of its parity group.
//! Nothing is written to the archive (§7.3.1); repair on disk is compaction.
//!
//! The state is built only when a normal read fails. Blobs are walked by Prefix
//! and frame tail; only a damaged region is scanned completely (§11.2.1). A
//! lost frame does not name its group, so the groups are tried in this order:
//! those whose surviving tail names the payload hash, those of the neighbouring
//! extents of the same version, those around the place of the frame in its blob
//! (from the index), then every group that lacks a DATA/PACKED member.
//! What a tried group holds is remembered, so each group is searched once.
//! A rebuilt frame is only a proposal: it was validated completely (hash, AEAD,
//! metadata), and the reader accepts it only for the payload hash, path,
//! `file_ver` and range the manifest names.
use crate::{
    core::BlobReader,
    crypto::Keys,
    kvtab::Table,
    profile_recovery::Rebuilt,
    recovery::{DiscoveredGroup, MemberLocation},
    wire::*,
};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

fn invalid(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("parity read: {e:?}"))
}

/// The extent wanted, as the manifest names it.
pub(crate) struct Want<'a> {
    pub hash: [u8; 32],
    pub path: &'a str,
    pub file_ver: u64,
    pub offset: u64,
    /// payload hashes of neighbouring extents of the same version
    pub near: Vec<[u8; 32]>,
    /// where in its blob the index says the frame was, as a fraction of the blob
    pub at: Option<f64>,
}

/// Outcome counters of a snapshot (extents, not frames).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RepairStats {
    /// extents read from a frame rebuilt from parity
    pub rebuilt: u64,
    /// extents that could be neither read nor rebuilt
    pub failed: u64,
}

/// A blob seen from frame offset `64 + shift`: its header, then the frames from
/// there on, so that the recovery scanner can start at a damaged region.
struct Shifted {
    f: File,
    shift: u64,
    pos: u64,
}
impl Read for Shifted {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let (at, n) = if self.pos < 64 { (self.pos, b.len().min((64 - self.pos) as usize)) } else { (self.pos.checked_add(self.shift).ok_or(io::ErrorKind::InvalidInput)?, b.len()) };
        self.f.seek(SeekFrom::Start(at))?;
        let n = self.f.read(&mut b[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}
impl Seek for Shifted {
    fn seek(&mut self, s: SeekFrom) -> io::Result<u64> {
        self.pos = match s {
            SeekFrom::Start(n) => n,
            SeekFrom::Current(n) => self.pos.checked_add_signed(n).ok_or(io::ErrorKind::InvalidInput)?,
            SeekFrom::End(n) => self.f.metadata()?.len().saturating_sub(self.shift).checked_add_signed(n).ok_or(io::ErrorKind::InvalidInput)?,
        };
        Ok(self.pos)
    }
}

/// Table keys: `G` group -> members; `H` hash, object_id, offset, group -> ();
/// `E` hash, file_ver, offset, path -> group, index of a rebuilt frame;
/// `D` group -> () searched completely; `R` group -> () a live read needed it.
fn gkey(tag: u8, gid: u32) -> Vec<u8> {
    let mut k = vec![tag];
    k.extend_from_slice(&gid.to_be_bytes());
    k
}
fn hkey(hash: &[u8; 32]) -> Vec<u8> {
    let mut k = vec![b'H'];
    k.extend_from_slice(hash);
    k
}
fn ekey(hash: &[u8; 32], ver: u64, offset: u64, path: &str) -> Vec<u8> {
    let mut k = vec![b'E'];
    k.extend_from_slice(hash);
    k.extend_from_slice(&ver.to_be_bytes());
    k.extend_from_slice(&offset.to_be_bytes());
    k.extend_from_slice(path.as_bytes());
    k
}

/// Group value: quanta(4) k(1) m(1) flags(1), then per member
/// state(1: 0 absent, 1 found, 2 resynchronization candidate) blob(1) offset(8).
const HEAD: usize = 7;
const MEMBER: usize = 10;
const CONFLICT: u8 = 1;
/// at least one member was found outside a resynchronized region
const SOLID: u8 = 2;
fn new_group(t: &MasterTrailer) -> Vec<u8> {
    let mut v = t.frame_quanta.to_le_bytes().to_vec();
    v.extend_from_slice(&[t.group_k, t.group_m, 0]);
    v.resize(HEAD + (t.group_k as usize + t.group_m as usize) * MEMBER, 0);
    v
}
fn lacks_data(v: &[u8]) -> bool {
    (0..v[4] as usize).any(|i| v[HEAD + i * MEMBER] == 0)
}

/// Frames sharing one payload hash that are looked at before the general search.
const MAX_TWINS: usize = 1024;
/// Rebuilt groups whose frames are kept (in memory or in unlinked scratch files) for the next read.
const KEPT_GROUPS: usize = 4;

pub(crate) struct ParityReader {
    h: Header,
    budget: usize,
    readers: Vec<(u8, BlobReader<File>)>,
    tab: Table,
    /// the next group of the general search
    next: Option<u32>,
    /// the highest group id found, and how many guesses may still fail
    last_group: u32,
    guesses: u32,
    kept: VecDeque<(u32, Vec<Rebuilt>)>,
}

impl ParityReader {
    /// Walk every available blob and record the group members found.
    pub(crate) fn open(h: &Header, keys: &Keys, blobs: impl Iterator<Item = (u8, File)>, budget: usize) -> io::Result<Self> {
        let budget = budget.max(usize::try_from(h.max_frame_size()).map_err(|_| invalid(Error::Overflow))?.saturating_mul(6));
        let mut r = Self { h: h.clone(), budget, readers: vec![], tab: Table::new(crate::profiles::scratch_cfg(budget))?, next: Some(0), last_group: 0, guesses: 8, kept: VecDeque::new() };
        for (b, f) in blobs {
            r.walk(b, &f, keys)?;
            r.readers.push((b, BlobReader::open(f, h.max_frame_size()).map_err(invalid)?));
        }
        Ok(r)
    }

    fn walk(&mut self, b: u8, f: &File, keys: &Keys) -> io::Result<()> {
        let (h, budget) = (self.h.clone(), self.budget);
        walk_frames(f, &h, keys, budget, |t, off, candidate| self.record(t, b, off, candidate))
    }

    /// A candidate (it may be a frame embedded in a payload, §11.2.1) never
    /// displaces or contradicts a member found by the uninterrupted walk.
    fn record(&mut self, t: &MasterTrailer, b: u8, off: u64, candidate: bool) -> io::Result<()> {
        if t.group_id == 0 {
            return Ok(());
        }
        self.last_group = self.last_group.max(t.group_id);
        let key = gkey(b'G', t.group_id);
        let mut v = self.tab.get(&key)?.unwrap_or_else(|| new_group(t));
        let same = |v: &[u8]| u32::from_le_bytes(v[..4].try_into().unwrap()) == t.frame_quanta && v[4] == t.group_k && v[5] == t.group_m;
        if !candidate && v[6] & SOLID == 0 && !same(&v) {
            v = new_group(t);
        }
        let i = HEAD + t.group_index as usize * MEMBER;
        if !same(&v) || i + MEMBER > v.len() {
            if !candidate { v[6] |= CONFLICT; }
        } else if v[i] == 0 || (!candidate && v[i] == 2) {
            v[i] = if candidate { 2 } else { 1 };
            v[i + 1] = b;
            v[i + 2..i + 10].copy_from_slice(&off.to_le_bytes());
        } else if !candidate {
            v[6] |= CONFLICT;
        }
        if !candidate { v[6] |= SOLID; }
        self.tab.put(&key, &v)?;
        if t.block_type != 1 {
            let mut k = hkey(&t.hash_payload);
            k.extend_from_slice(&t.object_id);
            k.extend_from_slice(&t.logical_offset.to_be_bytes());
            k.extend_from_slice(&t.group_id.to_be_bytes());
            self.tab.put(&k, &[])?;
        }
        Ok(())
    }

    /// Groups with a surviving tail that names this payload hash.
    fn named(&self, prefix: &[u8], limit: usize) -> io::Result<Vec<u32>> {
        self.tab.scan_prefix(prefix)?.take(limit).map(|x| x.map(|(k, _)| u32::from_be_bytes(k[k.len() - 4..].try_into().unwrap()))).collect()
    }

    /// The frame that holds `want`, rebuilt from parity.
    pub(crate) fn find(&mut self, keys: &Keys, want: &Want<'_>) -> io::Result<Option<Vec<u8>>> {
        let id = ekey(&want.hash, want.file_ver, want.offset, want.path);
        if let Some(f) = self.known(keys, &id)? {
            return Ok(Some(f));
        }
        // 1. the frame's own tail survived, only its payload is damaged
        let oid = if self.h.encrypted() { crate::secure::object_id(keys, want.path, want.file_ver) } else { crate::fast::identity_with(self.h.hash_id, want.path, want.file_ver) }.map_err(invalid)?;
        let mut exact = hkey(&want.hash);
        exact.extend_from_slice(&oid);
        exact.extend_from_slice(&want.offset.to_be_bytes());
        let mut own = self.named(&exact, MAX_TWINS)?;
        own.extend(self.named(&hkey(&want.hash), MAX_TWINS)?);
        for g in own {
            self.search(keys, g, true)?;
            if let Some(f) = self.known(keys, &id)? {
                return Ok(Some(f));
            }
        }
        // 2. the groups of neighbouring extents of the same version
        for n in &want.near {
            for g in self.named(&hkey(n), 4)? {
                self.search(keys, g, false)?;
                if let Some(f) = self.known(keys, &id)? {
                    return Ok(Some(f));
                }
            }
        }
        // 3. groups are written in the order of their ids, so the place of the frame in
        // its blob tells about where its group is
        if let (Some(at), true) = (want.at, self.guesses > 0) {
            let mid = (at.clamp(0.0, 1.0) * f64::from(self.last_group)) as u32;
            let mut seen = 0..=0;
            for reach in [32u32, 256, 2048] {
                let range = mid.saturating_sub(reach)..=mid.saturating_add(reach);
                let mut lacking = vec![];
                for x in self.tab.iter(&gkey(b'G', *range.start()))? {
                    let (k, v) = x?;
                    if k[0] != b'G' { break; }
                    let g = u32::from_be_bytes(k[1..5].try_into().unwrap());
                    if g > *range.end() { break; }
                    if !(reach > 32 && seen.contains(&g)) && lacks_data(&v) { lacking.push(g); }
                }
                lacking.sort_by_key(|g| g.abs_diff(mid));
                for g in lacking {
                    self.search(keys, g, false)?;
                    if let Some(f) = self.known(keys, &id)? {
                        // a poor guess is as costly as a wrong one
                        self.guesses -= u32::from(reach > 32);
                        return Ok(Some(f));
                    }
                }
                seen = range;
            }
            self.guesses -= 1;
        }
        // 4. every group that lacks a DATA/PACKED member
        while let Some(from) = self.next {
            let mut found = None;
            for x in self.tab.iter(&gkey(b'G', from))? {
                let (k, v) = x?;
                if k[0] != b'G' {
                    break;
                }
                if lacks_data(&v) {
                    found = Some(u32::from_be_bytes(k[1..5].try_into().unwrap()));
                    break;
                }
            }
            self.next = found.and_then(|g| g.checked_add(1));
            let Some(g) = found else { break };
            self.search(keys, g, false)?;
            if let Some(f) = self.known(keys, &id)? {
                return Ok(Some(f));
            }
        }
        Ok(None)
    }

    /// Whether a read of a live version needed this group.
    pub(crate) fn used(&self, gid: u32) -> io::Result<bool> {
        self.tab.contains(&gkey(b'R', gid))
    }

    /// The rebuilt frame recorded under `id`, from a kept group or rebuilt again.
    fn known(&mut self, keys: &Keys, id: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let Some(v) = self.tab.get(id)? else { return Ok(None) };
        let (gid, index) = (u32::from_be_bytes(v[..4].try_into().unwrap()), v[4] as usize);
        if !self.kept.iter().any(|k| k.0 == gid) {
            let Some(frames) = self.rebuild(keys, gid, false)? else { return Ok(None) };
            self.keep(gid, frames);
        }
        let Some(s) = self.kept.iter_mut().find(|k| k.0 == gid).and_then(|k| k.1.iter_mut().find(|s| s.index() == index)) else { return Ok(None) };
        let raw = s.read()?;
        self.tab.put(&gkey(b'R', gid), &[])?;
        Ok(Some(raw))
    }

    fn keep(&mut self, gid: u32, frames: Vec<Rebuilt>) {
        if self.kept.len() >= KEPT_GROUPS { self.kept.pop_front(); }
        self.kept.push_back((gid, frames));
    }

    /// Rebuild what group `gid` lost and record the extents it holds. `deep`:
    /// a member whose tail is intact is known or suspected to be damaged.
    fn search(&mut self, keys: &Keys, gid: u32, deep: bool) -> io::Result<()> {
        if self.tab.contains(&gkey(b'D', gid))? {
            return Ok(());
        }
        let Some(frames) = self.rebuild(keys, gid, deep)? else {
            if deep { self.tab.put(&gkey(b'D', gid), &[])?; }
            return Ok(());
        };
        let mut frames = frames;
        for s in &mut frames {
            let raw = s.read()?;
            let p = crate::rescue::parse(&self.h, Some(keys), &raw, self.budget).map_err(invalid)?;
            let mut v = gid.to_be_bytes().to_vec();
            v.push(s.index() as u8);
            for (path, ver, off, _) in &p.entries {
                // a PACKED entry holds a whole object; its offset is the place in the frame (§8)
                let off = if p.t.block_type == 2 { 0 } else { *off };
                self.tab.put(&ekey(&p.t.hash_payload, *ver, off, path), &v)?;
            }
        }
        self.tab.put(&gkey(b'D', gid), &[])?;
        self.keep(gid, frames);
        Ok(())
    }

    /// The lost DATA/PACKED members of a group; `None` when nothing is missing
    /// or the survivors do not suffice.
    fn rebuild(&mut self, keys: &Keys, gid: u32, deep: bool) -> io::Result<Option<Vec<Rebuilt>>> {
        let key = gkey(b'G', gid);
        let Some(mut v) = self.tab.get(&key)? else { return Ok(None) };
        if v[6] & CONFLICT != 0 {
            return Ok(None);
        }
        if !deep {
            if !lacks_data(&v) {
                return Ok(None);
            }
            // every surviving member is validated here; a damaged one is an error
            if let Some(f) = self.staged(keys, gid, &v) {
                return Ok(Some(f));
            }
        }
        // drop the members that do not validate completely, then try once more
        let (k, n) = (v[4], v[4] as usize + v[5] as usize);
        let q = u32::from_le_bytes(v[..4].try_into().unwrap());
        for i in 0..n {
            let a = HEAD + i * MEMBER;
            if v[a] == 0 {
                continue;
            }
            let (blob, off) = (v[a + 1], u64::from_le_bytes(v[a + 2..a + 10].try_into().unwrap()));
            let (h, budget) = (&self.h, self.budget);
            let ok = self.readers.iter_mut().find(|r| r.0 == blob).is_some_and(|r| {
                r.1.read_raw_at_bounded(off, h.max_frame_size()).and_then(|f| crate::profile_recovery::verify_member(h, Some(keys), &f, budget)).is_ok_and(|t| {
                    t.group_id == gid && t.frame_quanta == q && t.group_index as usize == i && t.group_k == k && usize::from(t.group_k) + usize::from(t.group_m) == n && (t.block_type == 1) == (i >= k as usize)
                })
            });
            if !ok { v[a] = 0; }
        }
        self.tab.put(&key, &v)?;
        if !lacks_data(&v) {
            return Ok(None);
        }
        Ok(self.staged(keys, gid, &v))
    }

    fn staged(&mut self, keys: &Keys, gid: u32, v: &[u8]) -> Option<Vec<Rebuilt>> {
        let (k, m) = (v[4] as usize, v[5] as usize);
        let members: Vec<_> = (0..k + m)
            .map(|i| {
                let a = HEAD + i * MEMBER;
                (v[a] != 0).then(|| MemberLocation { blob: v[a + 1], offset: u64::from_le_bytes(v[a + 2..a + 10].try_into().unwrap()), resync_candidate: v[a] == 2 })
            })
            .collect();
        if members.iter().flatten().count() < k {
            return None;
        }
        let g = DiscoveredGroup { id: gid, quanta: u32::from_le_bytes(v[..4].try_into().unwrap()), k, m, members, conflict: false };
        crate::profile_recovery::rebuild_group(&self.h, Some(keys), &g, &mut self.readers, &std::env::temp_dir(), self.budget).ok()
    }
}

/// Every frame of a blob whose Prefix and tail are intact: its trailer, its offset
/// and whether it is only a resynchronization candidate. Payloads are read only
/// behind a damaged Prefix or tail, where resynchronization validates completely.
pub(crate) fn walk_frames(f: &File, h: &Header, keys: &Keys, budget: usize, mut each: impl FnMut(&MasterTrailer, u64, bool) -> io::Result<()>) -> io::Result<()> {
    let size = f.metadata()?.len();
    let mut off = 64u64;
    while off < size {
        let Some(t) = tail_at(f, h, off, size)? else { break };
        each(&t, off, false)?;
        off += u64::from(t.frame_quanta) * QUANTUM;
    }
    if off >= size {
        return Ok(());
    }
    let shift = off - 64;
    let mut r = BlobReader::open(Shifted { f: f.try_clone()?, shift, pos: 0 }, h.max_frame_size()).map_err(invalid)?;
    let mut err = None;
    r.scan_recovery_each(
        usize::MAX,
        u64::MAX / 4,
        |h, f| crate::profile_recovery::verify_member(h, Some(keys), f, budget),
        |f, t, _| {
            if err.is_none() {
                err = each(t, f.record.physical_offset + shift, f.resync_candidate || f.overlap_conflict).err();
            }
            Ok(())
        },
    )
    .map_err(invalid)?;
    err.map_or(Ok(()), Err)
}

/// The trailer of the frame at `off` when its Prefix, outer Pre-Trailer CRC and
/// Master Trailer are intact; the payload is not read.
pub(crate) fn tail_at(mut f: &File, h: &Header, off: u64, size: u64) -> io::Result<Option<MasterTrailer>> {
    if size - off < QUANTUM {
        return Ok(None);
    }
    let mut p = [0u8; 16];
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(&mut p)?;
    let Ok(q) = decode_prefix(&p, h) else { return Ok(None) };
    let Ok(end) = frame_end(off, q, size) else { return Ok(None) };
    let len = end - off;
    let mut want = len.min(8192);
    loop {
        let mut b = vec![0u8; usize::try_from(want).map_err(|_| invalid(Error::Overflow))?];
        f.seek(SeekFrom::Start(end - want))?;
        f.read_exact(&mut b)?;
        return match decode_tail(&b, len) {
            Ok(t) if t.validate_context(h, q).is_ok() => Ok(Some(t.trailer)),
            Err(Error::Truncated) if want < len => {
                want = len;
                continue;
            }
            _ => Ok(None),
        };
    }
}
