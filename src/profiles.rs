//! STANDARD single-blob profile snapshots and authenticated transaction mutation.
//! No archive-level parity publication, linked manifests or compaction.
use crate::{baseline::profile_json, core::hex, crypto::derive_keys, fast::*, secure::*, wire::*};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Fast,
    Secure,
}
fn err(_: Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unsupported STASH profile data",
    )
}
fn bad() -> io::Error {
    err(Error::Invalid)
}
fn durable(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(data)?;
    f.sync_all()
}
fn sync(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
fn quoted(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if c < '\u{20}' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn extent_size(max: usize, path: &str) -> io::Result<usize> {
    let n = max.checked_sub(182 + path.len() + 26).ok_or_else(bad)?;
    let n = n / 4096 * 4096;
    if n == 0 {
        return Err(bad());
    }
    Ok(n)
}
/// Fresh archive only: random archive ID, exclusive directory creation and durable
/// allocator upper bounds before any AEAD invocation. Failed directories are never reused.
/// `budget` bounds individual frame and manifest buffers, not process RSS.
pub fn create_profile_snapshot(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    quanta: u32,
    objects: &[(&str, &[u8])],
    budget: usize,
) -> io::Result<()> {
    if objects.len() > 65535 {
        return Err(bad());
    }
    let mut readers: Vec<_> = objects
        .iter()
        .map(|(p, d)| (*p, d.len() as u64, *d))
        .collect();
    let mut streams: Vec<(&str, u64, &mut dyn Read)> = readers
        .iter_mut()
        .map(|(p, n, r)| (*p, *n, r as &mut dyn Read))
        .collect();
    create_profile_snapshot_stream(dir, profile, dek, quanta, &mut streams, budget)
}
/// Fresh archive writer with exact-length streams. Input need not fit in RAM.
/// A failed stream never publishes root.current; failed directories are not reusable.
/// Budget bounds individual buffers, not total process RSS.
pub fn create_profile_snapshot_stream(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    quanta: u32,
    objects: &mut [(&str, u64, &mut dyn Read)],
    budget: usize,
) -> io::Result<()> {
    create_profile_snapshot_impl(dir, profile, dek, quanta, objects, budget, false)
}
/// Explicit single-PACKED-frame attempt for sorted, unique small objects.
/// If the group cannot fit in a frame, routes to normal DATA snapshot creation.
pub fn create_profile_packed_snapshot(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    quanta: u32,
    objects: &[(&str, &[u8])],
    budget: usize,
) -> io::Result<()> {
    if objects.len() > 65535
        || !objects
            .windows(2)
            .all(|p| p[0].0.as_bytes() < p[1].0.as_bytes())
    {
        return Err(bad());
    }
    let max = (quanta as usize).checked_mul(4096).ok_or_else(bad)?;
    let mut need = 180usize;
    for (p, d) in objects {
        validate_path(p.as_bytes()).map_err(err)?;
        need = need
            .checked_add(p.len() + 26)
            .and_then(|v| v.checked_add(d.len()))
            .ok_or_else(bad)?;
    }
    if objects.is_empty() || need > max || need > budget {
        return create_profile_snapshot(dir, profile, dek, quanta, objects, budget);
    }
    let mut readers: Vec<_> = objects
        .iter()
        .map(|(p, d)| (*p, d.len() as u64, *d))
        .collect();
    let mut streams: Vec<(&str, u64, &mut dyn Read)> = readers
        .iter_mut()
        .map(|(p, n, r)| (*p, *n, r as &mut dyn Read))
        .collect();
    create_profile_snapshot_impl(dir, profile, dek, quanta, &mut streams, budget, true)
}
fn create_profile_snapshot_impl(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    quanta: u32,
    objects: &mut [(&str, u64, &mut dyn Read)],
    budget: usize,
    packed: bool,
) -> io::Result<()> {
    let max = (quanta as usize).checked_mul(4096).ok_or_else(bad)?;
    if !(2..=16384).contains(&quanta) || max > budget || objects.len() > 65535 {
        return Err(bad());
    }
    let mut paths = BTreeSet::new();
    let mut count = 0usize;
    let mut metadata_used = 0usize;
    for (p, length, _) in objects.iter() {
        validate_path(p.as_bytes()).map_err(err)?;
        if !paths.insert(*p) {
            return Err(bad());
        }
        let n = if packed {
            1
        } else {
            usize::try_from(length.div_ceil(extent_size(max, p)? as u64).max(1))
                .map_err(|_| bad())?
        };
        if n > 4096 {
            return Err(bad());
        }
        count = count.checked_add(n).ok_or_else(bad)?;
        metadata_used = metadata_used
            .checked_add(p.len() + 128)
            .and_then(|v| v.checked_add(n.checked_mul(64)?))
            .ok_or_else(bad)?;
    }
    if packed {
        count = 1;
    }
    if count > 65536
        || count
            .checked_mul(128)
            .and_then(|n| n.checked_add(metadata_used))
            .ok_or_else(bad)?
            > budget
    {
        return Err(bad());
    }
    let mut id = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    let secure = profile == Profile::Secure;
    let h = Header {
        mode: 0,
        hash_id: if secure { 2 } else { 1 },
        codec_id: if secure { 0 } else { 1 },
        parity_scheme: 0,
        parity_k: 0,
        parity_m: 0,
        blob_count: 1,
        flags: u8::from(secure),
        max_frame_quanta: quanta,
        generation_id: 0,
        archive_id: id,
    };
    fs::create_dir(dir)?;
    let g = dir.join("generation-0000000000000000");
    fs::create_dir(dir.join("alloc"))?;
    fs::create_dir(&g)?;
    for d in ["alloc", "frames", "index", "submanifests"] {
        fs::create_dir(g.join(d))?;
    }
    for (p, kind, limit) in [
        (dir.join("alloc/generation.alloc"), 0, 1),
        (dir.join("alloc/filever.alloc"), 1, objects.len() as u64 + 1),
        (g.join("alloc/manifest.alloc"), 2, objects.len() as u64 + 1),
        (g.join("alloc/blob-00.alloc"), 3, count as u64),
    ] {
        durable(
            &p,
            &AllocState {
                kind,
                blob_ordinal: 0,
                generation_id: 0,
                reserved_through: limit,
                archive_id: id,
            }
            .encode()
            .map_err(err)?,
        )?;
    }
    if secure {
        durable(&dir.join("key.check"), &key_check(dek, &id).map_err(err)?)?;
    }
    sync(&dir.join("alloc"))?;
    sync(&g.join("alloc"))?;
    sync(&g)?;
    sync(dir)?;
    sync(
        dir.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let keys = derive_keys(dek, &id);
    let mut chain = ManifestChain::new(&id, 0, "manifest.jsonl").map_err(err)?;
    let mut blob = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(g.join("frames/blob-00.stash"))?;
    blob.write_all(&h.encode().map_err(err)?)?;
    let mut journal = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(g.join("manifest.jsonl"))?;
    let mut index = Vec::new();
    let mut physical = 64u64;
    if packed {
        let mut logical = Vec::new();
        let mut entries = Vec::new();
        for (i, (path, length, reader)) in objects.iter_mut().enumerate() {
            let start = logical.len();
            let len = usize::try_from(*length).map_err(|_| bad())?;
            let end = start.checked_add(len).ok_or_else(bad)?;
            if end > max {
                return Err(bad());
            }
            logical.resize(end, 0);
            reader.read_exact(&mut logical[start..end])?;
            if reader.read(&mut [0u8; 1])? != 0 {
                return Err(bad());
            }
            entries.push(Entry {
                path,
                offset: start as u64,
                length: *length,
                file_ver: i as u64 + 1,
            });
        }
        let f = crate::profile_packed::build_packed(&h, &keys, 0, &entries, &logical, budget)
            .map_err(err)?;
        let t = decode_frame_tail(&f).map_err(err)?.trailer;
        blob.write_all(&f)?;
        blob.sync_all()?;
        index.push(IndexRecord {
            frame_hash: t.hash_payload,
            physical_offset: 64,
            frame_quanta: t.frame_quanta,
            block_type: 2,
            frame_ordinal: 0,
        });
        for e in entries {
            let loc = format!("[0,\"{}\",\"0\",\"{}\"]", hex(&t.hash_payload), e.length);
            write_add_record(
                &mut journal,
                &mut chain,
                &keys,
                secure,
                e.path,
                e.file_ver,
                &loc,
                budget,
            )?;
        }
    } else {
        for (i, (path, length, reader)) in objects.iter_mut().enumerate() {
            let ver = i as u64 + 1;
            let chunk = extent_size(max, path)?;
            let mut loc = String::new();
            let n = usize::try_from(length.div_ceil(chunk as u64).max(1)).map_err(|_| bad())?;
            let mut data = Vec::new();
            for j in 0..n {
                let off = (j as u64).checked_mul(chunk as u64).ok_or_else(bad)?;
                let size = usize::try_from((*length - off).min(chunk as u64)).map_err(|_| bad())?;
                data.resize(size, 0);
                reader.read_exact(&mut data)?;
                let d = data.as_slice();
                let ordinal = index.len() as u64;
                let f = if secure {
                    build_secure_data(&h, &keys, path, ver, off as u64, ordinal, d, budget)
                        .map_err(err)?
                } else {
                    build_fast_data(&h, path, ver, off as u64, ordinal, d, budget as u64)
                        .map_err(err)?
                };
                let t = decode_frame_tail(&f).map_err(err)?.trailer;
                blob.write_all(&f)?;
                index.push(IndexRecord {
                    frame_hash: t.hash_payload,
                    physical_offset: physical,
                    frame_quanta: t.frame_quanta,
                    block_type: 0,
                    frame_ordinal: ordinal,
                });
                physical = physical.checked_add(f.len() as u64).ok_or_else(bad)?;
                if j > 0 {
                    loc.push(',')
                }
                loc.push_str(&format!(
                    "[0,\"{}\",\"{off}\",\"{}\"]",
                    hex(&t.hash_payload),
                    d.len()
                ));
            }
            if reader.read(&mut [0u8; 1])? != 0 {
                return Err(bad());
            }
            blob.sync_all()?;
            write_add_record(
                &mut journal,
                &mut chain,
                &keys,
                secure,
                path,
                ver,
                &loc,
                budget,
            )?;
        }
    }
    blob.sync_all()?;
    journal.sync_all()?;
    index.sort_by_key(|r| (r.frame_hash, r.physical_offset));
    let mut idx = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(g.join("index/blob-00.idx"))?;
    idx.write_all(
        &IndexHeader {
            generation_id: 0,
            archive_id: id,
            blob_ordinal: 0,
            hash_id: h.hash_id,
            record_count: index.len() as u64,
        }
        .encode()
        .map_err(err)?,
    )?;
    for r in index {
        idx.write_all(&r.encode().map_err(err)?)?;
    }
    idx.sync_all()?;
    for d in ["frames", "index", "submanifests"] {
        sync(&g.join(d))?;
    }
    sync(&g)?;
    durable(
        &dir.join("root.tmp"),
        &Root {
            generation_id: 0,
            archive_id: id,
        }
        .encode(),
    )?;
    fs::rename(dir.join("root.tmp"), dir.join("root.current"))?;
    sync(dir)
}
fn write_add_record(
    journal: &mut File,
    chain: &mut ManifestChain,
    keys: &crate::crypto::Keys,
    secure: bool,
    path: &str,
    ver: u64,
    loc: &str,
    budget: usize,
) -> io::Result<()> {
    let fields = format!(
        "{{\"path\":{},\"file_ver\":\"{ver}\",\"loc\":[{loc}]}}",
        quoted(path)
    );
    let line = if secure {
        chain
            .seal_record(&keys, ver, "ADD_ENC", &fields, budget)
            .map_err(err)?
    } else {
        format!("{{\"seq\":\"{ver}\",\"op\":\"ADD\",{}\n", &fields[1..]).into_bytes()
    };
    if line.len() > 1048577 || line.len() > budget {
        return Err(bad());
    }
    journal.write_all(&line)?;
    journal.sync_all()?;
    Ok(())
}
fn fixed<const N: usize>(p: &Path) -> io::Result<[u8; N]> {
    let mut f = File::open(p)?;
    let mut b = [0; N];
    f.read_exact(&mut b)?;
    if f.read(&mut [0])? != 0 {
        return Err(bad());
    }
    Ok(b)
}
/// A read-only view of a supported single-blob profile archive. Open requires a quiescent archive.
/// No reader lease. Metadata accounting is conservative, not a global RSS bound.
type Location = (u8, [u8; 32], u64, u64);
pub struct ProfileSnapshot {
    objects: std::collections::BTreeMap<String, (u64, Vec<Location>)>,
    blob: File,
    h: Header,
    keys: crate::crypto::Keys,
    index: Vec<IndexRecord>,
    budget: usize,
}
impl ProfileSnapshot {
    pub fn open(
        dir: &Path,
        profile: Profile,
        dek: &[u8; 32],
        budget: usize,
        max_records: usize,
    ) -> io::Result<Self> {
        if max_records == 0
            || max_records > 1000000
            || fs::symlink_metadata(dir.join("policy.hardened")).is_ok()
        {
            return Err(bad());
        }
        let root = Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err)?;
        let g = dir.join(format!("generation-{:016X}", root.generation_id));
        let mut blob = File::open(g.join("frames/blob-00.stash"))?;
        let mut hb = [0; 64];
        blob.read_exact(&mut hb)?;
        let h = Header::decode(&hb).map_err(err)?;
        let secure = profile == Profile::Secure;
        if h.archive_id != root.archive_id
            || h.generation_id != root.generation_id
            || h.blob_count != 1
            || h.parity_scheme != 0
            || h.encrypted() != secure
            || h.hash_id != if secure { 2 } else { 1 }
            || h.codec_id != if secure { 0 } else { 1 }
        {
            return Err(bad());
        }
        let keys = derive_keys(dek, &root.archive_id);
        if secure {
            verify_key_check(dek, &root.archive_id, &fixed::<44>(&dir.join("key.check"))?)
                .map_err(err)?;
        }
        let mut chain = ManifestChain::new(&root.archive_id, root.generation_id, "manifest.jsonl")
            .map_err(err)?;
        let replay = profile_json::replay_profile(BufReader::new(File::open(g.join("manifest.jsonl"))?),secure,&mut chain,&keys,budget,max_records).map_err(err)?;
        let objects=replay.objects;
        let metadata_used=replay.metadata_used;
        let mut idx = File::open(g.join("index/blob-00.idx"))?;
        let mut raw = [0; 64];
        idx.read_exact(&mut raw)?;
        let ih = IndexHeader::decode(&raw).map_err(err)?;
        if ih.archive_id != h.archive_id
            || ih.generation_id != h.generation_id
            || ih.blob_ordinal != 0
            || ih.hash_id != h.hash_id
            || ih.record_count > max_records as u64
            || ih.record_count > blob.metadata()?.len().saturating_sub(64) / 4096
            || ih.file_size().map_err(err)? != idx.metadata()?.len()
        {
            return Err(bad());
        }
        if (ih.record_count as usize)
            .checked_mul(128)
            .and_then(|n| n.checked_add(metadata_used))
            .ok_or_else(bad)?
            > budget
        {
            return Err(bad());
        }
        let mut index = Vec::new();
        let mut offsets = BTreeSet::new();
        for _ in 0..ih.record_count {
            idx.read_exact(&mut raw)?;
            let r = IndexRecord::decode(&raw, &h).map_err(err)?;
            if !offsets.insert(r.physical_offset) {
                return Err(bad());
            }
            index.push(r);
        }
        if !index.windows(2).all(|p| {
            (p[0].frame_hash, p[0].physical_offset) < (p[1].frame_hash, p[1].physical_offset)
        }) {
            return Err(bad());
        }
        Ok(Self {
            objects,
            blob,
            h,
            keys,
            index,
            budget,
        })
    }
    pub fn stat(&self, path: &str) -> Option<crate::baseline::ObjectInfo> {
        let (v, loc) = self.objects.get(path)?;
        let last = loc.last()?;
        Some(crate::baseline::ObjectInfo {
            path: path.to_owned(),
            file_ver: *v,
            length: last.2.checked_add(last.3)?,
        })
    }
    pub fn list(&self) -> Vec<crate::baseline::ObjectInfo> {
        self.objects.keys().filter_map(|p| self.stat(p)).collect()
    }
    /// Output is authenticated per extent; discard partial output on any error.
    pub fn read_range(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        mut out: impl Write,
    ) -> io::Result<()> {
        validate_path(path.as_bytes()).map_err(err)?;
        let size = self.stat(path).ok_or_else(bad)?.length;
        let end = offset.checked_add(length).ok_or_else(bad)?;
        if end > size {
            return Err(bad());
        }
        let (ver, loc) = self.objects.get(path).ok_or_else(bad)?;
        let ver = *ver;
        let h = &self.h;
        let keys = &self.keys;
        let secure = h.encrypted();
        let budget = self.budget;
        let blob = &mut self.blob;
        let index = &self.index;
        for &(b, hash, off, len) in loc {
            let hi = end.min(off.checked_add(len).ok_or_else(bad)?);
            let lo = offset.max(off);
            if lo >= hi && !(size == 0 && len == 0) {
                continue;
            }
            if b != 0 {
                return Err(bad());
            }
            if len > budget as u64 {
                return Err(bad());
            }
            let range = (
                usize::try_from(lo.saturating_sub(off)).map_err(|_| bad())?,
                usize::try_from(hi.saturating_sub(off)).map_err(|_| bad())?,
            );
            let offset = off;
            let lo = index.partition_point(|r| r.frame_hash < hash);
            let hi = index.partition_point(|r| r.frame_hash <= hash);
            let mut found = None;
            for r in &index[lo..hi] {
                let n = u64::from(r.frame_quanta) * 4096;
                if n > budget as u64
                    || r.physical_offset.checked_add(n).ok_or_else(bad)? > blob.metadata()?.len()
                {
                    return Err(bad());
                }
                let mut f = vec![0; n as usize];
                blob.seek(SeekFrom::Start(r.physical_offset))?;
                blob.read_exact(&mut f)?;
                let t = decode_frame_tail(&f).map_err(err)?.trailer;
                if t.hash_payload != hash
                    || t.frame_ordinal != r.frame_ordinal
                    || t.frame_quanta != r.frame_quanta
                    || !matches!(t.block_type, 0 | 2)
                    || r.block_type != t.block_type
                {
                    return Err(bad());
                }
                let inner_for = |entries: &[Entry<'_>]| -> Option<u64> {
                    if t.block_type == 0 {
                        let e = entries.first()?;
                        (e.path == path
                            && e.file_ver == ver
                            && e.offset == offset
                            && e.length == len)
                            .then_some(0)
                    } else if loc.len() == 1 && offset == 0 {
                        entries
                            .iter()
                            .find(|e| e.path == path && e.file_ver == ver && e.length == len)
                            .map(|e| e.offset)
                    } else {
                        None
                    }
                };
                let (data, inner) = if secure {
                    let o = open_frame(h, keys, &f, budget).map_err(err)?;
                    if o.trailer.codec_id != 0 {
                        return Err(bad());
                    }
                    let e = decode_entries(&o.metadata).map_err(err)?;
                    let Some(inner) = inner_for(&e) else { continue };
                    (o.payload, inner)
                } else {
                    let p = parse_plain_frame(&f, h).map_err(err)?;
                    let data = decode_fast_member(h, &f, budget as u64).map_err(err)?;
                    let Some(inner) = inner_for(&p.entries) else {
                        continue;
                    };
                    (data, inner)
                };
                let first = usize::try_from(inner).map_err(|_| bad())?;
                let last =
                    usize::try_from(inner.checked_add(len).ok_or_else(bad)?).map_err(|_| bad())?;
                let object = data.get(first..last).ok_or_else(bad)?;
                if (t.block_type == 0 && data.len() as u64 != len) || found.is_some() {
                    return Err(bad());
                }
                found = Some(object.get(range.0..range.1).ok_or_else(bad)?.to_vec());
            }
            let data = found.ok_or_else(bad)?;
            out.write_all(&data)?;
        }
        Ok(())
    }
}
/// Compatibility wrapper: complete owned object must fit the supplied budget.
pub fn extract_profile(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    path: &str,
    budget: usize,
    max_records: usize,
) -> io::Result<Vec<u8>> {
    let mut s = ProfileSnapshot::open(dir, profile, dek, budget, max_records)?;
    let n = s.stat(path).ok_or_else(bad)?.length;
    if n > budget as u64 {
        return Err(bad());
    }
    let mut out = Vec::new();
    s.read_range(path, 0, n, &mut out)?;
    Ok(out)
}

// Restored RS.6K/L: strict single-generation, single-blob mutation path.
// A torn physical tail is refused; no implicit truncation or nonce recycling.
fn replace_durable(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("restore.tmp");
    match fs::remove_file(&tmp) { Ok(())=>{}, Err(e) if e.kind()==io::ErrorKind::NotFound=>{}, Err(e)=>return Err(e) }
    durable(&tmp,bytes)?;
    fs::rename(&tmp,path)?;
    sync(path.parent().ok_or_else(bad)?)
}
fn allocator(path:&Path,h:&Header,kind:u8)->io::Result<AllocState>{
    let a=AllocState::decode(&fixed::<64>(path)?).map_err(err)?;
    if a.kind!=kind || a.archive_id!=h.archive_id || a.generation_id!=if kind<2{0}else{h.generation_id} || a.blob_ordinal!=0 {return Err(bad())}
    Ok(a)
}
fn extend_allocator(path:&Path,a:&mut AllocState,count:u64)->io::Result<u64>{
    let start=a.reserved_through;
    let end=start.checked_add(count).ok_or_else(bad)?;
    let block=if matches!(a.kind,0|4){256}else{65536};
    while a.reserved_through<end {
        a.reserved_through=a.reserved_through.saturating_add(block).min(end);
        replace_durable(path,&a.encode().map_err(err)?)?;
    }
    Ok(start)
}
struct Mutation {
    _lock:File, g:std::path::PathBuf, h:Header, keys:crate::crypto::Keys,
    chain:ManifestChain, replay:profile_json::ProfileReplay,
    index:Vec<IndexRecord>, va:AllocState, ma:AllocState, ba:AllocState,
    vp:std::path::PathBuf, mp:std::path::PathBuf, bp:std::path::PathBuf,
    budget:usize,max:usize, physical:u64,
}
impl Mutation {
 fn open(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max:usize)->io::Result<Self>{
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    // Validate all live references using existing snapshot reader before mutation.
    let mut snap=ProfileSnapshot::open(dir,profile,dek,budget,max)?;
    if snap.h.generation_id!=0 || snap.h.mode!=0 || snap.h.max_frame_size()>64*1024*1024{return Err(bad())}
    for e in fs::read_dir(dir)? {let e=e?;let n=e.file_name();if n.to_string_lossy().starts_with("generation-") && n!="generation-0000000000000000"{return Err(bad())}}
    for obj in snap.list(){snap.read_range(&obj.path,0,obj.length,io::sink())?;}
    let h=snap.h.clone(); let keys=derive_keys(dek,&h.archive_id);
    let g=dir.join("generation-0000000000000000");
    let mut chain=ManifestChain::new(&h.archive_id,0,"manifest.jsonl").map_err(err)?;
    let replay=profile_json::replay_profile(BufReader::new(File::open(g.join("manifest.jsonl"))?),h.encrypted(),&mut chain,&keys,budget,max).map_err(err)?;
    let vp=dir.join("alloc/filever.alloc");let mp=g.join("alloc/manifest.alloc");let bp=g.join("alloc/blob-00.alloc");
    let ga=allocator(&dir.join("alloc/generation.alloc"),&h,0)?;let va=allocator(&vp,&h,1)?;let ma=allocator(&mp,&h,2)?;let ba=allocator(&bp,&h,3)?;
    if ga.reserved_through==0 || va.reserved_through==0 || ma.reserved_through==0 || replay.max_ver.is_some_and(|v|v>=va.reserved_through) || replay.last_seq>=ma.reserved_through{return Err(bad())}
    // Scan the full physical blob, including unindexed orphan frames after a crash.
    let mut f=File::open(g.join("frames/blob-00.stash"))?;let end=f.metadata()?.len();let mut physical=64;let mut index=Vec::new();let mut ordinals=BTreeSet::new();
    while physical<end {
        if index.len()>=max || replay.metadata_used.checked_add((index.len()+1).checked_mul(192).ok_or_else(bad)?).ok_or_else(bad)?>budget{return Err(bad())}
        f.seek(SeekFrom::Start(physical))?;let mut prefix=[0;16];f.read_exact(&mut prefix)?;let q=decode_prefix(&prefix,&h).map_err(err)?;let next=frame_end(physical,q,end).map_err(err)?;let n=usize::try_from(next-physical).map_err(|_|bad())?;if n>budget{return Err(bad())}
        let mut frame=vec![0;n];frame[..16].copy_from_slice(&prefix);f.read_exact(&mut frame[16..])?;
        let t=crate::profile_recovery::verify_member(&h,Some(&keys),&frame,budget).map_err(err)?;
        if !matches!(t.block_type,0|2)||t.group_id!=0||t.frame_ordinal>=ba.reserved_through||!ordinals.insert(t.frame_ordinal){return Err(bad())}
        if h.encrypted() && frame.get(16..28)!=Some(&frame_nonce(0,0,t.frame_ordinal).map_err(err)?){return Err(bad())}
        let max_ver=if h.encrypted(){let o=open_frame(&h,&keys,&frame,budget).map_err(err)?;decode_entries(&o.metadata).map_err(err)?.iter().map(|e|e.file_ver).max()}else{parse_plain_frame(&frame,&h).map_err(err)?.entries.iter().map(|e|e.file_ver).max()};
        if max_ver.is_some_and(|v|v>=va.reserved_through){return Err(bad())}
        index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:physical,frame_quanta:q,block_type:t.block_type,frame_ordinal:t.frame_ordinal});physical=next;
    }
    if physical!=end{return Err(bad())}
    // Every existing index record must match an actually verified physical frame.
    let mut by_offset=std::collections::BTreeMap::new();for r in &index{by_offset.insert(r.physical_offset,r);}
    for r in &snap.index {if by_offset.get(&r.physical_offset).is_none_or(|v|v.encode().ok()!=r.encode().ok()){return Err(bad())}}
    drop(by_offset);drop(snap);
    Ok(Self{_lock:lock,g,h,keys,chain,replay,index,va,ma,ba,vp,mp,bp,budget,max,physical})
 }
 fn preflight(&self,lines:usize,extents:usize,path:&str)->io::Result<()> {
    let records=lines.checked_add(self.replay.open.len()).ok_or_else(bad)?;
    if records>self.max.saturating_sub(self.replay.records)||extents>self.max.saturating_sub(self.replay.extent_records)||extents>self.max.saturating_sub(self.index.len()){return Err(bad())}
    let needed=self.replay.metadata_used.checked_add(records.checked_mul(128).ok_or_else(bad)?).and_then(|n|n.checked_add(path.len().checked_mul(3)?)).and_then(|n|n.checked_add(extents.checked_mul(64)?)).and_then(|n|n.checked_add(self.index.len().checked_add(extents)?.checked_mul(192)?)).ok_or_else(bad)?;
    if needed>self.budget{return Err(bad())} Ok(())
 }
 fn record(&mut self,journal:&mut File,seq:u64,op:&str,fields:&str)->io::Result<()> {
    let line=if self.h.encrypted(){self.chain.seal_record(&self.keys,seq,&format!("{op}_ENC"),fields,self.budget).map_err(err)?}else{format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",{}\n",&fields[1..]).into_bytes()};
    if line.len()>self.budget||line.len()>1048577{return Err(bad())} journal.write_all(&line)
 }
 fn close_pending(&mut self,journal:&mut File,seq:&mut u64)->io::Result<()> {
    for tx in std::mem::take(&mut self.replay.open){self.record(journal,*seq,"ADD_ABORT",&format!("{{\"tx_id\":\"{tx}\"}}"))?;*seq=seq.checked_add(1).ok_or_else(bad)?;}journal.sync_all()
 }
 fn publish_index(&mut self)->io::Result<()> {
    self.index.sort_by_key(|r|(r.frame_hash,r.physical_offset));
    let h=IndexHeader{generation_id:0,archive_id:self.h.archive_id,blob_ordinal:0,hash_id:self.h.hash_id,record_count:self.index.len() as u64};
    let mut data=h.encode().map_err(err)?.to_vec();for r in &self.index{data.extend_from_slice(&r.encode().map_err(err)?);}
    replace_durable(&self.g.join("index/blob-00.idx"),&data)
 }
}
/// Streaming authenticated transaction append. Only a clean STANDARD generation 0,
/// single blob, no parity or linked manifests. Partial output can remain orphaned.
pub fn append_profile_transaction_observed(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,length:u64,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize,mut observe:impl FnMut(crate::core::AppendStage)->io::Result<()>)->io::Result<u64>{
    use crate::core::AppendStage;
    validate_path(path.as_bytes()).map_err(err)?;if !(1..=4096).contains(&batch_size){return Err(bad())}
    let mut m=Mutation::open(dir,profile,dek,budget,max_records)?;
    let chunk=extent_size(usize::try_from(m.h.max_frame_size()).map_err(|_|bad())?,path)?;
    let n=usize::try_from(length.div_ceil(chunk as u64).max(1)).map_err(|_|bad())?;if n>4096{return Err(bad())}
    let batches=n.div_ceil(batch_size);let lines=batches.checked_add(2).ok_or_else(bad)?;
    m.preflight(lines,n,path)?;
    // Bound a worst-case encoded extent record before burning IDs or writing data.
    let worst=batch_size.min(n).checked_mul(128).and_then(|v|v.checked_add(path.len().checked_mul(6)?)).and_then(|v|v.checked_add(512)).ok_or_else(bad)?;
    if worst.checked_mul(2).ok_or_else(bad)?>budget.min(1048576){return Err(bad())}
    let manifest_count = u64::try_from(lines.checked_add(m.replay.open.len()).ok_or_else(bad)?).map_err(|_| bad())?;
    let frame_count = u64::try_from(n).map_err(|_| bad())?;
    // Preflight ALL namespaces before the first durable reservation. In particular,
    // a valid exclusive bound of 2^56 is exhausted, not a usable frame ordinal.
    m.va.reserved_through.checked_add(1).ok_or_else(bad)?;
    m.ma.reserved_through.checked_add(manifest_count).ok_or_else(bad)?;
    let frame_limit = m.ba.reserved_through.checked_add(frame_count).ok_or_else(bad)?;
    if m.h.encrypted() && frame_limit > (1u64 << 56) { return Err(bad()); }
    let ver=extend_allocator(&m.vp,&mut m.va,1)?;
    let mut seq=extend_allocator(&m.mp,&mut m.ma,manifest_count)?;
    let start=extend_allocator(&m.bp,&mut m.ba,frame_count)?;
    observe(AppendStage::VersionReserved)?;
    let mut journal=OpenOptions::new().append(true).open(m.g.join("manifest.jsonl"))?;
    m.close_pending(&mut journal,&mut seq)?;
    let mut blob=OpenOptions::new().append(true).open(m.g.join("frames/blob-00.stash"))?;
    let mut locs=Vec::new();let mut buf=Vec::new();
    for j in 0..n {
        let off=(j as u64).checked_mul(chunk as u64).ok_or_else(bad)?;let size=usize::try_from((length-off).min(chunk as u64)).map_err(|_|bad())?;buf.resize(size,0);reader.read_exact(&mut buf)?;
        let ordinal=start+j as u64;
        let frame=if m.h.encrypted(){build_secure_data(&m.h,&m.keys,path,ver,off,ordinal,&buf,budget).map_err(err)?}else{build_fast_data(&m.h,path,ver,off,ordinal,&buf,budget as u64).map_err(err)?};
        let t=decode_frame_tail(&frame).map_err(err)?.trailer;blob.write_all(&frame)?;
        m.index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:m.physical,frame_quanta:t.frame_quanta,block_type:0,frame_ordinal:ordinal});m.physical=m.physical.checked_add(frame.len() as u64).ok_or_else(bad)?;
        locs.push(format!("[0,\"{}\",\"{off}\",\"{size}\"]",hex(&t.hash_payload)));
    }
    if reader.read(&mut[0])?!=0{return Err(bad())}
    blob.sync_all()?;observe(AppendStage::FramesDurable)?;m.publish_index()?;
    let mut random=[0;16];File::open("/dev/urandom")?.read_exact(&mut random)?;let tx=hex(&random);
    m.record(&mut journal,seq,"ADD_BEGIN",&format!("{{\"path\":{},\"file_ver\":\"{ver}\",\"tx_id\":\"{tx}\"}}",quoted(path)))?;seq+=1;
    for (i,batch) in locs.chunks(batch_size).enumerate(){m.record(&mut journal,seq,"ADD_EXTENT",&format!("{{\"tx_id\":\"{tx}\",\"extent_sequence\":{i},\"loc\":[{}]}}",batch.join(",")))?;seq+=1;}
    journal.sync_all()?;observe(AppendStage::TransactionStaged)?;
    m.record(&mut journal,seq,"ADD_COMMIT",&format!("{{\"tx_id\":\"{tx}\",\"extent_record_count\":{batches},\"extent_count\":{n}}}"))?;
    observe(AppendStage::ManifestAppended)?;journal.sync_all()?;observe(AppendStage::ManifestDurable)?;Ok(ver)
}
pub fn append_profile_transaction(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,length:u64,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize)->io::Result<u64>{
    append_profile_transaction_observed(dir,profile,dek,path,length,reader,budget,max_records,batch_size,|_|Ok(()))
}
pub fn append_profile(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,data:&[u8],budget:usize,max_records:usize)->io::Result<u64>{
    append_profile_transaction(dir,profile,dek,path,data.len() as u64,&mut &data[..],budget,max_records,16)
}
pub fn delete_profile(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,budget:usize,max_records:usize)->io::Result<()> {
    validate_path(path.as_bytes()).map_err(err)?;let mut m=Mutation::open(dir,profile,dek,budget,max_records)?;
    let ver=m.replay.objects.get(path).ok_or_else(bad)?.0;m.preflight(1,0,path)?;
    let mut seq=extend_allocator(&m.mp,&mut m.ma,(1+m.replay.open.len()) as u64)?;
    let mut journal=OpenOptions::new().append(true).open(m.g.join("manifest.jsonl"))?;m.close_pending(&mut journal,&mut seq)?;
    m.record(&mut journal,seq,"DEL",&format!("{{\"path\":{},\"file_ver\":\"{ver}\"}}",quoted(path)))?;journal.sync_all()
}
