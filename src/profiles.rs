//! Fresh, single-blob STANDARD DATA snapshots. No append, parity or compaction.
use crate::{baseline::profile_json, core::hex, crypto::derive_keys, fast::*, secure::*, wire::*};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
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
    let max = (quanta as usize).checked_mul(4096).ok_or_else(bad)?;
    if !(2..=16384).contains(&quanta) || max > budget || objects.len() > 65535 {
        return Err(bad());
    }
    let mut paths = BTreeSet::new();
    let mut count = 0usize;
    for (p, d) in objects {
        validate_path(p.as_bytes()).map_err(err)?;
        if !paths.insert(*p) {
            return Err(bad());
        }
        let n = d.len().div_ceil(extent_size(max, p)?).max(1);
        if n > 4096 {
            return Err(bad());
        }
        count = count.checked_add(n).ok_or_else(bad)?;
    }
    if count > 65536 {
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
    for (i, (path, data)) in objects.iter().enumerate() {
        let ver = i as u64 + 1;
        let chunk = extent_size(max, path)?;
        let mut loc = String::new();
        let n = data.len().div_ceil(chunk).max(1);
        for j in 0..n {
            let off = j * chunk;
            let d = &data[off..(off + chunk).min(data.len())];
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
        blob.sync_all()?;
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
fn fixed<const N: usize>(p: &Path) -> io::Result<[u8; N]> {
    let mut f = File::open(p)?;
    let mut b = [0; N];
    f.read_exact(&mut b)?;
    if f.read(&mut [0])? != 0 {
        return Err(bad());
    }
    Ok(b)
}
/// Read an immutable fresh snapshot. Index candidates are checked against authenticated
/// metadata and payload. Returns an owned object, bounded by `budget`.
pub fn extract_profile(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    path: &str,
    budget: usize,
    max_records: usize,
) -> io::Result<Vec<u8>> {
    validate_path(path.as_bytes()).map_err(err)?;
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
    let mut chain =
        ManifestChain::new(&root.archive_id, root.generation_id, "manifest.jsonl").map_err(err)?;
    let mut journal = BufReader::new(File::open(g.join("manifest.jsonl"))?);
    let mut line = Vec::new();
    let mut target = None;
    let mut seen = BTreeSet::new();
    let mut versions = BTreeSet::new();
    let mut records = 0;
    let mut last = 0;
    loop {
        line.clear();
        let n = journal
            .by_ref()
            .take((budget.min(1048577) + 1) as u64)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        records += 1;
        if n > budget || n > 1048577 || records > max_records {
            return Err(bad());
        }
        let raw = line.strip_suffix(b"\n").ok_or_else(bad)?;
        let (p, v, loc) = if secure {
            let (_, op, plain) = chain.open_record(&keys, &line, budget).map_err(err)?;
            if op != "ADD_ENC" {
                return Err(bad());
            }
            profile_json::add(&plain, true).map_err(err)?
        } else {
            let seq = profile_json::plain_seq(raw).map_err(err)?;
            if seq <= last {
                return Err(bad());
            }
            last = seq;
            profile_json::add(raw, false).map_err(err)?
        };
        if !seen.insert(p.clone()) || !versions.insert(v) {
            return Err(bad());
        }
        if p == path {
            target = Some((v, loc));
        }
    }
    let (ver, loc) = target.ok_or_else(bad)?;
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
    if !index
        .windows(2)
        .all(|p| (p[0].frame_hash, p[0].physical_offset) < (p[1].frame_hash, p[1].physical_offset))
    {
        return Err(bad());
    }
    let mut out = Vec::new();
    for (b, hash, offset, len) in loc {
        if b != 0 || offset != out.len() as u64 || len > budget.saturating_sub(out.len()) as u64 {
            return Err(bad());
        }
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
                || t.block_type != 0
                || r.block_type != 0
            {
                return Err(bad());
            }
            let data = if secure {
                let o = open_frame(&h, &keys, &f, budget).map_err(err)?;
                if o.trailer.codec_id != 0 {
                    return Err(bad());
                }
                let e = decode_entries(&o.metadata).map_err(err)?;
                if e[0].path != path
                    || e[0].file_ver != ver
                    || e[0].offset != offset
                    || e[0].length != len
                {
                    continue;
                }
                o.payload
            } else {
                let p = parse_plain_frame(&f, &h).map_err(err)?;
                let e = p.entries[0];
                if e.path != path || e.file_ver != ver || e.offset != offset || e.length != len {
                    continue;
                }
                decode_fast_data(&h, &f, budget as u64).map_err(err)?
            };
            if data.len() as u64 != len || found.is_some() {
                return Err(bad());
            }
            found = Some(data);
        }
        out.extend_from_slice(&found.ok_or_else(bad)?);
    }
    Ok(out)
}
