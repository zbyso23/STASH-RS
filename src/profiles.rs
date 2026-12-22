//! STANDARD profile snapshots and authenticated transaction mutation.
//! No compaction or HARDENED anchor publication.
/// `map_err(err!())`: with STASH_RS_TRACE set, the failing line is printed.
macro_rules! err {
    () => {
        |e| err_at(e, line!())
    };
}
use crate::{baseline::profile_json, core::hex, crypto::derive_keys, fast::*, secure::*, wire::*};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Fast,
    Secure,
    /// SHA-256 / STORE / no encryption (§5.2), through the profile engine
    /// with every allocator of §2.1.3 (kinds 2 and 3 included).
    Baseline,
    /// Any wire-legal hash x compression x encryption combination. Named
    /// profiles are presets; readers decide from wire fields (§5.2).
    Custom(Codecs),
}
/// Header data-processing fields: `hash_id` 1 BLAKE3 / 2 SHA-256,
/// `codec_id` 0 STORE / 1 ZSTD_FAST / 2 ZSTD_DEFAULT / 3 ZSTD_DENSE,
/// and the ENCRYPTED flag (AES-256-GCM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Codecs {
    pub hash_id: u8,
    pub codec_id: u8,
    pub encrypted: bool,
}
impl Profile {
    pub fn codecs(self) -> Codecs {
        match self {
            Profile::Fast => Codecs { hash_id: 1, codec_id: 1, encrypted: false },
            Profile::Secure => Codecs { hash_id: 2, codec_id: 0, encrypted: true },
            Profile::Baseline => Codecs { hash_id: 2, codec_id: 0, encrypted: false },
            Profile::Custom(c) => c,
        }
    }
    /// The named profile, or `Custom`, of a header.
    pub fn of_header(h: &Header) -> Self {
        Self::of_codecs(Codecs { hash_id: h.hash_id, codec_id: h.codec_id, encrypted: h.encrypted() })
    }
    /// The named profile with exactly these codecs, else `Custom`.
    pub fn of_codecs(c: Codecs) -> Self {
        [Profile::Baseline, Profile::Fast, Profile::Secure].into_iter().find(|p| p.codecs() == c).unwrap_or(Profile::Custom(c))
    }
    /// Read the current generation's header (no key needed) and return its profile.
    pub fn detect(dir: &Path) -> io::Result<Self> {
        let root = Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err!())?;
        let mut h = None;
        for b in 0..=254u8 {
            let mut hb = [0; 64];
            if File::open(dir.join(format!("generation-{:016X}/frames/blob-{b:02X}.stash", root.generation_id))).and_then(|mut f| f.read_exact(&mut hb)).is_ok() {
                if let Ok(x) = Header::decode(&hb) { h = Some(x); break; }
            }
        }
        let h = h.ok_or_else(bad)?;
        if h.archive_id != root.archive_id || h.generation_id != root.generation_id {
            return Err(bad());
        }
        Ok(Self::of_header(&h))
    }
    pub(crate) fn matches(self, h: &Header) -> bool {
        let c = self.codecs();
        h.hash_id == c.hash_id && h.codec_id == c.codec_id && h.encrypted() == c.encrypted
    }
}

/// Fresh DATA snapshot layout. Linked manifests are immutable and use one
/// generation-global sequence namespace. Blob placement is round robin.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ProfileLayout { pub blob_count:u8, pub linked_manifest:bool }
/// Parity configuration for fresh DATA snapshots. Every group survives one blob loss.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct ProfileParity { pub scheme:u8, pub k:u8, pub m:u8 }
impl Default for ProfileLayout { fn default()->Self { Self{blob_count:1,linked_manifest:false} } }
fn err_at(e: Error, line: u32) -> io::Error {
    if std::env::var_os("STASH_RS_TRACE").is_some() {
        eprintln!("stash-rs trace: {e:?} at src/profiles.rs:{line}");
    }
    io::Error::new(io::ErrorKind::InvalidData, "invalid or unsupported STASH profile data")
}
#[track_caller]
fn err(_e: Error) -> io::Error {
    if std::env::var_os("STASH_RS_TRACE").is_some() {
        eprintln!("stash-rs trace: {_e:?} at {}", std::panic::Location::caller());
    }
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unsupported STASH profile data",
    )
}
#[track_caller]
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
    create_profile_snapshot_stream_layout(dir,profile,dek,quanta,objects,budget,ProfileLayout::default())
}
/// Fresh multi-blob DATA snapshot, optionally using an immutable linked manifest.
pub fn create_profile_snapshot_stream_layout(
    dir:&Path,profile:Profile,dek:&[u8;32],quanta:u32,
    objects:&mut [(&str,u64,&mut dyn Read)],budget:usize,layout:ProfileLayout,
)->io::Result<()> {
    create_profile_snapshot_impl(dir,profile,dek,quanta,objects,budget,false,layout,None,65536)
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
    create_profile_packed_snapshot_limited(dir,profile,dek,quanta,objects,budget,65536,ProfileLayout::default(),None)
}
pub(crate) fn create_profile_packed_snapshot_limited(
    dir: &Path, profile: Profile, dek: &[u8;32], quanta: u32,
    objects: &[(&str,&[u8])], budget: usize, max_records: usize, layout:ProfileLayout, parity:Option<ProfileParity>,
) -> io::Result<()> {
    if objects.len() > 65535
        || !objects
            .windows(2)
            .all(|p| p[0].0.as_bytes() < p[1].0.as_bytes())
    {
        return Err(bad());
    }
    let max = (quanta as usize).checked_mul(4096).ok_or_else(bad)?;
    let mut need = 180usize + if parity.is_some(){112}else{0};
    for (p, d) in objects {
        validate_path(p.as_bytes()).map_err(err!())?;
        need = need
            .checked_add(p.len() + 26)
            .and_then(|v| v.checked_add(d.len()))
            .ok_or_else(bad)?;
    }
    let packed = !objects.is_empty() && need <= max && need <= budget;
    let mut readers: Vec<_> = objects
        .iter()
        .map(|(p, d)| (*p, d.len() as u64, *d))
        .collect();
    let mut streams: Vec<(&str, u64, &mut dyn Read)> = readers
        .iter_mut()
        .map(|(p, n, r)| (*p, *n, r as &mut dyn Read))
        .collect();
    create_profile_snapshot_impl(dir, profile, dek, quanta, &mut streams, budget, packed,layout,parity,max_records)
}
/// Pack one sorted group into a short parity group; fall back to DATA when too large.
pub fn create_profile_packed_parity_snapshot(dir:&Path,profile:Profile,dek:&[u8;32],quanta:u32,objects:&[(&str,&[u8])],budget:usize,layout:ProfileLayout,parity:ProfileParity)->io::Result<()> {
    create_profile_packed_snapshot_limited(dir,profile,dek,quanta,objects,budget,65536,layout,Some(parity))
}
/// Fresh multi-blob DATA snapshot with parity; group and nonce reservations
/// are durable before the first group is constructed. Groups never cross object boundaries.
pub fn create_profile_parity_snapshot(
    dir:&Path,profile:Profile,dek:&[u8;32],quanta:u32,
    objects:&mut [(&str,u64,&mut dyn Read)],budget:usize,layout:ProfileLayout,parity:ProfileParity,
)->io::Result<()> {
    create_profile_snapshot_impl(dir,profile,dek,quanta,objects,budget,false,layout,Some(parity),65536)
}
pub(crate) fn create_profile_snapshot_impl(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    quanta: u32,
    objects: &mut [(&str, u64, &mut dyn Read)],
    budget: usize,
    packed: bool,
    layout: ProfileLayout,
    parity: Option<ProfileParity>,
    max_records: usize,
) -> io::Result<()> {
    create_profile_snapshot_mode(dir,profile,dek,quanta,objects,budget,packed,layout,parity,max_records,None,&mut |_|Ok(()))
}
/// Options of an empty archive (Go `stash create`): every R11 geometry the
/// profile writer can later append to.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct EmptyArchive { pub max_frame_quanta:u32, pub fixed:bool, pub blob_count:u8, pub parity:Option<ProfileParity> }
/// Create an empty archive (root, allocators of every kind, empty manifest and
/// indexes, key.check when encrypted). Unlike the snapshot creators this allows
/// VARIABLE parity and configurations where blob-loss-tolerant placement is
/// impossible; `blob_loss_tolerant` reports the latter (§7.4 MUST report).
pub fn create_profile_empty(dir:&Path,profile:Profile,dek:&[u8;32],o:EmptyArchive,budget:usize)->io::Result<()>{
    create_profile_empty_with(dir,profile,dek,o,budget,&mut |_|Ok(()))
}
/// `before_root` runs when generation 0 is complete and durable, before the
/// archive becomes current (§2.1.2.1: the anchor is created here).
pub(crate) fn create_profile_empty_with(dir:&Path,profile:Profile,dek:&[u8;32],o:EmptyArchive,budget:usize,before_root:&mut dyn FnMut(&Root)->io::Result<()>)->io::Result<()>{
    create_profile_snapshot_mode(dir,profile,dek,o.max_frame_quanta,&mut [],budget,false,ProfileLayout{blob_count:o.blob_count,linked_manifest:false},o.parity,65536,Some(u8::from(o.fixed)),before_root)
}
/// §7.4: false when no placement can keep every group within group_m members per blob.
pub fn blob_loss_tolerant(blob_count:u8,parity:ProfileParity)->bool{
    (parity.k as usize+parity.m as usize).div_ceil(blob_count.max(1) as usize)<=parity.m as usize
}
#[allow(clippy::too_many_arguments)]
fn create_profile_snapshot_mode(
    dir: &Path,
    profile: Profile,
    dek: &[u8; 32],
    quanta: u32,
    objects: &mut [(&str, u64, &mut dyn Read)],
    budget: usize,
    packed: bool,
    layout: ProfileLayout,
    parity: Option<ProfileParity>,
    max_records: usize,
    mode: Option<u8>,
    before_root: &mut dyn FnMut(&Root)->io::Result<()>,
) -> io::Result<()> {
    let max = (quanta as usize).checked_mul(4096).ok_or_else(bad)?;
    if !(2..=16384).contains(&quanta) || max > budget || objects.len() > 65535 || layout.blob_count==0 {
        return Err(bad());
    }
    let c = profile.codecs();
    let secure = c.encrypted;
    let empty=mode.is_some();
    if empty&&!objects.is_empty(){return Err(bad());}
    let mut h = Header { mode:mode.unwrap_or(u8::from(parity.is_some())), hash_id:c.hash_id, codec_id:c.codec_id,
        parity_scheme:parity.map_or(0,|p|p.scheme),parity_k:parity.map_or(0,|p|p.k),parity_m:parity.map_or(0,|p|p.m),
        blob_count:layout.blob_count,flags:u8::from(secure),max_frame_quanta:quanta,generation_id:0,archive_id:[0;32] };
    h.validate().map_err(err!())?;
    if parity.is_some(){if empty{check_parity_geometry(&h,budget)?}else{check_parity_creation(&h,budget)?}}
    let mut counts=vec![0usize;layout.blob_count as usize];let mut groups=0usize;
    let mut paths = BTreeSet::new();
    let mut count = 0usize;
    let mut metadata_used = 0usize;
    for (p, length, _) in objects.iter() {
        validate_path(p.as_bytes()).map_err(err!())?;
        if !paths.insert(*p) {
            return Err(bad());
        }
        let n = if packed {
            1
        } else {
            usize::try_from(length.div_ceil(profile_chunk(&h,p)? as u64).max(1))
                .map_err(|_| bad())?
        };
        if n > 4096 {
            return Err(bad());
        }
        count = count.checked_add(n).ok_or_else(bad)?;
        if parity.is_some() && !packed{let (g,cs)=parity_counts(&h,n)?;groups=groups.checked_add(g).ok_or_else(bad)?;
            for (dst,src) in counts.iter_mut().zip(cs){*dst=dst.checked_add(src).ok_or_else(bad)?;}}

        metadata_used = metadata_used
            .checked_add(p.len() + 128)
            .and_then(|v| v.checked_add(n.checked_mul(64)?))
            .ok_or_else(bad)?;
    }
    if packed {
        count = 1;
        if parity.is_some(){(groups,counts)=parity_counts(&h,1)?;}
    }
    if parity.is_some(){count=counts.iter().try_fold(0usize,|a,b|a.checked_add(*b)).ok_or_else(bad)?;}
    if max_records == 0 || count > max_records.min(65536)
        || objects.len().checked_add(usize::from(layout.linked_manifest)).ok_or_else(bad)? > max_records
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
    h.archive_id=id;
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
        (g.join("alloc/manifest.alloc"), 2, objects.len() as u64 + 1 + u64::from(layout.linked_manifest)),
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
            .map_err(err!())?,
        )?;
    }
    for b in 0..layout.blob_count {
        let reserved=if parity.is_some(){counts[b as usize]}else{assigned_count(count,layout.blob_count,b)} as u64;
        durable(&g.join(format!("alloc/blob-{b:02X}.alloc")),&AllocState{kind:3,blob_ordinal:b,generation_id:0,reserved_through:reserved,archive_id:id}.encode().map_err(err!())?)?;
    }
    if parity.is_some(){durable(&g.join("alloc/groups.alloc"),&AllocState{kind:4,blob_ordinal:0,generation_id:0,reserved_through:groups as u64+1,archive_id:id}.encode().map_err(err!())?)?;}
    if secure {
        durable(&dir.join("key.check"), &key_check(dek, &id).map_err(err!())?)?;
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
    let manifest_path=if layout.linked_manifest{"submanifests/snapshot.jsonl"}else{"manifest.jsonl"};
    let mut chain = ManifestChain::new(&id, 0, manifest_path).map_err(err!())?;
    let mut blobs=Vec::new();
    let mut indices=Vec::new();
    let mut physical=vec![64u64;layout.blob_count as usize];
    for b in 0..layout.blob_count {
        let mut blob=OpenOptions::new().write(true).create_new(true).open(g.join(format!("frames/blob-{b:02X}.stash")))?;
        blob.write_all(&h.encode().map_err(err!())?)?;
        blobs.push(blob);indices.push(Vec::new());
    }
    let mut journal = OpenOptions::new().write(true).create_new(true).open(g.join(manifest_path))?;
    let mut frame_number=0usize;
    if packed {
        let mut logical = crate::crypto::SecretBytes::new(Vec::new());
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
        let group_id=u32::from(parity.is_some());
        let f = crate::profile_packed::build_packed(&h, &keys, 0, group_id, &entries, &logical, budget)
            .map_err(err!())?;
        let t = decode_frame_tail(&f).map_err(err!())?.trailer;
        blobs[0].write_all(&f)?;
        blobs[0].sync_all()?;
        indices[0].push(IndexRecord {
            frame_hash: t.hash_payload,
            physical_offset: 64,
            frame_quanta: t.frame_quanta,
            block_type: 2,
            frame_ordinal: 0,
        });
        if parity.is_some(){
            let len=usize::try_from(parity_shard_len(h.max_frame_quanta).map_err(err!())?).map_err(|_|bad())?;
            let shard=crate::parity::canonical_shard_wire(&f,&h,len).map_err(err!())?;
            let mut next=vec![0u64;h.blob_count as usize];next[0]=1;
            let mut ordinals=Vec::new();for i in 1..=h.parity_m as usize{let b=i%next.len();ordinals.push(next[b]);next[b]+=1;}
            let coded=crate::profile_recovery::encode_profile_parity(&h,Some(&keys),group_id,h.max_frame_quanta,&[shard],&ordinals,budget).map_err(err!())?;
            for (i,p) in coded.iter().enumerate(){
                let b=(i+1)%h.blob_count as usize;let pt=decode_frame_tail(p).map_err(err!())?.trailer;
                let offset=64+u64::from(h.max_frame_quanta)*4096*indices[b].len() as u64;
                blobs[b].write_all(p)?;
                indices[b].push(IndexRecord{frame_hash:pt.hash_payload,physical_offset:offset,frame_quanta:pt.frame_quanta,block_type:1,frame_ordinal:pt.frame_ordinal});
            }
            for b in &blobs{b.sync_all()?;}
        }
        for e in entries {
            let loc = format!("[0,\"{}\",\"0\",\"{}\"]", hex(&t.hash_payload), e.length);
            write_add_record(
                &mut journal,
                &mut chain,
                &keys,
                secure,
                e.path,
                e.file_ver,
                e.file_ver+u64::from(layout.linked_manifest),
                &loc,
                budget,
            )?;
        }
    } else if parity.is_some(){
        let mut group_id=1u64;let mut next=vec![0u64;h.blob_count as usize];
        for (i,(path,length,reader)) in objects.iter_mut().enumerate(){
            let ver=i as u64+1;let mut locations=Vec::new();
            stream_parity_object(&h,&keys,path,ver,*length,*reader,&mut group_id,&mut next,budget,|built,logical|{
                for (j,(f,&b)) in built.frames.iter().zip(&built.blobs).enumerate(){
                    let t=decode_frame_tail(f).map_err(err!())?.trailer;let b=b as usize;
                    blobs[b].write_all(f)?;indices[b].push(IndexRecord{frame_hash:t.hash_payload,physical_offset:physical[b],frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal});
                    physical[b]=physical[b].checked_add(f.len() as u64).ok_or_else(bad)?;
                    if let Some((off,len))=logical.get(j){locations.push(crate::manifest::loc_element(b as u8,&t.hash_payload,*off as u64,*len as u64));}
                }Ok(())
            })?;
            for f in &blobs{f.sync_all()?;}
            write_add_record(&mut journal,&mut chain,&keys,secure,path,ver,ver+u64::from(layout.linked_manifest),&locations.join(","),budget)?;
        }
        if group_id as usize!=groups+1||next.iter().zip(&counts).any(|(a,b)|*a!=*b as u64){return Err(bad());}
    } else {
        for (i, (path, length, reader)) in objects.iter_mut().enumerate() {
            let ver = i as u64 + 1;
            let chunk = extent_size(max, path)?;
            let mut loc = String::new();
            let n = usize::try_from(length.div_ceil(chunk as u64).max(1)).map_err(|_| bad())?;
            let mut data = crate::crypto::SecretBytes::new(Vec::new());
            for j in 0..n {
                let off = (j as u64).checked_mul(chunk as u64).ok_or_else(bad)?;
                let size = usize::try_from((*length - off).min(chunk as u64)).map_err(|_| bad())?;
                if secure{crate::crypto::wipe(&mut data);}
                data.resize(size, 0);
                reader.read_exact(&mut data)?;
                let d = data.as_slice();
                let b=frame_number % layout.blob_count as usize;
                frame_number+=1;
                let ordinal = indices[b].len() as u64;
                let f = if secure {
                    build_secure_data(&h, &keys, b as u8,path, ver, off as u64, ordinal, d, budget)
                        .map_err(err!())?
                } else {
                    build_fast_data(&h, path, ver, off as u64, ordinal, d, budget as u64)
                        .map_err(err!())?
                };
                let t = decode_frame_tail(&f).map_err(err!())?.trailer;
                blobs[b].write_all(&f)?;
                indices[b].push(IndexRecord {
                    frame_hash: t.hash_payload,
                    physical_offset: physical[b],
                    frame_quanta: t.frame_quanta,
                    block_type: 0,
                    frame_ordinal: ordinal,
                });
                physical[b] = physical[b].checked_add(f.len() as u64).ok_or_else(bad)?;
                if j > 0 {
                    loc.push(',')
                }
                loc.push_str(&format!(
                    "[{b},\"{}\",\"{off}\",\"{}\"]",
                    hex(&t.hash_payload),
                    d.len()
                ));
            }
            if reader.read(&mut [0u8; 1])? != 0 {
                return Err(bad());
            }
            for b in &blobs { b.sync_all()?; }
            write_add_record(
                &mut journal,
                &mut chain,
                &keys,
                secure,
                path,
                ver,
                ver+u64::from(layout.linked_manifest),
                &loc,
                budget,
            )?;
        }
    }
    for b in &blobs{b.sync_all()?;}
    journal.sync_all()?;
    drop(journal);
    if layout.linked_manifest {
        sync(&g.join("submanifests"))?;
        let mut file=File::open(g.join(manifest_path))?;let size=file.metadata()?.len();
        let (digest,lines)=profile_json::hash_manifest_file(&mut file,size,h.hash_id,objects.len() as u64).map_err(err!())?;
        if lines!=objects.len() as u64{return Err(bad());}
        let fields=crate::manifest::link_fields(manifest_path,h.hash_id,&digest,lines);
        let line=if secure{ManifestChain::new(&id,0,"manifest.jsonl").map_err(err!())?.seal_record(&keys,1,"LINK_MANIFEST_ENC",&fields,budget).map_err(err!())?}else{format!("{{\"seq\":\"1\",\"op\":\"LINK_MANIFEST\",{}\n",&fields[1..]).into_bytes()};
        if line.len()>budget||line.len()>1048577{return Err(bad());}
        durable(&g.join("manifest.jsonl"),&line)?;
    }
    for (b,index) in indices.iter_mut().enumerate(){
        write_new_index(&g,&h,b as u8,index)?;
    }
    for d in ["frames", "index", "submanifests"] {
        sync(&g.join(d))?;
    }
    sync(&g)?;
    before_root(&Root { generation_id: 0, archive_id: id })?;
    durable(
        &dir.join("root.tmp"),
        &Root {
            generation_id: 0,
            archive_id: id,
        }
        .encode(),
    )?;
    crate::failpoint::hit("root.switch");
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
    seq: u64,
    loc: &str,
    budget: usize,
) -> io::Result<()> {
    let fields = crate::manifest::add_fields(path, ver, loc);
    let line = if secure {
        chain
            .seal_record(&keys, seq, "ADD_ENC", &fields, budget)
            .map_err(err!())?
    } else {
        format!("{{\"seq\":\"{seq}\",\"op\":\"ADD\",{}\n", &fields[1..]).into_bytes()
    };
    if line.len() > 1048577 || line.len() > budget {
        return Err(bad());
    }
    journal.write_all(&line)?;
    journal.sync_all()?;
    Ok(())
}
/// P3: the physical index of one blob without loading it into memory (§10.5):
/// the stored sorted file, searched by positional reads, plus frames found by a
/// verified forward scan after its end (a lagging index, §10.5.1). A missing or
/// invalid index is rebuilt by a verified raw scan into a scratch file.
pub(crate) struct BlobIndex{h:Header,file:Option<(File,u64)>,extra:Vec<IndexRecord>,scratch:Option<std::path::PathBuf>,
    /// frame hash of every `step`-th record of the file: one block is read per lookup
    fence:Vec<[u8;32]>,step:u64}
impl Drop for BlobIndex{fn drop(&mut self){if let Some(p)=&self.scratch{let _=fs::remove_file(p);}}}
impl BlobIndex{
    pub(crate) fn len(&self)->u64{self.file.as_ref().map_or(0,|f|f.1)+self.extra.len() as u64}
    fn record(&self,i:u64)->io::Result<IndexRecord>{
        let (f,_)=self.file.as_ref().ok_or_else(bad)?;let mut raw=[0u8;64];
        #[cfg(unix)]{use std::os::unix::fs::FileExt;f.read_exact_at(&mut raw,64+64*i)?;}
        #[cfg(not(unix))]{let mut f=f;f.seek(SeekFrom::Start(64+64*i))?;f.read_exact(&mut raw)?;}
        IndexRecord::decode(&raw,&self.h).map_err(err!())
    }
    /// `n` stored records from record `i` on.
    fn block(&self,i:u64,n:u64)->io::Result<Vec<u8>>{
        let (f,_)=self.file.as_ref().ok_or_else(bad)?;let mut raw=vec![0u8;(n*64) as usize];
        #[cfg(unix)]{use std::os::unix::fs::FileExt;f.read_exact_at(&mut raw,64+64*i)?;}
        #[cfg(not(unix))]{let mut f=f;f.seek(SeekFrom::Start(64+64*i))?;f.read_exact(&mut raw)?;}
        Ok(raw)
    }
    /// Records with this frame hash (every candidate is still validated on use).
    pub(crate) fn candidates(&self,hash:&[u8;32])->io::Result<Vec<IndexRecord>>{let mut out=Vec::new();self.each_candidate(hash,|r|{out.push(r);Ok(true)})?;Ok(out)}
    /// The first `n` of them: repeated content has any number.
    fn some_candidates(&self,hash:&[u8;32],n:usize)->io::Result<Vec<IndexRecord>>{let mut out=Vec::new();self.each_candidate(hash,|r|{out.push(r);Ok(out.len()<n)})?;Ok(out)}
    fn each_candidate(&self,hash:&[u8;32],mut f:impl FnMut(IndexRecord)->io::Result<bool>)->io::Result<()>{
        if let Some((_,n))=&self.file{
            // the first record >= hash is behind the last sample below it
            let p=self.fence.partition_point(|x|x<hash) as u64;
            let (mut lo,mut hi)=(p.saturating_sub(1)*self.step,(*n).min(p*self.step+1));
            while hi-lo>FENCE_STEP+1{let mid=lo+(hi-lo)/2;if self.record(mid)?.frame_hash<*hash{lo=mid+1}else{hi=mid+1}}
            'search:while lo<*n{
                let k=(hi.max(lo+1).min(*n)-lo).min(FENCE_STEP+1);let b=self.block(lo,k)?;
                for raw in b.chunks_exact(64){match raw[..32].cmp(&hash[..]){std::cmp::Ordering::Less=>{}std::cmp::Ordering::Equal=>if !f(IndexRecord::decode(raw,&self.h).map_err(err!())?)?{return Ok(())},std::cmp::Ordering::Greater=>break 'search}}
                lo+=k;hi=lo+FENCE_STEP;
            }
        }
        let a=self.extra.partition_point(|r|r.frame_hash<*hash);
        for r in self.extra[a..].iter().take_while(|r|r.frame_hash==*hash){if !f(r.clone())?{break;}}
        Ok(())
    }
    /// Every record, sorted by (frame_hash, physical_offset), streamed.
    pub(crate) fn for_each_sorted(&self,mut f:impl FnMut(IndexRecord)->io::Result<()>)->io::Result<()>{
        let n=self.file.as_ref().map_or(0,|f|f.1);
        let mut file=self.file.as_ref().map(|(f,_)|std::io::BufReader::with_capacity(1<<16,f));
        if let Some(r)=file.as_mut(){r.seek(SeekFrom::Start(64))?;}
        let mut extra=self.extra.iter().peekable();let mut raw=[0u8;64];
        let mut next_file=|i:u64,file:&mut Option<std::io::BufReader<&File>>|->io::Result<Option<IndexRecord>>{if i>=n{return Ok(None)}let r=file.as_mut().ok_or_else(bad)?;r.read_exact(&mut raw)?;Ok(Some(IndexRecord::decode(&raw,&self.h).map_err(err!())?))};
        let mut i=0u64;let mut cur=next_file(i,&mut file)?;
        loop{
            let take_file=match(&cur,extra.peek()){(Some(a),Some(b))=>(a.frame_hash,a.physical_offset)<=(b.frame_hash,b.physical_offset),(Some(_),None)=>true,(None,Some(_))=>false,(None,None)=>break};
            if take_file{f(cur.take().unwrap())?;i+=1;cur=next_file(i,&mut file)?;}else{f(extra.next().unwrap().clone())?;}
        }
        Ok(())
    }
}
const FENCE_STEP:u64=64;
/// Distance of the samples of an index of `n` records: at most 16384 samples.
fn fence_step(n:u64)->u64{n.div_ceil(16384).max(FENCE_STEP)}
/// Scratch table configuration for archive-scale working state (P3): a share of
/// the working budget in memory, the rest spilled to the system temp directory.
pub(crate) fn scratch_cfg(budget:usize)->crate::kvtab::Config{crate::kvtab::Config{mem_limit:(budget/16).clamp(1<<20,64<<20),scratch:Some(std::env::temp_dir())}}
/// Bitmap of 4 KiB slots of a blob (an index names each physical offset once).
struct Slots(Vec<u64>);
impl Slots{fn new(blob_len:u64)->Self{Self(vec![0;(blob_len/4096/64+1) as usize])}fn insert(&mut self,off:u64)->bool{let s=(off.saturating_sub(64)/4096) as usize;let (w,b)=(s/64,s%64);if w>=self.0.len(){return false;}let new=self.0[w]&(1<<b)==0;self.0[w]|=1<<b;new}}
/// Structural validation of the stored index by one streaming pass (§10.5.1).
/// Returns the file, its record count and the indexed end, or `None` when it is
/// missing, malformed, stale, identity-mismatched or unsorted.
fn open_stored_index(g:&Path,h:&Header,b:u8,blob_len:u64,max_records:usize)->io::Result<Option<(File,u64,u64,Vec<[u8;32]>)>>{
    let f=match File::open(g.join(format!("index/blob-{b:02X}.idx"))){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)};
    let mut r=std::io::BufReader::with_capacity(1<<16,&f);
    let mut raw=[0;64];if r.read_exact(&mut raw).is_err(){return Ok(None);}
    let Ok(ih)=IndexHeader::decode(&raw) else{return Ok(None)};
    let Ok(size)=ih.file_size() else{return Ok(None)};
    if ih.archive_id!=h.archive_id||ih.generation_id!=h.generation_id||ih.blob_ordinal!=b||ih.hash_id!=h.hash_id||ih.record_count>max_records as u64||ih.record_count>blob_len.saturating_sub(64)/4096||size!=f.metadata()?.len(){return Ok(None);}
    let mut slots=Slots::new(blob_len);let mut end=64u64;let mut prev:Option<([u8;32],u64)>=None;
    let step=fence_step(ih.record_count);let mut fence=Vec::new();
    for i in 0..ih.record_count{
        r.read_exact(&mut raw)?;let Ok(x)=IndexRecord::decode(&raw,h) else{return Ok(None)};
        if !slots.insert(x.physical_offset)||prev.is_some_and(|p|p>=(x.frame_hash,x.physical_offset)){return Ok(None);}
        prev=Some((x.frame_hash,x.physical_offset));if i%step==0{fence.push(x.frame_hash);}
        let Some(e)=u64::from(x.frame_quanta).checked_mul(QUANTUM).and_then(|n|n.checked_add(x.physical_offset)) else{return Ok(None)};
        if e>blob_len{return Ok(None);}end=end.max(e);
    }
    drop(r);Ok(Some((f,ih.record_count,end,fence)))
}
/// The offset the index file of a lost blob gives for a payload hash; only a hint.
fn stored_offset(g:&Path,h:&Header,b:u8,hash:&[u8;32])->Option<u64>{
    let mut f=File::open(g.join(format!("index/blob-{b:02X}.idx"))).ok()?;let mut raw=[0u8;64];f.read_exact(&mut raw).ok()?;
    let ih=IndexHeader::decode(&raw).ok()?;if ih.archive_id!=h.archive_id||ih.generation_id!=h.generation_id||ih.file_size().ok()?!=f.metadata().ok()?.len(){return None;}
    let (mut lo,mut hi)=(0,ih.record_count);
    while lo<hi{let mid=lo+(hi-lo)/2;f.seek(SeekFrom::Start(64+64*mid)).ok()?;f.read_exact(&mut raw).ok()?;let r=IndexRecord::decode(&raw,h).ok()?;match r.frame_hash.cmp(hash){std::cmp::Ordering::Less=>lo=mid+1,std::cmp::Ordering::Equal=>return Some(r.physical_offset),std::cmp::Ordering::Greater=>hi=mid}}
    None
}
/// The index of blob `b` (see `BlobIndex`).
pub(crate) fn load_index(g:&Path,h:&Header,keys:&crate::crypto::Keys,b:u8,max_records:usize,budget:usize)->io::Result<BlobIndex>{
    let path=g.join(format!("frames/blob-{b:02X}.stash"));
    let blob_len=fs::metadata(&path)?.len();
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    if let Some((file,count,end,fence))=open_stored_index(g,h,b,blob_len,max_records)?{
        if end==blob_len{return Ok(BlobIndex{h:h.clone(),file:Some((file,count)),extra:vec![],scratch:None,fence,step:fence_step(count)});}
        // lagging: verified forward scan from the indexed end to the end of the blob
        let mut br=crate::core::BlobReader::open(File::open(&path)?,h.max_frame_size()).map_err(err!())?;
        let mut extra=Vec::new();let mut off=end;let mut clean=true;
        while off<blob_len{
            let Ok(raw)=br.read_raw_at_bounded(off,h.max_frame_size()) else{clean=false;break};
            let Ok(t)=crate::profile_recovery::verify_member(h,Some(keys),&raw,frame_budget) else{clean=false;break};
            extra.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:off,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal});
            off=off.checked_add(raw.len() as u64).ok_or_else(bad)?;
        }
        if clean&&off==blob_len{extra.sort_by_key(|r|(r.frame_hash,r.physical_offset));return Ok(BlobIndex{h:h.clone(),file:Some((file,count)),extra,scratch:None,fence,step:fence_step(count)});}
    }
    // missing, invalid, or a lagging tail that is damaged: rebuild by a verified raw scan
    let reader=crate::core::BlobReader::open(File::open(&path)?,h.max_frame_size()).map_err(err!())?;
    let mut readers=[(b,reader)];
    let d=crate::recovery::discover_with(&mut readers,max_records,blob_len.saturating_mul(2),|h,f|crate::profile_recovery::verify_member(h,Some(keys),f,frame_budget)).map_err(err!())?;
    let index:Vec<IndexRecord>=d.scans.into_iter().flat_map(|(_,s)|s.frames).filter(|f|!f.overlap_conflict).map(|f|f.record).collect();
    index_of(h,b,index)
}
/// An index held in memory, or in a scratch file when it is large.
fn index_of(h:&Header,b:u8,mut index:Vec<IndexRecord>)->io::Result<BlobIndex>{
    index.sort_by_key(|r|(r.frame_hash,r.physical_offset));
    if index.len()<=65536{return Ok(BlobIndex{h:h.clone(),file:None,extra:index,scratch:None,fence:vec![],step:FENCE_STEP});}
    // large: a sorted index file in scratch space (never written into the archive)
    let mut rnd=[0u8;8];File::open("/dev/urandom")?.read_exact(&mut rnd)?;
    let sp=std::env::temp_dir().join(format!("stash-index-{}-{}.idx",std::process::id(),hex(&rnd)));
    let mut o=OpenOptions::new();o.read(true).write(true).create_new(true);
    #[cfg(unix)]std::os::unix::fs::OpenOptionsExt::mode(&mut o,0o600);
    let f=o.open(&sp)?;
    {let mut w=std::io::BufWriter::new(&f);w.write_all(&IndexHeader{generation_id:h.generation_id,archive_id:h.archive_id,blob_ordinal:b,hash_id:h.hash_id,record_count:index.len() as u64}.encode().map_err(err!())?)?;for r in &index{w.write_all(&r.encode().map_err(err!())?)?;}w.flush()?;}
    let step=fence_step(index.len() as u64);
    Ok(BlobIndex{h:h.clone(),file:Some((f,index.len() as u64)),extra:vec![],scratch:Some(sp),fence:index.iter().step_by(step as usize).map(|r|r.frame_hash).collect(),step})
}
/// The records a blob really holds, found by its Prefixes and frame tails: a
/// lookup that fails in the index must not report the frame as missing before
/// the blob was scanned (SPEC §10.5.1).
fn scan_index(f:&File,h:&Header,keys:&crate::crypto::Keys,b:u8,budget:usize)->io::Result<BlobIndex>{
    let budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut v=Vec::new();
    crate::parity_read::walk_frames(f,h,keys,budget,|t,off,_|{v.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:off,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal});Ok(())})?;
    index_of(h,b,v)
}
/// Conservative per-group working-buffer bound; not a process-wide RSS bound.
/// Creation (this writer only creates FIXED parity archives with blob-loss-tolerant
/// placement); opening an existing archive for writing uses `check_parity_geometry`.
fn check_parity_creation(h:&Header,budget:usize)->io::Result<()> {
    if h.mode!=1||!blob_loss_tolerance_possible(h){return Err(bad());}
    check_parity_geometry(h,budget)
}
/// §7.4: tolerant placement (no blob holds more than group_m members) is a SHOULD;
/// it is possible only if blob_count >= ceil((k+m)/m).
/// Go `DefaultPackThreshold`: objects up to 64 KiB go into PACKED frames.
pub const PACK_THRESHOLD:usize=64<<10;
/// Pre-Trailer bytes of one PACKED entry for `path` (SPEC §6.4.2).
fn entry_size(path:&str)->usize{let n=path.len();let mut l=1;let mut v=n>>7;while v>0{l+=1;v>>=7;}l+n+24}
/// Payload a PACKED frame can hold next to `entry_bytes` of entries (Go
/// `packCapacity`): frame overhead 116, entry count 4, outer CRC 4, two AEAD
/// tags when encrypted, the 112-byte parity padding with parity.
fn pack_capacity(h:&Header,entry_bytes:usize)->usize{
    let n=usize::try_from(h.max_frame_size()).unwrap_or(usize::MAX).saturating_sub(116+4+4+entry_bytes);
    n.saturating_sub(if h.encrypted(){56}else{0}).saturating_sub(if h.parity_scheme!=0{112}else{0})
}
fn blob_loss_tolerance_possible(h:&Header)->bool{
    (h.parity_k as usize+h.parity_m as usize).div_ceil(h.blob_count as usize)<=h.parity_m as usize
}
/// Existing archives: FIXED or VARIABLE (§7.1 equal quanta per group), any legal
/// k/m/blob_count. Tolerant placement is used whenever the configuration permits it.
fn check_parity_geometry(h:&Header,budget:usize)->io::Result<()> {
    let n=h.parity_k as usize+h.parity_m as usize;
    if h.parity_scheme==0{return Err(bad());}
    let size=usize::try_from(h.max_frame_size()).map_err(|_|bad())?;
    // Input chunks + builder frame/shard allocations + matrix/metadata headroom.
    let need=size.checked_mul(n.checked_mul(3).and_then(|v|v.checked_add(6)).ok_or_else(bad)?).and_then(|v|v.checked_add(n*n*8)).ok_or_else(bad)?;
    if need>budget{return Err(bad());}Ok(())
}
fn profile_chunk(h:&Header,path:&str)->io::Result<usize>{
    let max=usize::try_from(h.max_frame_size()).map_err(|_|bad())?;
    if h.parity_scheme==0{return extent_size(max,path);}
    let body=encode_entries(&[Entry{path,offset:0,length:0,file_ver:1}]).map_err(err!())?;
    let cap=max.checked_sub(232+body.len()+if h.encrypted(){56}else{0}).ok_or_else(bad)?;
    let chunk=cap/4096*4096;if chunk==0{return Err(bad());}Ok(chunk)
}
/// §7.1: every member of a group has the same frame_quanta. FIXED: the slot size.
/// VARIABLE: the smallest size holding the largest member uncompressed (the
/// builder's conservative bound: 232 B fixed + 56 B AEAD + entry + payload, which
/// keeps the >= 112 B parity padding of §7.2).
fn group_quanta(h:&Header,path:&str,largest:usize)->io::Result<u32>{
    if h.mode==1{return Ok(h.max_frame_quanta);}
    let body=encode_entries(&[Entry{path,offset:0,length:largest as u64,file_ver:1}]).map_err(err!())?;
    let need=232usize.checked_add(if h.encrypted(){56}else{0}).and_then(|v|v.checked_add(body.len()+16)).and_then(|v|v.checked_add(largest)).ok_or_else(bad)?;
    let q=u32::try_from(need.div_ceil(4096)).map_err(|_|bad())?.max(1);
    if q>h.max_frame_quanta{return Err(bad());}
    h.check_quanta(q).map_err(err!())?;Ok(q)
}
/// Exact per-namespace reservation sizes, including short groups and parity.
fn parity_counts(h:&Header,n:usize)->io::Result<(usize,Vec<usize>)>{
    let k=h.parity_k as usize;let m=h.parity_m as usize;if k==0||m==0{return Err(bad());}
    let groups=n.div_ceil(k);let mut counts=vec![0usize;h.blob_count as usize];
    for i in 0..groups{let actual=(n-i*k).min(k);for j in 0..actual+m{let b=j%counts.len();counts[b]=counts[b].checked_add(1).ok_or_else(bad)?;}}
    Ok((groups,counts))
}
/// Call only after all ID ranges are durable. Holds at most one group's input.
fn stream_parity_object(h:&Header,keys:&crate::crypto::Keys,path:&str,ver:u64,length:u64,reader:&mut dyn Read,group_id:&mut u64,next:&mut[u64],budget:usize,mut write:impl FnMut(crate::recovery::BuiltGroup,&[(u64,usize)])->io::Result<()>)->io::Result<()> {
    let chunk=profile_chunk(h,path)?;let n=usize::try_from(length.div_ceil(chunk as u64).max(1)).map_err(|_|bad())?;let k=h.parity_k as usize;let m=h.parity_m as usize;
    for first in (0..n).step_by(k){let actual=(n-first).min(k);let mut inputs=Vec::new();let mut logical=Vec::new();let mut ord=Vec::new();
        for j in 0..actual+m{let b=j%next.len();ord.push(next[b]);next[b]=next[b].checked_add(1).ok_or_else(bad)?;}
        for j in 0..actual{let off=((first+j) as u64).checked_mul(chunk as u64).ok_or_else(bad)?;let len=usize::try_from((length-off).min(chunk as u64)).map_err(|_|bad())?;let mut buf=crate::crypto::SecretBytes::new(vec![0;len]);reader.read_exact(&mut buf)?;inputs.push(buf);logical.push((off,len));}
        let data:Vec<_>=inputs.iter().enumerate().map(|(i,b)|crate::recovery::DataMember{path,file_ver:ver,offset:logical[i].0,ordinal:ord[i],payload:b}).collect();
        let q=group_quanta(h,path,logical.iter().map(|l|l.1).max().unwrap_or(0))?;
        let built=crate::profile_recovery::build_profile_group(h,Some(keys),u32::try_from(*group_id).map_err(|_|bad())?,q,&data,&ord[actual..],budget).map_err(err!())?;
        if !built.blob_loss_tolerant&&blob_loss_tolerance_possible(h){return Err(bad());}write(built,&logical)?;*group_id=group_id.checked_add(1).ok_or_else(bad)?;
    }
    if reader.read(&mut[0])?!=0{return Err(bad());}Ok(())
}
fn assigned_count(count:usize,blobs:u8,b:u8)->usize {
    count/blobs as usize + usize::from((b as usize)<count%blobs as usize)
}
fn write_new_index(g:&Path,h:&Header,b:u8,index:&mut [IndexRecord])->io::Result<()> {
    index.sort_by_key(|r|(r.frame_hash,r.physical_offset));
    let mut f=OpenOptions::new().create_new(true).write(true).open(g.join(format!("index/blob-{b:02X}.idx")))?;
    f.write_all(&IndexHeader{generation_id:h.generation_id,archive_id:h.archive_id,blob_ordinal:b,hash_id:h.hash_id,record_count:index.len() as u64}.encode().map_err(err!())?)?;
    for r in index {f.write_all(&r.encode().map_err(err!())?)?;}
    f.sync_all()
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
/// A read-only multi-blob snapshot. Opening is protected by the shared writer gate.
/// A generation lease remains held until drop. Metadata accounting is not a global RSS bound.
type Location = (u8, [u8; 32], u64, u64);
pub struct ProfileSnapshot {
    _lease:crate::leases::GenerationLease,
    objects: profile_json::ObjectMap,
    /// `None`: unavailable (missing, or without this archive's header); only in a
    /// tolerant snapshot of a parity archive (SPEC §7.4)
    blobs: Vec<Option<File>>,
    h: Header,
    keys: crate::crypto::Keys,
    indices: Vec<Option<BlobIndex>>,
    budget: usize,
    /// reads may use parity. Off for the compactor and every other check that
    /// must see the frames as they are on disk.
    tolerant: bool,
    parity: Option<crate::parity_read::ParityReader>,
    repairs: crate::parity_read::RepairStats,
    /// blobs whose index was compared with a scan after a failed lookup
    scanned: BTreeSet<u8>,
    /// frames that share a payload hash with many others
    twins: Option<Twins>,
    /// the generation directory
    g: std::path::PathBuf,
}
impl ProfileSnapshot {
    pub fn open(
        dir: &Path,
        profile: Profile,
        dek: &[u8; 32],
        budget: usize,
        max_records: usize,
    ) -> io::Result<Self> {
        let _gate=crate::leases::snapshot_gate(dir)?;
        crate::hardened::check_policy(dir,None,crate::hardened::Policy::Auto)?;
        Self::open_current(dir,profile,dek,budget,max_records,true)
    }
    /// Anchored read-only snapshot: the anchored generation and manifest prefix;
    /// bytes beyond the prefix are not applied (§10.4.1).
    pub fn open_anchored(dir:&Path,provider:&dyn crate::hardened::GenerationAnchor,id:&[u8;32],profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<Self>{
        let _gate=crate::leases::snapshot_gate(dir)?;
        let at=crate::hardened::resolve(dir,provider)?;
        if max_records==0||at.root.archive_id!=*id||!at.root_current{return Err(bad())}
        let mut snap=Self::open_prefix(dir,&at,profile,dek,budget,max_records)?;
        for o in snap.list(){snap.read_verified(&o.path,0,o.length,io::sink())?;}
        Ok(snap)
    }
    /// The state the anchor names. The caller holds the snapshot gate since `resolve`.
    pub(crate) fn open_prefix(dir:&Path,at:&crate::hardened::Resolved,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<Self>{
        Self::open_with(dir,at.root.clone(),profile,dek,budget,max_records,true,Some(at.manifest_length))
    }
    // Caller holds the exclusive mutation lock and has checked the policy under it.
    // Strict: damage is an error even where parity could stand in.
    fn open_under_writer_gate(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<Self>{
        Self::open_current(dir,profile,dek,budget,max_records,false)
    }
    fn open_current(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,tolerant:bool)->io::Result<Self>{
        if max_records==0{return Err(bad());}
        let root=Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err!())?;
        Self::open_with(dir,root,profile,dek,budget,max_records,tolerant,None)
    }
    // Private explicit-generation reader: staging never changes root.current.
    fn open_generation(dir:&Path,root:Root,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<Self>{
        Self::open_with(dir,root,profile,dek,budget,max_records,false,None)
    }
    fn open_with(dir:&Path,root:Root,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,tolerant:bool,limit:Option<u64>)->io::Result<Self>{
        let g = dir.join(format!("generation-{:016X}", root.generation_id));
        let lease=crate::leases::GenerationLease::try_shared(&g)?;
        let h = if tolerant {
            // every blob carries the same header (§2.2)
            crate::archive::first_header(&g)?
        } else {
            let mut hb = [0; 64];
            File::open(g.join("frames/blob-00.stash"))?.read_exact(&mut hb)?;
            Header::decode(&hb).map_err(err!())?
        };
        let secure = h.encrypted();
        if h.archive_id != root.archive_id
            || h.generation_id != root.generation_id
            || !profile.matches(&h)
        {
            return Err(bad());
        }
        let keys = derive_keys(dek, &root.archive_id);
        if secure {
            verify_key_check(dek, &root.archive_id, &fixed::<44>(&dir.join("key.check"))?)
                .map_err(err!())?;
        }
        let mut chain = ManifestChain::new(&root.archive_id, root.generation_id, "manifest.jsonl")
            .map_err(err!())?;
        let replay = profile_json::replay_profile_prefix(&g,&h,&mut chain,&keys,budget,max_records,limit).map_err(err!())?;
        let objects=replay.objects;
        let metadata_used=replay.metadata_used;
        let mut blobs=Vec::new();let mut indices=Vec::new();let mut count=0usize;
        for b in 0..h.blob_count {
            let open=||->io::Result<File>{
                let mut blob=File::open(g.join(format!("frames/blob-{b:02X}.stash")))?;
                let mut hb=[0;64];blob.read_exact(&mut hb)?;
                if Header::decode(&hb).map_err(err!())?!=h{return Err(bad());}
                Ok(blob)
            };
            match open(){
                Ok(f)=>blobs.push(Some(f)),
                // parity can stand in for a lost blob (§7.4)
                Err(_) if tolerant&&h.parity_scheme!=0=>{blobs.push(None);indices.push(None);continue;}
                Err(e)=>return Err(e),
            }
            // P3: the index stays on disk (only the lagging tail is held in memory)
            let index=load_index(&g,&h,&keys,b,max_records,budget)?;
            count=count.checked_add(usize::try_from(index.len()).map_err(|_|bad())?).ok_or_else(bad)?;
            let _=metadata_used;
            indices.push(Some(index));
        }
        Ok(Self{_lease:lease,objects,blobs,h,keys,indices,budget,tolerant,parity:None,repairs:Default::default(),scanned:BTreeSet::new(),twins:None,g})
    }
    /// Number of extents (`loc` entries) of the live version.
    pub fn extents(&self, path: &str) -> Option<usize> {
        self.objects.get(path).ok().flatten().map(|o| o.1.len())
    }
    pub fn stat(&self, path: &str) -> Option<crate::baseline::ObjectInfo> {
        let (v, loc) = self.objects.get(path).ok().flatten()?;
        let last = loc.last()?;
        Some(crate::baseline::ObjectInfo {
            path: path.to_owned(),
            file_ver: v,
            length: last.2.checked_add(last.3)?,
        })
    }
    pub fn list(&self) -> Vec<crate::baseline::ObjectInfo> {
        self.objects.iter().into_iter().flatten().filter_map(|o| o.ok()).filter_map(|(p, v, loc)| loc.last().and_then(|l| Some(crate::baseline::ObjectInfo { path: p, file_ver: v, length: l.2.checked_add(l.3)? }))).collect()
    }
    /// P3: every live object under `prefix`, streamed in path order (no
    /// archive-sized list in memory).
    pub fn walk(&self, prefix: &str, f: impl FnMut(crate::baseline::ObjectInfo) -> io::Result<bool>) -> io::Result<()> {
        self.walk_from(prefix, prefix, f)
    }
    /// Like `walk`, starting at the first path >= `start`.
    pub fn walk_from(&self, start: &str, prefix: &str, mut f: impl FnMut(crate::baseline::ObjectInfo) -> io::Result<bool>) -> io::Result<()> {
        let start = if start < prefix { prefix } else { start };
        for o in self.objects.iter_from(start)? {
            let (p, v, loc) = o?;
            if !p.starts_with(prefix) {
                break;
            }
            let Some(l) = loc.last() else { continue };
            if !f(crate::baseline::ObjectInfo { path: p, file_ver: v, length: l.2.checked_add(l.3).ok_or_else(bad)? })? {
                break;
            }
        }
        Ok(())
    }
    pub(crate) fn live_locations(&self,budget:usize)->io::Result<crate::kvtab::Table>{
        let mut t=crate::kvtab::Table::new(scratch_cfg(budget))?;
        for o in self.objects.iter()?{let (_,_,ls)=o?;for (b,hash,_,_) in ls{let mut k=vec![b];k.extend_from_slice(&hash);t.put(&k,&[])?;}}
        Ok(t)
    }
    pub fn len(&self) -> usize {
        self.objects.len()
    }
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }
    /// Output is authenticated per extent; discard partial output on any error.
    pub fn read_range(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        out: impl Write,
    ) -> io::Result<()> {
        // An empty object has no bytes to lose: the manifest states its length, so
        // it stays readable without its frame. `read_verified` reports the loss.
        if self.tolerant && offset == 0 && length == 0 && self.stat(path).is_some_and(|o| o.length == 0) {
            return Ok(());
        }
        self.read_verified(path, offset, length, out)
    }
    /// `read_range` that also requires the frame of an empty object.
    pub(crate) fn read_verified(&mut self, path: &str, offset: u64, length: u64, out: impl Write) -> io::Result<()> {
        self.read_range_observed(path,offset,length,out,|_,_|{})
    }
    fn read_range_observed(&mut self,path:&str,offset:u64,length:u64,mut out:impl Write,mut observe:impl FnMut(u8,u64))->io::Result<()> {
        validate_path(path.as_bytes()).map_err(err!())?;
        let size = self.stat(path).ok_or_else(bad)?.length;
        let end = offset.checked_add(length).ok_or_else(bad)?;
        if end > size {
            return Err(bad());
        }
        let (ver, loc) = self.objects.get(path)?.ok_or_else(bad)?;
        for (i, l) in loc.iter().enumerate() {
            let &(b, _, off, len) = l;
            let hi = end.min(off.checked_add(len).ok_or_else(bad)?);
            let lo = offset.max(off);
            if lo >= hi && !(size == 0 && len == 0) {
                continue;
            }
            if len > self.budget as u64 {
                return Err(bad());
            }
            let range = (
                usize::try_from(lo.saturating_sub(off)).map_err(|_| bad())?,
                usize::try_from(hi.saturating_sub(off)).map_err(|_| bad())?,
            );
            let data = match self.fetch(path, ver, l, loc.len() == 1) {
                Ok((physical, data)) => {
                    observe(b, physical);
                    data
                }
                // damaged, missing or unavailable: parity (SPEC §7.3)
                Err(e) if self.tolerant && self.h.parity_scheme != 0 => match self.fetch_parity(path, ver, &loc, i)? {
                    Some(data) => data,
                    None => return Err(e),
                },
                Err(e) => return Err(e),
            };
            out.write_all(data.get(range.0..range.1).ok_or_else(bad)?)?;
        }
        Ok(())
    }
    /// The extent `l` from its own frame, fully verified, with the frame offset.
    /// A failed lookup is repeated once per blob with what a scan finds (§10.5.1).
    fn fetch(&mut self, path: &str, ver: u64, l: &Location, single: bool) -> io::Result<(u64, crate::crypto::SecretBytes)> {
        let first = self.lookup(path, ver, l, single);
        let b = l.0;
        let Some(Some(f)) = self.blobs.get(b as usize) else { return first };
        if first.is_ok() || !self.tolerant || !self.scanned.insert(b) {
            return first;
        }
        let found = scan_index(f, &self.h, &self.keys, b, self.budget)?;
        let same = |i: &BlobIndex| -> io::Result<Vec<u64>> { Ok(i.candidates(&l.1)?.iter().map(|r| r.physical_offset).collect()) };
        if self.indices[b as usize].as_ref().map(same).transpose()?.as_ref() == Some(&same(&found)?) {
            return first;
        }
        self.indices[b as usize] = Some(found);
        self.twins = None;
        self.lookup(path, ver, l, single)
    }
    fn lookup(&mut self, path: &str, ver: u64, l: &Location, single: bool) -> io::Result<(u64, crate::crypto::SecretBytes)> {
        let &(b, hash, _, _) = l;
        let index = self.indices.get(b as usize).and_then(Option::as_ref).ok_or_else(bad)?;
        let mut cands = index.some_candidates(&hash, FEW_TWINS + 1)?;
        if cands.len() > FEW_TWINS {
            // repeated content: the frames are told apart once, not at every read
            let file = self.blobs.get(b as usize).and_then(Option::as_ref).ok_or_else(bad)?;
            if self.twins.is_none() { self.twins = Some(Twins::new(self.budget)?); }
            let mut r = crate::core::BlobReader::open(file.try_clone()?, self.h.max_frame_size()).map_err(err!())?;
            let budget = self.budget.max(usize::try_from(self.h.max_frame_size()).map_err(|_| bad())?);
            let each = |f: &mut dyn FnMut(u64) -> io::Result<()>| index.each_candidate(&hash, |r| f(r.physical_offset).map(|_| true));
            cands = match self.twins.as_mut().ok_or_else(bad)?.find(&self.h, &self.keys, &mut r, b, &hash, each, (path, ver, l.2, l.3), budget)? {
                Some((r, true)) => vec![r],
                _ => return Err(bad()), // none, or two frames for one extent
            };
        }
        let mut found = None;
        let mut failed = None;
        for r in &cands {
            match self.candidate(r, path, ver, l, single) {
                Ok(None) => {}
                Ok(Some(_)) if found.is_some() => return Err(bad()),
                Ok(Some(data)) => found = Some((r.physical_offset, data)),
                // equal payloads are legal (SPEC §6): another frame with this hash
                // may be the damaged one, so the others are still tried
                Err(e) if self.tolerant => failed = Some(e),
                Err(e) => return Err(e),
            }
        }
        found.ok_or_else(|| failed.unwrap_or_else(bad))
    }
    /// The extent `l` if the frame of index record `r` holds it.
    fn candidate(&mut self, r: &IndexRecord, path: &str, ver: u64, l: &Location, single: bool) -> io::Result<Option<crate::crypto::SecretBytes>> {
        let blob = self.blobs.get_mut(l.0 as usize).and_then(Option::as_mut).ok_or_else(bad)?;
        let n = u64::from(r.frame_quanta) * 4096;
        if n > self.budget as u64 || r.physical_offset.checked_add(n).ok_or_else(bad)? > blob.metadata()?.len() {
            return Err(bad());
        }
        let mut f = vec![0; n as usize];
        blob.seek(SeekFrom::Start(r.physical_offset))?;
        blob.read_exact(&mut f)?;
        let t = decode_frame_tail(&f).map_err(err!())?.trailer;
        if t.frame_ordinal != r.frame_ordinal || t.frame_quanta != r.frame_quanta || r.block_type != t.block_type {
            return Err(bad());
        }
        self.extent_of(&f, path, ver, l, single)
    }
    /// Verify a frame completely and take the extent `l` of `(path, ver)` from it.
    fn extent_of(&self, f: &[u8], path: &str, ver: u64, l: &Location, single: bool) -> io::Result<Option<crate::crypto::SecretBytes>> {
        let &(_, hash, offset, len) = l;
        let (h, keys, budget) = (&self.h, &self.keys, self.budget);
        let t = decode_frame_tail(f).map_err(err!())?.trailer;
        if t.hash_payload != hash || !matches!(t.block_type, 0 | 2) {
            return Err(bad());
        }
        let inner_for = |entries: &[Entry<'_>]| -> Option<u64> {
            if t.block_type == 0 {
                let e = entries.first()?;
                (e.path == path && e.file_ver == ver && e.offset == offset && e.length == len).then_some(0)
            } else if single && offset == 0 {
                entries.iter().find(|e| e.path == path && e.file_ver == ver && e.length == len).map(|e| e.offset)
            } else {
                None
            }
        };
        let (data, inner) = if h.encrypted() {
            let o = open_frame(h, keys, f, budget).map_err(err!())?;
            let metadata = crate::crypto::SecretBytes::new(o.metadata);
            let stored = crate::crypto::SecretBytes::new(o.payload);
            let e = decode_entries(&metadata).map_err(err!())?;
            // DATA: trailer logical_length; PACKED: the entries' placement (§8)
            let logical = if o.trailer.block_type == 0 { o.trailer.logical_length } else { validate_entry_placement(&e, &o.trailer, h).map_err(err!())? };
            let data = if o.trailer.codec_id == 0 { stored } else { crate::crypto::SecretBytes::new(decode_codec(o.trailer.codec_id, &stored, logical, h.max_frame_size()).map_err(err!())?) };
            let Some(inner) = inner_for(&e) else { return Ok(None) };
            (data, inner)
        } else {
            let p = parse_plain_frame(f, h).map_err(err!())?;
            let data = decode_fast_member(h, f, budget as u64).map_err(err!())?;
            let Some(inner) = inner_for(&p.entries) else { return Ok(None) };
            (crate::crypto::SecretBytes::new(data), inner)
        };
        if t.block_type == 0 {
            return if data.len() as u64 == len { Ok(Some(data)) } else { Err(bad()) };
        }
        let first = usize::try_from(inner).map_err(|_| bad())?;
        let last = usize::try_from(inner.checked_add(len).ok_or_else(bad)?).map_err(|_| bad())?;
        Ok(Some(crate::crypto::SecretBytes::new(data.get(first..last).ok_or_else(bad)?.to_vec())))
    }
    /// The extent `loc[i]` from a frame rebuilt from parity.
    fn fetch_parity(&mut self, path: &str, ver: u64, loc: &[Location], i: usize) -> io::Result<Option<crate::crypto::SecretBytes>> {
        if self.parity.is_none() {
            let files = self.blobs.iter().enumerate().filter_map(|(b, f)| f.as_ref().map(|f| f.try_clone().map(|f| (b as u8, f)))).collect::<io::Result<Vec<_>>>()?;
            self.parity = Some(crate::parity_read::ParityReader::open(&self.h, &self.keys, files.into_iter(), self.budget)?);
        }
        let k = self.h.parity_k as usize;
        let mut near: Vec<usize> = (i.saturating_sub(k)..loc.len().min(i + k + 1)).filter(|j| *j != i).collect();
        near.sort_by_key(|j| j.abs_diff(i));
        let at = self.place(&loc[i])?;
        let want = crate::parity_read::Want { hash: loc[i].1, path, file_ver: ver, offset: loc[i].2, near: near.into_iter().map(|j| loc[j].1).collect(), at };
        let raw = self.parity.as_mut().ok_or_else(bad)?.find(&self.keys, &want)?;
        let data = match raw {
            Some(raw) => self.extent_of(&raw, path, ver, &loc[i], loc.len() == 1)?,
            None => None,
        };
        if data.is_some() { self.repairs.rebuilt += 1 } else { self.repairs.failed += 1 }
        Ok(data)
    }
    /// Where in its blob the index puts the frame of an extent, 0 to 1: a hint for the
    /// search of its parity group. A lost blob is taken to be as long as the others.
    fn place(&self, l: &Location) -> io::Result<Option<f64>> {
        let len = |b: usize| self.blobs.get(b).and_then(Option::as_ref).and_then(|f| f.metadata().ok()).map(|m| m.len());
        let b = l.0 as usize;
        let (offset, end) = match self.indices.get(b).and_then(Option::as_ref) {
            Some(i) => (i.some_candidates(&l.1, 1)?.first().map(|r| r.physical_offset), len(b)),
            None => (stored_offset(&self.g, &self.h, l.0, &l.1), (0..self.blobs.len()).filter_map(len).max()),
        };
        Ok(offset.zip(end.filter(|e| *e > 0)).map(|(o, e)| o as f64 / e as f64))
    }
    /// What reads of this snapshot took from parity so far.
    pub fn repairs(&self) -> crate::parity_read::RepairStats {
        self.repairs
    }
    /// Whether a read rebuilt a frame of this parity group.
    pub(crate) fn repaired_group(&self, gid: u32) -> io::Result<bool> {
        self.parity.as_ref().map_or(Ok(false), |p| p.used(gid))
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
fn allocator(path:&Path,h:&Header,kind:u8,blob:u8)->io::Result<AllocState>{
    let a=AllocState::decode(&fixed::<64>(path)?).map_err(err!())?;
    if a.kind!=kind || a.archive_id!=h.archive_id || a.generation_id!=if kind<2{0}else{h.generation_id} || a.blob_ordinal!=blob {return Err(bad())}
    Ok(a)
}
fn extend_allocator(path:&Path,a:&mut AllocState,count:u64)->io::Result<u64>{
    let start=a.reserved_through;
    let end=start.checked_add(count).ok_or_else(bad)?;
    let block=if matches!(a.kind,0|4){256}else{65536};
    while a.reserved_through<end {
        a.reserved_through=a.reserved_through.saturating_add(block).min(end);
        crate::failpoint::hit("alloc.replace");replace_durable(path,&a.encode().map_err(err!())?)?;
    }
    Ok(start)
}
/// Whether one of the PARITY frames (blob, end offset) was created in this
/// generation (SPEC §2.1.3.1). Its own ordinal does not tell: a compaction copies
/// a group whole and keeps the ordinals. The group's DATA/PACKED members do: the
/// nonce of a copied one names an older generation.
fn native_parity(g:&Path,h:&Header,frames:&[(u8,u64)],blobs:&[BlobMutation])->io::Result<bool>{
    let open=|b:usize|File::open(g.join(format!("frames/blob-{b:02X}.stash")));
    let group=|f:&mut File,end:u64|->io::Result<Option<u32>>{let mut t=[0u8;96];f.seek(SeekFrom::Start(end-96))?;match f.read_exact(&mut t){Ok(())=>Ok(MasterTrailer::decode(&t).ok().map(|t|t.group_id)),Err(e) if e.kind()==io::ErrorKind::UnexpectedEof=>Ok(None),Err(e)=>Err(e)}};
    let mut ids=BTreeSet::new();
    for &(b,end) in frames{if let Some(id)=group(&mut open(b as usize)?,end)?{ids.insert(id);}}
    let mut native=false;
    for (b,st) in blobs.iter().enumerate(){
        let mut f=open(b)?;
        st.base.for_each_sorted(|r|{
            if native||r.block_type==1{return Ok(())}
            if !group(&mut f,r.physical_offset+u64::from(r.frame_quanta)*QUANTUM)?.is_some_and(|id|ids.contains(&id)){return Ok(())}
            let mut n=[0u8;4];f.seek(SeekFrom::Start(r.physical_offset+16))?;f.read_exact(&mut n)?;
            native=u64::from(u32::from_le_bytes(n))==h.generation_id;Ok(())
        })?;
    }
    Ok(native)
}
struct BlobMutation {
    /// the index found at the cold start (on disk) and the records of frames
    /// written since (in memory, merged into the index file at publication)
    base:BlobIndex, index:Vec<IndexRecord>, alloc:AllocState, alloc_path:std::path::PathBuf, physical:u64,
    /// the last frame of the valid run at open (offset, frame hash)
    last:Option<(u64,[u8;32])>,
}
struct Mutation {
    _lock:File, g:std::path::PathBuf, h:Header, keys:crate::crypto::Keys,
    chain:ManifestChain, replay:profile_json::ProfileReplay,
    blobs:Vec<BlobMutation>, va:AllocState, ma:AllocState,
    vp:std::path::PathBuf, mp:std::path::PathBuf, groups:Option<(std::path::PathBuf,AllocState)>,
    budget:usize,max:usize,
    /// SPEC §10.4.2: SEALED blobs (no append, no truncation in this generation)
    /// and the blobs new frames go to
    sealed:BTreeSet<u8>, writable:Vec<u8>,
    /// HARDENED: reservations and commits go through the Generation Anchor
    hard:Option<crate::hardened::Writer>,
    /// a write to a blob or the manifest failed half-way: what the files hold is
    /// decided by the next open, nothing more may be appended
    broken:bool,
}
impl Mutation {
 fn open(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max:usize)->io::Result<Self>{Self::open_bound(dir,profile,dek,budget,max,None)}
 fn open_bound(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max:usize,binding:Option<&crate::hardened::Binding>)->io::Result<Self>{
    // P3 cold start (§2.1.3.1, §10.5.1): manifest graph, allocator checks against the
    // manifest fold and against frame ordinals/group ids found through the index
    // (rebuilt or completed by a verified scan when it is missing, damaged or
    // lagging). Committed data is not re-read: readers verify on use.
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    if max==0{return Err(bad());}
    let hard=match binding{
        Some(b)=>Some(crate::hardened::Writer::open(dir,b)?),
        None=>{crate::hardened::check_policy(dir,None,crate::hardened::Policy::Auto)?;None}
    };
    let root=Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err!())?;
    let g=dir.join(format!("generation-{:016X}",root.generation_id));
    let h=crate::sweep::first_header(&g)?;
    if h.archive_id!=root.archive_id||h.generation_id!=root.generation_id||!profile.matches(&h){return Err(bad());}
    if h.max_frame_size()>64*1024*1024{return Err(bad())}
    if h.encrypted(){verify_key_check(dek,&root.archive_id,&fixed::<44>(&dir.join("key.check"))?).map_err(err!())?;}
    let keys=derive_keys(dek,&h.archive_id);
    let mut chain=ManifestChain::new(&h.archive_id,h.generation_id,"manifest.jsonl").map_err(err!())?;
    let replay=profile_json::replay_profile_graph(&g,&h,&mut chain,&keys,budget,max).map_err(err!())?;
    if replay.open_linked { return Err(bad()); }
    let vp=dir.join("alloc/filever.alloc");let mp=g.join("alloc/manifest.alloc");
    let ga=allocator(&dir.join("alloc/generation.alloc"),&h,0,0)?;let va=allocator(&vp,&h,1,0)?;let ma=allocator(&mp,&h,2,0)?;
    if ga.reserved_through<=h.generation_id || va.reserved_through==0 || ma.reserved_through==0 || replay.max_ver.is_some_and(|v|v>=va.reserved_through) || replay.last_seq>=ma.reserved_through{return Err(bad())}
    let groups=if h.parity_scheme!=0{check_parity_geometry(&h,budget)?;let p=g.join("alloc/groups.alloc");let a=allocator(&p,&h,4,0)?;if a.reserved_through==0||a.reserved_through>(1u64<<32){return Err(bad());}Some((p,a))}else{None};
    let mut group_members=crate::kvtab::Table::new(scratch_cfg(budget))?;
    let mut blobs=Vec::new();let mut tails=Vec::new();let mut beyond=Vec::new();
    let checkpoints=crate::sweep::read_checkpoints(&g,&h);
    for b in 0..h.blob_count {
        let bp=g.join(format!("alloc/blob-{b:02X}.alloc"));let ba=allocator(&bp,&h,3,b)?;
        if h.encrypted()&&ba.reserved_through>(1u64<<56){return Err(bad());}
        let index=load_index(&g,&h,&keys,b,max,budget)?;
        let mut f=File::open(g.join(format!("frames/blob-{b:02X}.stash")))?;let end=f.metadata()?.len();
        // bounded memory (P3): ordinals and offsets go through scratch tables
        let mut ords=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut by_off=crate::kvtab::Table::new(scratch_cfg(budget))?;
        // §2.1.3/§15.7: ordinals of THIS generation's namespace must be unique and
        // below the reservation; byte-copied (and regrouped-then-copied) frames
        // carry other namespaces, told apart by the nonce origin of encrypted frames
        let mut nf=File::open(g.join(format!("frames/blob-{b:02X}.stash")))?;
        // the nonce namespace (origin generation, origin blob) of a sealed frame: a
        // rebuilt member may sit in another blob than the one its nonce names
        let mut origin=|off:u64|->io::Result<u64>{let mut n=[0u8;5];nf.seek(SeekFrom::Start(off+16))?;nf.read_exact(&mut n)?;Ok(u64::from(u32::from_le_bytes(n[..4].try_into().unwrap()))<<8|u64::from(n[4]))};
        let enc=h.encrypted();let gen=h.generation_id<<8|u64::from(b);
        index.for_each_sorted(|r|{
            let key=r.frame_ordinal.to_be_bytes();
            // PARITY frames carry no nonce (their shards are over sealed members), so
            // a duplicate is harmless; one beyond the reservation is judged by the
            // members of its group below
            if enc&&r.block_type==1{if r.frame_ordinal>=ba.reserved_through{beyond.push((b,r.physical_offset+u64::from(r.frame_quanta)*QUANTUM));}return by_off.put(&r.physical_offset.to_be_bytes(),&r.encode().map_err(err!())?);}
            let native=|o:&mut dyn FnMut(u64)->io::Result<u64>,off:u64|->io::Result<bool>{Ok(!enc||o(off)?==gen)};
            if r.frame_ordinal>=ba.reserved_through&&native(&mut origin,r.physical_offset)?{return Err(bad())}
            if let Some(prev)=ords.get(&key)?{
                // a duplicate: fatal only within one nonce namespace
                if enc{let p=u64::from_be_bytes(prev[..8].try_into().map_err(|_|bad())?);if origin(p)?==origin(r.physical_offset)?{return Err(bad())}}
            }else{ords.put(&key,&r.physical_offset.to_be_bytes())?;}
            by_off.put(&r.physical_offset.to_be_bytes(),&r.encode().map_err(err!())?)
        })?;
        drop(ords);
        // the indexed frames must tile the blob from FRAME_AREA_START: their end
        // is E, the end of the uninterrupted valid run (SPEC §10.4.2)
        let mut physical=64u64;
        // SPEC §10.4.2: an uninterrupted walk from FRAME_AREA_START. Below a matching
        // verified checkpoint (SPEC_ADDON A8) Prefix, Master Trailer and outer
        // Pre-Trailer CRC are checked; every other frame is validated completely.
        // The first frame that fails ends the valid run: E.
        let cp=checkpoints.as_ref().and_then(|c|c.get(b as usize).copied()).filter(|c|c.0>64&&c.0<=end&&c.1>=64&&c.1<c.0);
        let mut cp_ok=cp.is_some();let mut last_valid=None;
        let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
        for item in by_off.iter(&[])?{
            let (_,v)=item?;let r=IndexRecord::decode(&v,&h).map_err(err!())?;
            if r.physical_offset!=physical{break;}
            let size=u64::from(r.frame_quanta)*QUANTUM;
            if physical.checked_add(size).is_none_or(|e|e>end){break;}
            let light=cp_ok&&cp.is_some_and(|c|physical+size<=c.0&&!(physical==c.1&&physical+size==c.0));
            let valid=if light{
                let mut pre=[0u8;16];f.seek(SeekFrom::Start(physical))?;f.read_exact(&mut pre)?;
                let want=size.min(8192);let mut tail=vec![0;want as usize];f.seek(SeekFrom::Start(physical+size-want))?;f.read_exact(&mut tail)?;
                decode_prefix(&pre,&h).is_ok_and(|q|q==r.frame_quanta)&&match decode_tail(&tail,size){Ok(t)=>t.trailer.hash_payload==r.frame_hash&&t.trailer.frame_ordinal==r.frame_ordinal,Err(Error::Truncated)=>{let mut full=vec![0;usize::try_from(size).map_err(|_|bad())?];f.seek(SeekFrom::Start(physical))?;f.read_exact(&mut full)?;decode_frame_tail(&full).is_ok_and(|t|t.trailer.hash_payload==r.frame_hash)}Err(_)=>false}
            }else{
                let mut full=vec![0;usize::try_from(size).map_err(|_|bad())?];f.seek(SeekFrom::Start(physical))?;f.read_exact(&mut full)?;
                crate::profile_recovery::verify_member(&h,Some(&keys),&full,frame_budget).is_ok_and(|t|t.hash_payload==r.frame_hash&&t.frame_ordinal==r.frame_ordinal&&t.frame_quanta==r.frame_quanta)
            };
            if !valid{if light{cp_ok=false;}break;}
            last_valid=Some((physical,r.frame_hash));
            if cp.is_some_and(|c|physical==c.1&&physical+size==c.0&&r.frame_hash!=c.2){cp_ok=false;}
            if groups.is_some()||r.block_type==1{
                // group fields from the frame tail (Pre-Trailer CRC bound, §6.4)
                let want=size.min(8192);f.seek(SeekFrom::Start(physical+size-want))?;let mut tail=vec![0;want as usize];f.read_exact(&mut tail)?;
                let t=match decode_tail(&tail,size){Ok(t)=>t.trailer,Err(Error::Truncated)=>{let mut full=vec![0;usize::try_from(size).map_err(|_|bad())?];f.seek(SeekFrom::Start(physical))?;f.read_exact(&mut full)?;decode_frame_tail(&full).map_err(err!())?.trailer}Err(e)=>return Err(err(e))};
                if t.hash_payload!=r.frame_hash||t.frame_ordinal!=r.frame_ordinal{return Err(bad());}
                if let Some((_,a))=&groups{if t.group_id==0||t.group_id as u64>=a.reserved_through{return Err(bad());}
                    let key=t.group_id.to_be_bytes();
                    let mut st=group_members.get(&key)?.unwrap_or_else(||{let mut v=vec![t.group_k,t.group_m];v.extend_from_slice(&t.frame_quanta.to_le_bytes());v.extend_from_slice(&[0u8;33]);v});
                    let (bit_w,bit_b)=(6+t.group_index as usize/8,t.group_index%8);
                    if (st[0],st[1],u32::from_le_bytes(st[2..6].try_into().unwrap()))!=(t.group_k,t.group_m,t.frame_quanta)||st[bit_w]&(1<<bit_b)!=0{return Err(bad());}
                    st[bit_w]|=1<<bit_b;group_members.put(&key,&st)?;
                }else{return Err(bad());}
            }
            physical=physical.checked_add(size).ok_or_else(bad)?;
        }
        // An intact frame at E that the index does not name as it is: the index is
        // defective, not the blob. Start again without it (SPEC §10.5.1).
        if physical<end&&index.file.is_some()&&index.scratch.is_none(){if let Some(t)=crate::parity_read::tail_at(&f,&h,physical,end)?{
            let named=by_off.get(&physical.to_be_bytes())?.and_then(|v|IndexRecord::decode(&v,&h).ok());
            if named.is_none_or(|r|r.frame_hash!=t.hash_payload||r.frame_ordinal!=t.frame_ordinal||r.frame_quanta!=t.frame_quanta||r.block_type!=t.block_type){
                fs::remove_file(g.join(format!("index/blob-{b:02X}.idx")))?;drop(index);drop(lock);
                return Self::open_bound(dir,profile,dek,budget,max,binding);
            }
        }}
        // [E, EOF): decided after every blob is known (SPEC §10.4.2)
        if physical!=end{tails.push((b,physical,end));}
        blobs.push(BlobMutation{base:index,index:Vec::new(),alloc:ba,alloc_path:bp,physical,last:last_valid});
    }
    if !beyond.is_empty()&&native_parity(&g,&h,&beyond,&blobs)?{return Err(bad())}
    let sealed=if tails.is_empty(){BTreeSet::new()}else{settle_blob_tails(&g,&h,&keys,&replay.objects,&blobs,&group_members,&tails,budget,max)?};
    for (b,e,_) in &tails{
        if sealed.contains(b){continue;}
        // truncated to E: index records at or beyond E no longer exist
        let st=&mut blobs[*b as usize];let base=load_index(&g,&h,&keys,*b,max,budget)?;
        let mut stale=false;base.for_each_sorted(|r|{if r.physical_offset>=*e{stale=true;}Ok(())})?;
        if stale{let _=fs::remove_file(g.join(format!("index/blob-{b:02X}.idx")));st.base=load_index(&g,&h,&keys,*b,max,budget)?;}else{st.base=base;}
        st.physical=*e;
    }
    let writable:Vec<u8>=(0..h.blob_count).filter(|b|!sealed.contains(b)).collect();
    if writable.is_empty(){return Err(io::Error::new(io::ErrorKind::InvalidData,"no writable blob: every blob is SEALED (SPEC §10.4.2); compact the archive to rewrite them"));}
    if h.parity_scheme!=0&&writable.len()<2{return Err(io::Error::new(io::ErrorKind::InvalidData,format!("{} writable blob(s): a parity group must span two blobs (SPEC §7.4); compact the archive to rewrite the SEALED blobs",writable.len())));}
    // the valid run just verified (SPEC §10.4.2) becomes the new checkpoint, so a
    // series of crashed sessions does not re-verify the same frames every time
    let ends:Vec<(u64,u64,[u8;32])>=blobs.iter().enumerate().map(|(b,st)|match st.last{Some((o,hh)) if !sealed.contains(&(b as u8))=>(st.physical,o,hh),_=>(0,0,[0;32])}).collect();
    if checkpoints.as_deref()!=Some(&ends[..]){crate::sweep::write_checkpoints(&g,&h,&ends)?;}
    Ok(Self{_lock:lock,g,h,keys,chain,replay,blobs,va,ma,vp,mp,groups,budget,max,sealed,writable,hard,broken:false})
 }
 fn preflight(&self,lines:usize,extents:usize,path:&str)->io::Result<()> {
    let records=lines.checked_add(self.replay.open.len()).ok_or_else(bad)?;
    let index_len=self.blobs.iter().map(|b|b.index.len()).sum::<usize>();
    if records>self.max.saturating_sub(self.replay.records)||extents>self.max.saturating_sub(self.replay.extent_records)||extents>self.max.saturating_sub(index_len){return Err(bad())}
    let needed=self.replay.metadata_used.checked_add(records.checked_mul(128).ok_or_else(bad)?).and_then(|n|n.checked_add(path.len().checked_mul(3)?)).and_then(|n|n.checked_add(extents.checked_mul(64)?)).and_then(|n|n.checked_add(index_len.checked_add(extents)?.checked_mul(192)?)).ok_or_else(bad)?;
    if needed>self.budget{return Err(bad())} Ok(())
 }
 fn record(&mut self,journal:&mut File,seq:u64,op:&str,fields:&str)->io::Result<()> {
    let line=if self.h.encrypted(){self.chain.seal_record(&self.keys,seq,&format!("{op}_ENC"),fields,self.budget).map_err(err!())?}else{format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",{}\n",&fields[1..]).into_bytes()};
    if line.len()>self.budget||line.len()>1048577{return Err(bad())} crate::failpoint::write("manifest.append",journal,&line)
 }
 /// Caller holds writer.lock and has validated the complete LF-terminated prefix.
 fn trim_root_tail(&self)->io::Result<()> {
    let f=OpenOptions::new().read(true).write(true).open(self.g.join("manifest.jsonl"))?;
    let end=self.replay.root_committed_bytes;let len=f.metadata()?.len();if len<end{return Err(bad());}
    if len!=end{f.set_len(end)?;f.sync_all()?;}Ok(())
 }
 fn close_pending(&mut self,journal:&mut File,seq:&mut u64)->io::Result<()> {
    for tx in std::mem::take(&mut self.replay.open){self.record(journal,*seq,"ADD_ABORT",&crate::manifest::abort_fields(&tx))?;*seq=seq.checked_add(1).ok_or_else(bad)?;}journal.sync_all()
 }
 /// Merge the session's records into each index file, streaming (P3), with the
 /// atomic durable replacement of §10.5 (temporary file, fsync, rename, fsync dir).
 /// SPEC §10.4.2 verified checkpoint after a clean close (SPEC_ADDON A8).
 fn write_checkpoints(&self)->io::Result<()>{
    let mut ends=Vec::new();
    for (b,st) in self.blobs.iter().enumerate(){
        let last=st.index.iter().max_by_key(|r|r.physical_offset).map(|r|(r.physical_offset,r.frame_hash)).or(st.last);
        ends.push(match last{Some((o,hh)) if !self.sealed.contains(&(b as u8))=>(st.physical,o,hh),_=>(0,0,[0;32])});
    }
    for f in (0..self.h.blob_count).map(|b|self.g.join(format!("frames/blob-{b:02X}.stash"))){File::open(f)?.sync_all()?;}
    crate::sweep::write_checkpoints(&self.g,&self.h,&ends)
 }
 fn publish_index(&mut self)->io::Result<()> {
    for (b,state) in self.blobs.iter_mut().enumerate(){
        state.index.sort_by_key(|r|(r.frame_hash,r.physical_offset));
        let path=self.g.join(format!("index/blob-{b:02X}.idx"));let tmp=path.with_extension("restore.tmp");
        match fs::remove_file(&tmp){Ok(())=>{},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
        let f=OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        {
            let mut w=std::io::BufWriter::with_capacity(1<<16,&f);
            let count=state.base.len()+state.index.len() as u64;
            w.write_all(&IndexHeader{generation_id:self.h.generation_id,archive_id:self.h.archive_id,blob_ordinal:b as u8,hash_id:self.h.hash_id,record_count:count}.encode().map_err(err!())?)?;
            let mut new=state.index.iter().peekable();
            state.base.for_each_sorted(|r|{
                while new.peek().is_some_and(|n|(n.frame_hash,n.physical_offset)<(r.frame_hash,r.physical_offset)){w.write_all(&new.next().unwrap().encode().map_err(err!())?)?;}
                w.write_all(&r.encode().map_err(err!())?)
            })?;
            for n in new{w.write_all(&n.encode().map_err(err!())?)?;}
            w.flush()?;
        }
        f.sync_all()?;drop(f);crate::failpoint::hit("index.publish");fs::rename(&tmp,&path)?;sync(path.parent().ok_or_else(bad)?)?;
    }
    Ok(())
 }

}
/// Streaming authenticated transaction append. Only a clean STANDARD generation 0,
/// with optional parity. Immutable linked files are readable, but any open transaction in
/// a linked file is refused for mutation. Partial output can remain orphaned.
pub fn append_profile_transaction_observed(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,length:u64,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize,mut observe:impl FnMut(crate::core::AppendStage)->io::Result<()>)->io::Result<u64>{
    use crate::core::AppendStage;
    validate_path(path.as_bytes()).map_err(err!())?;if !(1..=4096).contains(&batch_size){return Err(bad())}
    let mut m=Mutation::open(dir,profile,dek,budget,max_records)?;
    if !m.sealed.is_empty(){return Err(io::Error::new(io::ErrorKind::InvalidData,"a blob is SEALED (SPEC §10.4.2): use a writer session (ProfileWriter), which writes on the other blobs, or compact"));}
    let chunk=profile_chunk(&m.h,path)?;
    let n=usize::try_from(length.div_ceil(chunk as u64).max(1)).map_err(|_|bad())?;
    if n>4096{
        // S2/P1: large objects use the streaming writer (stages are not observed there)
        drop(m);
        let mut exact=Exact{r:reader,left:length};
        let ver=append_profile_stream(dir,profile,dek,path,&mut exact,budget,max_records,batch_size)?;
        return Ok(ver);
    }
    let batches=n.div_ceil(batch_size);let lines=batches.checked_add(2).ok_or_else(bad)?;
    let (group_count,counts)=if m.groups.is_some(){parity_counts(&m.h,n)?}else{(0,(0..m.h.blob_count).map(|b|assigned_count(n,m.h.blob_count,b)).collect())};
    let physical_count=counts.iter().try_fold(0usize,|a,b|a.checked_add(*b)).ok_or_else(bad)?;
    m.preflight(lines,physical_count,path)?;
    // Bound a worst-case encoded extent record before burning IDs or writing data.
    let worst=batch_size.min(n).checked_mul(128).and_then(|v|v.checked_add(path.len().checked_mul(6)?)).and_then(|v|v.checked_add(512)).ok_or_else(bad)?;
    if worst.checked_mul(2).ok_or_else(bad)?>budget.min(1048576){return Err(bad())}
    let manifest_count = u64::try_from(lines.checked_add(m.replay.open.len()).ok_or_else(bad)?).map_err(|_| bad())?;
    // Preflight every namespace before burning any reservation.
    m.va.reserved_through.checked_add(1).ok_or_else(bad)?;
    m.ma.reserved_through.checked_add(manifest_count).ok_or_else(bad)?;
    for (b,state) in m.blobs.iter().enumerate(){
        let count=counts[b] as u64;
        let end=state.alloc.reserved_through.checked_add(count).ok_or_else(bad)?;
        if m.h.encrypted()&&end>(1u64<<56){return Err(bad());}
    }
    if let Some((_,a))=&m.groups{if a.reserved_through.checked_add(group_count as u64).ok_or_else(bad)?>(1u64<<32){return Err(bad());}}
    let ver=extend_allocator(&m.vp,&mut m.va,1)?;
    let mut seq=extend_allocator(&m.mp,&mut m.ma,manifest_count)?;
    let mut group_id=if let Some((p,a))=&mut m.groups{extend_allocator(p,a,group_count as u64)?}else{0};
    let mut starts=Vec::new();
    for (b,state) in m.blobs.iter_mut().enumerate(){
        starts.push(extend_allocator(&state.alloc_path,&mut state.alloc,counts[b] as u64)?);
    }
    observe(AppendStage::VersionReserved)?;
    m.trim_root_tail()?;
    let mut journal=OpenOptions::new().append(true).open(m.g.join("manifest.jsonl"))?;
    m.close_pending(&mut journal,&mut seq)?;
    let mut files=Vec::new();for b in 0..m.h.blob_count{files.push(OpenOptions::new().append(true).open(m.g.join(format!("frames/blob-{b:02X}.stash")))?);}
    let mut locs=Vec::new();let mut buf=crate::crypto::SecretBytes::new(Vec::new());
    if m.groups.is_some(){
        stream_parity_object(&m.h,&m.keys,path,ver,length,reader,&mut group_id,&mut starts,budget,|built,logical|{
            for (j,(f,&b)) in built.frames.iter().zip(&built.blobs).enumerate(){let b=b as usize;let t=decode_frame_tail(f).map_err(err!())?.trailer;crate::failpoint::write("frame.write",&mut files[b],f)?;let state=&mut m.blobs[b];state.index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:state.physical,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal});state.physical=state.physical.checked_add(f.len() as u64).ok_or_else(bad)?;if let Some((off,len))=logical.get(j){locs.push(crate::manifest::loc_element(b as u8,&t.hash_payload,*off as u64,*len as u64));}}
            Ok(())
        })?;
    }else{for j in 0..n {
        let off=(j as u64).checked_mul(chunk as u64).ok_or_else(bad)?;let size=usize::try_from((length-off).min(chunk as u64)).map_err(|_|bad())?;if m.h.encrypted(){crate::crypto::wipe(&mut buf);}buf.resize(size,0);reader.read_exact(&mut buf)?;
        let b=j%m.h.blob_count as usize;let ordinal=starts[b]+(j/m.h.blob_count as usize) as u64;
        let frame=if m.h.encrypted(){build_secure_data(&m.h,&m.keys,b as u8,path,ver,off,ordinal,&buf,budget).map_err(err!())?}else{build_fast_data(&m.h,path,ver,off,ordinal,&buf,budget as u64).map_err(err!())?};
        let t=decode_frame_tail(&frame).map_err(err!())?.trailer;crate::failpoint::write("frame.write",&mut files[b],&frame)?;
        let state=&mut m.blobs[b];state.index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:state.physical,frame_quanta:t.frame_quanta,block_type:0,frame_ordinal:ordinal});state.physical=state.physical.checked_add(frame.len() as u64).ok_or_else(bad)?;
        locs.push(crate::manifest::loc_element(b as u8,&t.hash_payload,off as u64,size as u64));
    }
    if reader.read(&mut[0])?!=0{return Err(bad())}}
    crate::failpoint::hit("blob.sync");for f in &files{f.sync_all()?;}observe(AppendStage::FramesDurable)?;m.publish_index()?;
    let mut random=[0;16];File::open("/dev/urandom")?.read_exact(&mut random)?;let tx=hex(&random);
    m.record(&mut journal,seq,"ADD_BEGIN",&crate::manifest::begin_fields(&tx,path,ver))?;seq+=1;
    for (i,batch) in locs.chunks(batch_size).enumerate(){m.record(&mut journal,seq,"ADD_EXTENT",&crate::manifest::extent_fields(&tx,i,&batch.join(",")))?;seq+=1;}
    {crate::failpoint::hit("manifest.sync");journal.sync_all()?};observe(AppendStage::TransactionStaged)?;
    m.record(&mut journal,seq,"ADD_COMMIT",&crate::manifest::commit_fields(&tx,batches,n))?;
    observe(AppendStage::ManifestAppended)?;{crate::failpoint::hit("manifest.sync");journal.sync_all()?};observe(AppendStage::ManifestDurable)?;Ok(ver)
}
pub fn append_profile_transaction(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,length:u64,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize)->io::Result<u64>{
    append_profile_transaction_observed(dir,profile,dek,path,length,reader,budget,max_records,batch_size,|_|Ok(()))
}
/// Delivers exactly `left` bytes of `r`: a short input is `UnexpectedEof`
/// (before any commit), a longer input is an error.
struct Exact<'a>{r:&'a mut dyn Read,left:u64}
impl Read for Exact<'_>{
    fn read(&mut self,b:&mut [u8])->io::Result<usize>{
        if self.left==0{let mut probe=[0u8;1];return match self.r.read(&mut probe)?{0=>Ok(0),_=>Err(bad())};}
        let n=b.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let k=self.r.read(&mut b[..n])?;
        if k==0{return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"input shorter than its declared length"));}
        self.left-=k as u64;Ok(k)
    }
}
/// Read until `buf` is full or EOF; returns the bytes read.
fn read_full(r:&mut dyn Read,buf:&mut [u8])->io::Result<usize>{
    let mut n=0;while n<buf.len(){match r.read(&mut buf[n..]){Ok(0)=>break,Ok(k)=>n+=k,Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},Err(e)=>return Err(e)}}Ok(n)
}
/// Values handed out from a durable reservation, extended in blocks (§2.1.3.1):
/// the cold start begins at `reserved_through`; a value is used only after the
/// replacement covering it is durable.
struct Reserved{next:u64,limit:u64,block:u64,ceiling:u64}
impl Reserved{
    fn new(a:&AllocState,block:u64,ceiling:u64)->Self{Self{next:a.reserved_through,limit:a.reserved_through,block,ceiling}}
    fn take(&mut self,path:&Path,a:&mut AllocState,hard:&mut Option<crate::hardened::Writer>)->io::Result<u64>{
        if self.next==self.limit{
            let count=self.block.min(self.ceiling.saturating_sub(a.reserved_through));
            if count==0{return Err(bad());}
            let start=extend_allocator(path,a,count)?;
            // HARDENED: usable only once the anchor covers the block (§2.1.3.5)
            if let Some(h)=hard{h.reserve(a.kind,a.blob_ordinal,a.reserved_through)?;}
            self.next=start;self.limit=a.reserved_through;
        }
        let v=self.next;self.next+=1;Ok(v)
    }
}
/// Streaming ADD of unknown length (Go `PutReader`, §9.5, §10.3): extents are
/// written as input arrives with block-wise reservations; after EOF the frames
/// and indexes are made durable, then ADD_BEGIN / ADD_EXTENT* / ADD_COMMIT are
/// appended and synced. A failure before the commit leaves only unreferenced
/// frames and burned reservations; the previous version stays current.
/// Objects may have up to MAX_TRANSACTION_EXTENTS = 2^32-1 extents.
pub fn append_profile_stream(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,reader:&mut dyn Read,budget:usize,max_records:usize,batch_size:usize)->io::Result<u64>{
    let mut w=ProfileWriter::open(dir,profile,dek,budget,max_records,batch_size)?;
    let v=w.put_stream(path,reader)?;w.close()?;Ok(v)
}
/// A writer session (Go `OpenWriter` … `Close`): one cold start, then any number
/// of puts and deletes, each committed durably (§10.4). Values are handed out
/// from block reservations kept across operations (§2.1.3.1); indexes are
/// written at `close` (a lagging index is normal, §10.5.1). Dropping without
/// `close` leaves the index lagging, never the archive inconsistent.
pub struct ProfileWriter{m:Mutation,ver:Reserved,seq:Reserved,ords:Vec<Reserved>,gids:Option<Reserved>,journal:File,batch:usize,started:bool}
impl ProfileWriter{
    pub fn open(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,batch_size:usize)->io::Result<Self>{
        Self::open_bound(dir,profile,dek,budget,max_records,batch_size,None)
    }
    /// A session on a HARDENED archive whose `root.current` names the anchored
    /// generation: blocks are anchored before use, commits before they are reported.
    pub(crate) fn open_bound(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,batch_size:usize,binding:Option<&crate::hardened::Binding>)->io::Result<Self>{
        if !(1..=4096).contains(&batch_size){return Err(bad())}
        let m=Mutation::open_bound(dir,profile,dek,budget,max_records,binding)?;
        // an anchor round trip per block: the largest blocks §2.1.3.1 allows
        let bound=m.hard.as_ref().is_some_and(|h|h.bound());
        let block=|n:u64,max:u64|if bound{max}else{n};
        let ord_ceiling=if m.h.encrypted(){1u64<<56}else{u64::MAX};
        let ords=m.blobs.iter().map(|b|Reserved::new(&b.alloc,block(1024,65536),ord_ceiling)).collect();
        let gids=m.groups.as_ref().map(|(_,a)|Reserved::new(a,block(64,256),1u64<<32));
        let ver=Reserved::new(&m.va,1024,u64::MAX);let seq=Reserved::new(&m.ma,block(4096,65536),u64::MAX);
        let journal=OpenOptions::new().append(true).open(m.g.join("manifest.jsonl"))?;
        let mut w=Self{m,ver,seq,ords,gids,journal,batch:batch_size,started:false};
        if w.m.hard.as_ref().is_some_and(|h|h.adopted>0){
            w.check_adopted(dir,profile,dek)?;
            w.start()?; // open transactions are aborted and everything is anchored now
        }
        Ok(w)
    }
    /// Records beyond the anchored length count only after complete validation
    /// (§10.4.1): the replay accepted them, and every version they made live reads.
    fn check_adopted(&self,dir:&Path,profile:Profile,dek:&[u8;32])->io::Result<()>{
        let Some(h)=&self.m.hard else{return Ok(())};
        let root=||Root{generation_id:self.m.h.generation_id,archive_id:self.m.h.archive_id};
        let open=|limit|ProfileSnapshot::open_with(dir,root(),profile,dek,self.m.budget,self.m.max,true,limit);
        let before=open(Some(h.anchored_length()))?;let mut now=open(None)?;
        let mut new=Vec::new();
        now.walk("",|o|{if before.stat(&o.path).is_none_or(|b|b.file_ver!=o.file_ver){new.push(o);}Ok(true)})?;
        for o in new{now.read_verified(&o.path,0,o.length,io::sink()).map_err(|e|crate::hardened::rollback(format!("unanchored records do not validate: {}: {e}; open without adopting them to discard them",o.path)))?;}
        Ok(())
    }
    /// Refuse to go on after a failed write or anchor advance.
    pub(crate) fn check(&self)->io::Result<()>{
        if let Some(h)=&self.m.hard{h.check()?;}
        if self.m.broken{return Err(io::Error::other("an earlier write of this session failed; open a new one"));}
        Ok(())
    }
    /// The records of a commit are appended: flush them, then advance the
    /// anchor (§10.4.1). The commit is durable when this returns.
    fn commit(&mut self)->io::Result<()>{
        crate::failpoint::hit("manifest.sync");self.journal.sync_all()?;
        if let Some(h)=self.m.hard.as_mut(){h.commit()?;}
        self.m.broken=false;Ok(())
    }
    /// Manifest bytes beyond the anchored length found at the open: (truncated, adopted).
    pub fn unanchored(&self)->(u64,u64){self.m.hard.as_ref().map_or((0,0),|h|(h.truncated,h.adopted))}
    pub(crate) fn header(&self)->&Header{&self.m.h}
    fn next_seq(&mut self)->io::Result<u64>{let (p,a)=(&self.m.mp,&mut self.m.ma);self.seq.take(p,a,&mut self.m.hard)}
    /// Leave the manifest without a torn tail or open transactions.
    pub(crate) fn settle(&mut self)->io::Result<()>{self.start()}
    /// First mutation of the session: drop a torn manifest tail, abort open transactions.
    fn start(&mut self)->io::Result<()>{
        self.check()?;
        if self.started{return Ok(());}
        self.m.broken=true;
        self.m.trim_root_tail()?;
        for tx in std::mem::take(&mut self.m.replay.open){let s=self.next_seq()?;self.m.record(&mut self.journal,s,"ADD_ABORT",&crate::manifest::abort_fields(&tx))?;}
        self.commit()?;self.started=true;Ok(())
    }
    /// Store `length` bytes exactly.
    pub fn put(&mut self,path:&str,length:u64,reader:&mut dyn Read)->io::Result<u64>{
        let mut exact=Exact{r:reader,left:length};self.put_stream(path,&mut exact)
    }
    /// Store a stream of unknown length (Go `PutReader`).
    pub fn put_stream(&mut self,path:&str,reader:&mut dyn Read)->io::Result<u64>{
        validate_path(path.as_bytes()).map_err(err!())?;
        let budget=self.m.budget;let batch_size=self.batch;
        let chunk=profile_chunk(&self.m.h,path)?;
        let worst=batch_size.checked_mul(128).and_then(|v|v.checked_add(path.len().checked_mul(6)?)).and_then(|v|v.checked_add(512)).ok_or_else(bad)?;
        if worst.checked_mul(2).ok_or_else(bad)?>budget.min(1048576){return Err(bad())}
        self.m.preflight(3,1,path)?;
        self.start()?;
        let ver={let (p,a)=(&self.m.vp,&mut self.m.va);self.ver.take(p,a,&mut self.m.hard)?};
        let m=&mut self.m;
        let mut files=Vec::new();for b in 0..m.h.blob_count{files.push(OpenOptions::new().append(true).open(m.g.join(format!("frames/blob-{b:02X}.stash")))?);}
        let mut locs:Vec<String>=Vec::new();let mut locv:Vec<Location>=Vec::new();
        let mut off=0u64;let mut done=false;
        let max_extents=u32::MAX as usize;
        while !done{
            if let Some(g)=self.gids.as_mut(){
                let k=m.h.parity_k as usize;let pm=m.h.parity_m as usize;
                let mut inputs=Vec::new();let mut logical=Vec::new();
                while inputs.len()<k{
                    let mut buf=crate::crypto::SecretBytes::new(vec![0;chunk]);
                    let n=read_full(reader,&mut buf)?;
                    if n==0&&!(off==0&&locs.is_empty()&&inputs.is_empty()){done=true;break;}
                    buf.truncate(n);logical.push((off,n));off=off.checked_add(n as u64).ok_or_else(bad)?;inputs.push(buf);
                    if n<chunk{done=true;break;}
                }
                if inputs.is_empty(){break;}
                let actual=inputs.len();
                if locs.len()+actual>max_extents{return Err(bad());}
                m.preflight(locs.len().div_ceil(batch_size)+3,locs.len()+actual+pm,path)?;
                let mut ord=Vec::new();
                for j in 0..actual+pm{let b=m.writable[j%m.writable.len()] as usize;let st=&mut m.blobs[b];ord.push(self.ords[b].take(&st.alloc_path,&mut st.alloc,&mut m.hard)?);}
                let (gp,ga)=m.groups.as_mut().unwrap();let gid=g.take(gp,ga,&mut m.hard)?;
                let data:Vec<_>=inputs.iter().enumerate().map(|(i,b)|crate::recovery::DataMember{path,file_ver:ver,offset:logical[i].0,ordinal:ord[i],payload:b}).collect();
                let q=group_quanta(&m.h,path,logical.iter().map(|l|l.1).max().unwrap_or(0))?;
                let built=crate::profile_recovery::build_profile_group_on(&m.h,Some(&m.keys),u32::try_from(gid).map_err(|_|bad())?,q,&data,&ord[actual..],budget,&m.writable).map_err(err!())?;
                if !built.blob_loss_tolerant&&(m.h.parity_k as usize+m.h.parity_m as usize).div_ceil(m.writable.len())<=m.h.parity_m as usize{return Err(bad());}
                for (j,(f,&b)) in built.frames.iter().zip(&built.blobs).enumerate(){
                    let b=b as usize;let t=decode_frame_tail(f).map_err(err!())?.trailer;crate::failpoint::write("frame.write",&mut files[b],f).inspect_err(|_|m.broken=true)?;
                    let state=&mut m.blobs[b];state.index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:state.physical,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal});
                    state.physical=state.physical.checked_add(f.len() as u64).ok_or_else(bad)?;
                    if let Some((o,l))=logical.get(j){locs.push(crate::manifest::loc_element(b as u8,&t.hash_payload,*o as u64,*l as u64));locv.push((b as u8,t.hash_payload,*o,*l as u64));}
                }
            }else{
                let mut buf=crate::crypto::SecretBytes::new(vec![0;chunk]);
                let n=read_full(reader,&mut buf)?;
                if n==0&&!locs.is_empty(){break;}
                buf.truncate(n);if n<chunk{done=true;}
                if locs.len()+1>max_extents{return Err(bad());}
                m.preflight(locs.len().div_ceil(batch_size)+3,locs.len()+1,path)?;
                let j=locs.len();let b=m.writable[j%m.writable.len()] as usize;
                let st=&mut m.blobs[b];let ordinal=self.ords[b].take(&st.alloc_path,&mut st.alloc,&mut m.hard)?;
                let frame=if m.h.encrypted(){build_secure_data(&m.h,&m.keys,b as u8,path,ver,off,ordinal,&buf,budget).map_err(err!())?}else{build_fast_data(&m.h,path,ver,off,ordinal,&buf,budget as u64).map_err(err!())?};
                let t=decode_frame_tail(&frame).map_err(err!())?.trailer;crate::failpoint::write("frame.write",&mut files[b],&frame).inspect_err(|_|m.broken=true)?;
                let state=&mut m.blobs[b];state.index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:state.physical,frame_quanta:t.frame_quanta,block_type:0,frame_ordinal:ordinal});
                state.physical=state.physical.checked_add(frame.len() as u64).ok_or_else(bad)?;
                locs.push(crate::manifest::loc_element(b as u8,&t.hash_payload,off as u64,n as u64));locv.push((b as u8,t.hash_payload,off,n as u64));
                off=off.checked_add(n as u64).ok_or_else(bad)?;
            }
        }
        let n=locs.len();let batches=n.div_ceil(batch_size);
        crate::failpoint::hit("blob.sync");for f in &files{f.sync_all()?;}
        let mut random=[0;16];File::open("/dev/urandom")?.read_exact(&mut random)?;let tx=hex(&random);
        self.m.broken=true;
        let s=self.next_seq()?;self.m.record(&mut self.journal,s,"ADD_BEGIN",&crate::manifest::begin_fields(&tx,path,ver))?;
        for (i,batch) in locs.chunks(batch_size).enumerate(){let s=self.next_seq()?;self.m.record(&mut self.journal,s,"ADD_EXTENT",&crate::manifest::extent_fields(&tx,i,&batch.join(",")))?;}
        {crate::failpoint::hit("manifest.sync");self.journal.sync_all()?};
        let s=self.next_seq()?;self.m.record(&mut self.journal,s,"ADD_COMMIT",&crate::manifest::commit_fields(&tx,batches,n))?;
        self.commit()?;
        // the session's view of the committed state
        let r=&mut self.m.replay;
        r.records=r.records.saturating_add(batches+2);r.extent_records=r.extent_records.saturating_add(n);r.last_seq=s;
        r.max_ver=Some(r.max_ver.map_or(ver,|v|v.max(ver)));r.applied_max.insert(path.to_string(),ver)?;
        r.objects.insert(path,ver,&locv)?;
        self.bound_index()?;
        Ok(ver)
    }
    /// The largest object of `path` that `put_packed` takes (Go `packMax`): the
    /// default threshold 64 KiB, and it must fit an otherwise empty PACKED
    /// frame (SPEC §8).
    pub fn pack_max(&self,path:&str)->usize{PACK_THRESHOLD.min(pack_capacity(&self.m.h,entry_size(path)))}
    /// Store small objects in PACKED frames (SPEC §8; Go `writePacked`), one
    /// group commit: sorted by path, packed greedily up to the frame capacity
    /// and MAX_PACKED_ENTRIES (with parity spread over parity_k frames of at
    /// least 16 KiB, grouped by up to parity_k, every member sized to the
    /// largest), frames durable before the commit, one `ADD` per object with
    /// its single `loc [blob, frame_hash, 0, length]`, one manifest flush.
    /// Returns the file versions in the order of `items`.
    pub fn put_packed(&mut self,items:Vec<(String,Vec<u8>)>)->io::Result<Vec<u64>>{
        use crate::profile_recovery::{RegroupMember,seal_member,build_regroup_on};
        let items:Vec<(String,crate::crypto::SecretBytes)>=items.into_iter().map(|(p,b)|(p,crate::crypto::SecretBytes::new(b))).collect();
        if items.is_empty(){return Ok(vec![]);}
        let mut seen=BTreeSet::new();
        for (p,b) in &items{
            validate_path(p.as_bytes()).map_err(err!())?;
            if b.is_empty()||b.len()>self.pack_max(p){return Err(io::Error::new(io::ErrorKind::InvalidInput,format!("{p}: not a PACKED-size object")));}
            if !seen.insert(p.clone()){return Err(io::Error::new(io::ErrorKind::InvalidInput,format!("{p}: twice in one batch (one uncommitted version per path, SPEC §10.2.1)")));}
        }
        for (p,_) in &items{self.m.preflight(1,1,p)?;}
        self.start()?;
        let order:Vec<usize>={let mut o:Vec<usize>=(0..items.len()).collect();o.sort_by(|a,b|items[*a].0.as_bytes().cmp(items[*b].0.as_bytes()));o};
        let parity=self.m.groups.is_some();let k=self.m.h.parity_k.max(1) as usize;
        let total:usize=items.iter().map(|(p,b)|b.len()+entry_size(p)).sum();
        let want=if parity{k}else{1};
        let target=(16usize<<10).max(total.div_ceil(want));
        // frames of item indexes
        let mut frames:Vec<Vec<usize>>=Vec::new();let (mut cur,mut payload,mut entries)=(Vec::<usize>::new(),0usize,0usize);
        for &i in &order{
            let (p,b)=&items[i];let es=entry_size(p);
            if !cur.is_empty()&&(cur.len()==crate::entries::MAX_PACKED_ENTRIES||payload+entries>=target||payload+b.len()>pack_capacity(&self.m.h,entries+es)){frames.push(std::mem::take(&mut cur));payload=0;entries=0;}
            cur.push(i);payload+=b.len();entries+=es;
        }
        frames.push(cur);
        // versions, then the members (trailer, stored payload in the clear, entries)
        let mut vers=vec![0u64;items.len()];
        for &i in &order{vers[i]={let (p,a)=(&self.m.vp,&mut self.m.va);self.ver.take(p,a,&mut self.m.hard)?};}
        let h=self.m.h.clone();
        let mut members=Vec::new();
        for fr in &frames{
            let mut logical=crate::crypto::SecretBytes::new(Vec::new());let mut ents=Vec::new();
            for &i in fr{let (p,b)=&items[i];let off=logical.len() as u64;logical.extend_from_slice(b);ents.push((p.as_str(),off,b.len() as u64,vers[i]));}
            let entries:Vec<crate::entries::Entry>=ents.iter().map(|(p,o,l,v)|crate::entries::Entry{path:p,offset:*o,length:*l,file_ver:*v}).collect();
            let body=crate::crypto::SecretBytes::new(crate::entries::encode_entries(&entries).map_err(err!())?);
            let (codec,compressed)=crate::fast::compress_for(h.codec_id,&logical).map_err(err!())?;
            let plain=crate::crypto::SecretBytes::new(compressed.unwrap_or_else(||logical.to_vec()));
            let need=120+plain.len()+body.len()+if h.encrypted(){56}else{0}+if parity{112}else{0};
            let q=if h.mode==1{h.max_frame_quanta}else{u32::try_from(need.div_ceil(QUANTUM as usize)).map_err(|_|bad())?.max(1)};
            let t=MasterTrailer{hash_id:h.hash_id,codec_id:codec,block_type:2,group_id:0,group_index:0,group_k:0,group_m:0,data_len:0,frame_quanta:q,object_id:[0;16],logical_offset:0,logical_length:0,frame_ordinal:0,hash_payload:[0;32]};
            members.push(RegroupMember{trailer:t,plain,body,ordinal:0});
        }
        // place, seal and write
        let budget=self.m.budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
        let mut files=Vec::new();for b in 0..h.blob_count{files.push(OpenOptions::new().append(true).open(self.m.g.join(format!("frames/blob-{b:02X}.stash")))?);}
        let mut placed:Vec<(u8,[u8;32])>=Vec::new();
        let mut write=|m:&mut Mutation,b:u8,f:&[u8]|->io::Result<[u8;32]>{
            let t=decode_frame_tail(f).map_err(err!())?.trailer;crate::failpoint::write("frame.write",&mut files[b as usize],f).inspect_err(|_|m.broken=true)?;
            let st=&mut m.blobs[b as usize];st.index.push(IndexRecord{frame_hash:t.hash_payload,physical_offset:st.physical,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal});
            st.physical=st.physical.checked_add(f.len() as u64).ok_or_else(bad)?;Ok(t.hash_payload)
        };
        if !parity{
            for (j,mut mb) in members.into_iter().enumerate(){
                let b=self.m.writable[j%self.m.writable.len()];
                let st=&mut self.m.blobs[b as usize];mb.trailer.frame_ordinal=self.ords[b as usize].take(&st.alloc_path,&mut st.alloc,&mut self.m.hard)?;
                let f=seal_member(&h,Some(&self.m.keys),b,mb.trailer,&mb.plain,&mb.body,budget).map_err(err!())?;
                let hh=write(&mut self.m,b,&f)?;placed.push((b,hh));
            }
        }else{
            let pm=h.parity_m as usize;
            let mut all=members.into_iter();
            loop{
                let mut batch:Vec<RegroupMember>=all.by_ref().take(k).collect();if batch.is_empty(){break;}
                let q=batch.iter().map(|m|m.trailer.frame_quanta).max().unwrap_or(1);
                let mut ord=Vec::new();
                for j in 0..batch.len()+pm{let b=self.m.writable[j%self.m.writable.len()] as usize;let st=&mut self.m.blobs[b];ord.push(self.ords[b].take(&st.alloc_path,&mut st.alloc,&mut self.m.hard)?);}
                for (i,m) in batch.iter_mut().enumerate(){m.trailer.frame_quanta=q;m.ordinal=ord[i];}
                let gid={let g=self.gids.as_mut().ok_or_else(bad)?;let (gp,ga)=self.m.groups.as_mut().ok_or_else(bad)?;g.take(gp,ga,&mut self.m.hard)?};
                let built=build_regroup_on(&h,Some(&self.m.keys),u32::try_from(gid).map_err(|_|bad())?,q,&batch,&ord[batch.len()..],budget,&self.m.writable).map_err(err!())?;
                for (j,(f,&b)) in built.frames.iter().zip(&built.blobs).enumerate(){let hh=write(&mut self.m,b,f)?;if j<batch.len(){placed.push((b,hh));}}
            }
        }
        crate::failpoint::hit("blob.sync");for f in &files{f.sync_all()?;}
        // one group commit: an ADD per object, one flush
        self.m.broken=true;
        for (fi,fr) in frames.iter().enumerate(){
            let (b,hh)=placed[fi];
            for &i in fr{
                let (p,data)=&items[i];
                let loc=crate::manifest::loc_element(b as u8,&hh,0,data.len() as u64);
                let mut seqs=Vec::new();
                crate::sweep::manifest_records(p,vers[i],&[loc],|op,fields|{let s=self.next_seq()?;self.m.record(&mut self.journal,s,op,fields)?;seqs.push(s);Ok(())})?;
                let r=&mut self.m.replay;
                r.records=r.records.saturating_add(seqs.len());r.extent_records=r.extent_records.saturating_add(1);if let Some(s)=seqs.last(){r.last_seq=*s;}
                r.max_ver=Some(r.max_ver.map_or(vers[i],|v|v.max(vers[i])));r.applied_max.insert(p.clone(),vers[i])?;
                r.objects.insert(p,vers[i],&[(b,hh,0,data.len() as u64)])?;
            }
        }
        self.commit()?;
        self.bound_index()?;
        Ok(vers)
    }
    /// Commit removal of the current version of `path`.
    pub fn delete(&mut self,path:&str)->io::Result<()>{
        validate_path(path.as_bytes()).map_err(err!())?;
        let ver=self.m.replay.objects.version(path)?.ok_or_else(||io::Error::new(io::ErrorKind::NotFound,format!("{path}: not found")))?;
        self.m.preflight(1,0,path)?;self.start()?;
        self.m.broken=true;
        let s=self.next_seq()?;self.m.record(&mut self.journal,s,"DEL",&crate::manifest::del_fields(path,ver))?;self.commit()?;
        let r=&mut self.m.replay;r.records=r.records.saturating_add(1);r.last_seq=s;r.objects.remove(path)?;Ok(())
    }
    /// P3: the session's new index records are merged into the index files
    /// every 65,536 records, so a long session keeps bounded memory.
    fn bound_index(&mut self)->io::Result<()>{
        if self.m.blobs.iter().map(|b|b.index.len()).sum::<usize>()<65536{return Ok(());}
        self.m.publish_index()?;
        for b in 0..self.m.h.blob_count{let base=load_index(&self.m.g,&self.m.h,&self.m.keys,b,self.m.max,self.m.budget)?;let st=&mut self.m.blobs[b as usize];st.base=base;st.index.clear();}
        Ok(())
    }
    /// Current version of `path` in this session.
    pub fn version(&self,path:&str)->Option<u64>{self.m.replay.objects.version(path).ok().flatten()}
    /// Blobs SEALED at open (SPEC §10.4.2): skipped by this session.
    pub fn sealed(&self)->Vec<u8>{self.m.sealed.iter().copied().collect()}
    /// Write the indexes (atomic durable replacement) and end the session.
    pub fn close(mut self)->io::Result<()>{self.m.publish_index()?;self.m.write_checkpoints()}
}
pub fn append_profile(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,data:&[u8],budget:usize,max_records:usize)->io::Result<u64>{
    append_profile_transaction(dir,profile,dek,path,data.len() as u64,&mut &data[..],budget,max_records,16)
}
pub fn delete_profile(dir:&Path,profile:Profile,dek:&[u8;32],path:&str,budget:usize,max_records:usize)->io::Result<()> {
    validate_path(path.as_bytes()).map_err(err!())?;let mut m=Mutation::open(dir,profile,dek,budget,max_records)?;
    let ver=m.replay.objects.version(path)?.ok_or_else(bad)?;m.preflight(1,0,path)?;
    let mut seq=extend_allocator(&m.mp,&mut m.ma,(1+m.replay.open.len()) as u64)?;
    m.trim_root_tail()?;
    let mut journal=OpenOptions::new().append(true).open(m.g.join("manifest.jsonl"))?;m.close_pending(&mut journal,&mut seq)?;
    m.record(&mut journal,seq,"DEL",&crate::manifest::del_fields(path,ver))?;journal.sync_all()
}

/// SPEC §10.4.2 at writer open: bytes `[E, EOF)` after the uninterrupted valid
/// run of a blob. A committed (referenced) frame that does not resolve before
/// `E`, a valid frame beyond `E` that belongs to a group of a referenced
/// frame, or a group of a referenced frame missing a member anywhere, SEALS
/// the blob; otherwise the tail is never-committed bytes and is truncated to
/// `E` and flushed. Returns the SEALED blobs: they are neither truncated nor
/// appended to; writes continue on the other blobs and the next compaction
/// rewrites their live frames.
#[allow(clippy::too_many_arguments)]
fn settle_blob_tails(g:&Path,h:&Header,keys:&crate::crypto::Keys,objects:&profile_json::ObjectMap,blobs:&[BlobMutation],group_members:&crate::kvtab::Table,tails:&[(u8,u64,u64)],budget:usize,max:usize)->io::Result<BTreeSet<u8>>{
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut files:Vec<File>=(0..h.blob_count).map(|b|File::open(g.join(format!("frames/blob-{b:02X}.stash")))).collect::<io::Result<_>>()?;
    let read=|f:&mut File,off:u64,len:u64|->io::Result<Vec<u8>>{let mut v=vec![0;usize::try_from(len).map_err(|_|bad())?];f.seek(SeekFrom::Start(off))?;f.read_exact(&mut v)?;Ok(v)};
    let ends:BTreeMap<u8,u64>=tails.iter().map(|(b,e,_)|(*b,*e)).collect();
    let mut sealed=BTreeSet::<u8>::new();let mut referenced_groups=BTreeSet::<u32>::new();
    // every committed location must resolve, by frame identity, to a valid frame before E
    let mut twins=Twins::new(budget)?;
    for o in objects.iter()?{
        let (path,ver,locs)=o?;
        for (b,hash,off,len) in &locs{
            let e=ends.get(b).copied().unwrap_or(u64::MAX);
            let mut found=false;
            let index=&blobs[*b as usize].base;let mut cands=index.some_candidates(hash,FEW_TWINS+1)?;
            if cands.len()>FEW_TWINS{
                let mut r=crate::core::BlobReader::open(files[*b as usize].try_clone()?,h.max_frame_size()).map_err(err!())?;
                cands=twins.find(h,keys,&mut r,*b,hash,|f|index.each_candidate(hash,|r|{if r.physical_offset<e{f(r.physical_offset)?;}Ok(true)}),(&path,ver,*off,*len),frame_budget)?.map(|x|x.0).into_iter().collect();
            }
            for r in cands.into_iter().filter(|r|r.physical_offset<e){
                let raw=read(&mut files[*b as usize],r.physical_offset,u64::from(r.frame_quanta)*QUANTUM)?;
                let Ok(part)=crate::regroup::frame_parts(h,keys,&raw,frame_budget) else{continue};
                let packed=part.t.block_type==2;
                if part.entries.iter().any(|(p,v,eo,el)|*p==path&&*v==ver&&(packed&&*off==0&&*el==*len||!packed&&*eo==*off)){found=true;if part.t.group_id!=0{referenced_groups.insert(part.t.group_id);}break;}
            }
            if !found{if ends.contains_key(b){sealed.insert(*b);}else{return Err(bad());}}
        }
    }
    // a group of a referenced frame must be complete among the valid runs
    let mut incomplete=false;
    for gid in &referenced_groups{
        let st=group_members.get(&gid.to_be_bytes())?.ok_or_else(bad)?;let n=usize::from(st[0])+usize::from(st[1]);
        if (0..n).any(|i|st[6+i/8]&(1<<(i%8))==0){incomplete=true;}
    }
    for (b,e,end) in tails{
        if sealed.contains(b){continue;}
        // valid frames at frame-grid offsets inside [E, EOF)
        let mut r=crate::core::BlobReader::open(File::open(g.join(format!("frames/blob-{b:02X}.stash")))?,h.max_frame_size()).map_err(err!())?;
        let scan=r.scan_recovery_with(max,1<<30,|h,f|crate::profile_recovery::verify_member(h,Some(keys),f,frame_budget)).map_err(err!())?;
        let beyond:Vec<_>=scan.frames.iter().filter(|f|f.record.physical_offset>=*e).collect();
        let mut seal=false;
        if !beyond.is_empty(){
            if incomplete{seal=true;}
            for f in &beyond{
                let raw=read(&mut files[*b as usize],f.record.physical_offset,u64::from(f.record.frame_quanta)*QUANTUM)?;
                if let Ok(t)=decode_frame_tail(&raw).map(|x|x.trailer){if t.group_id!=0&&referenced_groups.contains(&t.group_id){seal=true;}}
            }
        }
        if seal{sealed.insert(*b);continue;}
        // never-committed bytes: truncate to E and flush (SPEC §10.4.2)
        let f=OpenOptions::new().write(true).open(g.join(format!("frames/blob-{b:02X}.stash")))?;
        crate::failpoint::hit("blob.truncate");
        f.set_len(*e)?;f.sync_all()?;
        let _=end;
    }
    Ok(sealed)
}

/// Conservative initialization of missing or corrupt Allocator State files
/// (SPEC §2.1.3.4): an explicit, logged operation. For every allocator of the
/// archive and of the current generation that is missing or does not decode
/// for this archive, `reserved_through = max(observed value) + SKIP` (2^16 for
/// kinds 0 and 4, 2^32 for kinds 1–3), saturating at the namespace limit
/// (exhausted: writes then fail closed). Observed values: generation ids of
/// every `generation-*`/`retired-*` directory and of `root.current`; the
/// largest `file_ver` and `seq` of the manifest graph; frame ordinals and
/// group ids of every frame a raw scan of the blob finds (for an encrypted
/// archive the ordinals of frames whose stored nonce names this generation
/// and blob). Returns the log lines; healthy allocators are left untouched.
pub fn reinit_allocators(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<Vec<String>>{
    reinit_allocators_bound(dir,profile,dek,budget,max_records,None)
}
/// HARDENED: never below the anchored reservations, and the new values are
/// anchored before the lock is released (§2.1.3.5).
pub(crate) fn reinit_allocators_bound(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,binding:Option<&crate::hardened::Binding>)->io::Result<Vec<String>>{
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer lock unavailable"))?;
    let floor=match binding{
        Some(b)=>{
            crate::hardened::check_policy(dir,Some(b.anchor.as_ref()),crate::hardened::Policy::Auto)?;
            let at=crate::hardened::resolve(dir,b.anchor.as_ref())?;
            if !at.root_current{return Err(crate::hardened::rollback("root.current does not name the anchored generation"));}
            at.anchored.reservations
        }
        None=>{crate::hardened::check_policy(dir,None,crate::hardened::Policy::Auto)?;BTreeMap::new()}
    };
    let root=Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err!())?;
    let g=dir.join(format!("generation-{:016X}",root.generation_id));
    let h=crate::sweep::first_header(&g)?;
    if h.archive_id!=root.archive_id||!profile.matches(&h){return Err(bad());}
    if h.encrypted(){verify_key_check(dek,&root.archive_id,&fixed::<44>(&dir.join("key.check"))?).map_err(err!())?;}
    let keys=derive_keys(dek,&h.archive_id);
    let enc=h.encrypted();
    let limit=|kind:u8|->u64{match kind{0|4 if enc||kind==4=>1u64<<32,3 if enc=>1u64<<56,_=>u64::MAX}};
    let mut log=Vec::new();
    let mut fix=|p:&Path,kind:u8,blob:u8,gen:u64,max:Option<u64>|->io::Result<()>{
        let ok=fixed::<64>(p).ok().and_then(|b|AllocState::decode(&b).ok()).is_some_and(|a|a.kind==kind&&a.archive_id==h.archive_id&&a.generation_id==gen&&a.blob_ordinal==blob);
        if ok{return Ok(());}
        let skip=if matches!(kind,0|4){1u64<<16}else{1u64<<32};
        let base=max.unwrap_or(if kind==4{0}else{0});
        let lim=limit(kind);
        let r=if base<lim&&lim-base>skip{base+skip}else{lim};
        let r=r.max(floor.get(&(kind,blob)).copied().unwrap_or(0));
        let st=AllocState{kind,blob_ordinal:blob,generation_id:gen,reserved_through:r,archive_id:h.archive_id};
        let rel=p.strip_prefix(dir).unwrap_or(p).display().to_string();
        log.push(format!("alloc: re-initializing {rel} (kind {kind}) with reserved_through {r} (max observed {}, present {})",max.unwrap_or(0),max.is_some()));
        if let Some(d)=p.parent(){fs::create_dir_all(d)?;}
        let tmp=p.with_extension("reinit.tmp");let _=fs::remove_file(&tmp);
        {let mut f=OpenOptions::new().create_new(true).write(true).open(&tmp)?;f.write_all(&st.encode().map_err(err!())?)?;f.sync_all()?;}
        fs::rename(&tmp,p)?;sync(p.parent().ok_or_else(bad)?)
    };
    // kind 0: every generation id on media
    let mut gmax=root.generation_id;
    for e in fs::read_dir(dir)?{let n=e?.file_name();if let Some(id)=n.to_str().and_then(|n|n.strip_prefix("generation-").or_else(||n.strip_prefix("retired-"))).and_then(|x|u64::from_str_radix(x,16).ok()){gmax=gmax.max(id);}}
    fix(&dir.join("alloc/generation.alloc"),0,0,0,Some(gmax))?;
    // kinds 1 and 2: the manifest graph of the current generation
    let mut chain=ManifestChain::new(&h.archive_id,h.generation_id,"manifest.jsonl").map_err(err!())?;
    let replay=profile_json::replay_profile_graph(&g,&h,&mut chain,&keys,budget,max_records).map_err(err!())?;
    fix(&dir.join("alloc/filever.alloc"),1,0,0,replay.max_ver)?;
    fix(&g.join("alloc/manifest.alloc"),2,0,h.generation_id,Some(replay.last_seq))?;
    // kinds 3 and 4: frames found by a raw scan
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut groups_max=None::<u64>;
    for b in 0..h.blob_count{
        let mut r=crate::core::BlobReader::open(File::open(g.join(format!("frames/blob-{b:02X}.stash")))?,h.max_frame_size()).map_err(err!())?;
        let scan=r.scan_recovery_with(max_records,1<<30,|h,f|decode_frame_tail(f).map(|t|t.trailer).map_err(|e|e).and_then(|t|{let _=h;Ok(t)})).map_err(err!())?;
        let mut omax=None::<u64>;
        for fr in &scan.frames{
            let raw=r.read_raw_at_bounded(fr.record.physical_offset,h.max_frame_size()).map_err(err!())?;
            let Ok(t)=decode_frame_tail(&raw).map(|x|x.trailer) else{continue};
            if t.group_id!=0{groups_max=Some(groups_max.map_or(u64::from(t.group_id),|m|m.max(u64::from(t.group_id))));}
            // encrypted: only ordinals of this namespace (stored nonce = generation, blob)
            let native=!enc||t.block_type==1||raw.len()>=21&&u64::from(u32::from_le_bytes(raw[16..20].try_into().unwrap()))==h.generation_id&&raw[20]==b;
            if native{omax=Some(omax.map_or(t.frame_ordinal,|m|m.max(t.frame_ordinal)));}
        }
        let _=frame_budget;
        fix(&g.join(format!("alloc/blob-{b:02X}.alloc")),3,b,h.generation_id,omax)?;
    }
    if h.parity_scheme!=0{fix(&g.join("alloc/groups.alloc"),4,0,h.generation_id,groups_max)?;}
    crate::hardened::under_gate(dir,binding)?;
    Ok(log)
}

/// Explicit, conservative STANDARD generation-zero repair. Never rebuilds an
/// allocator or discards a referenced frame, incomplete group, or resync hit.
pub fn repair_profile_blob_tail(dir:&Path,profile:Profile,dek:&[u8;32],ordinal:u8,budget:usize,max_records:usize,resync_budget:u64)->io::Result<u64>{
    use crate::core::BlobReader;
    if !(1..=1_000_000).contains(&max_records){return Err(bad());}
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"writer active"))?;
    match fs::symlink_metadata(dir.join("policy.hardened")){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
    let root=Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err!())?;
    if root.generation_id!=0{return Err(bad());}
    let g=dir.join(format!("generation-{:016X}",root.generation_id));
    let _lease=crate::leases::GenerationLease::try_exclusive(&g)?;
    let first=BlobReader::open(File::open(g.join("frames/blob-00.stash"))?,budget as u64).map_err(err!())?;
    let h=first.header.clone();let secure=h.encrypted();
    if ordinal>=h.blob_count||h.archive_id!=root.archive_id||h.generation_id!=root.generation_id||!profile.matches(&h){return Err(bad());}
    if secure{verify_key_check(dek,&h.archive_id,&fixed::<44>(&dir.join("key.check"))?).map_err(err!())?;}
    let keys=derive_keys(dek,&h.archive_id);
    let ga=allocator(&dir.join("alloc/generation.alloc"),&h,0,0)?;let va=allocator(&dir.join("alloc/filever.alloc"),&h,1,0)?;let ma=allocator(&g.join("alloc/manifest.alloc"),&h,2,0)?;
    if ga.reserved_through==0||va.reserved_through==0||ma.reserved_through==0{return Err(bad());}
    let gr=if h.parity_scheme!=0{check_parity_geometry(&h,budget)?;let a=allocator(&g.join("alloc/groups.alloc"),&h,4,0)?;if a.reserved_through==0||a.reserved_through>1u64<<32{return Err(bad());}Some(a)}else{None};
    let mut groups=std::collections::BTreeMap::<u32,(u8,u8,u32,BTreeSet<u8>)>::new();
    let mut blobs=Vec::new();let mut indices=Vec::new();let mut end=64u64;let mut remaining=max_records;
    for i in 0..h.blob_count{
        let mut b=BlobReader::open(File::open(g.join(format!("frames/blob-{i:02X}.stash")))?,budget as u64).map_err(err!())?;
        if b.header!=h{return Err(bad());}
        let a=allocator(&g.join(format!("alloc/blob-{i:02X}.alloc")),&h,3,i)?;
        if secure&&a.reserved_through>1u64<<56{return Err(bad());}
        let report=b.scan_recovery_with(remaining,resync_budget,|h,f|crate::profile_recovery::verify_member(h,Some(&keys),f,budget)).map_err(err!())?;
        if report.unscanned_from.is_some()||report.frames.iter().any(|f|f.resync_candidate||f.overlap_conflict)||(i!=ordinal&&!report.damaged.is_empty()){return Err(bad());}
        let mut records:Vec<_>=report.frames.into_iter().map(|f|f.record).collect();remaining-=records.len();
        if (max_records-remaining).checked_mul(192).ok_or_else(bad)?>budget{return Err(bad());}
        let mut ordinals=BTreeSet::new();let mut prefix_end=64;
        for r in &records{
            let raw=b.read_raw_at_bounded(r.physical_offset,budget as u64).map_err(err!())?;
            let t=decode_frame_tail(&raw).map_err(err!())?.trailer;
            prefix_end=r.physical_offset+u64::from(r.frame_quanta)*4096;
            if t.frame_ordinal>=a.reserved_through||!ordinals.insert(t.frame_ordinal){return Err(bad());}
            if let Some(gr)=&gr{if t.group_id==0||u64::from(t.group_id)>=gr.reserved_through{return Err(bad());}let state=groups.entry(t.group_id).or_insert((t.group_k,t.group_m,t.frame_quanta,BTreeSet::new()));if (state.0,state.1,state.2)!=(t.group_k,t.group_m,t.frame_quanta)||!state.3.insert(t.group_index)||t.group_index%h.blob_count!=i{return Err(bad());}}
            else if t.group_id!=0||t.block_type==1{return Err(bad());}
            if t.block_type!=1{
                let ver=if secure{if raw.get(16..28)!=Some(&frame_nonce(h.generation_id,i,t.frame_ordinal).map_err(err!())?){return Err(bad());}let o=open_frame(&h,&keys,&raw,budget).map_err(err!())?;let m=crate::crypto::SecretBytes::new(o.metadata);let _p=crate::crypto::SecretBytes::new(o.payload);decode_entries(&m).map_err(err!())?.iter().map(|e|e.file_ver).max()}else{parse_plain_frame(&raw,&h).map_err(err!())?.entries.iter().map(|e|e.file_ver).max()};
                if ver.is_some_and(|v|v>=va.reserved_through){return Err(bad());}
            }
        }
        if i==ordinal{
            end=prefix_end;
            if let Ok(raw)=b.read_raw_at_bounded(end,budget as u64){if let Ok(t)=decode_frame_tail(&raw){if t.trailer.group_id!=0||t.trailer.frame_ordinal>=a.reserved_through{return Err(bad());}}}
            if secure{let mut f=File::open(g.join(format!("frames/blob-{i:02X}.stash")))?;f.seek(SeekFrom::Start(end))?;let mut p=[0u8;28];if f.read_exact(&mut p).is_ok()&&decode_prefix(&p[..16],&h).is_ok(){let n=frame_nonce(h.generation_id,i,0).map_err(err!())?;if p[16..21]==n[..5]{let mut v=[0;8];v[..7].copy_from_slice(&p[21..28]);if u64::from_le_bytes(v)>=a.reserved_through{return Err(bad());}}}}
        }
        records.sort_unstable_by_key(|r|(r.frame_hash,r.physical_offset));
        let mut idx=File::open(g.join(format!("index/blob-{i:02X}.idx")))?;let mut raw=[0;64];idx.read_exact(&mut raw)?;let ih=IndexHeader::decode(&raw).map_err(err!())?;
        if ih.archive_id!=h.archive_id||ih.generation_id!=h.generation_id||ih.blob_ordinal!=i||ih.hash_id!=h.hash_id||ih.record_count>max_records as u64||ih.file_size().map_err(err!())?!=idx.metadata()?.len(){return Err(bad());}
        let mut seen=BTreeSet::new();for _ in 0..ih.record_count{idx.read_exact(&mut raw)?;let r=IndexRecord::decode(&raw,&h).map_err(err!())?;if !seen.insert(r.physical_offset)||!records.binary_search_by_key(&(r.frame_hash,r.physical_offset),|x|(x.frame_hash,x.physical_offset)).ok().is_some_and(|j|records[j]==r){return Err(bad());}}
        blobs.push(b);indices.push(records);
    }
    if groups.values().any(|(k,m,_,seen)|seen.len()!=usize::from(*k)+usize::from(*m)){return Err(bad());}
    let mut chain=ManifestChain::new(&h.archive_id,h.generation_id,"manifest.jsonl").map_err(err!())?;
    let replay=profile_json::replay_profile_history(&g,&h,&mut chain,&keys,budget,max_records,|path,ver,blob,hash,off,len,single|{
        let records=&indices[blob as usize];let first=records.partition_point(|r|r.frame_hash<hash);let mut found=false;
        for r in records[first..].iter().take_while(|r|r.frame_hash==hash){if r.block_type==1{continue;}let raw=blobs[blob as usize].read_raw_at_bounded(r.physical_offset,budget as u64)?;
            let matches=|entries:&[Entry<'_>]|entries.iter().any(|e|e.path==path&&e.file_ver==ver&&e.length==len&&if r.block_type==0{e.offset==off}else{single&&off==0});
            let yes=if secure{let o=open_frame(&h,&keys,&raw,budget)?;let m=crate::crypto::SecretBytes::new(o.metadata);let _p=crate::crypto::SecretBytes::new(o.payload);matches(&decode_entries(&m)?)}else{matches(&parse_plain_frame(&raw,&h)?.entries)};
            if yes{if found{return Err(Error::Invalid);}found=true;}
        }if found{Ok(())}else{Err(Error::Invalid)}
    }).map_err(err!())?;
    if replay.max_ver.is_some_and(|v|v>=va.reserved_through)||replay.last_seq>=ma.reserved_through{return Err(bad());}
    let f=OpenOptions::new().write(true).open(g.join(format!("frames/blob-{ordinal:02X}.stash")))?;let removed=f.metadata()?.len().checked_sub(end).ok_or_else(bad)?;if removed!=0{f.set_len(end)?;f.sync_all()?;}Ok(removed)
}
/// Offline opaque Sweep. Source gate stays exclusive throughout. The returned
/// generation is inactive and must not be published without Freeze/Verify.
pub fn stage_profile_compaction(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<crate::sweep::StagedGeneration>{
    use crate::sweep as s;
    let _gate=s::gate(dir)?;crate::hardened::under_gate(dir,None)?;stage_profile_under_gate(dir,profile,dek,budget,max_records)
}
fn profile_mark_under_gate(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<(ProfileSnapshot,Vec<crate::core::BlobReader<File>>,Vec<crate::baseline::MarkedFrame>,BTreeSet<u32>)>{
    use crate::{baseline::MarkedFrame,core::BlobReader};use std::collections::BTreeMap;
    let mut snap=ProfileSnapshot::open_under_writer_gate(dir,profile,dek,budget,max_records)?;
    let mut wanted=BTreeSet::new();
    for o in snap.list(){snap.read_range_observed(&o.path,0,o.length,io::sink(),|b,off|{wanted.insert((b,off));})?;}
    let h=snap.h.clone();let source=dir.join(format!("generation-{:016X}",h.generation_id));let keys=derive_keys(dek,&h.archive_id);
    let mut blobs=Vec::new();let mut all=Vec::new();let mut groups=BTreeMap::<u32,Vec<(usize,MasterTrailer)>>::new();let mut live_groups=BTreeSet::new();let mut chosen=BTreeSet::new();
    for b in 0..h.blob_count{let path=source.join(format!("frames/blob-{b:02X}.stash"));let size=fs::metadata(&path)?.len();let mut blob=BlobReader::open(File::open(path)?,budget as u64).map_err(err!())?;let mut off=64;while off<size{if all.len()>=max_records||all.len().checked_mul(256).ok_or_else(bad)?>budget{return Err(bad())}let raw=blob.read_raw_at_bounded(off,budget as u64).map_err(err!())?;let t=crate::profile_recovery::verify_member(&h,Some(&keys),&raw,budget).map_err(err!())?;let i=all.len();let selected=wanted.remove(&(b,off));if selected&&t.block_type==1{return Err(bad())}if selected{chosen.insert(i);if t.group_id!=0{live_groups.insert(t.group_id);}}if t.group_id!=0{groups.entry(t.group_id).or_default().push((i,t.clone()));}all.push(MarkedFrame{blob:b,record:IndexRecord{frame_hash:t.hash_payload,physical_offset:off,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal}});off=off.checked_add(raw.len() as u64).ok_or_else(bad)?;}if off!=size{return Err(bad())}blobs.push(blob);}
    if !wanted.is_empty(){return Err(bad())}
    for id in live_groups{let ms=groups.get(&id).ok_or_else(bad)?;let t=&ms[0].1;let(k,m,q)=(t.group_k as usize,t.group_m as usize,t.frame_quanta);let n=k+m;if ms.len()!=n||ms.iter().map(|(i,_)|all[*i].blob).collect::<BTreeSet<_>>().len()<2||u64::from(q)*4096*(2*n+k+4) as u64>budget as u64{return Err(bad())}let mut frames=vec![None;n];for(i,t)in ms{let slot=frames.get_mut(t.group_index as usize).ok_or_else(bad)?;if slot.is_some()||(t.group_k as usize,t.group_m as usize,t.frame_quanta)!=(k,m,q){return Err(bad())}let f=&all[*i];*slot=Some(blobs[f.blob as usize].read_raw_at_bounded(f.record.physical_offset,budget as u64).map_err(err!())?);chosen.insert(*i);}crate::profile_recovery::recover_profile_group(&h,Some(&keys),id,q,k,m,&frames,budget).map_err(err!())?;}
    let frames:Vec<_>=all.into_iter().enumerate().filter_map(|(i,f)|chosen.contains(&i).then_some(f)).collect();
    Ok((snap,blobs,frames,groups.keys().copied().collect()))
}
/// P3d fast Mark for a healthy generation: live extents are resolved through the
/// manifest object map and the on-disk index (no raw scan), every planned frame
/// is read and fully verified once (hash, metadata, AEAD, decompression) and its
/// BLAKE3 digest is kept; the copy compares digests instead of verifying again.
/// All plan state is in kvtab tables (bounded memory). `None`: something does
/// not resolve cleanly (missing/damaged frame, incomplete group, unreadable
/// blob) and the repairing Mark must be used instead.
struct FastPlan{snap:ProfileSnapshot,plan:crate::kvtab::Table,frames:usize,groups_max:u64,ord_max:BTreeMap<u8,u64>,
    /// frames not copied but rewritten (§13.7.1): blob|offset -> kind ('g' regroup, 'p' repack) | plan value
    rewrite:crate::kvtab::Table,rewrite_n:usize}
fn profile_mark_fast(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<Option<FastPlan>>{
    let Ok(snap)=ProfileSnapshot::open_under_writer_gate(dir,profile,dek,budget,max_records) else{return Ok(None)};
    let h=snap.h.clone();let keys=derive_keys(dek,&h.archive_id);
    let g=dir.join(format!("generation-{:016X}",h.generation_id));
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut readers=Vec::new();
    for b in 0..h.blob_count{match File::open(g.join(format!("frames/blob-{b:02X}.stash"))).ok().and_then(|f|crate::core::BlobReader::open(f,h.max_frame_size()).ok()){Some(r) if r.header==h=>readers.push(r),_=>return Ok(None)}}
    let mut plan=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut uses=crate::kvtab::Table::new(scratch_cfg(budget))?;
    let key=|b:u8,off:u64|{let mut k=vec![b];k.extend_from_slice(&off.to_be_bytes());k};
    // verify a frame once; remember (record, digest)
    let mut add=|plan:&mut crate::kvtab::Table,readers:&mut Vec<crate::core::BlobReader<File>>,b:u8,r:&IndexRecord|->io::Result<bool>{
        let k=key(b,r.physical_offset);if plan.contains(&k)?{return Ok(true);}
        let Some(d)=frame_digest(&h,&keys,&mut readers[b as usize],r,frame_budget) else{return Ok(false)};
        let mut v=r.encode().map_err(err!())?.to_vec();v.extend_from_slice(&d);plan.put(&k,&v)?;Ok(true)
    };
    // the frames of the live extents are verified in batches on several threads
    let threads=crate::par::threads(budget,usize::try_from(h.max_frame_size()).map_err(|_|bad())?.saturating_mul(6));
    let files=(0..h.blob_count).map(|b|File::open(g.join(format!("frames/blob-{b:02X}.stash")))).collect::<io::Result<Vec<_>>>()?;
    let mut batch:Vec<(u8,IndexRecord)>=Vec::new();let mut queued=std::collections::HashSet::new();
    let flush=|plan:&mut crate::kvtab::Table,batch:&mut Vec<(u8,IndexRecord)>|->io::Result<bool>{
        let d=crate::par::map(batch,threads,||Ok((0..h.blob_count).map(|_|None).collect::<Vec<Option<crate::core::BlobReader<crate::par::At<'_>>>>>()),|rs,(b,r)|{
            let slot=&mut rs[*b as usize];
            if slot.is_none(){*slot=crate::core::BlobReader::open(crate::par::At::new(&files[*b as usize]),h.max_frame_size()).ok();}
            Ok(slot.as_mut().and_then(|x|frame_digest(&h,&keys,x,r,frame_budget)))
        })?;
        for ((b,r),d) in batch.drain(..).zip(d){let Some(d)=d else{return Ok(false)};let mut v=r.encode().map_err(err!())?.to_vec();v.extend_from_slice(&d);plan.put(&key(b,r.physical_offset),&v)?;}
        Ok(true)
    };
    let mut twins=Twins::new(budget)?;
    for o in snap.objects.iter()?{
        let (path,ver,locs)=o?;
        for (b,hash,off,len) in &locs{
            let index=snap.indices[*b as usize].as_ref().ok_or_else(bad)?;
            let two=index.some_candidates(hash,2)?;
            let pick=if two.len()<2{two.first().cloned()}else{
                twins.find(&h,&keys,&mut readers[*b as usize],*b,hash,|f|index.each_candidate(hash,|r|f(r.physical_offset).map(|_|true)),(&path,ver,*off,*len),frame_budget)?.map(|x|x.0)
            };
            let Some(r)=pick else{return Ok(None)};
            let k=key(*b,r.physical_offset);
            if !queued.contains(&k)&&!plan.contains(&k)?{
                queued.insert(k.clone());batch.push((*b,r.clone()));
                if batch.len()>=4096{if !flush(&mut plan,&mut batch)?{return Ok(None);}queued.clear();}
            }
            let n=uses.get(&k)?.map_or(0u32,|v|u32::from_le_bytes(v[..4].try_into().unwrap()));uses.put(&k,&(n+1).to_le_bytes())?;
        }
    }
    if !flush(&mut plan,&mut batch)?{return Ok(None);}
    drop((batch,queued));
    // live entries vs entries: a PACKED frame is wholly live when every entry is picked
    let full=|plan:&crate::kvtab::Table,uses:&crate::kvtab::Table,readers:&mut Vec<crate::core::BlobReader<File>>,b:u8,off:u64|->io::Result<bool>{
        let k=key(b,off);let Some(v)=plan.get(&k)? else{return Ok(false)};
        let r=IndexRecord::decode(&v[..64],&h).map_err(err!())?;
        let n=uses.get(&k)?.map_or(0u32,|v|u32::from_le_bytes(v[..4].try_into().unwrap()));
        if n==0{return Ok(false);}if r.block_type!=2{return Ok(true);}
        let raw=readers[b as usize].read_raw_at_bounded(off,h.max_frame_size()).map_err(err!())?;
        Ok(crate::regroup::frame_parts(&h,&keys,&raw,frame_budget)?.entries.len()==n as usize)
    };
    let mut rewrite=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut in_group=crate::kvtab::Table::new(scratch_cfg(budget))?;
    let take=|plan:&mut crate::kvtab::Table,rewrite:&mut crate::kvtab::Table,b:u8,off:u64,kind:u8|->io::Result<()>{let k=key(b,off);if let Some(v)=plan.get(&k)?{let mut x=vec![kind];x.extend_from_slice(&v);rewrite.put(&k,&x)?;plan.delete(&k)?;}Ok(())};
    // parity: every member of every live group (§7.3.1); group fields from frame tails
    let mut groups_max=0u64;
    if h.parity_scheme!=0{
        let mut members=crate::kvtab::Table::new(scratch_cfg(budget))?; // gid|index -> blob|offset|record
        let mut live=crate::kvtab::Table::new(scratch_cfg(budget))?;    // gid -> k|m
        for b in 0..h.blob_count{
            let mut recs=Vec::new();
            let flush=|recs:&mut Vec<IndexRecord>,readers:&mut Vec<crate::core::BlobReader<File>>,members:&mut crate::kvtab::Table,live:&mut crate::kvtab::Table,plan:&crate::kvtab::Table,in_group:&mut crate::kvtab::Table|->io::Result<bool>{
                for r in recs.drain(..){
                    let Ok(raw)=readers[b as usize].read_raw_at_bounded(r.physical_offset,h.max_frame_size()) else{return Ok(false)};
                    let Ok(t)=decode_frame_tail(&raw).map(|t|t.trailer) else{return Ok(false)};
                    if t.group_id==0{continue;}
                    let mut k=t.group_id.to_be_bytes().to_vec();k.push(t.group_index);
                    let mut v=vec![b];v.extend_from_slice(&r.physical_offset.to_be_bytes());v.extend_from_slice(&r.encode().map_err(err!())?);
                    if members.contains(&k)?{return Ok(false);}members.put(&k,&v)?;in_group.put(&key(b,r.physical_offset),&[])?;
                    if plan.contains(&key(b,r.physical_offset))?{live.put(&t.group_id.to_be_bytes(),&[t.group_k,t.group_m])?;}
                }
                Ok(true)
            };
            let mut ok=true;
            snap.indices[b as usize].as_ref().ok_or_else(bad)?.for_each_sorted(|r|{recs.push(r);if recs.len()>=4096&&ok{ok=flush(&mut recs,&mut readers,&mut members,&mut live,&plan,&mut in_group)?;}Ok(())})?;
            if ok{ok=flush(&mut recs,&mut readers,&mut members,&mut live,&plan,&mut in_group)?;}
            if !ok{return Ok(None);}
        }
        // a group is copied whole only when every DATA member is wholly live
        // (Go compactor `group`); otherwise its live members are regrouped,
        // or repacked when a PACKED member is partly dead (§13.7.1)
        let mut decide=|plan:&mut crate::kvtab::Table,rewrite:&mut crate::kvtab::Table,readers:&mut Vec<crate::core::BlobReader<File>>,gid:u32,k:u8,m:u8,groups_max:&mut u64|->io::Result<bool>{
            let mut data=Vec::new();
            for i in 0..k{let mut mk=gid.to_be_bytes().to_vec();mk.push(i);data.push(members.get(&mk)?.map(|v|(v[0],u64::from_be_bytes(v[1..9].try_into().unwrap()))));}
            let mut whole=true;let mut fulls=Vec::new();
            for d in &data{let f=match d{Some((b,off))=>full(plan,&uses,readers,*b,*off)?,None=>false};whole&=f;fulls.push(f);}
            if whole{if !add_group(plan,&members,readers,gid,k,m,&mut add)?{return Ok(false);}*groups_max=(*groups_max).max(u64::from(gid));return Ok(true);}
            for (d,f) in data.iter().zip(&fulls){if let Some((b,off))=d{if plan.contains(&key(*b,*off))?{take(plan,rewrite,*b,*off,if *f{b'g'}else{b'p'})?;}}}
            Ok(true)
        };
        let mut gids=Vec::new();for x in live.iter(&[])?{let (k,v)=x?;gids.push((u32::from_be_bytes(k[..4].try_into().unwrap()),v[0],v[1]));if gids.len()>=4096{for (gid,k,m) in gids.drain(..){if !decide(&mut plan,&mut rewrite,&mut readers,gid,k,m,&mut groups_max)?{return Ok(None);}}}}
        for (gid,k,m) in gids{if !decide(&mut plan,&mut rewrite,&mut readers,gid,k,m,&mut groups_max)?{return Ok(None);}}
    }
    // partly dead PACKED frames outside groups are repacked (§8)
    let mut partial=Vec::new();
    for x in plan.iter(&[])?{let (k,v)=x?;if IndexRecord::decode(&v[..64],&h).map_err(err!())?.block_type==2{let off=u64::from_be_bytes(k[1..9].try_into().unwrap());if !in_group.contains(&k)?{partial.push((k[0],off));}}}
    for (b,off) in partial{if !full(&plan,&uses,&mut readers,b,off)?{take(&mut plan,&mut rewrite,b,off,b'p')?;}}
    let mut frames=0usize;let mut ord_max=BTreeMap::new();
    for x in plan.iter(&[])?{let (k,v)=x?;frames+=1;let r=IndexRecord::decode(&v[..64],&h).map_err(err!())?;let e=ord_max.entry(k[0]).or_insert(0u64);*e=(*e).max(r.frame_ordinal+1);}
    let rewrite_n=rewrite.count()? as usize;
    Ok(Some(FastPlan{snap,plan,frames,groups_max,ord_max,rewrite,rewrite_n}))
}
/// Verify the frame of index record `r` completely; its BLAKE3 when it is intact.
fn frame_digest<R:Read+Seek>(h:&Header,keys:&crate::crypto::Keys,f:&mut crate::core::BlobReader<R>,r:&IndexRecord,budget:usize)->Option<[u8;32]>{
    let raw=f.read_raw_at_bounded(r.physical_offset,h.max_frame_size()).ok()?;
    let t=crate::profile_recovery::verify_member(h,Some(keys),&raw,budget).ok()?;
    ((t.hash_payload,t.frame_ordinal,t.frame_quanta,t.block_type)==(r.frame_hash,r.frame_ordinal,r.frame_quanta,r.block_type)).then(||*blake3::hash(&raw).as_bytes())
}
/// Add all k+m members of a live group; false when one is missing or invalid.
fn add_group(plan:&mut crate::kvtab::Table,members:&crate::kvtab::Table,readers:&mut Vec<crate::core::BlobReader<File>>,gid:u32,k:u8,m:u8,add:&mut dyn FnMut(&mut crate::kvtab::Table,&mut Vec<crate::core::BlobReader<File>>,u8,&IndexRecord)->io::Result<bool>)->io::Result<bool>{
    let mut n=0usize;
    for x in members.scan_prefix(&gid.to_be_bytes())?{
        let (_,v)=x?;let b=v[0];
        let r=IndexRecord::decode(&v[9..73],&readers[b as usize].header.clone()).map_err(err!())?;
        if !add(plan,readers,b,&r)?{return Ok(false);}n+=1;
    }
    Ok(n==usize::from(k)+usize::from(m))
}
/// Scratch file removed on drop.
struct Spool(std::path::PathBuf);
impl Drop for Spool{fn drop(&mut self){let _=fs::remove_file(&self.0);}}
/// Frames rewritten by a fast compaction, spooled until the copy.
struct FastRewrite{spool:Spool,extras:crate::kvtab::Table,rewrites:crate::kvtab::Table,next_ord:Vec<u64>,gid:u64,rewritten:usize,repacked:usize}
// next_ord/gid hold the durable reservation limits of the destination (never decreased)
fn rewrite_key(p:&str,v:u64,off:u64)->Vec<u8>{let mut k=p.as_bytes().to_vec();k.push(0);k.extend_from_slice(&v.to_be_bytes());k.extend_from_slice(&off.to_be_bytes());k}
fn fast_rewrite(f:&FastPlan,h:&Header,dest:&Header,keys:&crate::crypto::Keys,source:&Path,g:&Path,budget:usize)->io::Result<FastRewrite>{
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut next_ord=Vec::new();for b in 0..h.blob_count{next_ord.push(crate::sweep::alloc(&source.join(format!("alloc/blob-{b:02X}.alloc")),h,3,b)?.reserved_through);}
    let gid0=if h.parity_scheme!=0{crate::sweep::alloc(&source.join("alloc/groups.alloc"),h,4,0)?.reserved_through}else{0};
    let mut rnd=[0u8;8];std::io::Read::read_exact(&mut File::open("/dev/urandom")?,&mut rnd)?;
    let spool=Spool(std::env::temp_dir().join(format!("stash-rewrite-{}.spool",rnd.iter().map(|b|format!("{b:02x}")).collect::<String>())));
    let mut out=OpenOptions::new().create_new(true).read(true).write(true).open(&spool.0)?;
    let mut extras=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut rewrites=crate::kvtab::Table::new(scratch_cfg(budget))?;
    let mut rw=crate::regroup::Rewriter::new(dest,keys,next_ord,gid0,budget,g);
    let (mut at,mut seq)=(0u64,0u64);
    let mut sink=|b:u8,frame:Vec<u8>,t:&MasterTrailer,locs:&[(String,u64,u64)]|->io::Result<()>{
        out.write_all(&frame)?;
        let rec=IndexRecord{frame_hash:t.hash_payload,physical_offset:64,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal};
        let mut k=vec![b];k.extend_from_slice(&seq.to_be_bytes());seq+=1;
        let mut v=at.to_be_bytes().to_vec();v.extend_from_slice(&(frame.len() as u64).to_be_bytes());v.extend_from_slice(&rec.encode().map_err(err!())?);v.extend_from_slice(blake3::hash(&frame).as_bytes());
        extras.put(&k,&v)?;at+=frame.len() as u64;
        for (p,ver,off) in locs{let mut x=vec![b];x.extend_from_slice(&t.hash_payload);rewrites.put(&rewrite_key(p,*ver,*off),&x)?;}
        Ok(())
    };
    let mut readers=Vec::new();for b in 0..h.blob_count{readers.push(crate::core::BlobReader::open(File::open(source.join(format!("frames/blob-{b:02X}.stash")))?,h.max_frame_size()).map_err(err!())?);}
    for x in f.rewrite.iter(&[])?{
        let (k,v)=x?;let b=k[0];let off=u64::from_be_bytes(k[1..9].try_into().unwrap());
        let raw=readers[b as usize].read_raw_at_bounded(off,h.max_frame_size()).map_err(err!())?;
        if blake3::hash(&raw).as_bytes()[..]!=v[65..97]{return Err(io::Error::new(io::ErrorKind::InvalidData,"source frame changed during compaction"));}
        let part=crate::regroup::frame_parts(h,keys,&raw,frame_budget)?;
        if v[0]==b'g'{rw.regroup(part,&mut sink)?;continue;}
        // partly dead PACKED: only the entries the live state still names
        let logical=crate::regroup::packed_logical(h,&part)?;
        for (p,ver,o,l) in &part.entries{
            let live=f.snap.objects.get(p)?.is_some_and(|(cv,ls)|cv==*ver&&ls.iter().any(|x|x.0==b&&x.1==part.t.hash_payload&&x.2==0&&x.3==*l));
            if live{let (o,l)=(usize::try_from(*o).map_err(|_|bad())?,usize::try_from(*l).map_err(|_|bad())?);rw.repack(p.clone(),*ver,crate::crypto::SecretBytes::new(logical[o..o+l].to_vec()),&mut sink)?;}
        }
    }
    rw.finish(&mut sink)?;
    drop(sink);out.sync_all()?;
    Ok(FastRewrite{spool,extras,rewrites,next_ord:rw.ord_limit.clone(),gid:rw.gid_limit,rewritten:rw.rewritten,repacked:rw.repacked})
}
/// Copy the fast plan (P3d): digests instead of a second verification; each
/// destination blob and index file is read back whole and its BLAKE3 compared.
fn copy_fast(h:&Header,g:&Path,source:&Path,plan:&crate::kvtab::Table,budget:usize,extra:Option<(&Spool,&crate::kvtab::Table)>)->io::Result<u64>{
    let blobs:Vec<u8>=(0..h.blob_count).collect();
    let threads=crate::par::threads(budget,usize::try_from(h.max_frame_size()).map_err(|_|bad())?.saturating_mul(2).max(budget/8));
    let n=crate::par::map(&blobs,threads,||Ok(()),|_,&b|{
        let mut bytes=0u64;
        // a repair takes nothing from a lost blob: opened when a frame is copied
        let mut src=None;
        let path=g.join(format!("frames/blob-{b:02X}.stash"));
        let f=OpenOptions::new().create_new(true).write(true).open(&path)?;
        let mut w=std::io::BufWriter::with_capacity(1<<20,&f);let mut digest=blake3::Hasher::new();
        let hb=h.encode().map_err(err!())?;w.write_all(&hb)?;digest.update(&hb);
        let mut idx=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut off=64u64;let mut n=0u64;
        for x in plan.scan_prefix(&[b])?{
            let (_,v)=x?;let mut r=IndexRecord::decode(&v[..64],h).map_err(err!())?;
            if src.is_none(){src=Some(crate::core::BlobReader::open(File::open(source.join(format!("frames/blob-{b:02X}.stash")))?,h.max_frame_size()).map_err(err!())?);}
            let raw=src.as_mut().ok_or_else(bad)?.read_raw_at_bounded(r.physical_offset,h.max_frame_size()).map_err(err!())?;
            if blake3::hash(&raw).as_bytes()[..]!=v[64..96]{return Err(io::Error::new(io::ErrorKind::InvalidData,"source frame changed during compaction"));}
            crate::failpoint::write("sweep.copy",&mut w,&raw)?;digest.update(&raw);
            r.physical_offset=off;off+=raw.len() as u64;bytes+=raw.len() as u64;n+=1;
            let mut k=r.frame_hash.to_vec();k.extend_from_slice(&r.physical_offset.to_be_bytes());idx.put(&k,&r.encode().map_err(err!())?)?;
        }
        // rewritten frames of this blob, after the copied ones
        if let Some((spool,extras))=extra{
            let mut spool=File::open(&spool.0)?;
            for e in extras.scan_prefix(&[b])?{
                let (_,v)=e?;let at=u64::from_be_bytes(v[..8].try_into().unwrap());let len=usize::try_from(u64::from_be_bytes(v[8..16].try_into().unwrap())).map_err(|_|bad())?;
                let mut raw=vec![0;len];spool.seek(SeekFrom::Start(at))?;spool.read_exact(&mut raw)?;
                if blake3::hash(&raw).as_bytes()[..]!=v[80..112]{return Err(io::Error::new(io::ErrorKind::InvalidData,"rewritten frame changed in the spool"));}
                let mut r=IndexRecord::decode(&v[16..80],h).map_err(err!())?;
                crate::failpoint::write("sweep.copy",&mut w,&raw)?;digest.update(&raw);
                r.physical_offset=off;off+=raw.len() as u64;bytes+=raw.len() as u64;n+=1;
                let mut k=r.frame_hash.to_vec();k.extend_from_slice(&r.physical_offset.to_be_bytes());idx.put(&k,&r.encode().map_err(err!())?)?;
            }
        }
        w.flush()?;drop(w);f.sync_all()?;drop(f);
        let want=digest.finalize();
        if readback(&path)?!=want{return Err(io::Error::new(io::ErrorKind::InvalidData,"destination blob read back differently"));}
        let ip=g.join(format!("index/blob-{b:02X}.idx"));let f=OpenOptions::new().create_new(true).write(true).open(&ip)?;
        let mut w=std::io::BufWriter::with_capacity(1<<20,&f);let mut digest=blake3::Hasher::new();
        let ih=IndexHeader{generation_id:h.generation_id,archive_id:h.archive_id,blob_ordinal:b,hash_id:h.hash_id,record_count:n}.encode().map_err(err!())?;w.write_all(&ih)?;digest.update(&ih);
        for x in idx.iter(&[])?{let (_,v)=x?;w.write_all(&v)?;digest.update(&v);}
        w.flush()?;drop(w);f.sync_all()?;drop(f);
        if readback(&ip)?!=digest.finalize(){return Err(io::Error::new(io::ErrorKind::InvalidData,"destination index read back differently"));}
        Ok(bytes)
    })?;
    Ok(n.into_iter().sum())
}
fn readback(p:&Path)->io::Result<blake3::Hash>{let mut h=blake3::Hasher::new();let mut f=std::io::BufReader::with_capacity(1<<20,File::open(p)?);std::io::copy(&mut f,&mut h)?;Ok(h.finalize())}
/// Result of the repairing Mark (P2, Go compactor `group`): which source frames
/// to copy, which reconstructed frames to add, per destination blob.
use std::collections::BTreeMap;
/// Manifest state of the active generation for a repairing compaction: unlike
/// `ProfileSnapshot`, it needs no complete blob set (a lost blob is repaired).
struct RepairSource{_lease:crate::leases::GenerationLease,h:Header,objects:profile_json::ObjectMap}
fn repair_source(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<RepairSource>{
    if max_records==0{return Err(bad());}
    let root=Root::decode(&fixed::<64>(&dir.join("root.current"))?).map_err(err!())?;
    let g=dir.join(format!("generation-{:016X}",root.generation_id));
    let lease=crate::leases::GenerationLease::try_shared(&g)?;
    let mut header=None;
    for b in 0..=254u8{let Ok(mut f)=File::open(g.join(format!("frames/blob-{b:02X}.stash"))) else{continue};let mut hb=[0;64];if f.read_exact(&mut hb).is_ok(){if let Ok(h)=Header::decode(&hb){header=Some(h);break;}}}
    let h=header.ok_or_else(bad)?;
    if h.archive_id!=root.archive_id||h.generation_id!=root.generation_id||!profile.matches(&h){return Err(bad());}
    if h.encrypted(){verify_key_check(dek,&root.archive_id,&fixed::<44>(&dir.join("key.check"))?).map_err(err!())?;}
    let keys=derive_keys(dek,&root.archive_id);
    let mut chain=ManifestChain::new(&root.archive_id,root.generation_id,"manifest.jsonl").map_err(err!())?;
    let replay=profile_json::replay_profile_graph(&g,&h,&mut chain,&keys,budget,max_records).map_err(err!())?;
    Ok(RepairSource{_lease:lease,h,objects:replay.objects})
}
/// What a repairing compaction does. Like the plan of the fast path it is kept in
/// scratch tables, and reconstructed frames in a spool file: memory is bounded
/// but for the extents that are lost for good.
struct RepairPlan{snap:RepairSource,readers:Vec<(u8,crate::core::BlobReader<File>)>,
    /// blob|offset -> record|BLAKE3 of a source frame to copy, as in `FastPlan`
    plan:crate::kvtab::Table,copied:usize,
    /// frames to append, as in `FastRewrite`: blob|1|ordinal|n rebuilt or recomputed,
    /// blob|2|n regrouped -> spool offset|length|record|BLAKE3
    extras:crate::kvtab::Table,spool:Spooled,
    rebuilt:usize,recomputed:usize,new_ordinals:BTreeMap<u8,u64>,
    /// highest group id of the source; per blob the highest planned ordinal + 1
    groups_max:u64,ord_max:BTreeMap<u8,u64>,
    /// P5 Emergency Pruning: committed extents nothing could provide, the
    /// versions holding them, and (only for a prune) the parity impact by group id
    lost:Vec<LostLoc>,lost_versions:BTreeSet<(String,u64)>,impacts:crate::kvtab::Table,
    /// live members of groups that are not copied whole, to regroup after the
    /// destination is reserved: n -> blob|offset, or spool offset|length
    regroup:crate::kvtab::Table,n_regroup:u64,
    /// path, version, offset -> blob|hash of the regrouped extents
    rewrites:crate::kvtab::Table}
/// A scratch file of frames, removed on drop.
struct Spooled{path:Spool,f:File,len:u64}
impl Spooled{
    fn new()->io::Result<Self>{
        let mut rnd=[0u8;8];File::open("/dev/urandom")?.read_exact(&mut rnd)?;
        let path=Spool(std::env::temp_dir().join(format!("stash-rewrite-{}.spool",hex(&rnd))));
        let mut o=OpenOptions::new();o.create_new(true).read(true).write(true);
        #[cfg(unix)]std::os::unix::fs::OpenOptionsExt::mode(&mut o,0o600);
        let f=o.open(&path.0)?;Ok(Self{path,f,len:0})
    }
    fn put(&mut self,b:&[u8])->io::Result<u64>{let at=self.len;self.f.seek(SeekFrom::Start(at))?;self.f.write_all(b)?;self.len+=b.len() as u64;Ok(at)}
    fn get(&mut self,at:u64,len:usize)->io::Result<Vec<u8>>{let mut b=vec![0;len];self.f.seek(SeekFrom::Start(at))?;self.f.read_exact(&mut b)?;Ok(b)}
    /// `put`, and the table value of the frame.
    fn frame(&mut self,b:&[u8],t:&MasterTrailer)->io::Result<Vec<u8>>{
        let mut v=self.put(b)?.to_be_bytes().to_vec();v.extend_from_slice(&(b.len() as u64).to_be_bytes());
        let rec=IndexRecord{frame_hash:t.hash_payload,physical_offset:64,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal};
        v.extend_from_slice(&rec.encode().map_err(err!())?);v.extend_from_slice(blake3::hash(b).as_bytes());Ok(v)
    }
}
fn be(v:&[u8])->u64{u64::from_be_bytes(v[..8].try_into().unwrap())}
/// Frames of one blob with the same payload hash (repeated content is legal, also
/// in many frames) told apart by the extents they hold. Each such set is read once.
struct Twins{tab:crate::kvtab::Table}
/// Looked up through `Twins` when more frames than this share a hash.
const FEW_TWINS:usize=4;
impl Twins{
    fn new(budget:usize)->io::Result<Self>{Ok(Self{tab:crate::kvtab::Table::new(scratch_cfg(budget))?})}
    /// The frame that holds the extent `want` = (path, version, offset, length) and
    /// whether it is the only one. `each` passes the offsets of all frames with this hash.
    #[allow(clippy::too_many_arguments)]
    fn find<R:Read+Seek>(&mut self,h:&Header,keys:&crate::crypto::Keys,r:&mut crate::core::BlobReader<R>,b:u8,hash:&[u8;32],each:impl FnOnce(&mut dyn FnMut(u64)->io::Result<()>)->io::Result<()>,want:(&str,u64,u64,u64),budget:usize)->io::Result<Option<(IndexRecord,bool)>>{
        let mut done=vec![0,b];done.extend_from_slice(hash);
        if !self.tab.contains(&done)?{
            each(&mut |at|{
                let Ok(raw)=r.read_raw_at_bounded(at,h.max_frame_size()) else{return Ok(())};
                let Ok(p)=crate::regroup::frame_parts(h,keys,&raw,budget) else{return Ok(())};
                let mut v=at.to_be_bytes().to_vec();v.extend_from_slice(&p.t.frame_quanta.to_be_bytes());v.push(p.t.block_type);v.extend_from_slice(&p.t.frame_ordinal.to_be_bytes());v.push(1);
                for (path,ver,o,l) in &p.entries{let k=Self::key(b,hash,(path,*ver,if p.t.block_type==2{0}else{*o},*l));
                    match self.tab.get(&k)?{None=>self.tab.put(&k,&v)?,Some(mut old)=>{old[21]=0;self.tab.put(&k,&old)?;}}}
                Ok(())
            })?;
            self.tab.put(&done,&[])?;
        }
        Ok(self.tab.get(&Self::key(b,hash,want))?.map(|v|(IndexRecord{frame_hash:*hash,physical_offset:be(&v),frame_quanta:u32::from_be_bytes(v[8..12].try_into().unwrap()),block_type:v[12],frame_ordinal:be(&v[13..])},v[21]==1)))
    }
    fn key(b:u8,hash:&[u8;32],(path,ver,off,len):(&str,u64,u64,u64))->Vec<u8>{let mut k=vec![1,b];k.extend_from_slice(&hash[..16]);k.extend_from_slice(&len.to_be_bytes());k.extend_from_slice(&rewrite_key(path,ver,off));k}
}
/// Parity group as the raw scan found it: quanta(4) k m conflict, then per member
/// present blob offset(8).
struct Members{q:u32,k:usize,m:usize,conflict:bool,at:Vec<Option<(u8,u64)>>}
impl Members{
    const HEAD:usize=7;const STEP:usize=10;
    fn add(tab:&mut crate::kvtab::Table,t:&MasterTrailer,b:u8,off:u64,overlap:bool)->io::Result<()>{
        let k=t.group_id.to_be_bytes();
        let mut v=tab.get(&k)?.unwrap_or_else(||{let mut v=t.frame_quanta.to_be_bytes().to_vec();v.extend_from_slice(&[t.group_k,t.group_m,0]);v.resize(Self::HEAD+Self::STEP*(t.group_k as usize+t.group_m as usize),0);v});
        let i=Self::HEAD+Self::STEP*t.group_index as usize;
        if overlap||v[..4]!=t.frame_quanta.to_be_bytes()||v[4]!=t.group_k||v[5]!=t.group_m||v.get(i)!=Some(&0){v[6]=1;}
        else{v[i]=1;v[i+1]=b;v[i+2..i+10].copy_from_slice(&off.to_be_bytes());}
        tab.put(&k,&v)
    }
    fn decode(v:&[u8])->Self{Self{q:u32::from_be_bytes(v[..4].try_into().unwrap()),k:v[4] as usize,m:v[5] as usize,conflict:v[6]!=0,at:v[Self::HEAD..].chunks_exact(Self::STEP).map(|x|(x[0]!=0).then(||(x[1],be(&x[2..])))).collect()}}
}
#[derive(Debug,Clone)]pub(crate) struct LostLoc{pub path:String,pub ver:u64,pub off:u64,pub blob:u8,pub hash:[u8;32]}
#[derive(Debug,Clone)]pub(crate) struct GroupImpact{pub id:u32,pub k:usize,pub m:usize,pub present:usize,pub unrecoverable:bool,pub regrouped:usize,pub held_live:bool}
impl GroupImpact{
    fn encode(&self)->Vec<u8>{let mut v=vec![u8::from(self.unrecoverable),u8::from(self.held_live)];for n in [self.k,self.m,self.present,self.regrouped]{v.extend_from_slice(&(n as u64).to_be_bytes());}v}
    fn decode(id:u32,v:&[u8])->Self{let n=|i:usize|be(&v[2+8*i..]) as usize;Self{id,k:n(0),m:n(1),present:n(2),unrecoverable:v[0]!=0,regrouped:n(3),held_live:v[1]!=0}}
}
/// Mark for a compaction that repairs damage (§7.3, §7.3.1, §13.7): frames are
/// found by a raw scan (resynchronizing past damage) instead of trusting the
/// index; a committed extent whose frame is lost or damaged is rebuilt from its
/// parity group and copied byte for byte to the blob its `loc` names; a live
/// group is copied whole, lost PARITY members are recomputed with fresh
/// ordinals. An extent that can be neither found nor rebuilt fails the
/// compaction (the generation is GC-blocked, §13.8); nothing is changed.
fn profile_mark_repairing(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,prune:bool)->io::Result<RepairPlan>{
    use crate::{core::BlobReader,kvtab::Table};
    let snap=repair_source(dir,profile,dek,budget,max_records)?;
    let h=snap.h.clone();let keys=derive_keys(dek,&h.archive_id);
    let source=dir.join(format!("generation-{:016X}",h.generation_id));
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut readers=Vec::new();let mut files=Vec::new();
    for b in 0..h.blob_count{
        let Ok(f)=File::open(source.join(format!("frames/blob-{b:02X}.stash"))) else{continue};let twin=f.try_clone()?;
        if let Ok(r)=BlobReader::open(f,frame_budget as u64){if r.header==h{readers.push((b,r));files.push((b,twin));}}
    }
    let table=||Table::new(scratch_cfg(budget));
    // blob|offset -> record|BLAKE3|group id; blob|hash|offset -> (); group id -> `Members`
    let found=std::sync::Mutex::new((table()?,table()?,table()?,false));
    let threads=crate::par::threads(budget,usize::try_from(h.max_frame_size()).map_err(|_|bad())?.saturating_mul(6));
    crate::par::map(&files,threads,||Ok(()),|_,(b,f)|{
        let b=*b;let open=||BlobReader::open(crate::par::At::new(f),frame_budget as u64).map_err(err!());
        let mut again=open()?;let mut batch:Vec<(IndexRecord,MasterTrailer,bool,[u8;32])>=Vec::new();let mut fail=None;
        let flush=|batch:&mut Vec<(IndexRecord,MasterTrailer,bool,[u8;32])>|->io::Result<()>{
            let mut g=found.lock().unwrap_or_else(|e|e.into_inner());let (frames,valid,groups,_)=&mut *g;
            for (r,t,overlap,d) in batch.drain(..){
                let mut k=vec![b];k.extend_from_slice(&r.physical_offset.to_be_bytes());
                let mut v=r.encode().map_err(err!())?.to_vec();v.extend_from_slice(&d);v.extend_from_slice(&t.group_id.to_be_bytes());frames.put(&k,&v)?;
                if !overlap{let mut k=vec![b];k.extend_from_slice(&r.frame_hash);k.extend_from_slice(&r.physical_offset.to_be_bytes());valid.put(&k,&[])?;}
                if t.group_id!=0{Members::add(groups,&t,b,r.physical_offset,overlap)?;}
            }
            Ok(())
        };
        let sum=open()?.scan_recovery_each(max_records,u64::MAX/4,|h,f|crate::profile_recovery::verify_member(h,Some(&keys),f,frame_budget),|f,t,raw|{
            if fail.is_some(){return Ok(());}
            let r=(||->io::Result<()>{
                let d=match raw{Some(b)=>blake3::hash(b),None=>blake3::hash(&again.read_raw_at_bounded(f.record.physical_offset,frame_budget as u64).map_err(err!())?)};
                batch.push((f.record,t.clone(),f.overlap_conflict,*d.as_bytes()));if batch.len()>=1024{flush(&mut batch)?;}Ok(())
            })();
            fail=r.err();Ok(())
        }).map_err(err!())?;
        if let Some(e)=fail{return Err(e)}
        flush(&mut batch)?;
        // an incomplete scan cannot establish the absence of duplicate members
        if sum.unscanned_from.is_some(){found.lock().unwrap_or_else(|e|e.into_inner()).3=true;}
        Ok(())
    })?;
    let (frames,valid,groups,incomplete)=found.into_inner().unwrap_or_else(|e|e.into_inner());
    let frame=|b:u8,off:u64|->io::Result<(IndexRecord,Vec<u8>,u32)>{let mut k=vec![b];k.extend_from_slice(&off.to_be_bytes());let v=frames.get(&k)?.ok_or_else(bad)?;Ok((IndexRecord::decode(&v[..64],&h).map_err(err!())?,v[..96].to_vec(),u32::from_be_bytes(v[96..100].try_into().unwrap())))};
    // the frame of every live extent; what has none is lost, keyed by the extent
    // itself: equal payload hashes are legal, so a rebuilt frame stands only for the
    // entries it carries
    let mut chosen=table()?;let mut lost=table()?;let mut n_lost=0usize;let mut twins=Twins::new(budget)?;
    for o in snap.objects.iter()?{let (path,ver,locs)=o?;for (b,hash,off,len) in &locs{
        let mut k=vec![*b];k.extend_from_slice(hash);
        let two:Vec<u64>=valid.scan_prefix(&k)?.take(2).map(|x|x.map(|(k,_)|be(&k[33..]))).collect::<io::Result<_>>()?;
        let pick=match two.len(){
            0=>None,1=>Some(two[0]),
            _=>{let r=&mut readers.iter_mut().find(|(x,_)|x==b).ok_or_else(bad)?.1;
                twins.find(&h,&keys,r,*b,hash,|f|{for x in valid.scan_prefix(&k)?{f(be(&x?.0[33..]))?;}Ok(())},(&path,ver,*off,*len),frame_budget)?.map(|x|x.0.physical_offset)}
        };
        match pick{Some(o)=>{let mut k=vec![*b];k.extend_from_slice(&o.to_be_bytes());chosen.put(&k,&[])?;}None=>{let mut v=vec![*b];v.extend_from_slice(hash);lost.put(&rewrite_key(&path,ver,*off),&v)?;n_lost+=1;}}
    }}
    drop((valid,twins));
    let had_lost=n_lost>0;
    let mut p=RepairPlan{snap,readers,plan:table()?,copied:0,extras:table()?,spool:Spooled::new()?,rebuilt:0,recomputed:0,new_ordinals:BTreeMap::new(),groups_max:0,ord_max:BTreeMap::new(),lost:vec![],lost_versions:BTreeSet::new(),impacts:table()?,regroup:table()?,n_regroup:0,rewrites:table()?};
    // live groups, and the live frames outside parity groups
    let mut live_groups=table()?;
    for x in chosen.iter(&[])?{let (k,_)=x?;let (_,v,gid)=frame(k[0],be(&k[1..]))?;
        if gid!=0&&!incomplete&&!Members::decode(&groups.get(&gid.to_be_bytes())?.ok_or_else(bad)?).conflict{live_groups.put(&gid.to_be_bytes(),&[])?;}else{p.copy(k[0],&v)?;}
    }
    let src_alloc=|b:u8|->io::Result<u64>{Ok(crate::sweep::alloc(&source.join(format!("alloc/blob-{b:02X}.alloc")),&h,3,b)?.reserved_through)};
    let blob_count=h.blob_count;
    for x in groups.iter(&[])?{
        let (key,v)=x?;let id=u32::from_be_bytes(key[..4].try_into().unwrap());let Members{q,k,m,conflict,at}=Members::decode(&v);
        p.groups_max=p.groups_max.max(u64::from(id));
        if conflict||incomplete{continue;}
        let parity=at[k..].iter().flatten().count();let present=at.iter().flatten().count();
        let mut held=live_groups.contains(&key)?;
        // rebuild its lost DATA/PACKED members: when it is live, or may hold a lost extent
        let mut rebuilt=Vec::<(usize,Vec<u8>,MasterTrailer,Vec<Vec<u8>>)>::new();
        if at[..k].iter().any(Option::is_none)&&(held||n_lost>0){
            let g=crate::recovery::DiscoveredGroup{id,quanta:q,k,m,members:at.iter().map(|x|x.map(|(blob,offset)|crate::recovery::MemberLocation{blob,offset,resync_candidate:false})).collect(),conflict:false};
            if let Ok(all)=crate::profile_recovery::rebuild_group(&h,Some(&keys),&g,&mut p.readers,&std::env::temp_dir(),frame_budget){
                for mut s in all{
                    let b=s.read()?;
                    let part=crate::regroup::frame_parts(&h,&keys,&b,frame_budget)?;let mut mine=Vec::new();
                    for (path,ver,o,_) in &part.entries{let k=rewrite_key(path,*ver,if part.t.block_type==2{0}else{*o});if lost.get(&k)?.is_some_and(|v|v[1..]==part.t.hash_payload){mine.push(k);}}
                    held|=!mine.is_empty();rebuilt.push((s.index(),b,part.t,mine));
                }
            }
        }
        let unrecoverable=(0..k).any(|i|at[i].is_none()&&!rebuilt.iter().any(|r|r.0==i));
        let after=if unrecoverable{present}else{k+parity};
        if !held{
            // with wanted extents missing, Go visits every incomplete group and notes its impact
            if prune&&had_lost&&present<k+m{p.impact(GroupImpact{id,k,m,present:after,unrecoverable,regrouped:0,held_live:false})?;}
            continue;
        }
        if unrecoverable{
            // §13.9: its lost extents stay in `lost`; surviving live members are regrouped
            let mut regrouped=0;
            for (b,off) in at[..k].iter().flatten(){let mut k=vec![*b];k.extend_from_slice(&off.to_be_bytes());if chosen.contains(&k)?{p.again(&k)?;regrouped+=1;}}
            if prune{p.impact(GroupImpact{id,k,m,present,unrecoverable:true,regrouped,held_live:true})?;}
            continue;
        }
        // SPEC_ADDON A5: a group is copied whole only when every DATA/PACKED member is
        // wholly live; otherwise its live members are rewritten
        let mut raws=Vec::with_capacity(k);let mut lives=Vec::with_capacity(k);let mut whole=true;
        for i in 0..k{
            let raw=match at[i]{Some((b,off))=>p.readers.iter_mut().find(|(x,_)|*x==b).ok_or_else(bad)?.1.read_raw_at_bounded(off,frame_budget as u64).map_err(err!())?,None=>rebuilt.iter_mut().find(|r|r.0==i).map(|r|std::mem::take(&mut r.1)).ok_or_else(bad)?};
            let part=crate::regroup::frame_parts(&h,&keys,&raw,frame_budget)?;let mut n=0usize;
            for (path,v,o,l) in &part.entries{if p.snap.objects.get(path)?.is_some_and(|(cv,ls)|cv==*v&&ls.iter().any(|x|x.1==part.t.hash_payload&&(part.t.block_type==2&&x.2==0&&x.3==*l||part.t.block_type!=2&&x.2==*o))){n+=1;}}
            whole&=n>0&&n==part.entries.len();lives.push(n);raws.push(raw);
        }
        let mut home=BTreeMap::new();
        for (i,_,_,mine) in &rebuilt{for k in mine{if let Some(v)=lost.get(k)?{home.entry(*i).or_insert(v[0]);lost.delete(k)?;n_lost-=1;}}}
        if !whole{
            let mut regrouped=0;
            for (i,n) in lives.iter().enumerate(){if *n==0{continue;}regrouped+=1;
                match at[i]{Some((b,off))=>{let mut k=vec![b];k.extend_from_slice(&off.to_be_bytes());p.again(&k)?;}None=>{let mut v=p.spool.put(&raws[i])?.to_be_bytes().to_vec();v.extend_from_slice(&(raws[i].len() as u64).to_be_bytes());p.again(&v)?;}}
            }
            if prune&&present<k+m{p.impact(GroupImpact{id,k,m,present:after,unrecoverable:false,regrouped,held_live:true})?;}
            continue;
        }
        // members per blob: one that lost its place goes where the group has the fewest,
        // so that losing a blob stays survivable (§7.4)
        let mut used=vec![0usize;blob_count as usize];
        for (b,_) in at.iter().flatten(){used[*b as usize]+=1;}
        for b in home.values(){used[*b as usize]+=1;}
        let place=|i:usize,used:&mut Vec<usize>|->u8{let n=used.len();let from=(i+id as usize)%n;let b=(0..n).min_by_key(|b|(used[*b],(b+n-from)%n)).unwrap_or(0);used[b]+=1;b as u8};
        for (b,off) in at.iter().flatten(){let (_,v,_)=frame(*b,*off)?;p.copy(*b,&v)?;}
        for (i,_,t,_) in &rebuilt{
            // the blob its loc names; encrypted: the blob its nonce names; else an unused one
            let bytes=&raws[*i];let mut dest=home.get(i).copied();
            if dest.is_none()&&h.encrypted(){let origin=u64::from(u32::from_le_bytes(bytes[16..20].try_into().unwrap()));for b in 0..blob_count{if frame_nonce(origin,b,t.frame_ordinal).ok().as_ref().map(|n|&n[..])==bytes.get(16..28){dest=Some(b);}}}
            let dest=match dest{Some(b)=>{if !home.contains_key(i){used[b as usize]+=1;}b}None=>place(*i,&mut used)};
            p.append(dest,bytes,t)?;p.rebuilt+=1;
        }
        // DEGRADED (Go noteGroup): data rebuilt or parity missing; `present` counts the
        // members after the rebuild (lost parity is recomputed, not rebuilt)
        if prune&&present<k+m{p.impact(GroupImpact{id,k,m,present:after,unrecoverable:false,regrouped:0,held_live:true})?;}
        if parity<m{
            let len=usize::try_from(parity_shard_len(q).map_err(err!())?).map_err(|_|bad())?;
            let shards:Vec<Vec<u8>>=raws.iter().map(|b|crate::parity::canonical_shard_wire(b,&h,len)).collect::<Result<_>>().map_err(err!())?;
            // fresh ordinals for every parity index (present ones are discarded)
            let mut ords=Vec::new();let mut dests=Vec::new();
            for (i,x) in at.iter().enumerate().skip(k){
                let b=match x{Some(x)=>x.0,None=>place(i,&mut used)};
                let start=match p.new_ordinals.get(&b){Some(v)=>*v,None=>src_alloc(b)?};
                ords.push(start);p.new_ordinals.insert(b,start+1);dests.push(b);
            }
            let coded=crate::profile_recovery::encode_profile_parity(&h,Some(&keys),id,q,&shards,&ords,frame_budget).map_err(err!())?;
            for (j,f) in coded.iter().enumerate(){if at[k+j].is_none(){let t=decode_frame_tail(f).map_err(err!())?.trailer;p.append(dests[j],f,&t)?;p.recomputed+=1;}}
        }
    }
    // every committed extent nothing could provide (counted per manifest location, like Go)
    for x in lost.iter(&[])?{
        let (k,v)=x?;let z=k.len()-17;let path=String::from_utf8(k[..z].to_vec()).map_err(|_|bad())?;
        let e=LostLoc{path,ver:be(&k[z+1..]),off:be(&k[z+9..]),blob:v[0],hash:v[1..33].try_into().unwrap()};
        if !prune{return Err(io::Error::new(io::ErrorKind::InvalidData,format!("committed data missing or damaged: {n_lost} committed extents cannot be found or rebuilt, e.g. {} v{} at {} (blob {:02X}); the generation is GC-blocked (§13.8)",e.path,e.ver,e.off,e.blob)));}
        p.lost_versions.insert((e.path.clone(),e.ver));p.lost.push(e);
    }
    Ok(p)
}
impl RepairPlan{
    /// Copy a source frame: `v` is its record and BLAKE3.
    fn copy(&mut self,b:u8,v:&[u8])->io::Result<()>{
        let r=IndexRecord::decode(&v[..64],&self.snap.h).map_err(err!())?;let mut k=vec![b];k.extend_from_slice(&r.physical_offset.to_be_bytes());
        self.ordinal(b,r.frame_ordinal);self.copied+=1;self.plan.put(&k,v)
    }
    fn append(&mut self,b:u8,f:&[u8],t:&MasterTrailer)->io::Result<()>{
        let mut k=vec![b,1];k.extend_from_slice(&t.frame_ordinal.to_be_bytes());k.extend_from_slice(&((self.rebuilt+self.recomputed) as u64).to_be_bytes());
        self.ordinal(b,t.frame_ordinal);let v=self.spool.frame(f,t)?;self.extras.put(&k,&v)
    }
    fn ordinal(&mut self,b:u8,o:u64){let e=self.ord_max.entry(b).or_insert(0);*e=(*e).max(o.saturating_add(1));}
    fn impact(&mut self,i:GroupImpact)->io::Result<()>{self.impacts.put(&i.id.to_be_bytes(),&i.encode())}
    fn again(&mut self,v:&[u8])->io::Result<()>{self.regroup.put(&self.n_regroup.to_be_bytes(),v)?;self.n_regroup+=1;Ok(())}
    fn impacts(&self)->io::Result<impl Iterator<Item=io::Result<GroupImpact>>+'_>{Ok(self.impacts.iter(&[])?.map(|x|x.map(|(k,v)|GroupImpact::decode(u32::from_be_bytes(k[..4].try_into().unwrap()),&v))))}
}
fn stage_profile_under_gate(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<crate::sweep::StagedGeneration>{stage_profile_release(dir,profile,dek,budget,max_records,&mut None,&mut |_|Ok(()),None,&mut None)}
/// Operator authorization of an Emergency Pruning (§13.9; Go `EmergencyPrune`):
/// `expect` must equal the number of extents the GC-blocked compaction
/// reported, so a different outcome (a resource that came back, or more
/// damage) refuses the prune.
#[derive(Debug,Clone)]
pub struct PruneAuth{pub operator:String,pub reason:String,pub expect:u64,pub time:Option<String>}
fn prune_refused(m:String)->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,format!("emergency prune refused: {m}"))}
/// Compaction that may give up what cannot be found or rebuilt (Emergency
/// Pruning). Returns the staged-and-switched generation and the prune report.
pub fn compact_profile_prune(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,prune:Option<&PruneAuth>)->io::Result<(crate::sweep::StagedGeneration,Option<crate::health::PruneReport>)>{
    compact_profile_bound(dir,profile,dek,budget,max_records,None,prune)
}
pub(crate) fn compact_profile_bound(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,binding:Option<&crate::hardened::Binding>,prune:Option<&PruneAuth>)->io::Result<(crate::sweep::StagedGeneration,Option<crate::health::PruneReport>)>{
    if let Some(p)=prune{
        if p.operator.trim().is_empty()||p.reason.trim().is_empty(){return Err(prune_refused("an operator and a reason are required (§13.9)".into()))}
        if p.operator.len()>crate::health::MAX_PRUNE_TEXT||p.reason.len()>crate::health::MAX_PRUNE_TEXT{return Err(prune_refused(format!("operator and reason are limited to {} bytes",crate::health::MAX_PRUNE_TEXT)))}
        if p.expect==0{return Err(prune_refused("the number of lost extents to give up must be confirmed".into()))}
    }
    let _gate=crate::sweep::gate(dir)?;
    let mut hard=crate::hardened::under_gate(dir,binding)?;
    let mut report=None;
    let staged=stage_profile_release(dir,profile,dek,budget,max_records,&mut hard,&mut |_|Ok(()),prune,&mut report)?;
    crate::sweep::publish(dir,&staged,hard.as_mut(),|_|Ok(()))?;
    // the switch happened: the prepared record becomes committed
    crate::health::settle(dir,staged.generation_id)?;
    Ok((staged,report))
}
#[allow(clippy::too_many_arguments)]
fn stage_profile_release(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,hard:&mut Option<crate::hardened::Writer>,release:&mut dyn FnMut(&Path)->io::Result<()>,prune:Option<&PruneAuth>,report_out:&mut Option<crate::health::PruneReport>)->io::Result<crate::sweep::StagedGeneration>{
    use crate::sweep as s;
    // P3d: the fast path for a healthy generation, the repairing Mark otherwise
    let fast=profile_mark_fast(dir,profile,dek,budget,max_records)?;
    let mut repair=if fast.is_none(){Some(profile_mark_repairing(dir,profile,dek,budget,max_records,prune.is_some())?)}else{None};
    let lost_n=repair.as_ref().map_or(0,|r|r.lost.len() as u64);
    if let Some(p)=prune{if p.expect!=lost_n{return Err(prune_refused(format!("{lost_n} committed extents are lost now, the operator confirmed {}: the losses differ (a resource came back, or more damage); nothing was changed",p.expect)))}}
    let (h,objects)=match(&fast,&repair){(Some(f),_)=>(f.snap.h.clone(),&f.snap.objects),(None,Some(r))=>(r.snap.h.clone(),&r.snap.objects),_=>return Err(bad())};
    let source=dir.join(format!("generation-{:016X}",h.generation_id));let keys=derive_keys(dek,&h.archive_id);
    let n_versions=objects.len() as u64;
    let mut lines=0usize;for o in objects.iter()?{let (_,_,ls)=o?;lines=lines.checked_add(s::lines(ls.len())).ok_or_else(bad)?;}if lines>max_records{return Err(bad())}
    let (dest,g)=s::reserve(dir,&h)?;
    // the id is part of every destination nonce: usable only once anchored (§2.1.3.5)
    if let Some(w)=hard.as_mut(){w.reserve(0,0,dest.generation_id+1)?;}
    s::write_alloc(&g,&dest,2,0,lines as u64+1)?;
    // P5b: members of groups that are not copied whole are regrouped, partly
    // dead PACKED frames repacked (fresh ordinals and nonces of the destination)
    let mut fast_rw:Option<FastRewrite>=None;
    if let Some(f)=fast.as_ref(){if f.rewrite_n>0{fast_rw=Some(fast_rewrite(f,&h,&dest,&keys,&source,&g,budget)?);}}
    // P5: surviving live members of UNRECOVERABLE groups get new frames, ordinals,
    // groups and (encrypted) fresh destination nonces (§13.7.1)
    let mut next_gid=None;let mut repair_stats=(0usize,0usize);
    if let Some(r)=repair.as_mut(){
        if r.n_regroup>0{
            let gid0=s::alloc(&source.join("alloc/groups.alloc"),&h,4,0)?.reserved_through;
            let (gid,stats)=regroup_members(r,&dest,&keys,&source,gid0,budget)?;repair_stats=stats;next_gid=Some(gid);
        }
    }
    for b in 0..h.blob_count{
        let a=s::alloc(&source.join(format!("alloc/blob-{b:02X}.alloc")),&h,3,b)?;
        let limit=match(&fast,&repair){(Some(f),_)=>{if f.ord_max.get(&b).copied().unwrap_or(0)>a.reserved_through{return Err(bad())}a.reserved_through.max(fast_rw.as_ref().map_or(0,|r|r.next_ord[b as usize]))}(None,Some(r))=>{let limit=a.reserved_through.max(r.new_ordinals.get(&b).copied().unwrap_or(0));if r.ord_max.get(&b).copied().unwrap_or(0)>limit{return Err(bad())}limit}_=>unreachable!()};
        s::write_alloc(&g,&dest,3,b,limit)?;
    }
    if h.parity_scheme!=0{let a=s::alloc(&source.join("alloc/groups.alloc"),&h,4,0)?;let gmax=match(&fast,&repair){(Some(f),_)=>f.groups_max,(None,Some(r))=>r.groups_max,_=>0};if gmax>=a.reserved_through{return Err(bad())}s::write_alloc(&g,&dest,4,0,a.reserved_through.max(next_gid.unwrap_or(0)).max(fast_rw.as_ref().map_or(0,|r|r.gid)))?;}
    s::sync(&g.join("alloc"))?;s::sync(&g)?;
    release(&g)?;
    let (bytes,copied,rebuilt,recomputed)=match (&fast,&repair){
        (Some(f),_)=>(copy_fast(&dest,&g,&source,&f.plan,budget,fast_rw.as_ref().map(|r|(&r.spool,&r.extras)))?,f.frames,0,0),
        (None,Some(r))=>(copy_fast(&dest,&g,&source,&r.plan,budget,Some((&r.spool.path,&r.extras)))?,r.copied,r.rebuilt,r.recomputed),
        _=>return Err(bad()),
    };
    let hk=if h.encrypted(){Some(crate::health::HealthKeys::derive(dek,&h.archive_id)?)}else{None};
    let staged=s::StagedGeneration{generation_id:dest.generation_id,source_generation:h.generation_id,copied_frames:copied,copied_bytes:bytes,rebuilt_frames:rebuilt,recomputed_parity:recomputed,
        rewritten_frames:fast_rw.as_ref().map_or(repair_stats.0,|r|r.rewritten),repacked_objects:fast_rw.as_ref().map_or(repair_stats.1,|r|r.repacked),versions:n_versions};
    let Some(f)=&fast else{
        let mut out=None;
        let st=stage_finish_repair(dir,profile,dek,budget,max_records,&dest,&g,&keys,staged,prune,repair.as_ref().ok_or_else(bad)?,hk.as_ref(),&mut out)?;
        *report_out=out;return Ok(st);
    };
    match &fast_rw{
        Some(rw) if rw.rewrites.count()?>0=>{
            let mut d=profile_json::ObjectMap::new(budget)?;
            for o in f.snap.objects.iter()?{let (p,v,mut ls)=o?;for l in ls.iter_mut(){if let Some(x)=rw.rewrites.get(&rewrite_key(&p,v,l.2))?{l.0=x[0];l.1.copy_from_slice(&x[1..33]);}}d.insert(&p,v,&ls)?;}
            write_manifest_and_check(dir,profile,dek,budget,max_records,&h,&dest,&g,&keys,&d)?;
        }
        _=>write_manifest_and_check(dir,profile,dek,budget,max_records,&h,&dest,&g,&keys,&f.snap.objects)?,
    }
    fold_markers(dir,h.generation_id,dest.generation_id,hk.as_ref(),&BTreeSet::new(),budget)?;
    Ok(staged)
}
#[allow(clippy::too_many_arguments)]
fn stage_finish_repair(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,dest:&Header,g:&Path,keys:&crate::crypto::Keys,staged:crate::sweep::StagedGeneration,prune:Option<&PruneAuth>,plan:&RepairPlan,hk:Option<&crate::health::HealthKeys>,report_out:&mut Option<crate::health::PruneReport>)->io::Result<crate::sweep::StagedGeneration>{
    let (h,src)=(&plan.snap.h,&plan.snap.objects);
    if plan.lost_versions.is_empty()&&plan.n_regroup==0{
        write_manifest_and_check(dir,profile,dek,budget,max_records,h,dest,g,keys,src)?;
    }else{
        // destination live state: lost versions left out, regrouped extents relocated
        let mut d=profile_json::ObjectMap::new(budget)?;
        for o in src.iter()?{let (p,v,mut ls)=o?;if plan.lost_versions.contains(&(p.clone(),v)){continue;}for l in ls.iter_mut(){if let Some(x)=plan.rewrites.get(&rewrite_key(&p,v,l.2))?{l.0=x[0];l.1.copy_from_slice(&x[1..33]);}}d.insert(&p,v,&ls)?;}
        write_manifest_and_check(dir,profile,dek,budget,max_records,h,dest,g,keys,&d)?;
    }
    if let Some(p)=prune{
        let unavailable:Vec<u8>=(0..h.blob_count).filter(|b|!plan.readers.iter().any(|(x,_)|x==b)).collect();
        let (mut unrecoverable,mut rebuilt,mut regrouped)=(0,0,0);
        for i in plan.impacts()?{let i=i?;if i.unrecoverable{unrecoverable+=1;regrouped+=i.regrouped as u64;}else if i.held_live&&i.regrouped==0{rebuilt+=1;}}
        let r=crate::health::PruneReport{record:crate::health::prune_name(dest.generation_id,false),lost_extents:plan.lost.len() as u64,lost_versions:plan.lost_versions.len() as u64,superseded_versions:0,
            unrecoverable_groups:unrecoverable,rebuilt_groups:rebuilt,regrouped_members:regrouped,unavailable_blobs:unavailable};
        let mut lost=plan.lost.clone();lost.sort_by(|a,b|(a.blob,a.hash,a.path.as_bytes(),a.ver,a.off).cmp(&(b.blob,b.hash,b.path.as_bytes(),b.ver,b.off)));
        let mut details=lost.iter().map(|l|Ok(crate::health::PruneDetail{kind:"extent".into(),path:l.path.clone(),file_ver:l.ver,offset:l.off,blob:l.blob,hash:hex(&l.hash),..Default::default()}))
            .chain(plan.lost_versions.iter().map(|(p,v)|Ok(crate::health::PruneDetail{kind:"object".into(),path:p.clone(),file_ver:*v,status:"UNRECOVERABLE".into(),..Default::default()})))
            .chain(plan.impacts()?.map(|i|i.map(|i|if i.unrecoverable{crate::health::PruneDetail{kind:"group".into(),group_id:i.id,k:i.k as u64,m:i.m as u64,present:i.present as u64,held_live:i.held_live,status:"UNRECOVERABLE".into(),regrouped:i.regrouped as u64,dest:if i.held_live{"REGROUPED"}else{"DROPPED"}.into(),..Default::default()}}else{crate::health::PruneDetail{kind:"group".into(),group_id:i.id,k:i.k as u64,m:i.m as u64,present:i.present as u64,held_live:i.held_live,status:"DEGRADED".into(),regrouped:i.regrouped as u64,dest:if !i.held_live{"DROPPED"}else if i.regrouped>0{"REGROUPED"}else{"REBUILT"}.into(),..Default::default()}})));
        let time=p.time.clone().unwrap_or_else(crate::health::now_rfc3339);
        crate::health::write_prepared(dir,&h.archive_id,hk,h.generation_id,dest.generation_id,&r,&p.operator,&p.reason,&time,&mut details)?;
        *report_out=Some(r);
    }
    fold_markers(dir,h.generation_id,dest.generation_id,hk,&plan.lost_versions,budget)?;
    Ok(crate::sweep::StagedGeneration{versions:staged.versions-plan.lost_versions.len() as u64,..staged})
}
/// The destination's UNRECOVERABLE marker index (Go `foldLost`): the source's
/// standing markers (acknowledged ones dropped) and the versions this prune gave
/// up. Once a source has an index, the destination has one too.
fn fold_markers(dir:&Path,from:u64,to:u64,hk:Option<&crate::health::HealthKeys>,lost:&BTreeSet<(String,u64)>,budget:usize)->io::Result<()>{
    let src=crate::health::Markers::open(dir,from,false)?;
    if !src.has_index()&&lost.is_empty(){return Ok(());}
    let mut t=crate::kvtab::Table::new(scratch_cfg(budget))?;
    src.each(|d,ver,g|{let mut v=ver.to_le_bytes().to_vec();v.extend_from_slice(&g.to_le_bytes());t.put(&d,&v)})?;
    for (p,v) in lost{let mut val=v.to_le_bytes().to_vec();val.extend_from_slice(&to.to_le_bytes());t.put(&crate::health::path_digest(hk,p),&val)?;}
    let n=t.count()?;
    let mut it=t.iter(&[])?.map(|r|r.map(|(k,v)|(<[u8;32]>::try_from(&k[..]).unwrap(),u64::from_le_bytes(v[..8].try_into().unwrap()),u64::from_le_bytes(v[8..16].try_into().unwrap()))));
    crate::health::write_index(dir,to,n,&mut it)
}
/// Rewrite surviving live members of UNRECOVERABLE groups (§13.7.1, Go
/// `addRegroup`/`addRepack`): DATA and wholly live PACKED members are
/// regrouped (compressed bytes kept, fresh ordinals and nonces), the live
/// objects of partly dead PACKED members repacked.
#[allow(clippy::too_many_arguments)]
fn regroup_members(r:&mut RepairPlan,dest:&Header,keys:&crate::crypto::Keys,source:&Path,gid0:u64,budget:usize)->io::Result<(u64,(usize,usize))>{
    let RepairPlan{snap,readers,extras,spool,new_ordinals,ord_max,regroup,rewrites,..}=r;let (h,objects)=(&snap.h,&snap.objects);
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let mut start=Vec::new();
    for b in 0..h.blob_count{start.push(match new_ordinals.get(&b){Some(v)=>*v,None=>crate::sweep::alloc(&source.join(format!("alloc/blob-{b:02X}.alloc")),h,3,b)?.reserved_through});}
    let g=source.parent().ok_or_else(bad)?.join(format!("generation-{:016X}",dest.generation_id));
    let mut rw=crate::regroup::Rewriter::new(dest,keys,start,gid0,budget,&g);
    let spool=std::cell::RefCell::new(spool);let mut n=0u64;
    let mut sink=|b:u8,f:Vec<u8>,t:&MasterTrailer,locs:&[(String,u64,u64)]|->io::Result<()>{
        for (p,v,off) in locs{let mut x=vec![b];x.extend_from_slice(&t.hash_payload);rewrites.put(&rewrite_key(p,*v,*off),&x)?;}
        let mut k=vec![b,2];k.extend_from_slice(&n.to_be_bytes());n+=1;
        let e=ord_max.entry(b).or_insert(0);*e=(*e).max(t.frame_ordinal.saturating_add(1));
        let v=spool.borrow_mut().frame(&f,t)?;extras.put(&k,&v)
    };
    for x in regroup.iter(&[])?{
        let (_,v)=x?;
        let raw=if v.len()==9{readers.iter_mut().find(|(b,_)|*b==v[0]).ok_or_else(bad)?.1.read_raw_at_bounded(be(&v[1..]),frame_budget as u64).map_err(err!())?}else{spool.borrow_mut().get(be(&v),usize::try_from(be(&v[8..])).map_err(|_|bad())?)?};
        // a rebuilt member's own copy is verified like a read one
        crate::profile_recovery::verify_member(h,Some(keys),&raw,frame_budget).map_err(err!())?;
        let part=crate::regroup::frame_parts(h,keys,&raw,frame_budget)?;
        let live:Vec<bool>=part.entries.iter().map(|(p,v,o,l)|Ok::<bool,io::Error>(objects.get(p)?.is_some_and(|(cv,ls)|cv==*v&&ls.iter().any(|x|x.1==part.t.hash_payload&&(part.t.block_type==2&&x.2==0&&x.3==*l||part.t.block_type!=2&&x.2==*o))))).collect::<io::Result<_>>()?;
        if part.t.block_type!=2||live.iter().all(|x|*x){rw.regroup(part,&mut sink)?;continue;}
        let logical=crate::regroup::packed_logical(h,&part)?;
        for ((p,v,o,l),alive) in part.entries.iter().zip(live){if alive{let (o,l)=(usize::try_from(*o).map_err(|_|bad())?,usize::try_from(*l).map_err(|_|bad())?);rw.repack(p.clone(),*v,crate::crypto::SecretBytes::new(logical[o..o+l].to_vec()),&mut sink)?;}}
    }
    rw.finish(&mut sink)?;drop(sink);
    // the durable reservations: later allocator writes never go below them
    for (b,n) in rw.ord_limit.iter().enumerate(){new_ordinals.insert(b as u8,*n);}
    Ok((rw.gid_limit,(rw.rewritten,rw.repacked)))
}
/// Destination manifest (same live state, compacted records), then an
/// independent open of the destination: manifest graph, index structure and the
/// object map must equal the source's. Frame data was verified when marked and
/// compared byte for byte (digests) when copied.
#[allow(clippy::too_many_arguments)]
fn write_manifest_and_check(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,h:&Header,dest:&Header,g:&Path,keys:&crate::crypto::Keys,objects:&profile_json::ObjectMap)->io::Result<()>{
    use crate::sweep as s;
    let mut journal=std::io::BufWriter::with_capacity(1<<20,OpenOptions::new().create_new(true).write(true).open(g.join("manifest.jsonl"))?);let mut chain=ManifestChain::new(&h.archive_id,dest.generation_id,"manifest.jsonl").map_err(err!())?;let mut seq=1u64;
    for o in objects.iter()?{let (p,v,ls)=o?;let loc:Vec<_>=ls.iter().map(|(b,hash,off,len)|crate::manifest::loc_element(*b as u8,hash,*off as u64,*len as u64)).collect();s::manifest_records(&p,v,&loc,|op,fields|{let line=if h.encrypted(){chain.seal_record(keys,seq,&format!("{op}_ENC"),fields,budget).map_err(err!())?}else{format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",{}\n",&fields[1..]).into_bytes()};if line.len()>budget||line.len()>1048577{return Err(bad())}journal.write_all(&line)?;seq+=1;Ok(())})?;}
    let journal=journal.into_inner().map_err(|e|e.into_error())?;journal.sync_all()?;s::finish(g)?;
    let check=ProfileSnapshot::open_generation(dir,Root{generation_id:dest.generation_id,archive_id:dest.archive_id},profile,dek,budget,max_records)?;
    if !check.objects.same_as(objects)?{return Err(bad())}
    Ok(())
}

/// Freeze/Merge of an online compaction (SPEC §13.2.1, §13.4, §13.5; SPEC_ADDON
/// A5 rule 8). Called under the exclusive writer gate after the Sweep staged
/// `staged` from the Mark snapshot. The net effect of the post-Mark writes is
/// appended to the destination: a `DEL` for every Mark path no longer live, an
/// `ADD` (or transaction) of the live version for every path whose version
/// changed. Their frames are copied byte for byte when outside parity groups;
/// grouped ones are regrouped (fresh IDs, ordinals, nonces of the destination),
/// partly dead PACKED members repacked. Then the destination is verified and
/// made durable. Returns the number of delta paths.
fn merge_profile_delta(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,staged:&mut crate::sweep::StagedGeneration)->io::Result<usize>{
    use crate::sweep as s;
    let src=ProfileSnapshot::open_under_writer_gate(dir,profile,dek,budget,max_records)?;
    if src.h.generation_id!=staged.source_generation{return Err(io::Error::other("source generation changed during Sweep"));}
    let h=src.h.clone();let keys=derive_keys(dek,&h.archive_id);
    let g=dir.join(format!("generation-{:016X}",staged.generation_id));
    let dst=ProfileSnapshot::open_generation(dir,Root{generation_id:staged.generation_id,archive_id:h.archive_id},profile,dek,budget,max_records)?;
    let dest=dst.h.clone();
    // the delta: merge join of the final source state and the destination (= Mark snapshot)
    let mut gone=Vec::<(String,u64)>::new();let mut changed=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut n_changed=0usize;
    {
        let mut a=src.objects.iter()?.peekable();let mut b=dst.objects.iter()?.peekable();
        loop{
            let ka=match a.peek(){Some(Ok(x))=>Some(x.0.clone()),Some(Err(_))=>return Err(a.next().unwrap().unwrap_err()),None=>None};
            let kb=match b.peek(){Some(Ok(x))=>Some((x.0.clone(),x.1)),Some(Err(_))=>return Err(b.next().unwrap().unwrap_err()),None=>None};
            match (ka,kb){
                (None,None)=>break,
                (Some(_),None)=>{let (p,v,_)=a.next().unwrap()?;changed.put(p.as_bytes(),&v.to_be_bytes())?;n_changed+=1;}
                (None,Some(_))=>{let (p,v,_)=b.next().unwrap()?;gone.push((p,v));}
                (Some(pa),Some((pb,vb)))=>match pa.as_bytes().cmp(pb.as_bytes()){
                    std::cmp::Ordering::Less=>{let (p,v,_)=a.next().unwrap()?;changed.put(p.as_bytes(),&v.to_be_bytes())?;n_changed+=1;}
                    std::cmp::Ordering::Greater=>{let (p,v,_)=b.next().unwrap()?;gone.push((p,v));}
                    std::cmp::Ordering::Equal=>{let (p,v,_)=a.next().unwrap()?;b.next();if v!=vb{changed.put(p.as_bytes(),&v.to_be_bytes())?;n_changed+=1;}}
                },
            }
        }
    }
    let delta=n_changed+gone.len();
    if delta==0{return Ok(0);}
    let frame_budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    let source=dir.join(format!("generation-{:016X}",h.generation_id));
    let mut readers=Vec::new();for b in 0..h.blob_count{readers.push(crate::core::BlobReader::open(File::open(source.join(format!("frames/blob-{b:02X}.stash")))?,h.max_frame_size()).map_err(err!())?);}
    // destination reservations as they stand after the Sweep
    let mut next_ord=Vec::new();for b in 0..dest.blob_count{next_ord.push(s::alloc(&g.join(format!("alloc/blob-{b:02X}.alloc")),&dest,3,b)?.reserved_through);}
    let gid0=if dest.parity_scheme!=0{s::alloc(&g.join("alloc/groups.alloc"),&dest,4,0)?.reserved_through}else{0};
    // new frames per destination blob: (raw, record); location rewrites
    let mut out:Vec<Vec<(Vec<u8>,IndexRecord)>>=vec![Vec::new();dest.blob_count as usize];
    let mut rewrites=BTreeMap::<(String,u64,u64),(u8,[u8;32])>::new();
    let mut copied=BTreeSet::<(u8,u64)>::new();let mut max_copied_ord=vec![0u64;dest.blob_count as usize];let mut byte_copies=Vec::new();
    let (rewritten,repacked);
    {
        let mut rw=crate::regroup::Rewriter::new(&dest,&keys,next_ord,gid0,budget,&g);
        let mut sink=|b:u8,f:Vec<u8>,t:&MasterTrailer,locs:&[(String,u64,u64)]|->io::Result<()>{
            for l in locs{rewrites.insert(l.clone(),(b,t.hash_payload));}
            out[b as usize].push((f,IndexRecord{frame_hash:t.hash_payload,physical_offset:64,frame_quanta:t.frame_quanta,block_type:t.block_type,frame_ordinal:t.frame_ordinal}));Ok(())
        };
        let mut twins=Twins::new(budget)?;
        for x in changed.iter(&[])?{
            let (pk,_)=x?;let path=String::from_utf8(pk).map_err(|_|bad())?;
            let (ver,locs)=src.objects.get(&path)?.ok_or_else(bad)?;
            for (b,hash,off,len) in &locs{
                // the frame of this location (equal hashes are legal: match the entry)
                let mut pick=None;
                let index=src.indices[*b as usize].as_ref().ok_or_else(bad)?;let mut cands=index.some_candidates(hash,FEW_TWINS+1)?;
                if cands.len()>FEW_TWINS{cands=twins.find(&h,&keys,&mut readers[*b as usize],*b,hash,|f|index.each_candidate(hash,|r|f(r.physical_offset).map(|_|true)),(&path,ver,*off,*len),frame_budget)?.map(|x|x.0).into_iter().collect();}
                for c in cands{
                    let raw=readers[*b as usize].read_raw_at_bounded(c.physical_offset,h.max_frame_size()).map_err(err!())?;
                    crate::profile_recovery::verify_member(&h,Some(&keys),&raw,frame_budget).map_err(err!())?;
                    let part=crate::regroup::frame_parts(&h,&keys,&raw,frame_budget)?;
                    if part.entries.iter().any(|(p,v,o,l)|*p==path&&*v==ver&&(part.t.block_type==2&&*l==*len&&*off==0||part.t.block_type!=2&&*o==*off&&*l==*len)){pick=Some((c,raw,part));break;}
                }
                let (c,raw,part)=pick.ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,format!("delta merge: {path} v{ver} extent at {off} not found in the source")))?;
                if !copied.insert((*b,c.physical_offset)){continue;}
                if part.t.group_id==0{
                    // outside parity: byte copy, nonce and identity preserved (SPEC §13.3, §15.7)
                    max_copied_ord[*b as usize]=max_copied_ord[*b as usize].max(c.frame_ordinal+1);
                    byte_copies.push((*b,raw,c));continue;
                }
                // post-Mark group: never copied with its ID (SPEC §13.4, SPEC_ADDON A5 rule 8)
                let live:Vec<bool>=part.entries.iter().map(|(p,v,o,l)|Ok::<bool,io::Error>(src.objects.get(p)?.is_some_and(|(cv,ls)|cv==*v&&ls.iter().any(|x|x.0==*b&&x.1==part.t.hash_payload&&(part.t.block_type==2&&x.2==0&&x.3==*l||part.t.block_type!=2&&x.2==*o))))).collect::<io::Result<_>>()?;
                if part.t.block_type!=2||live.iter().all(|x|*x){rw.regroup(part,&mut sink)?;continue;}
                let logical=crate::regroup::packed_logical(&h,&part)?;
                for ((p,v,o,l),alive) in part.entries.iter().zip(live){if alive{let (o,l)=(usize::try_from(*o).map_err(|_|bad())?,usize::try_from(*l).map_err(|_|bad())?);rw.repack(p.clone(),*v,crate::crypto::SecretBytes::new(logical[o..o+l].to_vec()),&mut sink)?;}}
            }
        }
        rw.finish(&mut sink)?;drop(sink);
        for (b,raw,c) in byte_copies.drain(..){out[b as usize].push((raw,c));}
        // copied ordinals stay below the destination reservation (SPEC §2.1.3.1, §7)
        for b in 0..dest.blob_count{let i=b as usize;let mut lim=rw.ord_limit[i];while lim<max_copied_ord[i]{lim=(lim+65536).min(max_copied_ord[i]);s::write_alloc(&g,&dest,3,b,lim)?;}}
        rewritten=rw.rewritten;repacked=rw.repacked;
    }
    // append the frames and merge the index records
    for b in 0..dest.blob_count{
        let new=std::mem::take(&mut out[b as usize]);if new.is_empty(){continue;}
        let path=g.join(format!("frames/blob-{b:02X}.stash"));
        let mut f=OpenOptions::new().append(true).open(&path)?;let mut off=f.metadata()?.len();
        let mut idx=crate::kvtab::Table::new(scratch_cfg(budget))?;
        dst.indices[b as usize].as_ref().ok_or_else(bad)?.for_each_sorted(|r|{let mut k=r.frame_hash.to_vec();k.extend_from_slice(&r.physical_offset.to_be_bytes());idx.put(&k,&r.encode().map_err(err!())?)})?;
        for (raw,mut r) in new{
            crate::failpoint::write("merge.append",&mut f,&raw)?;r.physical_offset=off;off+=raw.len() as u64;staged.copied_bytes+=raw.len() as u64;
            let mut k=r.frame_hash.to_vec();k.extend_from_slice(&r.physical_offset.to_be_bytes());idx.put(&k,&r.encode().map_err(err!())?)?;
        }
        f.sync_all()?;drop(f);
        let ip=g.join(format!("index/blob-{b:02X}.idx"));let tmp=ip.with_extension("idx.merge");let _=fs::remove_file(&tmp);
        {let file=OpenOptions::new().create_new(true).write(true).open(&tmp)?;let mut w=std::io::BufWriter::new(&file);
         w.write_all(&IndexHeader{generation_id:dest.generation_id,archive_id:dest.archive_id,blob_ordinal:b,hash_id:dest.hash_id,record_count:idx.count()?}.encode().map_err(err!())?)?;
         for x in idx.iter(&[])?{let (_,v)=x?;w.write_all(&v)?;}w.flush()?;drop(w);file.sync_all()?;}
        fs::rename(&tmp,&ip)?;
    }
    // append the net-effect records (SPEC §13.4): DELs, then ADDs, each in path order
    let mut chain=ManifestChain::new(&dest.archive_id,dest.generation_id,"manifest.jsonl").map_err(err!())?;
    let replay=profile_json::replay_profile_graph(&g,&dest,&mut chain,&keys,budget,max_records).map_err(err!())?;
    let mut seq=replay.last_seq+1;
    let mut lines=Vec::<Vec<u8>>::new();
    {
        let mut emit=|op:&str,fields:&str|->io::Result<()>{let line=if dest.encrypted(){chain.seal_record(&keys,seq,&format!("{op}_ENC"),fields,budget).map_err(err!())?}else{format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",{}\n",&fields[1..]).into_bytes()};seq+=1;lines.push(line);Ok(())};
        for (p,v) in &gone{emit("DEL",&crate::manifest::del_fields(p,*v))?;}
        for x in changed.iter(&[])?{
            let (pk,_)=x?;let path=String::from_utf8(pk).map_err(|_|bad())?;let (ver,mut locs)=src.objects.get(&path)?.ok_or_else(bad)?;
            for l in locs.iter_mut(){if let Some((b,hh))=rewrites.get(&(path.clone(),ver,l.2)){l.0=*b;l.1=*hh;}}
            let loc:Vec<_>=locs.iter().map(|(b,hash,off,len)|crate::manifest::loc_element(*b as u8,hash,*off as u64,*len as u64)).collect();
            s::manifest_records(&path,ver,&loc,|op,fields|emit(op,fields))?;
        }
    }
    let ma=s::alloc(&g.join("alloc/manifest.alloc"),&dest,2,0)?.reserved_through;let mut lim=ma;while lim<seq{lim=(lim+65536).min(seq);s::write_alloc(&g,&dest,2,0,lim)?;}
    {let mut j=OpenOptions::new().append(true).open(g.join("manifest.jsonl"))?;for l in &lines{crate::failpoint::write("merge.manifest",&mut j,l)?;}j.sync_all()?;}
    s::finish(&g)?;
    drop(dst);
    // verification (SPEC §13.5 (4)): the destination opens independently, holds the
    // final live state (paths, versions, extents), and every delta object reads back
    let mut check=ProfileSnapshot::open_generation(dir,Root{generation_id:dest.generation_id,archive_id:dest.archive_id},profile,dek,budget,max_records)?;
    {
        let mut a=src.objects.iter()?;let mut b=check.objects.iter()?;
        loop{match(a.next(),b.next()){(None,None)=>break,(Some(x),Some(y))=>{let (x,y)=(x?,y?);if x.0!=y.0||x.1!=y.1||x.2.iter().map(|l|(l.2,l.3)).ne(y.2.iter().map(|l|(l.2,l.3))){return Err(io::Error::new(io::ErrorKind::InvalidData,"delta merge: destination state differs from the source"));}}_=>return Err(io::Error::new(io::ErrorKind::InvalidData,"delta merge: destination state differs from the source"))}}
    }
    for x in changed.iter(&[])?{let (pk,_)=x?;let path=String::from_utf8(pk).map_err(|_|bad())?;let len=check.stat(&path).ok_or_else(bad)?.length;let mut sink=std::io::sink();check.read_verified(&path,0,len,&mut sink)?;}
    staged.rewritten_frames+=rewritten;staged.repacked_objects+=repacked;staged.versions=check.len() as u64;
    Ok(delta)
}

/// Offline STANDARD compaction; no concurrent delta window.
pub fn compact_profile(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize)->io::Result<crate::sweep::StagedGeneration>{compact_profile_observed(dir,profile,dek,budget,max_records,|_|Ok(()))}
pub fn compact_profile_observed(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,observe:impl FnMut(crate::sweep::SwitchStage)->io::Result<()>)->io::Result<crate::sweep::StagedGeneration>{
    let _gate=crate::sweep::gate(dir)?;crate::hardened::under_gate(dir,None)?;
    let staged=stage_profile_under_gate(dir,profile,dek,budget,max_records)?;
    crate::sweep::publish(dir,&staged,None,observe)?;Ok(staged)
}

/// Optimistic concurrent copy with exclusive rebuild fallback.
pub fn compact_profile_online(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,during:impl FnMut()->io::Result<()>)->io::Result<crate::sweep::OnlineCompaction>{compact_profile_online_bound(dir,profile,dek,budget,max_records,None,during)}
pub(crate) fn compact_profile_online_bound(dir:&Path,profile:Profile,dek:&[u8;32],budget:usize,max_records:usize,binding:Option<&crate::hardened::Binding>,during:impl FnMut()->io::Result<()>)->io::Result<crate::sweep::OnlineCompaction>{crate::sweep::online(dir,budget,max_records,during,binding,|hard,release|stage_profile_release(dir,profile,dek,budget,max_records,hard,release,None,&mut None),|staged|merge_profile_delta(dir,profile,dek,budget,max_records,staged))}
/// Explicit GC, requiring successful profile-specific active Mark validation.
pub fn collect_profile_generation(dir:&Path,profile:Profile,dek:&[u8;32],id:u64,budget:usize,max_records:usize)->io::Result<crate::sweep::GcOutcome>{collect_profile_generation_bound(dir,profile,dek,None,id,budget,max_records)}
pub(crate) fn collect_profile_generation_bound(dir:&Path,profile:Profile,dek:&[u8;32],binding:Option<&crate::hardened::Binding>,id:u64,budget:usize,max_records:usize)->io::Result<crate::sweep::GcOutcome>{crate::sweep::collect(dir,binding,id,|old,old_h|{
    let (snap,_,_,_)=profile_mark_under_gate(dir,profile,dek,budget,max_records)?;
    let Some(old_h)=old_h else{return Ok(())};
    let h=&snap.h;if old_h.hash_id!=h.hash_id||old_h.codec_id!=h.codec_id||old_h.encrypted()!=h.encrypted(){return Err(bad())}
    let keys=derive_keys(dek,&h.archive_id);let g=dir.join(format!("generation-{:016X}",h.generation_id));
    let mut chain=ManifestChain::new(&h.archive_id,h.generation_id,"manifest.jsonl").map_err(err!())?;
    let current=profile_json::replay_profile_graph(&g,h,&mut chain,&keys,budget,max_records).map_err(err!())?;
    let mut chain=ManifestChain::new(&h.archive_id,old_h.generation_id,"manifest.jsonl").map_err(err!())?;
    let prior=profile_json::replay_profile_graph(old,old_h,&mut chain,&keys,budget,max_records).map_err(err!())?;
    // versions a committed Emergency Pruning after this generation gave up
    // (§13.9) are retired by its record, not by the current manifest
    let mut given_up=crate::kvtab::Table::new(scratch_cfg(budget))?;
    let hk=if h.encrypted(){Some(crate::health::HealthKeys::derive(dek,&h.archive_id)?)}else{None};
    let (recs,_)=crate::health::records(dir,&h.archive_id,hk.as_ref(),h.encrypted())?;
    for r in recs.iter().filter(|r|r.committed&&r.from>=old_h.generation_id&&r.to<=h.generation_id){
        crate::health::details(dir,r,&h.archive_id,hk.as_ref(),|d|{if d.kind=="object"{let mut k=d.path.into_bytes();k.push(0);k.extend_from_slice(&d.file_ver.to_be_bytes());given_up.put(&k,&[])?;}Ok(())})?;
    }
    let mut unproven=crate::kvtab::Table::new(scratch_cfg(budget))?;let mut n_unproven=0u64;
    for o in prior.objects.iter()?{let (path,ver,locs)=o?;
        if current.applied_max.get(&path)?.is_none_or(|n|n<ver){let mut k=path.as_bytes().to_vec();k.push(0);k.extend_from_slice(&ver.to_be_bytes());if given_up.contains(&k)?{continue;}unproven.put(path.as_bytes(),&[])?;n_unproven+=1;continue;}
        if let Some(now)=current.objects.get(&path)?{if now.0==ver&&now.1.iter().map(|l|(l.2,l.3)).ne(locs.iter().map(|l|(l.2,l.3))){return Err(bad())}}}
    if n_unproven>0{never_arrived(&g,h,&keys,&unproven,budget)?;}
    Ok(())
})}
/// Paths of an older generation that the current manifest does not name at all:
/// deleted before a compaction that dropped the history, or lost with a truncated
/// manifest. A compaction switches only after its destination was verified to hold
/// the whole live state (SPEC §13.5), so a path that was live then has a frame in
/// this generation. When every blob scans without damage and no frame names one of
/// `paths`, they were deleted before; otherwise GC stays blocked (§13.8).
fn never_arrived(g:&Path,h:&Header,keys:&crate::crypto::Keys,paths:&crate::kvtab::Table,budget:usize)->io::Result<()>{
    let budget=budget.max(usize::try_from(h.max_frame_size()).map_err(|_|bad())?);
    for b in 0..h.blob_count{
        let mut r=crate::core::BlobReader::open(File::open(g.join(format!("frames/blob-{b:02X}.stash")))?,h.max_frame_size()).map_err(err!())?;
        if r.header!=*h{return Err(bad())}
        let mut fail=None;
        let sum=r.scan_recovery_each(usize::MAX,0,|h,f|{
            let t=crate::profile_recovery::verify_member(h,Some(keys),f,budget)?;
            if t.block_type!=1&&fail.is_none(){for e in &crate::rescue::parse(h,Some(keys),f,budget)?.entries{match paths.contains(e.0.as_bytes()){Ok(false)=>{}Ok(true)=>fail=Some(bad()),Err(e)=>fail=Some(e)}}}
            Ok(t)
        },|_,_,_|Ok(())).map_err(err!())?;
        if let Some(e)=fail{return Err(e)}
        if !sum.damaged.is_empty()||sum.unscanned_from.is_some(){return Err(bad())}
    }
    Ok(())
}
