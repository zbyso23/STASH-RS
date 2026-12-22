//! Read-only disaster recovery and explicit parity group construction (STORE).
use crate::{
    core::{self, BlobReader},
    parity::{self, Code},
    wire::*,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek},
};

pub struct DataMember<'a> {
    pub path: &'a str,
    pub file_ver: u64,
    pub offset: u64,
    pub ordinal: u64,
    pub payload: &'a [u8],
}
#[derive(Debug)]
pub struct BuiltGroup {
    pub frames: Vec<Vec<u8>>,
    pub blobs: Vec<u8>,
    pub blob_loss_tolerant: bool,
}
/// Build a group with caller-reserved ID and namespace ordinals. No disk
/// mutation or allocation of persistent identifiers occurs here.
pub fn build_data_group(
    h: &Header,
    id: u32,
    q: u32,
    data: &[DataMember<'_>],
    parity_ordinals: &[u64],
    budget: usize,
) -> Result<BuiltGroup> {
    let all: Vec<u8> = (0..h.blob_count).collect();
    build_data_group_on(h, id, q, data, parity_ordinals, budget, &all)
}
/// `build_data_group` with member `i` on blob `place[i % place.len()]`.
pub(crate) fn build_data_group_on(
    h: &Header,
    id: u32,
    q: u32,
    data: &[DataMember<'_>],
    parity_ordinals: &[u64],
    budget: usize,
    place: &[u8],
) -> Result<BuiltGroup> {
    if place.is_empty() || place.iter().any(|b| *b >= h.blob_count) {
        return Err(Error::Invalid);
    }
    h.validate()?;
    h.check_quanta(q)?;
    if h.encrypted() || h.hash_id != 2 || h.codec_id != 0 {
        return Err(Error::Unsupported);
    }
    let k = data.len();
    let m = parity_ordinals.len();
    if id == 0 || k == 0 || k > h.parity_k as usize || m != h.parity_m as usize || m == 0 {
        return Err(Error::Invalid);
    }
    let n = k + m;
    let size = usize::try_from(u64::from(q) * QUANTUM).map_err(|_| Error::Overflow)?;
    let slen = usize::try_from(parity_shard_len(q)?).map_err(|_| Error::Overflow)?;
    if size
        .checked_mul(n)
        .and_then(|v| slen.checked_mul(n).and_then(|w| v.checked_add(w)))
        .ok_or(Error::Overflow)?
        > budget
    {
        return Err(Error::Overflow);
    }
    let mut frames = Vec::with_capacity(n);
    let mut shards = Vec::with_capacity(k);
    let blobs: Vec<u8> = (0..n).map(|i| place[i % place.len()]).collect();
    let mut seen = BTreeSet::new();
    for (i, ordinal) in data
        .iter()
        .map(|d| d.ordinal)
        .chain(parity_ordinals.iter().copied())
        .enumerate()
    {
        if !seen.insert((blobs[i], ordinal)) {
            return Err(Error::Invalid);
        }
    }
    for (i, d) in data.iter().enumerate() {
        let body = encode_entries(&[Entry {
            path: d.path,
            offset: d.offset,
            length: d.payload.len() as u64,
            file_ver: d.file_ver,
        }])?;
        let t = MasterTrailer {
            hash_id: 2,
            codec_id: 0,
            block_type: 0,
            group_id: id,
            group_index: i as u8,
            group_k: k as u8,
            group_m: m as u8,
            data_len: u32::try_from(d.payload.len()).map_err(|_| Error::Overflow)?,
            frame_quanta: q,
            object_id: core::object_id(d.path, d.file_ver)?,
            logical_offset: d.offset,
            logical_length: d.payload.len() as u64,
            frame_ordinal: d.ordinal,
            hash_payload: core::sha256(d.payload),
        };
        let f = make_frame(h, &t, &body, d.payload, size)?;
        shards.push(parity::canonical_shard(&f, h, slen)?);
        frames.push(f);
    }
    finish_group(h,id,q,frames,shards,blobs,parity_ordinals,size,slen)
}
/// Build a short parity group with a single canonical PACKED member.
pub fn build_packed_group(h:&Header,id:u32,q:u32,ordinal:u64,entries:&[Entry<'_>],payload:&[u8],parity_ordinals:&[u64],budget:usize)->Result<BuiltGroup>{
    h.validate()?;h.check_quanta(q)?;
    let m=parity_ordinals.len();if id==0||h.encrypted()||h.hash_id!=2||h.codec_id!=0||h.parity_k==0||m==0||m!=h.parity_m as usize{return Err(Error::Invalid);}
    let n=1+m;let size=usize::try_from(u64::from(q)*QUANTUM).map_err(|_|Error::Overflow)?;
    let slen=usize::try_from(parity_shard_len(q)?).map_err(|_|Error::Overflow)?;
    if size.checked_add(slen).and_then(|v|v.checked_mul(n)).ok_or(Error::Overflow)?>budget{return Err(Error::Overflow);}
    let blobs:Vec<u8>=(0..n).map(|i|(i%h.blob_count as usize) as u8).collect();let mut seen=BTreeSet::new();
    for (i,o) in std::iter::once(ordinal).chain(parity_ordinals.iter().copied()).enumerate(){if !seen.insert((blobs[i],o)){return Err(Error::Invalid);}}
    let body=encode_entries(entries)?;
    if 232usize.checked_add(payload.len()).and_then(|v|v.checked_add(body.len())).ok_or(Error::Overflow)?>size{return Err(Error::Overflow);}
    let t=MasterTrailer{hash_id:2,codec_id:0,block_type:2,group_id:id,group_index:0,group_k:1,group_m:h.parity_m,data_len:u32::try_from(payload.len()).map_err(|_|Error::Overflow)?,frame_quanta:q,object_id:[0;16],logical_offset:0,logical_length:0,frame_ordinal:ordinal,hash_payload:core::sha256(payload)};
    if validate_entry_placement(entries,&t,h)?!=payload.len() as u64{return Err(Error::Invalid);}
    let f=make_frame(h,&t,&body,payload,size)?;let shard=parity::canonical_shard(&f,h,slen)?;
    finish_group(h,id,q,vec![f],vec![shard],blobs,parity_ordinals,size,slen)
}
fn finish_group(h:&Header,id:u32,q:u32,mut frames:Vec<Vec<u8>>,shards:Vec<Vec<u8>>,blobs:Vec<u8>,parity_ordinals:&[u64],size:usize,slen:usize)->Result<BuiltGroup>{
    let k=shards.len();let m=parity_ordinals.len();let n=k+m;
    let coded = Code::new(h.parity_scheme, k, m)?.encode(&shards, slen * m)?;
    for (i, p) in coded.iter().enumerate() {
        let t = MasterTrailer {
            hash_id: 2,
            codec_id: 0,
            block_type: 1,
            group_id: id,
            group_index: (k + i) as u8,
            group_k: k as u8,
            group_m: m as u8,
            data_len: u32::try_from(p.len()).map_err(|_| Error::Overflow)?,
            frame_quanta: q,
            object_id: [0; 16],
            logical_offset: 0,
            logical_length: 0,
            frame_ordinal: parity_ordinals[i],
            hash_payload: core::sha256(p),
        };
        frames.push(make_frame(h, &t, &[0; 4], p, size)?);
    }
    Ok(BuiltGroup {
        frames,
        blobs,
        blob_loss_tolerant: n.div_ceil(h.blob_count as usize) <= m,
    })
}
fn make_frame(
    h: &Header,
    t: &MasterTrailer,
    body: &[u8],
    payload: &[u8],
    size: usize,
) -> Result<Vec<u8>> {
    t.validate(h, t.frame_quanta)?;
    let tail = encode_tail(body, t)?;
    let start = size.checked_sub(tail.len()).ok_or(Error::Invalid)?;
    if 16usize.checked_add(payload.len()).ok_or(Error::Overflow)? > start {
        return Err(Error::Invalid);
    }
    let mut f = vec![0; size];
    f[..16].copy_from_slice(&encode_prefix(t.frame_quanta)?);
    f[16..16 + payload.len()].copy_from_slice(payload);
    f[start..].copy_from_slice(&tail);
    core::verify_store(&f, h)?;
    Ok(f)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLocation {
    pub blob: u8,
    pub offset: u64,
    pub resync_candidate: bool,
}
#[derive(Debug)]
pub struct DiscoveredGroup {
    pub id: u32,
    pub quanta: u32,
    pub k: usize,
    pub m: usize,
    pub members: Vec<Option<MemberLocation>>,
    pub conflict: bool,
}
#[derive(Debug)]
pub struct Discovery {
    pub groups: BTreeMap<u32, DiscoveredGroup>,
    pub scans: Vec<(u8, core::RecoveryScan)>,
}
/// Raw scan of explicitly supplied blobs of a single generation. A missing
/// blob is not an error. Work budget is shared across resync scans.
pub fn discover<R: Read + Seek>(
    readers: &mut [(u8, BlobReader<R>)],
    max_records: usize,
    work: u64,
) -> Result<Discovery> {
    let h=&readers.first().ok_or(Error::Invalid)?.1.header;
    if h.hash_id!=2||h.codec_id!=0||h.encrypted(){return Err(Error::Unsupported)}
    discover_with(readers,max_records,work,|h,b|Ok(core::verify_store(b,h)?.trailer))
}
/// Shared discovery; the verifier must check the complete stored frame.
pub(crate) fn discover_with<R:Read+Seek>(readers:&mut [(u8,BlobReader<R>)],max_records:usize,work:u64,mut verify:impl FnMut(&Header,&[u8])->Result<MasterTrailer>)->Result<Discovery>{
    let h = readers.first().ok_or(Error::Invalid)?.1.header.clone();
    let mut seen = BTreeSet::new();
    let mut left = max_records;
    let mut remaining = work;
    let mut report = Discovery {
        groups: BTreeMap::new(),
        scans: Vec::new(),
    };
    for (blob, r) in readers {
        if *blob >= h.blob_count || !seen.insert(*blob) || r.header != h {
            return Err(Error::Invalid);
        }
        // P3: one verification per frame; the trailer comes from the scan
        let mut tr = BTreeMap::new();
        let scan = {
            let mut frames = Vec::new();
            let sum = r.scan_recovery_each(left, remaining, &mut verify, |f, t, _| {
                tr.insert(f.record.physical_offset, t.clone());
                frames.push(f);
                Ok(())
            })?;
            frames.sort_by_key(|f: &core::RecoveryFrame| f.record.physical_offset);
            core::RecoveryScan { frames, damaged: sum.damaged, unscanned_from: sum.unscanned_from, resync_work_bytes: sum.resync_work_bytes }
        };
        left -= scan.frames.len();
        remaining -= scan.resync_work_bytes;
        for f in &scan.frames {
            let t = tr.remove(&f.record.physical_offset).ok_or(Error::Invalid)?;
            if t.group_id == 0 {
                continue;
            }
            let g = report
                .groups
                .entry(t.group_id)
                .or_insert_with(|| DiscoveredGroup {
                    id: t.group_id,
                    quanta: t.frame_quanta,
                    k: t.group_k as usize,
                    m: t.group_m as usize,
                    members: vec![None; t.group_k as usize + t.group_m as usize],
                    conflict: false,
                });
            if g.quanta != t.frame_quanta
                || g.k != t.group_k as usize
                || g.m != t.group_m as usize
                || f.overlap_conflict
            {
                g.conflict = true;
                continue;
            }
            let slot = &mut g.members[t.group_index as usize];
            if slot.is_some() {
                g.conflict = true;
            } else {
                *slot = Some(MemberLocation {
                    blob: *blob,
                    offset: f.record.physical_offset,
                    resync_candidate: f.resync_candidate,
                });
            }
        }
        report.scans.push((*blob, scan));
    }
    // Incomplete scans cannot establish absence of duplicate group members.
    if report.scans.iter().any(|(_, s)| s.unscanned_from.is_some()) {
        for g in report.groups.values_mut() {
            g.conflict = true;
        }
    }
    Ok(report)
}
/// Whether the PARITY members of a complete group are what its DATA/PACKED members
/// encode to. The members were validated one by one before; this finds a group
/// that was written wrong and would rebuild garbage. One frame and as many parity
/// accumulators as fit `budget` are held at a time.
#[cfg(all(feature = "crypto-system", feature = "zstd-system"))]
pub(crate) fn parity_matches<R: Read + Seek>(h: &Header, g: &DiscoveredGroup, readers: &mut [(u8, BlobReader<R>)], budget: usize) -> Result<bool> {
    let size = usize::try_from(u64::from(g.quanta) * QUANTUM).map_err(|_| Error::Overflow)?;
    let len = usize::try_from(parity_shard_len(g.quanta)?).map_err(|_| Error::Overflow)?;
    let code = Code::new(h.parity_scheme, g.k, g.m)?;
    let mut read = |i: usize| -> Result<Vec<u8>> {
        let l = g.members.get(i).and_then(Option::as_ref).ok_or(Error::Invalid)?;
        readers.iter_mut().find(|r| r.0 == l.blob).ok_or(Error::Invalid)?.1.read_raw_at_bounded(l.offset, size as u64)
    };
    let step = (budget / size).saturating_sub(2).clamp(1, g.m);
    for first in (0..g.m).step_by(step) {
        let mut sums = vec![vec![0u8; len]; step.min(g.m - first)];
        for i in 0..g.k {
            let shard = parity::canonical_shard_wire(&read(i)?, h, len)?;
            for (j, s) in sums.iter_mut().enumerate() {
                code.accumulate(first + j, i, &shard, s);
            }
        }
        for (j, s) in sums.iter().enumerate() {
            if read(g.k + first + j)?.get(16..16 + len) != Some(s) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
/// Returns reconstructed missing DATA frames only; provenance is never inferred.
pub fn recover_discovered<R: Read + Seek>(
    h: &Header,
    g: &DiscoveredGroup,
    readers: &mut [(u8, BlobReader<R>)],
    budget: usize,
) -> Result<Vec<Option<Vec<u8>>>> {
    if g.conflict {
        return Err(Error::Invalid);
    }
    let count = g.members.iter().flatten().count();
    let size = usize::try_from(u64::from(g.quanta) * QUANTUM).map_err(|_| Error::Overflow)?;
    let owned = size.checked_mul(count).ok_or(Error::Overflow)?;
    let remaining = budget.checked_sub(owned).ok_or(Error::Overflow)?;
    let mut frames = Vec::with_capacity(g.members.len());
    for loc in &g.members {
        frames.push(if let Some(loc) = loc {
            let r = readers
                .iter_mut()
                .find(|(i, _)| *i == loc.blob)
                .ok_or(Error::Invalid)?;
            if &r.1.header != h {
                return Err(Error::Invalid);
            }
            Some(r.1.read_at(loc.offset)?)
        } else {
            None
        });
    }
    parity::recover_group(h, g.id, g.quanta, g.k, g.m, &frames, remaining)
}
#[derive(Debug, PartialEq, Eq)]
pub struct RecoveredVersion {
    pub path: String,
    pub file_ver: u64,
    pub observed_end: u64,
    pub contiguous: bool,
    pub known_committed: bool,
    pub unverified_provenance: bool,
}
/// Inventory observed extents only. Contiguous is not proof of completeness:
/// a missing final DATA extent cannot be inferred without a manifest.
pub fn inventory_versions<'a>(
    h: &Header,
    frames: impl IntoIterator<Item = (&'a [u8], bool)>,
    max_extents: usize,
) -> Result<Vec<RecoveredVersion>> {
    let mut map: BTreeMap<(String, u64), Vec<(u64, u64, bool)>> = BTreeMap::new();
    let mut count = 0usize;
    for (f, unverified) in frames {
        let p = core::verify_store(f, h)?;
        for e in p.entries {
            count = count.checked_add(1).ok_or(Error::Overflow)?;
            if count > max_extents {
                return Err(Error::Overflow);
            }
            let start = if p.trailer.block_type == 2 {
                0
            } else {
                e.offset
            };
            map.entry((e.path.to_owned(), e.file_ver))
                .or_default()
                .push((
                    start,
                    start.checked_add(e.length).ok_or(Error::Overflow)?,
                    unverified,
                ));
        }
    }
    Ok(map
        .into_iter()
        .map(|((path, file_ver), mut extents)| {
            extents.sort_unstable();
            let mut end = 0;
            let mut contiguous = true;
            let mut unverified = false;
            let n = extents.len();
            for (start, stop, u) in extents {
                if start != end || (start == stop && n != 1) {
                    contiguous = false;
                }
                end = end.max(stop);
                unverified |= u;
            }
            RecoveredVersion {
                path,
                file_ver,
                observed_end: end,
                contiguous,
                known_committed: false,
                unverified_provenance: unverified,
            }
        })
        .collect())
}
/// Export observed bytes of one specific version, never a claim of completeness
/// or commit status. All matching extents are validated before output begins.
/// Caller owns the frame buffers; output should be a separate staging file.
pub fn salvage_version<'a>(
    h: &Header,
    frames: impl IntoIterator<Item = (&'a [u8], bool)>,
    path: &str,
    ver: u64,
    max_extents: usize,
    mut out: impl std::io::Write,
) -> Result<RecoveredVersion> {
    validate_path(path.as_bytes())?;
    let mut parts: Vec<(u64, &[u8], bool)> = Vec::new();
    for (f, u) in frames {
        let p = core::verify_store(f, h)?;
        for e in p.entries {
            if e.path != path || e.file_ver != ver {
                continue;
            }
            if parts.len() >= max_extents {
                return Err(Error::Overflow);
            }
            let (logical, inner) = if p.trailer.block_type == 2 {
                (0, e.offset)
            } else {
                (e.offset, 0)
            };
            let end = inner.checked_add(e.length).ok_or(Error::Overflow)?;
            let b = p
                .payload
                .get(
                    usize::try_from(inner).map_err(|_| Error::Overflow)?
                        ..usize::try_from(end).map_err(|_| Error::Overflow)?,
                )
                .ok_or(Error::Invalid)?;
            parts.push((logical, b, u));
        }
    }
    if parts.is_empty() {
        return Err(Error::Invalid);
    }
    parts.sort_unstable_by_key(|p| p.0);
    let mut end = 0u64;
    let mut unverified = false;
    for (offset, b, u) in &parts {
        if *offset != end || (b.is_empty() && parts.len() != 1) {
            return Err(Error::Invalid);
        }
        end = end.checked_add(b.len() as u64).ok_or(Error::Overflow)?;
        unverified |= *u;
    }
    for (_, b, _) in parts {
        out.write_all(b).map_err(|_| Error::Invalid)?;
    }
    Ok(RecoveredVersion {
        path: path.to_owned(),
        file_ver: ver,
        observed_end: end,
        contiguous: true,
        known_committed: false,
        unverified_provenance: unverified,
    })
}

/// Private staging handle. No claim of commit status or provenance is made.
pub struct StagedFrame {
    pub index: usize,
    pub frame: std::fs::File,
    pub unverified_provenance: bool,
}

/// Linux/Unix scratch storage: create exclusively, mode 0600, unlink immediately.
#[cfg(unix)]
fn scratch(dir: &std::path::Path) -> Result<std::fs::File> {
    use std::{fs::{File, OpenOptions}, os::unix::fs::OpenOptionsExt};
    let mut random = [0u8; 16];
    File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random)).map_err(|_| Error::Invalid)?;
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(format!(".stash-recovery-{name}"));
    let f = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path).map_err(|_| Error::Invalid)?;
    std::fs::remove_file(path).map_err(|_| Error::Invalid)?;
    Ok(f)
}

/// Stage canonical inputs and reconstructed frames in unlinked scratch files.
/// At most one frame and one canonical shard are held at once. The budget
/// bounds payload buffers, not OS cache, matrix, parser metadata, or input readers.
/// All staged outputs are discarded on error. Source blobs remain unchanged.
/// Scratch directory must be trusted, private to cooperating processes.
#[cfg(unix)]
pub fn recover_discovered_staged<R: Read + Seek>(
    h: &Header, g: &DiscoveredGroup, readers: &mut [(u8, BlobReader<R>)],
    scratch_dir: &std::path::Path, stripe: usize, budget: usize,
) -> Result<Vec<StagedFrame>> {
    recover_discovered_staged_with(h,g,readers,scratch_dir,stripe,budget,1,|h,b|Ok(core::verify_store(b,h)?.trailer))
}
#[cfg(unix)]
pub(crate) fn recover_discovered_staged_with<R:Read+Seek>(h:&Header,g:&DiscoveredGroup,readers:&mut[(u8,BlobReader<R>)],scratch_dir:&std::path::Path,stripe:usize,budget:usize,frame_multiplier:usize,mut verify:impl FnMut(&Header,&[u8])->Result<MasterTrailer>)->Result<Vec<StagedFrame>>{
    use std::io::{SeekFrom, Write};
    h.validate()?;
    h.check_quanta(g.quanta)?;
    let code = Code::new(h.parity_scheme, g.k, g.m)?;
    if g.conflict || g.id == 0 || g.k > h.parity_k as usize || g.m != h.parity_m as usize || g.members.len() != g.k + g.m {return Err(Error::Invalid);}
    let size = usize::try_from(u64::from(g.quanta)*QUANTUM).map_err(|_| Error::Overflow)?;
    let len = usize::try_from(parity_shard_len(g.quanta)?).map_err(|_| Error::Overflow)?;
    if size.checked_mul(frame_multiplier).and_then(|n|n.checked_add(len)).ok_or(Error::Overflow)? > budget || stripe == 0 || stripe.checked_mul(g.k+1).ok_or(Error::Overflow)? > budget {return Err(Error::Overflow);}
    let mut inputs = Vec::new();
    let mut missing = BTreeMap::new();
    for (i,loc) in g.members.iter().enumerate() {
        if let Some(loc) = loc {
            let r = readers.iter_mut().find(|(b,_)| *b == loc.blob).ok_or(Error::Invalid)?;
            if &r.1.header != h {return Err(Error::Invalid);}
            // Avoid reading an unexpectedly large frame under this group's budget.
            let f = r.1.read_raw_at_bounded(loc.offset, size as u64)?;
            let t = verify(h,&f)?;
            if t.group_id != g.id || t.frame_quanta != g.quanta || t.group_index as usize != i || t.group_k as usize != g.k || t.group_m as usize != g.m {return Err(Error::Invalid);}
            let mut s = scratch(scratch_dir)?;
            if (t.block_type==1)!=(i>=g.k){return Err(Error::Invalid);}
            if i < g.k {s.write_all(&parity::canonical_shard_wire(&f,h,len)?).map_err(|_| Error::Invalid)?;}
            else {s.write_all(f.get(16..16+len).ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)?;}
            inputs.push((i,s));
        } else if i < g.k {missing.insert(i,scratch(scratch_dir)?);}
    }
    code.reconstruct_stripes(&mut inputs,len as u64,stripe,budget,|i,off,b| {
        if let Some(f) = missing.get_mut(&i) {f.seek(SeekFrom::Start(off)).and_then(|_|f.write_all(b)).map_err(|_| Error::Invalid)?;}
        Ok(())
    })?;
    drop(inputs);
    let mut result = Vec::new();
    for (i,mut s) in missing {
        s.seek(SeekFrom::Start(0)).map_err(|_|Error::Invalid)?;
        let mut shard = vec![0;len];s.read_exact(&mut shard).map_err(|_|Error::Truncated)?;
        let frame = parity::restore_frame_wire(&shard,h,g.quanta,size)?;
        let t = verify(h,&frame)?;
        if t.group_id != g.id || t.frame_quanta!=g.quanta || t.block_type==1 || t.group_index as usize != i || t.group_k as usize != g.k || t.group_m as usize != g.m {return Err(Error::Invalid);}
        let mut f = scratch(scratch_dir)?;
        f.write_all(&frame).and_then(|_|f.seek(SeekFrom::Start(0))).map_err(|_|Error::Invalid)?;
        result.push(StagedFrame{index:i,frame:f,unverified_provenance:true});
    }
    Ok(result)
}

/// Quota-bound recovered frame. The underlying file cannot be extracted or
/// extended; scratch charge lives exactly as long as this read-only handle.
#[cfg(unix)]
pub struct LimitedStagedFrame {
    pub index:usize,
    pub unverified_provenance:bool,
    frame:std::fs::File,
    _lease:crate::resources::Reservation,
}
#[cfg(unix)]
impl Read for LimitedStagedFrame {fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{self.frame.read(b)}}
#[cfg(unix)]
impl Seek for LimitedStagedFrame {fn seek(&mut self,p:std::io::SeekFrom)->std::io::Result<u64>{self.frame.seek(p)}}

/// Reserve all staged bytes and bounded working buffers before opening scratch
/// files. Keep only the output-file charge after successful reconstruction.
#[cfg(unix)]
pub(crate) fn stage_limited(h:&Header,g:&DiscoveredGroup,stripe:usize,limits:&crate::resources::ResourceLimits,advanced:bool,run:impl FnOnce()->Result<Vec<StagedFrame>>)->Result<Vec<LimitedStagedFrame>>{
    h.validate()?;h.check_quanta(g.quanta)?;
    let n=g.k.checked_add(g.m).ok_or(Error::Overflow)?;
    if g.id==0||g.conflict||g.k==0||g.k>h.parity_k as usize||g.m==0||g.m!=h.parity_m as usize||n!=g.members.len()||n>256||stripe==0{return Err(Error::Invalid);}
    let size=usize::try_from(u64::from(g.quanta)*QUANTUM).map_err(|_|Error::Overflow)?;
    let shard=usize::try_from(parity_shard_len(g.quanta)?).map_err(|_|Error::Overflow)?;
    let present=g.members.iter().filter(|m|m.is_some()).count();
    if present<g.k{return Err(Error::Invalid);}
    let missing=g.members[..g.k].iter().filter(|m|m.is_none()).count();
    // Conservative: all canonical scratch inputs, missing canonical DATA and
    // returned physical frames. Files may be dropped sooner during reconstruction.
    let disk=present.checked_add(missing).and_then(|v|v.checked_mul(shard)).and_then(|v|v.checked_add(missing.checked_mul(size)?)).ok_or(Error::Overflow)?;
    let max_frame=if advanced{usize::try_from(h.max_frame_size()).map_err(|_|Error::Overflow)?}else{size};
    let frame_ram=max_frame.checked_mul(if advanced{6}else{3}).and_then(|v|v.checked_add(shard)).ok_or(Error::Overflow)?;
    let stripe_ram=stripe.checked_mul(g.k+1).ok_or(Error::Overflow)?;
    let ram=frame_ram.max(stripe_ram).checked_add(n.checked_mul(n).and_then(|v|v.checked_mul(8)).ok_or(Error::Overflow)?).and_then(|v|v.checked_add(65536)).ok_or(Error::Overflow)?;
    #[cfg(feature="zstd-system")]
    let ram=if advanced{ram.checked_add(stash_zstd::decoder_workspace_bytes().ok_or(Error::Overflow)?).ok_or(Error::Overflow)?}else{ram};
    let _ram=limits.ram.reserve(ram)?;let mut scratch=limits.scratch.reserve(disk)?;
    let staged=run()?;
    if staged.len()!=missing{return Err(Error::Invalid);}
    let mut result=Vec::with_capacity(missing);
    for s in staged{if s.frame.metadata().map_err(|_|Error::Invalid)?.len()!=size as u64{return Err(Error::Invalid);}
        result.push(LimitedStagedFrame{index:s.index,unverified_provenance:s.unverified_provenance,frame:s.frame,_lease:scratch.split(size)?});}
    Ok(result)
}
#[cfg(unix)]
pub fn recover_discovered_staged_limited<R:Read+Seek>(h:&Header,g:&DiscoveredGroup,readers:&mut[(u8,BlobReader<R>)],scratch_dir:&std::path::Path,stripe:usize,budget:usize,limits:&crate::resources::ResourceLimits)->Result<Vec<LimitedStagedFrame>>{
    stage_limited(h,g,stripe,limits,false,||recover_discovered_staged(h,g,readers,scratch_dir,stripe,budget))
}

/// Export observed BASELINE bytes into a NEW private directory. The caller must
/// provide a trusted parent directory. A COMPLETE marker denotes export I/O
/// completion only, never archive completeness or commit status. Caller frames
/// are immutable; no archive path is used as a filesystem destination.
/// Scratch reservation covers payload bytes during export, not permanent disk use.
#[cfg(unix)]
pub fn export_salvage(h:&Header,frames:&[(&[u8],bool)],path:&str,ver:u64,max_extents:usize,dest:&std::path::Path,limits:&crate::resources::ResourceLimits)->Result<RecoveredVersion>{
    use std::{fs::{self,File,OpenOptions,DirBuilder},os::unix::fs::{DirBuilderExt,OpenOptionsExt},io::Write};
    let charge=max_extents.checked_mul(1024).and_then(|n|n.checked_add(1048576)).ok_or(Error::Overflow)?;
    let _ram=limits.ram.reserve(charge)?;
    let observed=salvage_version(h,frames.iter().copied(),path,ver,max_extents,std::io::sink())?;
    let _disk=limits.scratch.reserve(usize::try_from(observed.observed_end).map_err(|_|Error::Overflow)?)?;
    DirBuilder::new().mode(0o700).create(dest).map_err(|_|Error::Invalid)?;
    let result=(||->Result<()> {
        let create=|name:&str|OpenOptions::new().write(true).create_new(true).mode(0o600).open(dest.join(name)).map_err(|_|Error::Invalid);
        let mut payload=create("payload.bin")?;
        salvage_version(h,frames.iter().copied(),path,ver,max_extents,&mut payload)?;
        payload.sync_all().map_err(|_|Error::Invalid)?;
        let mut meta=create("provenance.txt")?;
        writeln!(meta,"format=STASH-OBSERVED-EXPORT-1\narchive_id={}\npath_utf8_hex={}\nfile_ver={}\nobserved_end={}\ncontiguous=true\nknown_committed=false\ncompleteness=unknown\nunverified_provenance={}",crate::core::hex(&h.archive_id),crate::core::hex(path.as_bytes()),ver,observed.observed_end,observed.unverified_provenance).map_err(|_|Error::Invalid)?;
        meta.sync_all().map_err(|_|Error::Invalid)?;
        File::open(dest).and_then(|f|f.sync_all()).map_err(|_|Error::Invalid)?;
        create("COMPLETE")?.sync_all().map_err(|_|Error::Invalid)?;
        File::open(dest).and_then(|f|f.sync_all()).map_err(|_|Error::Invalid)?;
        let parent=dest.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        File::open(parent).and_then(|f|f.sync_all()).map_err(|_|Error::Invalid)?;
        Ok(())
    })();
    if let Err(e)=result {let _=fs::remove_dir_all(dest);return Err(e);}
    Ok(observed)
}
