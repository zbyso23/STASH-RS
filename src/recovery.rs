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
    let blobs: Vec<u8> = (0..n).map(|i| (i % h.blob_count as usize) as u8).collect();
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
        let scan = r.scan_recovery(left, remaining)?;
        left -= scan.frames.len();
        remaining -= scan.resync_work_bytes;
        for f in &scan.frames {
            let bytes = r.read_at(f.record.physical_offset)?;
            let t = core::verify_store(&bytes, &h)?.trailer;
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
