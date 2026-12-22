//! Profile-aware integrity gate for DATA/PACKED recovery. Does not publish recovered data.
use crate::{blake3::blake3, core, crypto::Keys, fast, secure, wire::*};
pub fn verify_member(
    h: &Header,
    keys: Option<&Keys>,
    frame: &[u8],
    budget: usize,
) -> Result<MasterTrailer> {
    if frame.len() > budget {
        return Err(Error::Overflow);
    }
    let tail = decode_frame_tail(frame)?;
    let t = tail.trailer;
    if t.block_type == 1 {
        let p = parse_plain_frame(frame, h)?;
        let digest = match h.hash_id {
            1 => blake3(p.payload),
            2 => core::sha256(p.payload),
            _ => return Err(Error::Unsupported),
        };
        if digest != t.hash_payload {
            return Err(Error::Invalid);
        }
        return Ok(t);
    }
    if h.encrypted() {
        let o = secure::open_frame(h, keys.ok_or(Error::Invalid)?, frame, budget)?;
        let metadata=crate::crypto::SecretBytes::new(o.metadata);
        let payload=crate::crypto::SecretBytes::new(o.payload);
        let entries = decode_entries(&metadata)?;
        let n = validate_entry_placement(&entries, &t, h)?;
        let n = usize::try_from(n).map_err(|_| Error::Overflow)?;
        if n > budget {
            return Err(Error::Overflow);
        };
        match t.codec_id {
            0 if payload.len() == n => {}
            1..=3 => {
                let _decoded=crate::crypto::SecretBytes::new(stash_zstd::decode(
                    &payload,
                    n,
                    usize::try_from(h.max_frame_size()).map_err(|_| Error::Overflow)?,
                )
                .ok_or(Error::Invalid)?);
            }
            _ => return Err(Error::Invalid),
        };
    } else if h.hash_id == 2 && h.codec_id == 0 {
        core::verify_store(frame, h)?;
    } else {
        fast::decode_fast_member(h, frame, budget as u64)?;
    }
    Ok(t)
}
/// Group-level recovery for known group geometry. Callers explicitly mark absent
/// members with None. Invalid supplied members are errors, never silently dropped.
/// No recovered frame is returned until every reconstructed DATA/PACKED member passes
/// hash/AEAD, metadata and decompression validation. No writes or nonce allocation.
/// Budget accounts for shard/output buffers plus conservative frame validation
/// scratch space; it does not include matrix storage or library-internal memory.
pub fn recover_profile_group(
    h: &Header,
    keys: Option<&Keys>,
    id: u32,
    q: u32,
    k: usize,
    m: usize,
    frames: &[Option<Vec<u8>>],
    budget: usize,
) -> Result<Vec<Option<Vec<u8>>>> {
    use crate::parity::{canonical_shard_wire, restore_frame_wire, Code};
    h.validate()?;
    h.check_quanta(q)?;
    let n = k.checked_add(m).ok_or(Error::Overflow)?;
    if id == 0
        || k == 0
        || k > h.parity_k as usize
        || m == 0
        || m != h.parity_m as usize
        || n != frames.len()
        || n > 256
        || h.encrypted() && keys.is_none()
    {
        return Err(Error::Invalid);
    }
    let size = usize::try_from(u64::from(q) * QUANTUM).map_err(|_| Error::Overflow)?;
    let len = usize::try_from(parity_shard_len(q)?).map_err(|_| Error::Overflow)?;
    let needed = len
        .checked_mul(n)
        .and_then(|v| {
            size.checked_mul(k.checked_add(4)?)
                .and_then(|w| v.checked_add(w))
        })
        .ok_or(Error::Overflow)?;
    if needed > budget {
        return Err(Error::Overflow);
    }
    let check = |t: &MasterTrailer, i: usize| -> Result<()> {
        if t.group_id != id
            || t.frame_quanta != q
            || t.group_index as usize != i
            || t.group_k as usize != k
            || t.group_m as usize != m
            || (t.block_type == 1) != (i >= k)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    };
    let mut shards = Vec::with_capacity(n);
    for (i, f) in frames.iter().enumerate() {
        shards.push(match f {
            None => None,
            Some(f) => {
                let t = verify_member(h, keys, f, budget)?;
                check(&t, i)?;
                Some(if i < k {
                    canonical_shard_wire(f, h, len)?
                } else {
                    f.get(16..16 + len).ok_or(Error::Invalid)?.to_vec()
                })
            }
        });
    }
    Code::new(h.parity_scheme, k, m)?
        .reconstruct(&mut shards, len.checked_mul(n).ok_or(Error::Overflow)?)?;
    let mut result = vec![None; n];
    for i in 0..k {
        if frames[i].is_none() {
            let f = restore_frame_wire(shards[i].as_ref().ok_or(Error::Invalid)?, h, q, size)?;
            let t = verify_member(h, keys, &f, budget)?;
            check(&t, i)?;
            result[i] = Some(f);
        }
    }
    Ok(result)
}

/// Construct a named-profile DATA/PARITY group from caller-reserved identifiers.
/// The caller MUST durably reserve every (generation, blob, ordinal) before
/// invoking this operation, and burn the reservations even on failure. This
/// low-level helper does not publish an archive or reserve persistent IDs.
pub fn build_profile_group(
    h: &Header,
    keys: Option<&Keys>,
    id: u32,
    q: u32,
    data: &[crate::recovery::DataMember<'_>],
    parity_ordinals: &[u64],
    budget: usize,
) -> Result<crate::recovery::BuiltGroup> {
    let all: Vec<u8> = (0..h.blob_count).collect();
    build_profile_group_on(h, keys, id, q, data, parity_ordinals, budget, &all)
}
/// Like `build_profile_group`, member `i` on blob `place[i % place.len()]`
/// (the writable blobs, SPEC §10.4.2: SEALED blobs are skipped).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_profile_group_on(
    h: &Header,
    keys: Option<&Keys>,
    id: u32,
    q: u32,
    data: &[crate::recovery::DataMember<'_>],
    parity_ordinals: &[u64],
    budget: usize,
    place: &[u8],
) -> Result<crate::recovery::BuiltGroup> {
    if place.len() < 2 || place.iter().any(|b| *b >= h.blob_count) {
        return Err(Error::Invalid);
    }
    use crate::{
        parity::canonical_shard_wire,
        recovery::BuiltGroup,
    };
    h.validate()?;
    h.check_quanta(q)?;
    if !h.encrypted() && h.hash_id == 2 && h.codec_id == 0 {
        return crate::recovery::build_data_group_on(h, id, q, data, parity_ordinals, budget, place);
    }
    if h.encrypted() && keys.is_none() {
        return Err(Error::Unsupported);
    }
    let k = data.len();
    let m = parity_ordinals.len();
    let n = k.checked_add(m).ok_or(Error::Overflow)?;
    if id == 0 || k == 0 || k > h.parity_k as usize || m == 0 || m != h.parity_m as usize || n > 256
    {
        return Err(Error::Invalid);
    }
    let size = usize::try_from(u64::from(q) * QUANTUM).map_err(|_| Error::Overflow)?;
    let len = usize::try_from(parity_shard_len(q)?).map_err(|_| Error::Overflow)?;
    let needed = size
        .checked_mul(n.checked_add(4).ok_or(Error::Overflow)?)
        .and_then(|v| len.checked_mul(n).and_then(|w| v.checked_add(w)))
        .ok_or(Error::Overflow)?;
    if needed > budget {
        return Err(Error::Overflow);
    }
    let blobs: Vec<u8> = (0..n).map(|i| place[i % place.len()]).collect();
    let mut seen = std::collections::BTreeSet::new();
    for (i, ordinal) in data
        .iter()
        .map(|d| d.ordinal)
        .chain(parity_ordinals.iter().copied())
        .enumerate()
    {
        if !seen.insert((blobs[i], ordinal)) {
            return Err(Error::Invalid);
        }
        if h.encrypted() {
            secure::frame_nonce(h.generation_id, blobs[i], ordinal)?;
        }
    }
    let mut frames = Vec::with_capacity(n);
    let mut shards = Vec::with_capacity(k);
    for (i, d) in data.iter().enumerate() {
        validate_path(d.path.as_bytes())?;
        // Conservative uncompressed bound. The parity member must leave 112 B padding.
        let body = crate::crypto::SecretBytes::new(encode_entries(&[Entry {
            path: d.path,
            offset: d.offset,
            length: d.payload.len() as u64,
            file_ver: d.file_ver,
        }])?);
        let extra = if h.encrypted() { 56 } else { 0 };
        let need = 232usize
            .checked_add(extra)
            .and_then(|v| v.checked_add(body.len()))
            .and_then(|v| v.checked_add(d.payload.len()))
            .ok_or(Error::Overflow)?;
        if need > size {
            return Err(Error::Overflow);
        }
        let (codec, compressed) = fast::compress_for(h.codec_id, d.payload)?;
        let compressed = compressed.map(crate::crypto::SecretBytes::new);
        let payload: &[u8] = compressed.as_ref().map_or(d.payload, |c| c.as_slice());
        let object_id = if h.encrypted() {
            secure::object_id(keys.ok_or(Error::Invalid)?, d.path, d.file_ver)?
        } else {
            fast::identity_with(h.hash_id, d.path, d.file_ver)?
        };
        let mut t = MasterTrailer {
            hash_id: h.hash_id,
            codec_id: codec,
            block_type: 0,
            group_id: id,
            group_index: i as u8,
            group_k: k as u8,
            group_m: m as u8,
            data_len: u32::try_from(payload.len() + if h.encrypted() { 28 } else { 0 })
                .map_err(|_| Error::Overflow)?,
            frame_quanta: q,
            object_id,
            logical_offset: d.offset,
            logical_length: d.payload.len() as u64,
            frame_ordinal: d.ordinal,
            hash_payload: [0; 32],
        };
        t.validate(h, q)?;
        let (stored, metadata) = if h.encrypted() {
            let keys = keys.ok_or(Error::Invalid)?;
            let nonce = secure::frame_nonce(h.generation_id, blobs[i], d.ordinal)?;
            let aad = secure::frame_aad(h, &t)?;
            (
                secure::seal(&keys.frame, &nonce, &aad, payload, budget)?,
                secure::seal(&keys.pretrailer, &nonce, &aad, &body, budget)?,
            )
        } else {
            (payload.to_vec(), body.into_vec())
        };
        t.hash_payload = if h.hash_id == 1 {
            blake3(&stored)
        } else {
            core::sha256(&stored)
        };
        let f = make_profile_frame(h, keys, &t, &metadata, &stored, size, budget)?;
        shards.push(canonical_shard_wire(&f, h, len)?);
        frames.push(f);
    }
    frames.extend(encode_profile_parity(h,keys,id,q,&shards,parity_ordinals,budget)?);
    Ok(BuiltGroup {
        frames,
        blobs,
        blob_loss_tolerant: n.div_ceil(h.blob_count as usize) <= m,
    })
}
/// A live member of an UNRECOVERABLE group, to be written again in a new
/// group (§13.7.1): its source trailer, its stored payload in the clear
/// (still compressed) and its plaintext entry metadata.
pub(crate) struct RegroupMember {
    pub trailer: MasterTrailer,
    pub plain: crate::crypto::SecretBytes,
    pub body: crate::crypto::SecretBytes,
    pub ordinal: u64,
}
/// Rewrite members with new group fields and ordinals; the compressed bytes
/// are kept, an encrypted member is sealed again with a fresh nonce of the
/// destination generation (Go `writeRegroup`). Every member keeps its
/// frame_quanta `q`.
pub(crate) fn build_regroup(h: &Header, keys: Option<&Keys>, id: u32, q: u32, data: &[RegroupMember], parity_ordinals: &[u64], budget: usize) -> Result<crate::recovery::BuiltGroup> {
    let all: Vec<u8> = (0..h.blob_count).collect();
    build_regroup_on(h, keys, id, q, data, parity_ordinals, budget, &all)
}
/// `build_regroup` with member `i` on blob `place[i % place.len()]`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_regroup_on(h: &Header, keys: Option<&Keys>, id: u32, q: u32, data: &[RegroupMember], parity_ordinals: &[u64], budget: usize, place: &[u8]) -> Result<crate::recovery::BuiltGroup> {
    if place.len() < 2 || place.iter().any(|b| *b >= h.blob_count) {
        return Err(Error::Invalid);
    }
    h.validate()?;
    h.check_quanta(q)?;
    if h.encrypted() && keys.is_none() {
        return Err(Error::Unsupported);
    }
    let (k, m) = (data.len(), parity_ordinals.len());
    let n = k.checked_add(m).ok_or(Error::Overflow)?;
    if id == 0 || k == 0 || k > h.parity_k as usize || m == 0 || m != h.parity_m as usize || n > 256 {
        if std::env::var_os("STASH_RS_TRACE").is_some() { eprintln!("build_regroup geometry id={id} k={k} m={m}"); }
        return Err(Error::Invalid);
    }
    let len = usize::try_from(parity_shard_len(q)?).map_err(|_| Error::Overflow)?;
    let blobs: Vec<u8> = (0..n).map(|i| place[i % place.len()]).collect();
    let mut frames = Vec::with_capacity(n);
    let mut shards = Vec::with_capacity(k);
    for (i, d) in data.iter().enumerate() {
        if d.trailer.frame_quanta != q || d.trailer.block_type == 1 {
            return Err(Error::Invalid);
        }
        let mut t = d.trailer.clone();
        t.group_id = id;
        t.group_index = i as u8;
        t.group_k = k as u8;
        t.group_m = m as u8;
        t.frame_ordinal = d.ordinal;
        let f = seal_member(h, keys, blobs[i], t.clone(), &d.plain, &d.body, budget).inspect_err(|e| if std::env::var_os("STASH_RS_TRACE").is_some() { eprintln!("seal_member {e:?}: {t:?} plain={} body={}", d.plain.len(), d.body.len()) })?;
        shards.push(crate::parity::canonical_shard_wire(&f, h, len)?);
        frames.push(f);
    }
    frames.extend(encode_profile_parity(h, keys, id, q, &shards, parity_ordinals, budget)?);
    Ok(crate::recovery::BuiltGroup { frames, blobs, blob_loss_tolerant: n.div_ceil(place.len()) <= m })
}
/// One DATA/PACKED frame from its trailer (group fields and ordinal set),
/// stored payload in the clear and plaintext entries; encrypted: sealed with
/// the nonce of `(h.generation_id, blob, frame_ordinal)`.
/// Frame sealer of the profile writer for PACKED frames and regrouped members (public for the SPEC §17.1 golden tests).
pub fn seal_member(h: &Header, keys: Option<&Keys>, blob: u8, mut t: MasterTrailer, plain: &[u8], body: &[u8], budget: usize) -> Result<Vec<u8>> {
    let size = usize::try_from(u64::from(t.frame_quanta) * QUANTUM).map_err(|_| Error::Overflow)?;
    t.data_len = u32::try_from(plain.len() + if h.encrypted() { 28 } else { 0 }).map_err(|_| Error::Overflow)?;
    t.hash_payload = [0; 32];
    let (stored, metadata) = if h.encrypted() {
        let keys = keys.ok_or(Error::Invalid)?;
        let nonce = secure::frame_nonce(h.generation_id, blob, t.frame_ordinal)?;
        let aad = secure::frame_aad(h, &t)?;
        (secure::seal(&keys.frame, &nonce, &aad, plain, budget)?, secure::seal(&keys.pretrailer, &nonce, &aad, body, budget)?)
    } else {
        (plain.to_vec(), body.to_vec())
    };
    t.hash_payload = fast::payload_hash(h.hash_id, &stored)?;
    make_profile_frame(h, keys, &t, &metadata, &stored, size, budget)
}
/// Encode parity over canonical DATA/PACKED shard bytes. The caller has reserved all ordinals.
pub(crate) fn encode_profile_parity(h:&Header, keys:Option<&Keys>, id:u32, q:u32, shards:&[Vec<u8>], parity_ordinals:&[u64], budget:usize)->Result<Vec<Vec<u8>>> {
    use crate::parity::Code;
    let k=shards.len();let m=parity_ordinals.len();
    let len=usize::try_from(parity_shard_len(q)?).map_err(|_|Error::Overflow)?;
    let size=usize::try_from(u64::from(q)*QUANTUM).map_err(|_|Error::Overflow)?;
    let mut frames=Vec::with_capacity(m);
    let coded = Code::new(h.parity_scheme, k, m)?
        .encode(&shards, len.checked_mul(m).ok_or(Error::Overflow)?)?;
    for (i, p) in coded.iter().enumerate() {
        let t = MasterTrailer {
            hash_id: h.hash_id,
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
            hash_payload: if h.hash_id == 1 {
                blake3(p)
            } else {
                core::sha256(p)
            },
        };
        frames.push(make_profile_frame(h, keys, &t, &[0; 4], p, size, budget)?);
    }
    Ok(frames)
}
fn make_profile_frame(
    h: &Header,
    keys: Option<&Keys>,
    t: &MasterTrailer,
    metadata: &[u8],
    stored: &[u8],
    size: usize,
    budget: usize,
) -> Result<Vec<u8>> {
    let tr = |w: &'static str| move |e: &Error| if std::env::var_os("STASH_RS_TRACE").is_some() { eprintln!("make_profile_frame {w}: {e:?}") };
    t.validate(h, t.frame_quanta).inspect_err(tr("validate"))?;
    let tail = encode_tail(metadata, t).inspect_err(tr("tail"))?;
    let start = size.checked_sub(tail.len()).ok_or(Error::Overflow)?;
    if 16usize.checked_add(stored.len()).ok_or(Error::Overflow)? > start {
        return Err(Error::Overflow);
    }
    let mut frame = Vec::new();
    frame.try_reserve_exact(size).map_err(|_| Error::Overflow)?;
    frame.resize(size, 0);
    frame[..16].copy_from_slice(&encode_prefix(t.frame_quanta)?);
    frame[16..16 + stored.len()].copy_from_slice(stored);
    frame[start..].copy_from_slice(&tail);
    verify_member(h, keys, &frame, budget).inspect_err(tr("verify"))?;
    Ok(frame)
}
/// Raw profile-aware discovery, not proof of commit status. A wrong SECURE
/// key can make authenticated members appear missing; verify key.check first
/// when the archive root is available. Recovery reauthenticates reconstructed data.
pub fn discover_profile<R: std::io::Read + std::io::Seek>(
    readers: &mut [(u8, core::BlobReader<R>)],
    keys: Option<&Keys>,
    max_records: usize,
    work: u64,
    budget: usize,
) -> Result<crate::recovery::Discovery> {
    let h = &readers.first().ok_or(Error::Invalid)?.1.header;
    if h.encrypted() && keys.is_none() {
        return Err(Error::Invalid);
    }
    if h.max_frame_size() > budget as u64 {
        return Err(Error::Overflow);
    }
    crate::recovery::discover_with(readers, max_records, work, |h, b| {
        verify_member(h, keys, b, budget)
    })
}
/// A rebuilt DATA/PACKED member: in memory for a small group, else staged on disk.
#[cfg(unix)]
pub(crate) enum Rebuilt {
    Memory(usize, Vec<u8>),
    Staged(crate::recovery::StagedFrame),
}
#[cfg(unix)]
impl Rebuilt {
    pub(crate) fn index(&self) -> usize {
        match self { Self::Memory(i, _) => *i, Self::Staged(s) => s.index }
    }
    pub(crate) fn read(&mut self) -> std::io::Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        match self {
            Self::Memory(_, b) => Ok(b.clone()),
            Self::Staged(s) => {
                let mut b = vec![];
                s.frame.seek(SeekFrom::Start(0))?;
                s.frame.read_to_end(&mut b)?;
                Ok(b)
            }
        }
    }
}
/// Rebuild the lost DATA/PACKED members of a group; no scratch files when all its
/// buffers fit a small part of the budget.
#[cfg(unix)]
pub(crate) fn rebuild_group<R: std::io::Read + std::io::Seek>(h: &Header, keys: Option<&Keys>, g: &crate::recovery::DiscoveredGroup, readers: &mut [(u8, core::BlobReader<R>)], scratch: &std::path::Path, budget: usize) -> Result<Vec<Rebuilt>> {
    let size = usize::try_from(u64::from(g.quanta) * QUANTUM).map_err(|_| Error::Overflow)?;
    if !g.conflict && g.members.len() == g.k + g.m && size.saturating_mul(3 * g.members.len() + 8) <= budget / 8 {
        let mut frames = Vec::with_capacity(g.members.len());
        for l in &g.members {
            frames.push(match l {
                Some(l) => Some(readers.iter_mut().find(|r| r.0 == l.blob).ok_or(Error::Invalid)?.1.read_raw_at_bounded(l.offset, size as u64)?),
                None => None,
            });
        }
        let all = recover_profile_group(h, keys, g.id, g.quanta, g.k, g.m, &frames, budget)?;
        return Ok(all.into_iter().enumerate().filter_map(|(i, f)| f.map(|f| Rebuilt::Memory(i, f))).collect());
    }
    let stripe = (budget / (g.k + 2)).clamp(4096, 1 << 20);
    Ok(recover_profile_discovered_staged(h, keys, g, readers, scratch, stripe, budget)?.into_iter().map(Rebuilt::Staged).collect())
}
/// Disk-staged profile recovery. Whole members are authenticated before canonical
/// conversion; reconstructed members are revalidated before any handle is returned.
/// Source blobs are never modified. Payload-buffer bound, not process RSS or disk quota.
#[cfg(unix)]
pub fn recover_profile_discovered_staged<R: std::io::Read + std::io::Seek>(
    h: &Header,
    keys: Option<&Keys>,
    g: &crate::recovery::DiscoveredGroup,
    readers: &mut [(u8, core::BlobReader<R>)],
    scratch_dir: &std::path::Path,
    stripe: usize,
    budget: usize,
) -> Result<Vec<crate::recovery::StagedFrame>> {
    if h.encrypted() && keys.is_none() {
        return Err(Error::Invalid);
    }
    crate::recovery::recover_discovered_staged_with(
        h,
        g,
        readers,
        scratch_dir,
        stripe,
        budget,
        5,
        |h, b| verify_member(h, keys, b, budget),
    )
}

/// Shared RAM admission and scratch quota, retained by returned file handles.
#[cfg(unix)]
pub fn recover_profile_discovered_staged_limited<R:std::io::Read+std::io::Seek>(h:&Header,keys:Option<&Keys>,g:&crate::recovery::DiscoveredGroup,readers:&mut[(u8,crate::core::BlobReader<R>)],scratch_dir:&std::path::Path,stripe:usize,budget:usize,limits:&crate::resources::ResourceLimits)->Result<Vec<crate::recovery::LimitedStagedFrame>>{
    crate::recovery::stage_limited(h,g,stripe,limits,true,||recover_profile_discovered_staged(h,keys,g,readers,scratch_dir,stripe,budget))
}
