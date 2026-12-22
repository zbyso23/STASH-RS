//! SECURE frame primitives. Encryption callers must supply durably reserved,
//! never reused nonces. This is not an archive writer or nonce allocator.
use crate::{
    core::sha256,
    crypto::{hmac_sha256, Keys,SecretBytes},
    wire::*,
};
pub fn frame_nonce(generation: u64, blob: u8, ordinal: u64) -> Result<[u8; 12]> {
    let g = u32::try_from(generation).map_err(|_| Error::Overflow)?;
    if ordinal >= 1 << 56 {
        return Err(Error::Overflow);
    }
    let mut n = [0; 12];
    n[..4].copy_from_slice(&g.to_le_bytes());
    n[4] = blob;
    n[5..].copy_from_slice(&ordinal.to_le_bytes()[..7]);
    Ok(n)
}
pub fn manifest_nonce(generation: u64, seq: u64) -> Result<[u8; 12]> {
    let mut n = [0; 12];
    n[..4].copy_from_slice(
        &u32::try_from(generation)
            .map_err(|_| Error::Overflow)?
            .to_le_bytes(),
    );
    n[4..].copy_from_slice(&seq.to_le_bytes());
    Ok(n)
}
/// Low-level primitive: caller guarantees nonce uniqueness for this key.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    budget: usize,
) -> Result<Vec<u8>> {
    crate::failpoint::nonce(key, nonce);
    let len = plain.len().checked_add(28).ok_or(Error::Overflow)?;
    if len > budget {
        return Err(Error::Overflow);
    }
    let mut tag = [0; 16];
    let c = stash_aead::crypt(key, nonce, aad, plain, &mut tag, true).ok_or(Error::Invalid)?;
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| Error::Overflow)?;
    out.extend_from_slice(nonce);
    out.extend_from_slice(&c);
    out.extend_from_slice(&tag);
    Ok(out)
}
pub fn open(key: &[u8; 32], aad: &[u8], stored: &[u8], budget: usize) -> Result<Vec<u8>> {
    if stored.len() > budget {
        return Err(Error::Overflow);
    }
    if stored.len() < 28 {
        return Err(Error::Truncated);
    }
    let n = stored.len();
    let mut tag = stored[n - 16..].try_into().unwrap();
    stash_aead::crypt(
        key,
        stored[..12].try_into().unwrap(),
        aad,
        &stored[12..n - 16],
        &mut tag,
        false,
    )
    .ok_or(Error::Invalid)
}
pub fn frame_aad(h: &Header, t: &MasterTrailer) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(111);
    b.extend_from_slice(&h.archive_id);
    b.extend_from_slice(&VERSION.to_le_bytes());
    b.push(h.flags);
    b.extend_from_slice(b"STFR");
    b.extend_from_slice(&t.frame_quanta.to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&t.encode()?[..64]);
    Ok(b)
}
pub fn object_id(keys: &Keys, path: &str, ver: u64) -> Result<[u8; 16]> {
    validate_path(path.as_bytes())?;
    let mut m = b"STASH-OBJECT-ID-V2".to_vec();
    m.extend_from_slice(path.as_bytes());
    m.extend_from_slice(&ver.to_le_bytes());
    Ok(hmac_sha256(&keys.objectid, &m)[..16].try_into().unwrap())
}
pub struct OpenFrame {
    pub payload: Vec<u8>,
    pub metadata: Vec<u8>,
    pub trailer: MasterTrailer,
}
/// Authenticates stored payload and metadata; payload is still compressed if codec != STORE.
pub fn open_frame(h: &Header, keys: &Keys, frame: &[u8], budget: usize) -> Result<OpenFrame> {
    if frame.len() > budget {
        return Err(Error::Overflow);
    }
    if !h.encrypted() || !matches!(h.hash_id, 1 | 2) {
        return Err(Error::Unsupported);
    }
    let q = decode_prefix(frame, h)?;
    if frame.len() as u64 != u64::from(q) * QUANTUM {
        return Err(Error::Invalid);
    }
    let tail = decode_frame_tail(frame)?;
    tail.validate_context(h, q)?;
    let t = tail.trailer;
    if t.block_type == 1 {
        return Err(Error::Unsupported);
    }
    let l = layout(q, t.data_len as u64, tail.body.len() as u64)?;
    if t.group_id != 0 && l.padding_len < 112 {
        return Err(Error::Invalid);
    }
    let end = l.payload_end as usize;
    let pre = l.pretrailer_start as usize;
    if frame[end..pre].iter().fold(0, |a, b| a | b) != 0 {
        return Err(Error::Invalid);
    }
    let stored = &frame[16..end];
    if stored_hash(h.hash_id, stored)? != t.hash_payload {
        return Err(Error::Invalid);
    }
    let meta = &tail.body[..tail.body.len() - 4];
    if stored[..12] != meta[..12]
        || stored[5..12] != t.frame_ordinal.to_le_bytes()[..7]
        || t.frame_ordinal >= 1 << 56
    {
        return Err(Error::Invalid);
    }
    let aad = frame_aad(h, &t)?;
    let metadata = SecretBytes::new(open(&keys.pretrailer, &aad, meta, budget)?);
    let entries = decode_entries(&metadata)?;
    validate_entry_placement(&entries, &t, h)?;
    if t.block_type == 0 && object_id(keys, entries[0].path, entries[0].file_ver)? != t.object_id {
        return Err(Error::Invalid);
    }
    let payload = open(&keys.frame, &aad, stored, budget)?;
    Ok(OpenFrame {
        payload,
        metadata:metadata.into_vec(),
        trailer: t,
    })
}
pub fn manifest_aad(id: &[u8; 32], generation: u64, seq: u64, op: &str) -> Result<Vec<u8>> {
    let g = u32::try_from(generation).map_err(|_| Error::Overflow)?;
    if !matches!(
        op,
        "ADD_ENC"
            | "DEL_ENC"
            | "ADD_BEGIN_ENC"
            | "ADD_EXTENT_ENC"
            | "ADD_COMMIT_ENC"
            | "ADD_ABORT_ENC"
            | "LINK_MANIFEST_ENC"
    ) {
        return Err(Error::Invalid);
    }
    let mut a = id.to_vec();
    a.extend_from_slice(&VERSION.to_le_bytes());
    a.extend_from_slice(&g.to_le_bytes());
    a.extend_from_slice(&seq.to_le_bytes());
    a.extend_from_slice(&(op.len() as u32).to_le_bytes());
    a.extend_from_slice(op.as_bytes());
    Ok(a)
}
/// Authenticates an already decoded manifest envelope. JSON and prev-chain validation are separate.
pub fn open_manifest(
    keys: &Keys,
    id: &[u8; 32],
    generation: u64,
    seq: u64,
    op: &str,
    stored: &[u8],
    budget: usize,
) -> Result<Vec<u8>> {
    if stored.get(..12) != Some(&manifest_nonce(generation, seq)?) {
        return Err(Error::Invalid);
    }
    open(
        &keys.manifest,
        &manifest_aad(id, generation, seq, op)?,
        stored,
        budget,
    )
}
pub fn key_check(dek: &[u8; 32], id: &[u8; 32]) -> Result<[u8; 44]> {
    let mut b = [0; 44];
    b[..8].copy_from_slice(b"STKEYCK1");
    let derived=SecretBytes::new(crate::crypto::hkdf_sha256(dek,id,b"STASH-KEY-CHECK-R10",32)?);
    b[8..40].copy_from_slice(&derived);
    let crc = crc32c(&[&b[..40]]);
    b[40..].copy_from_slice(&crc.to_le_bytes());
    Ok(b)
}
pub fn verify_key_check(dek: &[u8; 32], id: &[u8; 32], stored: &[u8]) -> Result<()> {
    if stored.len() != 44
        || &stored[..8] != b"STKEYCK1"
        || crc32c(&[&stored[..40]]) != u32::from_le_bytes(stored[40..].try_into().unwrap())
    {
        return Err(Error::Invalid);
    }
    let expected = key_check(dek, id)?;
    if !stash_aead::equal(&expected[8..40], &stored[8..40]) {
        return Err(Error::Invalid);
    }
    Ok(())
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for c in data.chunks(3) {
        let x = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i > c.len() {
                '='
            } else {
                B64[((x >> (18 - 6 * i)) & 63) as usize] as char
            });
        }
    }
    out
}
fn b64_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 4 != 0 {
        return Err(Error::Invalid);
    }
    let mut out = Vec::new();
    for c in s.as_bytes().chunks_exact(4) {
        let mut x = 0u32;
        let mut count = 0;
        for &b in c {
            x <<= 6;
            if b != b'=' {
                x |= B64.iter().position(|&v| v == b).ok_or(Error::Invalid)? as u32;
                count += 1;
            }
        }
        if count < 2 {
            return Err(Error::Invalid);
        }
        out.push((x >> 16) as u8);
        if count > 2 {
            out.push((x >> 8) as u8);
        }
        if count > 3 {
            out.push(x as u8);
        }
    }
    if b64_encode(&out) != s {
        return Err(Error::Invalid);
    }
    Ok(out)
}
/// Per-file authenticated chain. Low-level writer requires externally reserved seq.
/// No tail freshness guarantee; a graph reader must also verify linked files.
pub struct ManifestChain {
    id: [u8; 32],
    generation: u64,
    prev: [u8; 32],
    last: u64,
}
impl ManifestChain {
    pub fn new(id: &[u8; 32], generation: u64, path: &str) -> Result<Self> {
        manifest_nonce(generation, 0)?;
        validate_path(path.as_bytes())?;
        if path != "manifest.jsonl" && !path.starts_with("submanifests/") {
            return Err(Error::Invalid);
        }
        let mut seed = id.to_vec();
        seed.extend_from_slice(path.as_bytes());
        Ok(Self {
            id: *id,
            generation,
            prev: sha256(&seed),
            last: 0,
        })
    }
    pub fn open_record(
        &mut self,
        keys: &Keys,
        line: &[u8],
        budget: usize,
    ) -> Result<(u64, String, Vec<u8>)> {
        let raw = line.strip_suffix(b"\n").ok_or(Error::Truncated)?;
        if raw.len() > 1048576 || line.len() > budget || raw.contains(&b'\n') {
            return Err(Error::Overflow);
        }
        let (seq, op, enc) = crate::baseline::profile_json::envelope(raw)?;
        if seq <= self.last {
            return Err(Error::Invalid);
        }
        let plain = SecretBytes::new(open_manifest(
            keys,
            &self.id,
            self.generation,
            seq,
            &op,
            &b64_decode(&enc)?,
            budget,
        )?);
        crate::baseline::profile_json::check_prev(&plain, &crate::core::hex(&self.prev), &op)?;
        self.prev = sha256(raw);
        self.last = seq;
        Ok((seq, op, plain.into_vec()))
    }
    /// `fields` is a JSON object without seq/op/prev. Caller reserves seq durably.
    pub fn seal_record(
        &mut self,
        keys: &Keys,
        seq: u64,
        op: &str,
        fields: &str,
        budget: usize,
    ) -> Result<Vec<u8>> {
        if seq <= self.last || fields.len() > 1048576 || fields.len() > budget {
            return Err(Error::Invalid);
        }
        let body = fields.strip_suffix('}').ok_or(Error::Invalid)?;
        let plain = SecretBytes::new(format!("{body},\"prev\":\"{}\"}}", crate::core::hex(&self.prev)).into_bytes());
        crate::baseline::profile_json::check_prev(
            &plain,
            &crate::core::hex(&self.prev),
            op,
        )?;
        let nonce = manifest_nonce(self.generation, seq)?;
        let aad = manifest_aad(&self.id, self.generation, seq, op)?;
        let stored_len = plain.len().checked_add(28).ok_or(Error::Overflow)?;
        let encoded_len = stored_len.div_ceil(3) * 4;
        if encoded_len + 100 > budget || encoded_len + 100 > 1048576 {
            return Err(Error::Overflow);
        }
        self.last = seq;
        let stored = seal(&keys.manifest, &nonce, &aad, &plain, budget)?;
        let line = format!(
            "{{\"seq\":\"{seq}\",\"op\":\"{op}\",\"enc\":\"{}\"}}\n",
            b64_encode(&stored)
        );
        self.prev = sha256(&line.as_bytes()[..line.len() - 1]);
        Ok(line.into_bytes())
    }
}
/// Low-level STORE DATA writer; caller must reserve nonce before calling.
/// Encrypted DATA frame builder of the profile writer (public for the SPEC §17.1 golden tests).
pub fn build_secure_data(
    h: &Header,
    keys: &Keys,
    blob: u8,
    path: &str,
    ver: u64,
    offset: u64,
    ordinal: u64,
    data: &[u8],
    budget: usize,
) -> Result<Vec<u8>> {
    h.validate()?;
    if !h.encrypted() || !matches!(h.hash_id, 1 | 2) || h.codec_id > 3 || h.parity_scheme != 0 || blob >= h.blob_count {
        return Err(Error::Unsupported);
    }
    // §15: compress the logical payload with the header codec, then encrypt.
    let (codec, compressed) = compress_stored(h.codec_id, data)?;
    let logical_length = data.len() as u64;
    let compressed = compressed.map(SecretBytes::new);
    let data: &[u8] = compressed.as_ref().map_or(data, |c| c.as_slice());
    let meta = SecretBytes::new(encode_entries(&[Entry {
        path,
        offset,
        length: logical_length,
        file_ver: ver,
    }])?);
    let total = 176u64
        .checked_add(data.len() as u64)
        .and_then(|n| n.checked_add(meta.len() as u64))
        .ok_or(Error::Overflow)?;
    let q = if h.mode == 1 {
        h.max_frame_quanta
    } else {
        u32::try_from(total.div_ceil(QUANTUM)).map_err(|_| Error::Overflow)?
    };
    h.check_quanta(q)?;
    let size = u64::from(q) * QUANTUM;
    if size < total || size > budget as u64 {
        return Err(Error::Overflow);
    }
    let mut t = MasterTrailer {
        hash_id: h.hash_id,
        codec_id: codec,
        block_type: 0,
        group_id: 0,
        group_index: 0,
        group_k: 0,
        group_m: 0,
        data_len: u32::try_from(data.len().checked_add(28).ok_or(Error::Overflow)?)
            .map_err(|_| Error::Overflow)?,
        frame_quanta: q,
        object_id: object_id(keys, path, ver)?,
        logical_offset: offset,
        logical_length,
        frame_ordinal: ordinal,
        hash_payload: [0; 32],
    };
    t.validate(h, q)?;
    let aad = frame_aad(h, &t)?;
    let nonce = frame_nonce(h.generation_id, blob, ordinal)?;
    let payload = seal(&keys.frame, &nonce, &aad, data, budget)?;
    let body = seal(&keys.pretrailer, &nonce, &aad, &meta, budget)?;
    t.hash_payload = stored_hash(h.hash_id, &payload)?;
    let tail = encode_tail(&body, &t)?;
    let n = size as usize;
    let mut frame = Vec::new();
    frame.try_reserve_exact(n).map_err(|_| Error::Overflow)?;
    frame.resize(n, 0);
    frame[..16].copy_from_slice(&encode_prefix(q)?);
    frame[16..16 + payload.len()].copy_from_slice(&payload);
    frame[n - tail.len()..].copy_from_slice(&tail);
    Ok(frame)
}

/// `hash_payload` over the stored (encrypted) representation, by archive `hash_id`.
pub(crate) fn stored_hash(hash_id: u8, stored: &[u8]) -> Result<[u8; 32]> {
    match hash_id {
        1 => Ok(crate::blake3::blake3(stored)),
        2 => Ok(sha256(stored)),
        _ => Err(Error::Unsupported),
    }
}
#[cfg(feature = "zstd-system")]
fn compress_stored(codec_id: u8, data: &[u8]) -> Result<(u8, Option<Vec<u8>>)> {
    crate::fast::compress_for(codec_id, data)
}
#[cfg(not(feature = "zstd-system"))]
fn compress_stored(codec_id: u8, _data: &[u8]) -> Result<(u8, Option<Vec<u8>>)> {
    if codec_id == 0 { Ok((0, None)) } else { Err(Error::Unsupported) }
}
