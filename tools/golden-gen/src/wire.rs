//! Independent encoders written from SPEC.md R11 tables (§2.1.1, §2.1.3, §2.2,
//! §6.1–§6.5, §7.1–§7.2.1, §10.5, §15.2–§15.8). Nothing here is shared with
//! the stash-rs production crate.
use crate::prim::*;

pub const QUANTUM: usize = 4096;

#[derive(Clone, Debug)]
pub struct Header {
    pub mode: u8,
    pub hash_id: u8,
    pub codec_id: u8,
    pub parity_scheme: u8,
    pub parity_k: u8,
    pub parity_m: u8,
    pub blob_count: u8,
    pub flags: u8,
    pub max_frame_quanta: u32,
    pub generation_id: u64,
    pub archive_id: [u8; 32],
}
impl Header {
    /// §2.2 Archive Header, 64 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::default();
        w.b(b"STSH").u16(6).u8(self.mode).u8(self.hash_id).u8(self.codec_id).u8(self.parity_scheme);
        w.u8(self.parity_k).u8(self.parity_m).u8(self.blob_count).u8(self.flags).u16(64);
        w.u32(self.max_frame_quanta).u64(self.generation_id).zeros(4).b(&self.archive_id);
        assert_eq!(w.0.len(), 64);
        w.0
    }
    pub fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// §2.1.1 root.current, 64 bytes.
pub fn root(generation_id: u64, archive_id: &[u8; 32]) -> Vec<u8> {
    let mut w = W::default();
    w.b(b"STROOT8\0").u16(6).u16(64).u64(generation_id).b(archive_id).u32(0).u32(0).u32(0);
    let crc = crc32c(&[&w.0]);
    w.0[0x38..0x3C].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(w.0.len(), 64);
    w.0
}

/// §2.1.3 Allocator State, 64 bytes.
pub fn alloc_state(kind: u8, blob: u8, generation_id: u64, reserved_through: u64, archive_id: &[u8; 32]) -> Vec<u8> {
    let mut w = W::default();
    w.b(b"STALLOC\0").u16(6).u8(kind).u8(blob).u32(0).u64(generation_id).u64(reserved_through).b(archive_id);
    let crc = crc32c(&[&w.0]);
    w.0[0x0C..0x10].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(w.0.len(), 64);
    w.0
}

/// §10.5 index header, 64 bytes.
pub fn index_header(generation_id: u64, archive_id: &[u8; 32], blob: u8, hash_id: u8, record_count: u64) -> Vec<u8> {
    let mut w = W::default();
    w.b(b"STIDX8\0\0").u16(6).u16(64).u64(generation_id).b(archive_id).u8(blob).u8(hash_id).u16(64).u64(record_count);
    assert_eq!(w.0.len(), 64);
    w.0
}
/// §10.5 index record, 64 bytes.
pub fn index_record(hash: &[u8; 32], physical_offset: u64, q: u32, block_type: u8, ordinal: u64) -> Vec<u8> {
    let mut w = W::default();
    w.b(hash).u64(physical_offset).u32(q).u8(block_type).zeros(3).u64(ordinal).zeros(8);
    assert_eq!(w.0.len(), 64);
    w.0
}

/// §6.1 Frame Prefix: CRC over bytes 0..8 || 12..16.
pub fn prefix(q: u32) -> Vec<u8> {
    let mut w = W::default();
    w.b(b"STFR").u32(q);
    let crc = crc32c(&[&w.0, &0u32.to_le_bytes()]);
    w.u32(crc).u32(0);
    w.0
}

#[derive(Clone, Debug, Default)]
pub struct Trailer {
    pub hash_id: u8,
    pub codec_id: u8,
    pub block_type: u8,
    pub group_id: u32,
    pub group_index: u8,
    pub group_k: u8,
    pub group_m: u8,
    pub data_len: u32,
    pub frame_quanta: u32,
    pub object_id: [u8; 16],
    pub logical_offset: u64,
    pub logical_length: u64,
    pub frame_ordinal: u64,
    pub hash_payload: [u8; 32],
}
impl Trailer {
    /// §6.2 Master Trailer, 96 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::default();
        w.b(b"STSH").u8(self.hash_id).u8(self.codec_id).u8(self.block_type).u8(0).u32(self.group_id);
        w.u8(self.group_index).u8(self.group_k).u8(self.group_m).u8(0).u32(self.data_len).u32(self.frame_quanta);
        w.b(&self.object_id).u64(self.logical_offset).u64(self.logical_length).u64(self.frame_ordinal).b(&self.hash_payload);
        assert_eq!(w.0.len(), 96);
        w.0
    }
}

/// §6.4.1 canonical unsigned LEB128.
pub fn leb128(mut n: u64) -> Vec<u8> {
    let mut o = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            o.push(b);
            return o;
        }
        o.push(b | 0x80);
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub path: String,
    pub offset: u64,
    pub length: u64,
    pub file_ver: u64,
}
/// §6.4.2 entry list (plaintext body without the outer CRC).
pub fn entries(es: &[Entry]) -> Vec<u8> {
    let mut w = W::default();
    w.u32(es.len() as u32);
    for e in es {
        w.b(&leb128(e.path.len() as u64)).b(e.path.as_bytes()).u64(e.offset).u64(e.length).u64(e.file_ver);
    }
    w.0
}

/// §6.5 object_id: unkeyed (hash_id) or keyed (HMAC-SHA-256, objectid_key).
pub fn object_id_msg(path: &str, ver: u64) -> Vec<u8> {
    let mut m = b"STASH-OBJECT-ID-V2".to_vec();
    m.extend_from_slice(path.as_bytes());
    m.extend_from_slice(&ver.to_le_bytes());
    m
}
pub fn object_id(hash_id: u8, path: &str, ver: u64) -> [u8; 16] {
    payload_hash(hash_id, &object_id_msg(path, ver))[..16].try_into().unwrap()
}
pub fn object_id_keyed(key: &[u8; 32], path: &str, ver: u64) -> [u8; 16] {
    hmac_sha256(key, &object_id_msg(path, ver))[..16].try_into().unwrap()
}

/// §15.2 derived keys (and the §15.1.1 key check).
pub struct Keys {
    pub frame: [u8; 32],
    pub pretrailer: [u8; 32],
    pub manifest: [u8; 32],
    pub object_id: [u8; 32],
    pub key_check: [u8; 32],
}
pub fn keys(dek: &[u8; 32], archive_id: &[u8; 32]) -> Keys {
    Keys {
        frame: hkdf32(dek, archive_id, b"STASH-FRAME-AEAD-R8"),
        pretrailer: hkdf32(dek, archive_id, b"STASH-PRETRAILER-AEAD-R8"),
        manifest: hkdf32(dek, archive_id, b"STASH-MANIFEST-AEAD-R8"),
        object_id: hkdf32(dek, archive_id, b"STASH-OBJECT-ID-KEY-R10"),
        key_check: hkdf32(dek, archive_id, b"STASH-KEY-CHECK-R10"),
    }
}
/// §15.1.1 reference `key.check` file: "STKEYCK1" || key_check || CRC32C.
pub fn key_check_file(k: &Keys) -> Vec<u8> {
    let mut w = W::default();
    w.b(b"STKEYCK1").b(&k.key_check);
    let crc = crc32c(&[&w.0]);
    w.u32(crc);
    w.0
}
/// §15.5.1 payload / Pre-Trailer nonce.
pub fn frame_nonce(generation_id: u64, blob: u8, ordinal: u64) -> [u8; 12] {
    assert!(generation_id <= 0xFFFF_FFFF && ordinal <= 0x00FF_FFFF_FFFF_FFFF);
    let mut n = [0; 12];
    n[..4].copy_from_slice(&(generation_id as u32).to_le_bytes());
    n[4] = blob;
    n[5..].copy_from_slice(&ordinal.to_le_bytes()[..7]);
    n
}
/// §15.5.3 manifest nonce.
pub fn manifest_nonce(generation_id: u64, seq: u64) -> [u8; 12] {
    assert!(generation_id <= 0xFFFF_FFFF);
    let mut n = [0; 12];
    n[..4].copy_from_slice(&(generation_id as u32).to_le_bytes());
    n[4..].copy_from_slice(&seq.to_le_bytes());
    n
}
/// §15.4 frame AAD.
pub fn frame_aad(h: &Header, t: &Trailer) -> Vec<u8> {
    let mut w = W::default();
    w.b(&h.archive_id).u16(6).u8(h.flags).b(b"STFR").u32(t.frame_quanta).u32(0).b(&t.encode()[..64]);
    w.0
}
/// §15.8.3 manifest AAD.
pub fn manifest_aad(archive_id: &[u8; 32], generation_id: u64, seq: u64, op: &str) -> Vec<u8> {
    let mut w = W::default();
    w.b(archive_id).u16(6).u32(generation_id as u32).u64(seq).u32(op.len() as u32).b(op.as_bytes());
    w.0
}

/// Frame inputs; `trailer` carries every field except `data_len`, `frame_quanta`
/// (taken from `q`) and `hash_payload` (computed).
pub struct FrameSpec<'a> {
    pub header: &'a Header,
    pub keys: Option<&'a Keys>,
    pub blob: u8,
    pub q: u32,
    pub trailer: Trailer,
    /// stored payload before encryption (STORE: logical bytes; codec: compressed bytes)
    pub payload: &'a [u8],
    pub entries: &'a [Entry],
}
/// §6 frame assembly in the §15.6 order: geometry, AAD-covered trailer fields,
/// nonce + AEAD, payload hash, outer Pre-Trailer CRC, emission.
pub fn frame(s: &FrameSpec<'_>) -> Vec<u8> {
    let size = s.q as usize * QUANTUM;
    let mut t = s.trailer.clone();
    t.frame_quanta = s.q;
    let body_plain = if t.block_type == 1 { 0u32.to_le_bytes().to_vec() } else { entries(s.entries) };
    let enc = s.header.encrypted() && t.block_type != 1;
    t.data_len = (s.payload.len() + if enc { 28 } else { 0 }) as u32;
    let (stored, body) = if enc {
        let k = s.keys.expect("keys");
        let nonce = frame_nonce(s.header.generation_id, s.blob, t.frame_ordinal);
        let aad = frame_aad(s.header, &t);
        (seal(&k.frame, &nonce, &aad, s.payload), seal(&k.pretrailer, &nonce, &aad, &body_plain))
    } else {
        (s.payload.to_vec(), body_plain)
    };
    t.hash_payload = payload_hash(s.header.hash_id, &stored);
    let tr = t.encode();
    let len = (body.len() + 4) as u32;
    let crc = crc32c(&[&body, &len.to_le_bytes(), &tr]);
    let mut tail = body;
    tail.extend_from_slice(&crc.to_le_bytes());
    tail.extend_from_slice(&len.to_le_bytes());
    tail.extend_from_slice(&tr);
    assert!(16 + stored.len() + tail.len() <= size, "frame budget");
    let mut f = prefix(s.q);
    f.extend_from_slice(&stored);
    f.resize(size - tail.len(), 0);
    f.extend_from_slice(&tail);
    f
}
/// Smallest q holding the frame (with `extra` reserved padding bytes).
pub fn min_q(payload: usize, entries_len: usize, encrypted: bool, extra: usize) -> u32 {
    let need = 16 + payload + entries_len + 4 + 4 + 96 + if encrypted { 56 } else { 0 } + extra;
    need.div_ceil(QUANTUM) as u32
}

/// §7.2 canonical recovery shard of a DATA/PACKED frame.
pub fn canonical_shard(frame: &[u8]) -> Vec<u8> {
    let size = frame.len();
    let data_len = u32::from_le_bytes(frame[size - 96 + 0x10..size - 96 + 0x14].try_into().unwrap()) as usize;
    let pre_len = u32::from_le_bytes(frame[size - 100..size - 96].try_into().unwrap()) as usize;
    let mut image = frame[16..16 + data_len].to_vec();
    image.extend_from_slice(&frame[size - 100 - pre_len..]);
    let shard_len = size - 124;
    let mut s = (image.len() as u32).to_le_bytes().to_vec();
    s.extend_from_slice(&image);
    assert!(s.len() <= shard_len, "112-byte padding rule");
    s.resize(shard_len, 0);
    s
}

/// GF(2^8) over 0x11D (§7.2.1).
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}
fn gf_pow(a: u8, n: usize) -> u8 {
    (0..n).fold(1u8, |acc, _| gf_mul(acc, a))
}
fn gf_inv(a: u8) -> u8 {
    assert!(a != 0);
    (1..=255u8).find(|&x| gf_mul(a, x) == 1).unwrap()
}
/// Gauss-Jordan inverse of a k×k matrix over GF(2^8).
fn invert(mut m: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let k = m.len();
    let mut inv: Vec<Vec<u8>> = (0..k).map(|r| (0..k).map(|c| u8::from(r == c)).collect()).collect();
    for col in 0..k {
        let piv = (col..k).find(|&r| m[r][col] != 0).expect("singular");
        m.swap(col, piv);
        inv.swap(col, piv);
        let f = gf_inv(m[col][col]);
        for c in 0..k {
            m[col][c] = gf_mul(m[col][c], f);
            inv[col][c] = gf_mul(inv[col][c], f);
        }
        for r in 0..k {
            if r != col && m[r][col] != 0 {
                let f = m[r][col];
                for c in 0..k {
                    let (a, b) = (gf_mul(f, m[col][c]), gf_mul(f, inv[col][c]));
                    m[r][c] ^= a;
                    inv[r][c] ^= b;
                }
            }
        }
    }
    inv
}
/// Systematic encoding matrix E = V × T⁻¹ (rows k..k+m are the parity rows).
pub fn rs_matrix(k: usize, m: usize) -> Vec<Vec<u8>> {
    let v: Vec<Vec<u8>> = (0..k + m).map(|r| (0..k).map(|c| gf_pow(r as u8, c)).collect()).collect();
    let tinv = invert(v[..k].to_vec());
    v.iter()
        .map(|row| (0..k).map(|c| (0..k).fold(0u8, |acc, i| acc ^ gf_mul(row[i], tinv[i][c]))).collect())
        .collect()
}
/// Parity shards: XOR (scheme 1) or Reed-Solomon (scheme 2).
pub fn parity(scheme: u8, data: &[Vec<u8>], m: usize) -> Vec<Vec<u8>> {
    let len = data[0].len();
    match scheme {
        1 => {
            assert_eq!(m, 1);
            let mut p = vec![0u8; len];
            for d in data {
                for (a, b) in p.iter_mut().zip(d) {
                    *a ^= b;
                }
            }
            vec![p]
        }
        2 => {
            let e = rs_matrix(data.len(), m);
            (0..m)
                .map(|j| {
                    let row = &e[data.len() + j];
                    (0..len).map(|x| data.iter().enumerate().fold(0u8, |acc, (i, d)| acc ^ gf_mul(row[i], d[x]))).collect()
                })
                .collect()
        }
        _ => panic!("scheme"),
    }
}
