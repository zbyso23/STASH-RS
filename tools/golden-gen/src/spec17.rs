//! New SPEC §17.1 golden vectors (tests/vectors/p8/), built only with this
//! crate's independent encoders. The inputs are restated in
//! tests/vectors/p8/INDEX.txt and in tests/p8_golden.rs.
use crate::{prim::*, wire::*, Out};

pub const AID: [u8; 32] = {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = 0x20 + i as u8;
        i += 1;
    }
    a
};
pub const DEK: [u8; 32] = {
    let mut a = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        a[i] = 0xA0 + i as u8;
        i += 1;
    }
    a
};
pub const GEN_ENC: u64 = 0x1122_3344;
thread_local!(static TRAILERS: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) });

fn hdr(mode: u8, hash_id: u8, parity: (u8, u8, u8), blobs: u8, flags: u8, maxq: u32, gen: u64) -> Header {
    Header { mode, hash_id, codec_id: 0, parity_scheme: parity.0, parity_k: parity.1, parity_m: parity.2, blob_count: blobs, flags, max_frame_quanta: maxq, generation_id: gen, archive_id: AID }
}
pub fn h_base_var() -> Header {
    hdr(0, 2, (0, 0, 0), 1, 0, 256, 0x0102_0304_0506_0708)
}
pub fn h_blake3_var() -> Header {
    hdr(0, 1, (0, 0, 0), 1, 0, 256, 7)
}
pub fn h_base_fixed() -> Header {
    hdr(1, 2, (0, 0, 0), 2, 0, 4, 9)
}
pub fn h_sec_np() -> Header {
    hdr(0, 2, (0, 0, 0), 3, 1, 256, GEN_ENC)
}
pub fn h_sec_xor() -> Header {
    hdr(0, 2, (1, 2, 1), 3, 1, 256, GEN_ENC)
}
pub fn h_rs() -> Header {
    hdr(0, 2, (2, 4, 2), 6, 0, 256, 0x0A0B_0C0D)
}

fn data_trailer(h: &Header, keys: Option<&Keys>, path: &str, ver: u64, off: u64, len: u64, ordinal: u64) -> Trailer {
    let object_id = match keys {
        Some(k) => object_id_keyed(&k.object_id, path, ver),
        None => object_id(h.hash_id, path, ver),
    };
    Trailer { hash_id: h.hash_id, block_type: 0, object_id, logical_offset: off, logical_length: len, frame_ordinal: ordinal, ..Default::default() }
}
fn e(path: &str, offset: u64, length: u64, file_ver: u64) -> Entry {
    Entry { path: path.into(), offset, length, file_ver }
}
#[allow(clippy::too_many_arguments)]
fn data_frame(out: &mut Out, idx: &mut String, name: &str, h: &Header, keys: Option<&Keys>, blob: u8, path: &str, ver: u64, off: u64, payload: &[u8], ordinal: u64, q: Option<u32>) -> Vec<u8> {
    let es = [e(path, off, payload.len() as u64, ver)];
    let q = q.unwrap_or_else(|| min_q(payload.len(), entries(&es).len(), h.encrypted(), 0));
    let t = data_trailer(h, keys, path, ver, off, payload.len() as u64, ordinal);
    let f = frame(&FrameSpec { header: h, keys, blob, q, trailer: t, payload, entries: &es });
    put(out, idx, name, f.clone(), &format!("DATA q={q} blob={blob} path={path:?} file_ver={ver} offset={off} len={} ordinal={ordinal:#x}", payload.len()));
    f
}
/// trailers.tsv: the structured value of every frame vector (generator side:
/// field-wise from its 96-byte trailer, asserted to re-encode identically).
fn trailer_row(name: &str, f: &[u8], t: &Trailer) -> String {
    let pre_len = u32::from_le_bytes(f[f.len() - 100..f.len() - 96].try_into().unwrap()) as usize;
    let padding = f.len() - 16 - t.data_len as usize - pre_len - 100;
    format!(
        "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{pre_len}\t{padding}\n",
        t.hash_id, t.codec_id, t.block_type, t.group_id, t.group_index, t.group_k, t.group_m, t.data_len, t.frame_quanta,
        hex(&t.object_id), t.logical_offset, t.logical_length, t.frame_ordinal, hex(&t.hash_payload)
    )
}
fn put(out: &mut Out, idx: &mut String, name: &str, bytes: Vec<u8>, what: &str) {
    if name.ends_with(".bin") && bytes.len() >= 4096 && &bytes[..4] == b"STFR" {
        let tr = &bytes[bytes.len() - 96..];
        let le32 = |o: usize| u32::from_le_bytes(tr[o..o + 4].try_into().unwrap());
        let le64 = |o: usize| u64::from_le_bytes(tr[o..o + 8].try_into().unwrap());
        let t = Trailer {
            hash_id: tr[4], codec_id: tr[5], block_type: tr[6], group_id: le32(8), group_index: tr[12], group_k: tr[13], group_m: tr[14],
            data_len: le32(16), frame_quanta: le32(20), object_id: tr[24..40].try_into().unwrap(), logical_offset: le64(40),
            logical_length: le64(48), frame_ordinal: le64(56), hash_payload: tr[64..96].try_into().unwrap(),
        };
        assert_eq!(t.encode(), tr, "trailer layout");
        TRAILERS.with(|r| r.borrow_mut().push_str(&trailer_row(name, &bytes, &t)));
    }
    idx.push_str(&format!("{name}\t{}\t{}\t{what}\n", bytes.len(), hex(&sha256(&bytes))));
    out.put(&format!("tests/vectors/p8/{name}"), bytes);
}
fn h32(tag: &str) -> [u8; 32] {
    sha256(tag.as_bytes())
}
pub const T1: [u8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
pub const T2: [u8; 16] = [0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00];

/// Canonical manifest JSON (§10.1.1), written independently of production.
fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o + "\""
}
fn loc(l: &[(u8, &str, u64, u64)]) -> String {
    let v: Vec<String> = l.iter().map(|(b, t, o, n)| format!("[{b},\"{}\",\"{o}\",\"{n}\"]", hex(&h32(t)))).collect();
    format!("[{}]", v.join(","))
}
/// (seq, op, canonical fields without seq/op)
fn records(sub_hash: &[u8; 32]) -> Vec<(u64, &'static str, String)> {
    let odd = "dir/q\"uote \u{e9}/\u{fc}";
    vec![
        (1, "ADD", format!("{{\"path\":{},\"file_ver\":\"7\",\"loc\":{}}}", js("db/data.bin"), loc(&[(0, "f1", 0, 4096), (1, "f2", 4096, 904)]))),
        (2, "ADD", format!("{{\"path\":{},\"file_ver\":\"8\",\"loc\":{}}}", js("small/packed.txt"), loc(&[(2, "p1", 0, 100)]))),
        (4, "ADD_BEGIN", format!("{{\"tx_id\":\"{}\",\"path\":{},\"file_ver\":\"9\"}}", hex(&T1), js("big/huge.bin"))),
        (5, "ADD_EXTENT", format!("{{\"tx_id\":\"{}\",\"extent_sequence\":0,\"loc\":{}}}", hex(&T1), loc(&[(0, "f4", 0, 4096), (1, "f5", 4096, 4096)]))),
        (6, "ADD_EXTENT", format!("{{\"tx_id\":\"{}\",\"extent_sequence\":1,\"loc\":{}}}", hex(&T1), loc(&[(2, "f6", 8192, 1)]))),
        (7, "ADD_COMMIT", format!("{{\"tx_id\":\"{}\",\"extent_record_count\":2,\"extent_count\":3}}", hex(&T1))),
        (9, "ADD_BEGIN", format!("{{\"tx_id\":\"{}\",\"path\":{},\"file_ver\":\"10\"}}", hex(&T2), js("big/aborted.bin"))),
        (10, "ADD_ABORT", format!("{{\"tx_id\":\"{}\"}}", hex(&T2))),
        (11, "DEL", format!("{{\"path\":{},\"file_ver\":\"7\"}}", js("db/data.bin"))),
        (12, "ADD", format!("{{\"path\":{},\"file_ver\":\"11\",\"loc\":{}}}", js(odd), loc(&[(0, "f7", 0, 0)]))),
        (13, "PARITY_GROUP", format!("{{\"group_id\":5,\"members\":[[0,\"{}\",0],[1,\"{}\",1],[2,\"{}\",2]]}}", hex(&h32("f1")), hex(&h32("f2")), hex(&h32("g5p")))),
        (14, "LINK_MANIFEST", format!("{{\"path\":{},\"hash_id\":2,\"hash\":\"{}\",\"lines\":\"2\"}}", js("submanifests/part-0001.jsonl"), hex(sub_hash))),
    ]
}
fn sub_records() -> Vec<(u64, &'static str, String)> {
    vec![
        (15, "ADD", format!("{{\"path\":{},\"file_ver\":\"12\",\"loc\":{}}}", js("sub/x"), loc(&[(0, "f9", 0, 10)]))),
        (16, "DEL", format!("{{\"path\":{},\"file_ver\":\"12\"}}", js("sub/x"))),
    ]
}
fn plain_lines(r: &[(u64, &str, String)]) -> Vec<u8> {
    r.iter().flat_map(|(s, op, f)| format!("{{\"seq\":\"{s}\",\"op\":\"{op}\",{}\n", &f[1..]).into_bytes()).collect()
}
/// Envelope lines and plaintexts of one file (§15.8.1, §15.8.2).
fn enc_lines(k: &Keys, file: &str, r: &[(u64, &str, String)]) -> (Vec<u8>, Vec<u8>) {
    let mut prev = sha256(&[&AID[..], file.as_bytes()].concat());
    let (mut lines, mut plains) = (Vec::new(), Vec::new());
    for (seq, op, f) in r {
        let op = format!("{op}_ENC");
        let plain = format!("{},\"prev\":\"{}\"}}", &f[..f.len() - 1], hex(&prev));
        let stored = seal(&k.manifest, &manifest_nonce(GEN_ENC, *seq), &manifest_aad(&AID, GEN_ENC, *seq, &op), plain.as_bytes());
        let line = format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",\"enc\":\"{}\"}}", b64(&stored));
        prev = sha256(line.as_bytes());
        lines.extend_from_slice(line.as_bytes());
        lines.push(b'\n');
        plains.extend_from_slice(plain.as_bytes());
        plains.push(b'\n');
    }
    (lines, plains)
}

pub fn generate(out: &mut Out) {
    let mut idx = String::from("# P8 golden vectors (SPEC §17.1), generated by tools/golden-gen (independent of the stash-rs encoder).\n# archive_id = 20..3f, DEK = a0..bf, payloads = pattern(seed, n): (seed + 31*i) mod 256\n# name\tbytes\tsha256\tinputs\n");
    let k = keys(&DEK, &AID);

    // frames
    let hb = h_base_var();
    data_frame(out, &mut idx, "frame_min.bin", &hb, None, 0, "a", 1, 0, &[], 0, None);
    data_frame(out, &mut idx, "frame_variable_sha256.bin", &hb, None, 0, "db/data.bin", 7, 0, &pattern(1, 9000), 3, None);
    data_frame(out, &mut idx, "frame_variable_blake3.bin", &h_blake3_var(), None, 0, "logs/2026/app.log", 0x0102_0304_0506_0708, 0x10000, &pattern(5, 4500), 0x1122_3344_5566_7788, None);
    data_frame(out, &mut idx, "frame_fixed.bin", &h_base_fixed(), None, 0, "seg/0002", 11, 16384, &pattern(9, 10000), 2, Some(4));
    {
        let parts: [(&str, u64, Vec<u8>); 4] = [("a/b", 20, vec![]), ("a/c", 21, pattern(2, 100)), ("b", 22, pattern(4, 300)), ("\u{e9}.txt", 23, pattern(6, 10))];
        let (es, payload) = packed(&parts);
        let q = min_q(payload.len(), entries(&es).len(), false, 0);
        let t = Trailer { hash_id: 2, block_type: 2, frame_ordinal: 4, ..Default::default() };
        let f = frame(&FrameSpec { header: &hb, keys: None, blob: 0, q, trailer: t, payload: &payload, entries: &es });
        put(out, &mut idx, "frame_packed.bin", f, &format!("PACKED q={q} ordinal=4 entries a/b(v20,0) a/c(v21,pattern(2,100)) b(v22,pattern(4,300)) \u{e9}.txt(v23,pattern(6,10))"));
    }
    let hs = h_sec_np();
    let enc = data_frame(out, &mut idx, "enc_frame_data.bin", &hs, Some(&k), 1, "secret/report.pdf", 9, 0, &pattern(3, 3000), 0x00AB_CDEF_0123_4567, None);
    put(out, &mut idx, "enc_payload_representation.bin", enc[16..16 + 3028].to_vec(), "stored encrypted payload nonce||ciphertext||tag of enc_frame_data.bin");
    {
        let parts: [(&str, u64, Vec<u8>); 3] = [("inbox/1.eml", 30, pattern(7, 120)), ("inbox/2.eml", 31, vec![]), ("inbox/3.eml", 32, pattern(8, 64))];
        let (es, payload) = packed(&parts);
        let q = min_q(payload.len(), entries(&es).len(), true, 0);
        let t = Trailer { hash_id: 2, block_type: 2, frame_ordinal: 5, ..Default::default() };
        let f = frame(&FrameSpec { header: &hs, keys: Some(&k), blob: 2, q, trailer: t, payload: &payload, entries: &es });
        put(out, &mut idx, "enc_frame_packed.bin", f, &format!("encrypted PACKED q={q} blob=2 ordinal=5 entries inbox/1.eml(v30,pattern(7,120)) inbox/2.eml(v31,0) inbox/3.eml(v32,pattern(8,64))"));
    }

    // parity groups
    group(out, &mut idx, "enc_xor", &h_sec_xor(), Some(&k), 0x0102_0304, &[("grp/a", 40, pattern(11, 5000), 1), ("grp/b", 41, pattern(13, 3000), 1)], 1, &[1]);
    group(out, &mut idx, "rs_short", &h_rs(), None, 77, &[("rs/0", 50, pattern(17, 6000), 0), ("rs/1", 51, pattern(19, 7000), 0), ("rs/2", 52, pattern(23, 100), 0)], 2, &[9, 10]);

    // raw parity codes over 61-byte shards
    for (scheme, kk, m, name) in [(2u8, 1usize, 1usize, "rs_k1_m1"), (2, 2, 1, "rs_k2_m1"), (2, 4, 2, "rs_k4_m2"), (2, 10, 4, "rs_k10_m4"), (2, 3, 2, "rs_k3_m2_short"), (1, 3, 1, "xor_k3")] {
        let data: Vec<Vec<u8>> = (0..kk).map(|i| pattern(37 * i as u32 + 1, 61)).collect();
        let par = parity(scheme, &data, m);
        let bytes: Vec<u8> = data.iter().chain(par.iter()).flatten().copied().collect();
        put(out, &mut idx, &format!("{name}.bin"), bytes, &format!("scheme={scheme} k={kk} m={m}: data shards pattern(37*i+1,61) then parity shards"));
    }
    put(out, &mut idx, "rs_matrix_k10_m4.bin", rs_matrix(10, 4).concat(), "systematic encoding matrix E (14x10) of §7.2.1");

    // manifests
    let sub_plain = plain_lines(&sub_records());
    let main_plain = plain_lines(&records(&sha256(&sub_plain)));
    put(out, &mut idx, "submanifest_plain.jsonl", sub_plain, "submanifests/part-0001.jsonl: ADD sub/x v12, DEL sub/x v12 (seq 15, 16)");
    put(out, &mut idx, "manifest_plain.jsonl", main_plain, "every plaintext op: ADD, ADD (packed), ADD_BEGIN/EXTENT x2/COMMIT, ADD_BEGIN/ABORT, DEL, ADD (zero length, escaped path), PARITY_GROUP, LINK_MANIFEST");
    put(out, &mut idx, "manifest_plain_ts.jsonl", b"{\"seq\":\"3\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"5\",\"ts\":\"1764932400000000000\"}\n".to_vec(), "DEL with the informational ts (decoder accepts; writers omit it)");
    let (sub_enc, sub_enc_plain) = enc_lines(&k, "submanifests/part-0001.jsonl", &sub_records());
    let enc_records: Vec<_> = records(&sha256(&sub_enc)).into_iter().filter(|r| r.1 != "PARITY_GROUP").collect();
    let (main_enc, main_enc_plain) = enc_lines(&k, "manifest.jsonl", &enc_records);
    put(out, &mut idx, "submanifest_enc.jsonl", sub_enc, "encrypted submanifests/part-0001.jsonl, generation 0x11223344");
    put(out, &mut idx, "submanifest_enc.plain", sub_enc_plain, "envelope plaintexts of submanifest_enc.jsonl (one per line)");
    put(out, &mut idx, "manifest_enc.jsonl", main_enc, "every *_ENC op with prev chain, generation 0x11223344 (PARITY_GROUP is never encrypted)");
    put(out, &mut idx, "manifest_enc.plain", main_enc_plain, "envelope plaintexts of manifest_enc.jsonl (one per line)");

    // keys, object ids, nonces
    put(out, &mut idx, "keys.bin", [k.frame, k.pretrailer, k.manifest, k.object_id, k.key_check].concat(), "HKDF frame||pretrailer||manifest||object_id||key_check for DEK a0..bf, archive_id 20..3f");
    put(out, &mut idx, "key.check", key_check_file(&k), "reference key.check file (§15.1.1)");
    let mut ids = Vec::new();
    for (p, v) in [("a", 0u64), ("secret/report.pdf", 9), ("docs/\u{10d}ten\u{ed}.txt", 7)] {
        ids.extend_from_slice(&object_id(2, p, v));
        ids.extend_from_slice(&object_id(1, p, v));
        ids.extend_from_slice(&object_id_keyed(&k.object_id, p, v));
    }
    put(out, &mut idx, "object_ids.bin", ids, "per (a,0) (secret/report.pdf,9) (docs/čtení.txt,7): SHA-256 id || BLAKE3 id || keyed HMAC id");
    put(out, &mut idx, "nonces.bin", [frame_nonce(GEN_ENC, 1, 0x00AB_CDEF_0123_4567).to_vec(), manifest_nonce(GEN_ENC, 14).to_vec()].concat(), "frame nonce (gen 0x11223344, blob 1, ordinal 0xabcdef01234567) || manifest nonce (gen 0x11223344, seq 14)");

    // fixed structures (same values as the Go fixtures, encoded independently)
    put(out, &mut idx, "archive_header_secure_xor.bin", h_sec_xor().encode(), "Archive Header of the encrypted XOR vectors");
    put(out, &mut idx, "root_sentinel.bin", root(0x0102_0304_0506_0708, &AID), "root.current generation 0x0102030405060708");
    for kind in 0..5u8 {
        let (blob, gen) = match kind {
            0 | 1 => (0, 0),
            3 => (0xFE, GEN_ENC),
            _ => (0, GEN_ENC),
        };
        put(out, &mut idx, &format!("alloc_kind{kind}.bin"), alloc_state(kind, blob, gen, 0x1122_3344_5566_7700 + u64::from(kind), &AID), &format!("Allocator State kind {kind} blob {blob} generation {gen:#x}"));
    }
    put(out, &mut idx, "index_header.bin", index_header(GEN_ENC, &AID, 2, 2, 3), "index header gen 0x11223344 blob 2 sha256 3 records");
    put(out, &mut idx, "index_record.bin", index_record(&h32("f1"), 0x40 + 3 * 4096, 2, 0, 0x00AB_CDEF_0123_4567), "index record sha256(\"f1\") offset 0x3040 q=2 DATA ordinal 0xabcdef01234567");
    out.put("tests/vectors/p8/INDEX.txt", idx.into_bytes());
    let rows = TRAILERS.with(|r| std::mem::take(&mut *r.borrow_mut()));
    out.put("tests/vectors/p8/trailers.tsv", format!("# name\thash_id\tcodec_id\tblock_type\tgroup_id\tgroup_index\tgroup_k\tgroup_m\tdata_len\tframe_quanta\tobject_id\tlogical_offset\tlogical_length\tframe_ordinal\thash_payload\tpre_trailer_len\tpadding_len\n{rows}").into_bytes());
}

fn packed(parts: &[(&str, u64, Vec<u8>)]) -> (Vec<Entry>, Vec<u8>) {
    let mut es = Vec::new();
    let mut payload = Vec::new();
    for (p, v, b) in parts {
        es.push(e(p, payload.len() as u64, b.len() as u64, *v));
        payload.extend_from_slice(b);
    }
    let mut sorted = es.clone();
    sorted.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    assert!(sorted.iter().zip(&es).all(|(a, b)| a.path == b.path), "parts must be given in bytewise order");
    (es, payload)
}

/// A parity group: member i on blob i % blob_count, parity j on blob (k + j) % blob_count;
/// every member has the same q, chosen to keep the 112-byte padding (§7.2).
#[allow(clippy::too_many_arguments)]
fn group(out: &mut Out, idx: &mut String, name: &str, h: &Header, keys: Option<&Keys>, gid: u32, data: &[(&str, u64, Vec<u8>, u64)], m: u8, parity_ordinals: &[u64]) {
    let kk = data.len() as u8;
    let q = data.iter().map(|(p, v, b, _)| min_q(b.len(), entries(&[e(p, 0, b.len() as u64, *v)]).len(), h.encrypted(), 112)).max().unwrap();
    let mut shards = Vec::new();
    for (i, (p, v, b, ord)) in data.iter().enumerate() {
        let blob = (i % h.blob_count as usize) as u8;
        let mut t = data_trailer(h, keys, p, *v, 0, b.len() as u64, *ord);
        (t.group_id, t.group_index, t.group_k, t.group_m) = (gid, i as u8, kk, m);
        let es = [e(p, 0, b.len() as u64, *v)];
        let f = frame(&FrameSpec { header: h, keys, blob, q, trailer: t, payload: b, entries: &es });
        shards.push(canonical_shard(&f));
        put(out, idx, &format!("{name}_d{i}.bin"), f, &format!("group {gid:#x} member {i}/{kk}+{m} q={q} blob={blob} path={p:?} file_ver={v} len={} ordinal={ord}", b.len()));
        put(out, idx, &format!("{name}_shard{i}.bin"), shards[i].clone(), &format!("canonical recovery shard of {name}_d{i}.bin"));
    }
    for (j, p) in parity(h.parity_scheme, &shards, m as usize).into_iter().enumerate() {
        let blob = ((kk as usize + j) % h.blob_count as usize) as u8;
        let t = Trailer { hash_id: h.hash_id, block_type: 1, group_id: gid, group_index: kk + j as u8, group_k: kk, group_m: m, frame_ordinal: parity_ordinals[j], ..Default::default() };
        let f = frame(&FrameSpec { header: h, keys, blob, q, trailer: t, payload: &p, entries: &[] });
        put(out, idx, &format!("{name}_p{j}.bin"), f, &format!("PARITY {j} of group {gid:#x} q={q} blob={blob} ordinal={}", parity_ordinals[j]));
    }
}
