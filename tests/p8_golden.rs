//! P8: SPEC §17.1 golden vectors from tools/golden-gen (an independent
//! implementation: own crate, RustCrypto + reference BLAKE3, no stash-rs code).
//! Every vector is checked in the three required forms:
//!   structured value -> production encoder -> exact golden bytes
//!   exact golden bytes -> production decoder -> exact structured value
//!   encoder -> decoder round trip
//! Inputs are listed in tests/vectors/p8/INDEX.txt; trailers.tsv holds the
//! generator's structured trailer values.
#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
use stash_rs::manifest::Record;
use stash_rs::parity::{canonical_shard, canonical_shard_wire, restore_frame, restore_frame_wire, Code};
use stash_rs::recovery::DataMember;
use stash_rs::secure::ManifestChain;
use stash_rs::wire::*;
use stash_rs::{core, crypto, fast, profile_recovery, secure};

const B: usize = 64 << 20;
fn aid() -> [u8; 32] {
    std::array::from_fn(|i| 0x20 + i as u8)
}
fn dek() -> [u8; 32] {
    std::array::from_fn(|i| 0xA0 + i as u8)
}
const GEN_ENC: u64 = 0x1122_3344;
fn pattern(seed: u32, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((seed as usize + 31 * i) % 256) as u8).collect()
}
fn v(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/vectors/p8/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap_or_else(|e| panic!("{name}: {e}"))
}
fn unhex<const N: usize>(s: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn hdr(mode: u8, hash_id: u8, parity: (u8, u8, u8), blob_count: u8, flags: u8, max_frame_quanta: u32, generation_id: u64) -> Header {
    Header { mode, hash_id, codec_id: 0, parity_scheme: parity.0, parity_k: parity.1, parity_m: parity.2, blob_count, flags, max_frame_quanta, generation_id, archive_id: aid() }
}
fn h_base_var() -> Header {
    hdr(0, 2, (0, 0, 0), 1, 0, 256, 0x0102_0304_0506_0708)
}
fn h_blake3_var() -> Header {
    hdr(0, 1, (0, 0, 0), 1, 0, 256, 7)
}
fn h_base_fixed() -> Header {
    hdr(1, 2, (0, 0, 0), 2, 0, 4, 9)
}
fn h_sec_np() -> Header {
    hdr(0, 2, (0, 0, 0), 3, 1, 256, GEN_ENC)
}
fn h_sec_xor() -> Header {
    hdr(0, 2, (1, 2, 1), 3, 1, 256, GEN_ENC)
}
fn h_rs() -> Header {
    hdr(0, 2, (2, 4, 2), 6, 0, 256, 0x0A0B_0C0D)
}
fn keys() -> crypto::Keys {
    crypto::derive_keys(&dek(), &aid())
}

/// (trailer, pre_trailer_len, padding_len) from trailers.tsv
fn expected(name: &str) -> (MasterTrailer, u64, u64) {
    let tsv = String::from_utf8(v("trailers.tsv")).unwrap();
    let row: Vec<&str> = tsv.lines().find(|l| l.split('\t').next() == Some(name)).unwrap_or_else(|| panic!("{name} not in trailers.tsv")).split('\t').collect();
    let n = |i: usize| row[i].parse::<u64>().unwrap();
    (
        MasterTrailer {
            hash_id: n(1) as u8,
            codec_id: n(2) as u8,
            block_type: n(3) as u8,
            group_id: n(4) as u32,
            group_index: n(5) as u8,
            group_k: n(6) as u8,
            group_m: n(7) as u8,
            data_len: n(8) as u32,
            frame_quanta: n(9) as u32,
            object_id: unhex(row[10]),
            logical_offset: n(11),
            logical_length: n(12),
            frame_ordinal: n(13),
            hash_payload: unhex(row[14]),
        },
        n(15),
        n(16),
    )
}
/// Decoder form shared by every frame vector: Prefix, tail, trailer value, layout, and
/// the trailer/tail re-encoding (round trip).
fn decode_common(name: &str, h: &Header, b: &[u8]) -> (MasterTrailer, Vec<u8>) {
    let (t, pre_len, padding) = expected(name);
    assert_eq!(decode_prefix(b, h), Ok(t.frame_quanta), "{name} prefix");
    assert_eq!(&encode_prefix(t.frame_quanta).unwrap(), &b[..16], "{name} prefix bytes");
    let tail = decode_frame_tail(b).unwrap();
    assert_eq!(tail.trailer, t, "{name} trailer value");
    tail.validate_context(h, t.frame_quanta).unwrap();
    assert_eq!(tail.body.len() as u64, pre_len, "{name} pre_trailer_len");
    let l = layout(t.frame_quanta, u64::from(t.data_len), pre_len).unwrap();
    assert_eq!((l.frame_size, l.padding_len), (b.len() as u64, padding), "{name} layout");
    assert_eq!(&t.encode().unwrap(), &b[b.len() - 96..], "{name} trailer encode");
    assert_eq!(encode_tail(&tail.body[..tail.body.len() - 4], &t).unwrap(), &b[l.pretrailer_start as usize..], "{name} tail encode");
    (t, tail.body[..tail.body.len() - 4].to_vec())
}

#[test]
fn fixed_structures() {
    let id = aid();
    let h = h_sec_xor();
    assert_eq!(Header::decode(&v("archive_header_secure_xor.bin")), Ok(h.clone()));
    assert_eq!(h.encode().unwrap().to_vec(), v("archive_header_secure_xor.bin"));
    let r = Root { generation_id: 0x0102_0304_0506_0708, archive_id: id };
    assert_eq!(Root::decode(&v("root_sentinel.bin")), Ok(r.clone()));
    assert_eq!(r.encode().to_vec(), v("root_sentinel.bin"));
    for kind in 0..5u8 {
        let (blob_ordinal, generation_id) = match kind {
            0 | 1 => (0, 0),
            3 => (0xFE, GEN_ENC),
            _ => (0, GEN_ENC),
        };
        let a = AllocState { kind, blob_ordinal, generation_id, reserved_through: 0x1122_3344_5566_7700 + u64::from(kind), archive_id: id };
        let b = v(&format!("alloc_kind{kind}.bin"));
        assert_eq!(AllocState::decode(&b), Ok(a.clone()), "kind {kind}");
        assert_eq!(a.encode().unwrap().to_vec(), b, "kind {kind}");
    }
    let ih = IndexHeader { generation_id: GEN_ENC, archive_id: id, blob_ordinal: 2, hash_id: 2, record_count: 3 };
    assert_eq!(IndexHeader::decode(&v("index_header.bin")), Ok(ih.clone()));
    assert_eq!(ih.encode().unwrap().to_vec(), v("index_header.bin"));
    let ir = IndexRecord { frame_hash: core::sha256(b"f1"), physical_offset: 0x40 + 3 * 4096, frame_quanta: 2, block_type: 0, frame_ordinal: 0x00AB_CDEF_0123_4567 };
    assert_eq!(IndexRecord::decode(&v("index_record.bin"), &h), Ok(ir.clone()));
    assert_eq!(ir.encode().unwrap().to_vec(), v("index_record.bin"));
}

#[test]
fn plaintext_frames() {
    // (vector, header, path, file_ver, offset, payload, ordinal)
    let cases: [(&str, Header, &str, u64, u64, Vec<u8>, u64); 4] = [
        ("frame_min.bin", h_base_var(), "a", 1, 0, vec![], 0),
        ("frame_variable_sha256.bin", h_base_var(), "db/data.bin", 7, 0, pattern(1, 9000), 3),
        ("frame_variable_blake3.bin", h_blake3_var(), "logs/2026/app.log", 0x0102_0304_0506_0708, 0x10000, pattern(5, 4500), 0x1122_3344_5566_7788),
        ("frame_fixed.bin", h_base_fixed(), "seg/0002", 11, 16384, pattern(9, 10000), 2),
    ];
    for (name, h, path, ver, off, payload, ordinal) in cases {
        let b = v(name);
        // encoder: the profile writer's plaintext DATA builder
        let built = fast::build_fast_data(&h, path, ver, off, ordinal, &payload, B as u64).unwrap();
        assert!(built == b, "{name}: production encoder differs from the golden bytes");
        // decoder
        let (t, body) = decode_common(name, &h, &b);
        let e = [Entry { path, offset: off, length: payload.len() as u64, file_ver: ver }];
        assert_eq!(decode_entries(&body).unwrap(), e, "{name} entries");
        assert_eq!(encode_entries(&e).unwrap(), body, "{name} entries encode");
        assert_eq!(t.object_id, fast::identity_with(h.hash_id, path, ver).unwrap(), "{name} object_id");
        assert_eq!(fast::decode_fast_data(&h, &b, B as u64).unwrap(), payload, "{name} payload");
        assert_eq!(profile_recovery::verify_member(&h, None, &b, B).unwrap(), t);
        let p = parse_plain_frame(&b, &h).unwrap();
        assert_eq!((p.payload, p.entries), (&payload[..], e.to_vec()));
    }
    // the BASELINE legacy builder agrees on the SHA-256 vectors
    assert_eq!(core::build_data(&h_base_var(), "db/data.bin", 7, 0, 3, &pattern(1, 9000), B as u64).unwrap(), v("frame_variable_sha256.bin"));
    assert_eq!(core::build_data(&h_base_fixed(), "seg/0002", 11, 16384, 2, &pattern(9, 10000), B as u64).unwrap(), v("frame_fixed.bin"));
    assert_eq!(core::build_data(&h_base_var(), "a", 1, 0, 0, &[], B as u64).unwrap(), v("frame_min.bin"));
}

fn packed_parts(parts: &[(&'static str, u64, Vec<u8>)]) -> (Vec<Entry<'static>>, Vec<u8>) {
    let mut e = Vec::new();
    let mut logical = Vec::new();
    for (p, ver, b) in parts {
        e.push(Entry { path: p, offset: logical.len() as u64, length: b.len() as u64, file_ver: *ver });
        logical.extend_from_slice(b);
    }
    (e, logical)
}
fn template(h: &Header, q: u32, ordinal: u64) -> MasterTrailer {
    MasterTrailer { hash_id: h.hash_id, codec_id: 0, block_type: 2, group_id: 0, group_index: 0, group_k: 0, group_m: 0, data_len: 0, frame_quanta: q, object_id: [0; 16], logical_offset: 0, logical_length: 0, frame_ordinal: ordinal, hash_payload: [0; 32] }
}

#[test]
fn packed_frames() {
    let h = h_base_var();
    let (e, logical) = packed_parts(&[("a/b", 20, vec![]), ("a/c", 21, pattern(2, 100)), ("b", 22, pattern(4, 300)), ("\u{e9}.txt", 23, pattern(6, 10))]);
    let b = v("frame_packed.bin");
    let body = encode_entries(&e).unwrap();
    assert_eq!(profile_recovery::seal_member(&h, None, 0, template(&h, 1, 4), &logical, &body, B).unwrap(), b, "plaintext PACKED encoder");
    assert_eq!(core::build_packed(&h, 4, &e, &logical, B as u64).unwrap(), b, "BASELINE PACKED builder");
    let (t, got_body) = decode_common("frame_packed.bin", &h, &b);
    assert_eq!(decode_entries(&got_body).unwrap(), e);
    assert_eq!(validate_entry_placement(&e, &t, &h).unwrap(), logical.len() as u64);
    let p = parse_plain_frame(&b, &h).unwrap();
    assert_eq!((p.payload, p.entries), (&logical[..], e.clone()));

    let hs = h_sec_np();
    let k = keys();
    let (e, logical) = packed_parts(&[("inbox/1.eml", 30, pattern(7, 120)), ("inbox/2.eml", 31, vec![]), ("inbox/3.eml", 32, pattern(8, 64))]);
    let b = v("enc_frame_packed.bin");
    let body = encode_entries(&e).unwrap();
    assert_eq!(profile_recovery::seal_member(&hs, Some(&k), 2, template(&hs, 1, 5), &logical, &body, B).unwrap(), b, "encrypted PACKED encoder");
    let (t, _) = decode_common("enc_frame_packed.bin", &hs, &b);
    let o = secure::open_frame(&hs, &k, &b, B).unwrap();
    assert_eq!((o.trailer, o.payload.as_slice(), decode_entries(&o.metadata).unwrap()), (t, &logical[..], e));
}

#[test]
fn encrypted_data_frame_and_representation() {
    let h = h_sec_np();
    let k = keys();
    let b = v("enc_frame_data.bin");
    let payload = pattern(3, 3000);
    let ord = 0x00AB_CDEF_0123_4567;
    assert_eq!(secure::build_secure_data(&h, &k, 1, "secret/report.pdf", 9, 0, ord, &payload, B).unwrap(), b, "encrypted DATA encoder");
    let (t, _) = decode_common("enc_frame_data.bin", &h, &b);
    assert_eq!(t.object_id, secure::object_id(&k, "secret/report.pdf", 9).unwrap(), "keyed object_id");
    let o = secure::open_frame(&h, &k, &b, B).unwrap();
    assert_eq!(o.payload, payload);
    assert_eq!(decode_entries(&o.metadata).unwrap(), [Entry { path: "secret/report.pdf", offset: 0, length: 3000, file_ver: 9 }]);
    // encrypted representation nonce || ciphertext || tag, nonce = §15.5.1
    let rep = v("enc_payload_representation.bin");
    assert_eq!(&b[16..16 + rep.len()], &rep[..]);
    assert_eq!(&rep[..12], &secure::frame_nonce(GEN_ENC, 1, ord).unwrap());
    let aad = secure::frame_aad(&h, &t).unwrap();
    assert_eq!(secure::open(&k.frame, &aad, &rep, B).unwrap(), payload);
    assert_eq!(secure::seal(&k.frame, &rep[..12].try_into().unwrap(), &aad, &payload, B).unwrap(), rep);
}

fn group_case(name: &str, h: &Header, k: Option<&crypto::Keys>, gid: u32, members: &[(&str, u64, Vec<u8>, u64)], parity_ordinals: &[u64]) {
    let kk = members.len();
    let m = parity_ordinals.len();
    let frames: Vec<Vec<u8>> = (0..kk).map(|i| v(&format!("{name}_d{i}.bin"))).chain((0..m).map(|j| v(&format!("{name}_p{j}.bin")))).collect();
    let q = (frames[0].len() / 4096) as u32;
    let data: Vec<DataMember> = members.iter().map(|(p, ver, b, ord)| DataMember { path: p, file_ver: *ver, offset: 0, ordinal: *ord, payload: b }).collect();
    let built = profile_recovery::build_profile_group(h, k, gid, q, &data, parity_ordinals, B).unwrap();
    assert_eq!(built.frames.len(), kk + m);
    for (i, f) in built.frames.iter().enumerate() {
        assert!(*f == frames[i], "{name} member {i}: production group encoder differs from the golden bytes");
    }
    assert_eq!(built.blobs, (0..kk + m).map(|i| (i % h.blob_count as usize) as u8).collect::<Vec<_>>());
    let mut shards = Vec::new();
    for i in 0..kk {
        let fname = format!("{name}_d{i}.bin");
        decode_common(&fname, h, &frames[i]);
        assert_eq!(profile_recovery::verify_member(h, k, &frames[i], B).unwrap(), expected(&fname).0);
        // BASELINE helpers verify the plaintext payload first; the profile path is byte-level
        let s = if h.encrypted() { canonical_shard_wire(&frames[i], h, B) } else { canonical_shard(&frames[i], h, B) }.unwrap();
        assert_eq!(s, v(&format!("{name}_shard{i}.bin")), "{name} shard {i}");
        assert_eq!(restore_frame_wire(&s, h, q, B).unwrap(), frames[i], "{name} restore {i}");
        if !h.encrypted() {
            assert_eq!(restore_frame(&s, h, q, B).unwrap(), frames[i], "{name} restore {i}");
        }
        shards.push(s);
    }
    let code = Code::new(h.parity_scheme, kk, m).unwrap();
    let parity = code.encode(&shards, B).unwrap();
    let shard_len = parity_shard_len(q).unwrap() as usize;
    for j in 0..m {
        let fname = format!("{name}_p{j}.bin");
        let (t, body) = decode_common(&fname, h, &frames[kk + j]);
        assert!(body == 0u32.to_le_bytes(), "zero-entry PARITY Pre-Trailer");
        assert_eq!((t.block_type, t.data_len as usize), (1, shard_len));
        assert_eq!(&frames[kk + j][16..16 + shard_len], &parity[j][..], "{name} parity {j}");
    }
    // any m lost shards come back
    let mut all: Vec<Option<Vec<u8>>> = shards.iter().cloned().chain(parity.iter().cloned()).map(Some).collect();
    for lost in 0..m {
        all[lost] = None;
    }
    code.reconstruct(&mut all, B).unwrap();
    assert_eq!(all[..kk].iter().map(|s| s.clone().unwrap()).collect::<Vec<_>>(), shards);
}

#[test]
fn parity_groups() {
    let k = keys();
    group_case("enc_xor", &h_sec_xor(), Some(&k), 0x0102_0304, &[("grp/a", 40, pattern(11, 5000), 1), ("grp/b", 41, pattern(13, 3000), 1)], &[1]);
    group_case("rs_short", &h_rs(), None, 77, &[("rs/0", 50, pattern(17, 6000), 0), ("rs/1", 51, pattern(19, 7000), 0), ("rs/2", 52, pattern(23, 100), 0)], &[9, 10]);
}

#[test]
fn reed_solomon_and_xor_codes() {
    for (scheme, kk, m, name) in [(2u8, 1usize, 1usize, "rs_k1_m1"), (2, 2, 1, "rs_k2_m1"), (2, 4, 2, "rs_k4_m2"), (2, 10, 4, "rs_k10_m4"), (2, 3, 2, "rs_k3_m2_short"), (1, 3, 1, "xor_k3")] {
        let b = v(&format!("{name}.bin"));
        let shards: Vec<Vec<u8>> = b.chunks(61).map(<[u8]>::to_vec).collect();
        assert_eq!(shards.len(), kk + m);
        for (i, s) in shards[..kk].iter().enumerate() {
            assert_eq!(s, &pattern(37 * i as u32 + 1, 61));
        }
        let code = Code::new(scheme, kk, m).unwrap();
        assert_eq!(code.encode(&shards[..kk], B).unwrap(), &shards[kk..], "{name} parity");
        for start in 0..=kk {
            let mut all: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
            for x in all.iter_mut().skip(start).take(m) {
                *x = None;
            }
            code.reconstruct(&mut all, B).unwrap();
            assert_eq!(all.into_iter().map(Option::unwrap).collect::<Vec<_>>(), shards, "{name} erasures at {start}");
        }
    }
    assert_eq!(Code::new(2, 10, 4).unwrap().matrix().concat(), v("rs_matrix_k10_m4.bin"));
    assert!(Code::new(2, 1, 1).unwrap().matrix()[1] == [1] && Code::new(1, 2, 1).unwrap().matrix()[2] == [1, 1]);
}

fn h(tag: &str) -> [u8; 32] {
    core::sha256(tag.as_bytes())
}
const T1: [u8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
const T2: [u8; 16] = [0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00];
fn records(sub: &[u8]) -> Vec<(u64, Record)> {
    let s = |x: &str| x.to_string();
    vec![
        (1, Record::Add { path: s("db/data.bin"), file_ver: 7, loc: vec![(0, h("f1"), 0, 4096), (1, h("f2"), 4096, 904)] }),
        (2, Record::Add { path: s("small/packed.txt"), file_ver: 8, loc: vec![(2, h("p1"), 0, 100)] }),
        (4, Record::AddBegin { tx_id: T1, path: s("big/huge.bin"), file_ver: 9 }),
        (5, Record::AddExtent { tx_id: T1, extent_sequence: 0, loc: vec![(0, h("f4"), 0, 4096), (1, h("f5"), 4096, 4096)] }),
        (6, Record::AddExtent { tx_id: T1, extent_sequence: 1, loc: vec![(2, h("f6"), 8192, 1)] }),
        (7, Record::AddCommit { tx_id: T1, extent_record_count: 2, extent_count: 3 }),
        (9, Record::AddBegin { tx_id: T2, path: s("big/aborted.bin"), file_ver: 10 }),
        (10, Record::AddAbort { tx_id: T2 }),
        (11, Record::Del { path: s("db/data.bin"), file_ver: 7 }),
        (12, Record::Add { path: s("dir/q\"uote \u{e9}/\u{fc}"), file_ver: 11, loc: vec![(0, h("f7"), 0, 0)] }),
        (13, Record::ParityGroup { group_id: 5, members: vec![(0, h("f1"), 0), (1, h("f2"), 1), (2, h("g5p"), 2)] }),
        (14, Record::LinkManifest { path: s("submanifests/part-0001.jsonl"), hash_id: 2, hash: core::sha256(sub), lines: 2 }),
    ]
}
fn sub_records() -> Vec<(u64, Record)> {
    vec![(15, Record::Add { path: "sub/x".into(), file_ver: 12, loc: vec![(0, h("f9"), 0, 10)] }), (16, Record::Del { path: "sub/x".into(), file_ver: 12 })]
}
fn lines(b: &[u8]) -> Vec<&[u8]> {
    b.split_inclusive(|&c| c == b'\n').collect()
}

#[test]
fn manifest_plaintext_records() {
    for (file, recs) in [("submanifest_plain.jsonl", sub_records()), ("manifest_plain.jsonl", records(&v("submanifest_plain.jsonl")))] {
        let b = v(file);
        let ls = lines(&b);
        assert_eq!(ls.len(), recs.len(), "{file}");
        for (line, (seq, r)) in ls.iter().zip(&recs) {
            assert_eq!(&r.plain_line(*seq).unwrap(), line, "{file} seq {seq}: encoder");
            assert_eq!(Record::decode_plain_line(line).unwrap(), (*seq, r.clone(), None), "{file} seq {seq}: decoder");
        }
    }
    let ts = v("manifest_plain_ts.jsonl");
    assert_eq!(Record::decode_plain_line(&ts).unwrap(), (3, Record::Del { path: "a".into(), file_ver: 5 }, Some(1_764_932_400_000_000_000)));
    // the strict decoder still rejects what §10.1.1 forbids
    for bad in [
        &b"{\"seq\":\"1\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"05\"}\n"[..],
        b"{\"seq\":\"1\",\"op\":\"DEL\",\"path\":\"a\",\"path\":\"a\",\"file_ver\":\"5\"}\n",
        b"{\"seq\":\"1\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"5\",\"x\":1}\n",
        b"{\"seq\":\"1\",\"op\":\"DEL_ENC\",\"enc\":\"\"}\n",
        b"{\"seq\":\"1\",\"op\":\"ADD_ABORT\",\"tx_id\":\"00112233445566778899AABBCCDDEEFF\"}\n",
        b"{\"seq\":\"1\",\"op\":\"RENAME\",\"path\":\"a\"}\n",
    ] {
        assert!(Record::decode_plain_line(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn manifest_envelopes_and_chain() {
    let k = keys();
    let sub = v("submanifest_enc.jsonl");
    for (file, path, recs, plain) in [
        ("submanifest_enc.jsonl", "submanifests/part-0001.jsonl", sub_records(), "submanifest_enc.plain"),
        ("manifest_enc.jsonl", "manifest.jsonl", records(&sub).into_iter().filter(|r| !matches!(r.1, Record::ParityGroup { .. })).collect(), "manifest_enc.plain"),
    ] {
        let b = v(file);
        let p = v(plain);
        let (ls, ps) = (lines(&b), lines(&p));
        assert_eq!((ls.len(), ps.len()), (recs.len(), recs.len()), "{file}");
        assert!(recs.len() >= 2 && (file != "manifest_enc.jsonl" || recs.len() >= 3), "chain of at least three records");
        // decoder: production chain reader, then the strict plaintext decoder
        let mut chain = ManifestChain::new(&aid(), GEN_ENC, path).unwrap();
        let mut prev = core::sha256(&[&aid()[..], path.as_bytes()].concat());
        for ((line, pl), (seq, r)) in ls.iter().zip(&ps).zip(&recs) {
            let (s, op, plaintext) = chain.open_record(&k, line, B).unwrap();
            assert_eq!((s, op.as_str(), &plaintext[..]), (*seq, format!("{}_ENC", r.op()).as_str(), &pl[..pl.len() - 1]), "{file} seq {seq}");
            assert_eq!(Record::decode_envelope_plaintext(&op, &plaintext).unwrap(), (r.clone(), prev, None), "{file} seq {seq}");
            prev = core::sha256(&line[..line.len() - 1]);
        }
        // encoder: canonical fields + prev, sealed with the §15.5.3 nonce and §15.8.3 AAD
        let mut chain = ManifestChain::new(&aid(), GEN_ENC, path).unwrap();
        for (line, (seq, r)) in ls.iter().zip(&recs) {
            assert_eq!(&chain.seal_record(&k, *seq, &format!("{}_ENC", r.op()), &r.fields(), B).unwrap(), line, "{file} seq {seq}: encoder");
        }
    }
    // the chain detects a deleted record
    let b = v("manifest_enc.jsonl");
    let ls = lines(&b);
    let mut chain = ManifestChain::new(&aid(), GEN_ENC, "manifest.jsonl").unwrap();
    chain.open_record(&k, ls[0], B).unwrap();
    assert!(chain.open_record(&k, ls[2], B).is_err(), "prev chain must reject a gap");
}

#[test]
fn keys_object_ids_nonces() {
    let k = keys();
    let kb = v("keys.bin");
    assert_eq!([k.frame, k.pretrailer, k.manifest, k.objectid].concat(), &kb[..128]);
    let check = secure::key_check(&dek(), &aid()).unwrap();
    assert_eq!(check.to_vec(), v("key.check"));
    assert_eq!(&check[8..40], &kb[128..]);
    secure::verify_key_check(&dek(), &aid(), &v("key.check")).unwrap();
    let ids = v("object_ids.bin");
    for (i, (p, ver)) in [("a", 0u64), ("secret/report.pdf", 9), ("docs/\u{10d}ten\u{ed}.txt", 7)].into_iter().enumerate() {
        let row = &ids[48 * i..48 * i + 48];
        assert_eq!(&core::object_id(p, ver).unwrap()[..], &row[..16], "sha256 id {p}");
        assert_eq!(&fast::identity_with(2, p, ver).unwrap()[..], &row[..16]);
        assert_eq!(&fast::identity_with(1, p, ver).unwrap()[..], &row[16..32], "blake3 id {p}");
        assert_eq!(&secure::object_id(&k, p, ver).unwrap()[..], &row[32..], "keyed id {p}");
    }
    let n = v("nonces.bin");
    assert_eq!(&secure::frame_nonce(GEN_ENC, 1, 0x00AB_CDEF_0123_4567).unwrap()[..], &n[..12]);
    assert_eq!(&secure::manifest_nonce(GEN_ENC, 14).unwrap()[..], &n[12..]);
}

/// Every manifest line the production writer emits (plaintext and envelope
/// plaintexts) is already in canonical form: strict decode, canonical
/// re-encode, identical bytes. Covers ADD (packed and non-packed),
/// ADD_BEGIN/EXTENT/COMMIT, ADD_ABORT after a crash, DEL, compaction output.
#[test]
fn writer_emits_canonical_records() {
    use std::process::Command;
    const BIN: &str = env!("CARGO_BIN_EXE_stash-rs");
    let key = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    for profile in ["baseline", "secure", "fast"] {
        let cli = |env: &[(&str, &str)], args: &[&str]| {
            let mut c = Command::new(BIN);
            c.args(args).env_remove("STASH_KEY").envs(env.iter().copied());
            if profile == "secure" {
                c.env("STASH_KEY", key);
            }
            c.output().unwrap()
        };
        let d = std::env::temp_dir().join(format!("p8w-{}-{profile}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let a = d.join("a");
        let av = a.to_str().unwrap();
        let (small, big) = (d.join("small"), d.join("big"));
        std::fs::write(&small, pattern(1, 100)).unwrap();
        std::fs::write(&big, pattern(2, 300_000)).unwrap();
        let mut args = vec!["create", av, "-profile", profile, "-blobs", "3", "-parity", "xor", "-k", "2"];
        if profile == "baseline" {
            args.truncate(4);
        }
        assert!(cli(&[], &args).status.success(), "{profile} create");
        for (src, name) in [(&small, "dir/q\"uote \u{e9}"), (&big, "big/one"), (&big, "big/two")] {
            assert!(cli(&[], &["put", "-q", av, src.to_str().unwrap(), "-as", name]).status.success(), "{profile} put {name}");
        }
        // crash inside a transaction: the next writer appends ADD_ABORT
        assert_eq!(cli(&[("STASH_RS_FAILPOINT", "manifest.append:2")], &["put", "-q", av, big.to_str().unwrap(), "-as", "big/crash"]).status.code(), None);
        assert!(cli(&[], &["rm", av, "big/one"]).status.success(), "{profile} rm");
        let gen0 = std::fs::read(a.join("generation-0000000000000000/manifest.jsonl")).unwrap();
        assert!(cli(&[], &["compact", av]).status.success(), "{profile} compact");
        let root = Root::decode(&std::fs::read(a.join("root.current")).unwrap()).unwrap();
        let gen1 = std::fs::read(a.join(format!("generation-{:016X}/manifest.jsonl", root.generation_id))).unwrap();
        let k = crypto::derive_keys(&std::array::from_fn(|i| 0xA0 + i as u8), &root.archive_id);
        let mut ops = std::collections::BTreeSet::new();
        for (gen, bytes) in [(0, gen0), (root.generation_id, gen1)] {
            let mut chain = ManifestChain::new(&root.archive_id, gen, "manifest.jsonl").unwrap();
            for line in lines(&bytes) {
                if profile == "secure" {
                    let (seq, op, plain) = chain.open_record(&k, line, B).unwrap();
                    let (r, prev, ts) = Record::decode_envelope_plaintext(&op, &plain).unwrap();
                    let fields = r.fields();
                    let canonical = format!("{},\"prev\":\"{}\"}}", &fields[..fields.len() - 1], core::hex(&prev));
                    assert_eq!((canonical.as_bytes(), ts), (&plain[..], None), "{profile} seq {seq}: non-canonical envelope plaintext");
                    ops.insert(op);
                } else {
                    let (seq, r, ts) = Record::decode_plain_line(line).unwrap();
                    assert_eq!((r.plain_line(seq).unwrap(), ts), (line.to_vec(), None), "{profile}: non-canonical line {}", String::from_utf8_lossy(line));
                    ops.insert(r.op().to_string());
                }
            }
        }
        let want: &[&str] = if profile == "secure" { &["ADD_ABORT_ENC", "ADD_BEGIN_ENC", "ADD_COMMIT_ENC", "ADD_ENC", "ADD_EXTENT_ENC", "DEL_ENC"] } else { &["ADD", "ADD_ABORT", "ADD_BEGIN", "ADD_COMMIT", "ADD_EXTENT", "DEL"] };
        assert_eq!(ops.iter().map(String::as_str).collect::<Vec<_>>(), want, "{profile}: ops seen");
        let _ = std::fs::remove_dir_all(&d);
    }
}
