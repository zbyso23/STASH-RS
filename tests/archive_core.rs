use stash_rs::{core::*, wire::*};
fn header() -> Header {
    Header {
        mode: 0,
        hash_id: 2,
        codec_id: 0,
        parity_scheme: 0,
        parity_k: 0,
        parity_m: 0,
        blob_count: 1,
        flags: 0,
        max_frame_quanta: 1024,
        generation_id: 0,
        archive_id: [0; 32],
    }
}
#[test]
fn sha_vectors() {
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sha256(&vec![b'a'; 1000000])),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}
#[test]
fn golden() {
    for b in [
        include_bytes!("vectors/data_variable_frame.bin").as_slice(),
        include_bytes!("vectors/data_zero_length_frame.bin").as_slice(),
        include_bytes!("vectors/packed_variable_frame.bin").as_slice(),
    ] {
        let p = verify_store(b, &header()).unwrap();
        let mut bad = b.to_vec();
        if !p.payload.is_empty() {
            bad[16] ^= 1;
            assert!(verify_store(&bad, &header()).is_err());
        }
        if p.trailer.block_type == 0 {
            let e = p.entries[0];
            assert_eq!(
                build_data(
                    &header(),
                    e.path,
                    e.file_ver,
                    e.offset,
                    p.trailer.frame_ordinal,
                    p.payload,
                    1 << 22
                )
                .unwrap(),
                b
            );
        }
    }
}
#[test]
fn blob_bounds() {
    let h = header();
    let f = build_data(&h, "a", 1, 0, 1, b"abc", 4096).unwrap();
    let mut bytes = h.encode().unwrap().to_vec();
    bytes.extend(&f);
    let mut r = BlobReader::open(std::io::Cursor::new(bytes.clone()), 1 << 22).unwrap();
    assert_eq!(r.read_at(64).unwrap(), f);
    assert!(r.read_at(0).is_err());
    assert!(r.read_at(4160).is_err());
    assert!(BlobReader::open(std::io::Cursor::new(bytes), 4096).is_err());
}
#[test]
fn baseline_snapshot() {
    let dir = std::env::temp_dir().join(format!("stash-rs-snapshot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    create_snapshot(
        &dir,
        2,
        &[
            ("a.txt", b"hello".as_slice()),
            ("empty", b"".as_slice()),
            ("big", &vec![42; 20000]),
        ],
    )
    .unwrap();
    let g = dir.join("generation-0000000000000000");
    let root = Root::decode(&std::fs::read(dir.join("root.current")).unwrap()).unwrap();
    let mut reader = BlobReader::open(
        std::fs::File::open(g.join("frames/blob-00.stash")).unwrap(),
        8192,
    )
    .unwrap();
    assert_eq!(root.archive_id, reader.header.archive_id);
    let records = reader.scan_index(100).unwrap();
    assert_eq!(records.len(), 6);
    let manifest = std::fs::read_to_string(g.join("manifest.jsonl")).unwrap();
    assert_eq!(manifest.lines().count(), 3);
    assert!(manifest.contains(&hex(&sha256(b"hello"))));
    assert!(create_snapshot(&dir, 2, &[]).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn go_sha_differential() {
    for (n, expected) in include_str!("vectors/sha256_go.txt").lines().enumerate() {
        let b: Vec<u8> = (0..n).map(|i| (i * 31 + n * 17) as u8).collect();
        assert_eq!(hex(&sha256(&b)), expected, "length {n}");
    }
}
#[test]
fn manifest_and_reconstruction() {
    use stash_rs::baseline::*;
    let dir = std::env::temp_dir().join(format!("stash-rs-reader-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let data = vec![42; 20000];
    create_snapshot(&dir, 2, &[("big", &data), ("same", &data), ("empty", b"")]).unwrap();
    let mut out = Vec::new();
    extract(&dir, "big", 8192, 100, &mut out).unwrap();
    assert_eq!(out, data);
    out.clear();
    extract(&dir, "empty", 8192, 100, &mut out).unwrap();
    assert!(out.is_empty());
    assert!(extract(&dir, "missing", 8192, 100, &mut out).is_err());
    let g = dir.join("generation-0000000000000000");
    let manifest = g.join("manifest.jsonl");
    let mut m = std::fs::read(&manifest).unwrap();
    m.extend(b"{\"seq\":\"4\",\"op\":\"DEL\",\"path\":\"big\",\"file_ver\":\"1\"}\n");
    std::fs::write(&manifest, &m).unwrap();
    assert!(extract(&dir, "big", 8192, 100, &mut out).is_err());
    m.extend(
        b"{\"seq\":\"5\",\"seq\":\"6\",\"op\":\"DEL\",\"path\":\"same\",\"file_ver\":\"2\"}\n",
    );
    std::fs::write(&manifest, &m).unwrap();
    assert!(extract(&dir, "same", 8192, 100, &mut out).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn incremental_hash() {
    for (n, expected) in include_str!("vectors/sha256_go.txt").lines().enumerate() {
        let b: Vec<u8> = (0..n).map(|i| (i * 31 + n * 17) as u8).collect();
        for chunk in [1, 7, 55, 56, 63, 64, 65, 257] {
            let mut h = Sha256::new();
            for part in b.chunks(chunk) {
                h.update(part).unwrap();
            }
            assert_eq!(hex(&h.finish()), expected);
        }
    }
}
#[test]
fn invalid_object_identity_and_torn_blob() {
    let h = header();
    let mut b = build_data(&h, "a", 1, 0, 1, b"abc", 4096).unwrap();
    let tail = decode_frame_tail(&b).unwrap();
    let mut t = tail.trailer.clone();
    t.object_id[0] ^= 1;
    let replacement = encode_tail(&tail.body[..tail.body.len() - 4], &t).unwrap();
    let start = b.len() - replacement.len();
    b[start..].copy_from_slice(&replacement);
    assert!(parse_plain_frame(&b, &h).is_ok());
    assert!(verify_store(&b, &h).is_err());
    let good = build_data(&h, "a", 1, 0, 1, b"abc", 4096).unwrap();
    let mut blob = h.encode().unwrap().to_vec();
    blob.extend(&good);
    blob.extend(&good[..2000]);
    let mut reader = BlobReader::open(std::io::Cursor::new(blob), 1 << 22).unwrap();
    assert_eq!(reader.read_at(64).unwrap(), good);
    assert!(reader.scan_index(100).is_err());
}
#[test]
fn manifest_negative_and_policy() {
    use stash_rs::baseline::extract;
    let dir = std::env::temp_dir().join(format!("stash-rs-negative-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    create_snapshot(&dir, 2, &[("a", b"a")]).unwrap();
    let m = dir.join("generation-0000000000000000/manifest.jsonl");
    let orig = std::fs::read(&m).unwrap();
    for suffix in [
        "{\"seq\":\"2\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"2\"}\n",
        "{\"seq\":\"2\",\"op\":\"UNKNOWN\"}\n",
        "{\"seq\":\"02\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"1\"}\n",
        "{\"seq\":\"2\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"1\"}",
        "{\"seq\":\"2\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"1\",\"unknown\":\"x\"}\n",
    ] {
        let mut data = orig.clone();
        data.extend(suffix.as_bytes());
        std::fs::write(&m, data).unwrap();
        assert!(extract(&dir, "a", 8192, 100, std::io::sink()).is_err());
    }
    std::fs::write(&m, &orig).unwrap();
    std::fs::write(dir.join("policy.hardened"), b"broken marker").unwrap();
    assert!(matches!(
        extract(&dir, "a", 8192, 100, std::io::sink()),
        Err(Error::Unsupported)
    ));
    std::fs::remove_dir_all(dir).unwrap();
}
