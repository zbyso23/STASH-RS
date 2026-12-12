#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
use stash_rs::{
    crypto::derive_keys,
    profiles::{create_profile_snapshot, extract_profile, Profile},
    secure::ManifestChain,
};
#[test]
fn profile_roundtrip() {
    for profile in [Profile::Fast, Profile::Secure] {
        let dir =
            std::env::temp_dir().join(format!("stash-rs6-{}-{profile:?}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = [23; 32];
        let data = vec![42; 18000];
        let objects = [("a", data.as_slice()), ("empty", &[][..])];
        create_profile_snapshot(&dir, profile, &key, 4, &objects, 1 << 20).unwrap();
        for (p, d) in objects {
            assert_eq!(
                extract_profile(&dir, profile, &key, p, 1 << 20, 100).unwrap(),
                d
            );
        }
        assert!(create_profile_snapshot(&dir, profile, &key, 4, &objects, 1 << 20).is_err());
        if profile == Profile::Secure {
            assert!(extract_profile(&dir, profile, &[0; 32], "a", 1 << 20, 100).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
#[test]
fn chain_rejects_reorder_and_cross_file() {
    let id = [1; 32];
    let keys = derive_keys(&[2; 32], &id);
    let mut writer = ManifestChain::new(&id, 0, "manifest.jsonl").unwrap();
    let a = writer
        .seal_record(&keys, 1, "DEL_ENC", r#"{"path":"a","file_ver":"1"}"#, 4096)
        .unwrap();
    let b = writer
        .seal_record(&keys, 2, "DEL_ENC", r#"{"path":"b","file_ver":"2"}"#, 4096)
        .unwrap();
    let mut reader = ManifestChain::new(&id, 0, "manifest.jsonl").unwrap();
    assert!(reader.open_record(&keys, &b, 4096).is_err());
    assert!(reader.open_record(&keys, &a, 4096).is_ok());
    assert!(reader.open_record(&keys, &a, 4096).is_err());
    assert!(reader.open_record(&keys, &b, 4096).is_ok());
    assert!(ManifestChain::new(&id, 0, "submanifests/x")
        .unwrap()
        .open_record(&keys, &a, 4096)
        .is_err());
}
#[test]
fn chain_strict_envelope() {
    let id = [1; 32];
    let keys = derive_keys(&[2; 32], &id);
    let mut writer = ManifestChain::new(&id, 0, "manifest.jsonl").unwrap();
    let line = writer
        .seal_record(&keys, 1, "DEL_ENC", r#"{"path":"a","file_ver":"1"}"#, 4096)
        .unwrap();
    let s = String::from_utf8(line.clone()).unwrap();
    for bad in [
        s.replace("\"seq\":\"1\"", "\"seq\":\"01\""),
        s.replace("\"seq\":\"1\"", "\"seq\":\"1\",\"seq\":\"1\""),
        s.replace("\"enc\":\"", "\"enc\":\" "),
        s.replace("DEL_ENC", "DEL"),
        s.trim_end().to_string(),
    ] {
        assert!(ManifestChain::new(&id, 0, "manifest.jsonl")
            .unwrap()
            .open_record(&keys, bad.as_bytes(), 4096)
            .is_err());
    }
    assert!(ManifestChain::new(&id, 0, "manifest.jsonl")
        .unwrap()
        .open_record(&keys, &line, 10)
        .is_err());
}
#[test]
fn secure_snapshot_tampering() {
    use std::io::{Read, Seek, SeekFrom, Write};
    let dir = std::env::temp_dir().join(format!("stash-rs6-tamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let key = [45; 32];
    create_profile_snapshot(
        &dir,
        Profile::Secure,
        &key,
        4,
        &[("secret", b"payload"), ("second", b"second")],
        1 << 20,
    )
    .unwrap();
    let g = dir.join("generation-0000000000000000");
    let journal = g.join("manifest.jsonl");
    let original = std::fs::read(&journal).unwrap();
    assert!(!original.windows(6).any(|w| w == b"secret"));
    let first = original.iter().position(|&b| b == 10).unwrap() + 1;
    std::fs::write(&journal, &original[first..]).unwrap();
    assert!(extract_profile(&dir, Profile::Secure, &key, "second", 1 << 20, 100).is_err());
    std::fs::write(&journal, &original).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(g.join("frames/blob-00.stash"))
        .unwrap();
    f.seek(SeekFrom::Start(64 + 16 + 12)).unwrap();
    let mut b = [0];
    f.read_exact(&mut b).unwrap();
    b[0] ^= 1;
    f.seek(SeekFrom::Current(-1)).unwrap();
    f.write_all(&b).unwrap();
    assert!(extract_profile(&dir, Profile::Secure, &key, "secret", 1 << 20, 100).is_err());
    let a =
        stash_rs::wire::AllocState::decode(&std::fs::read(g.join("alloc/blob-00.alloc")).unwrap())
            .unwrap();
    assert_eq!(a.reserved_through, 2);
    std::fs::remove_dir_all(dir).unwrap();
}
