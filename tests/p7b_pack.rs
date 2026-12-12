#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P7b: small objects in PACKED frames (SPEC §8; Go writePacked): a batch
//! is one group commit, objects share frames (sorted by path, greedy up to
//! the capacity), with parity in groups; single small puts are PACKED too.
//! Reads, deletes (repack on compaction) and verify work; the archive is far
//! smaller than one frame per object.
use stash_rs::{archive::*, profiles::{Profile, ProfileParity}};
use std::{collections::BTreeMap, fs, io::Cursor};

fn data(i: usize, n: usize) -> Vec<u8> {
    let mut x = (i as u64 + 5).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}
fn gen_bytes(d: &std::path::Path) -> u64 {
    let g = fs::read_dir(d).unwrap().map(|e| e.unwrap().path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("generation-")).unwrap();
    fs::read_dir(g.join("frames")).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum()
}

fn scenario(name: &str, profile: Profile, key: Option<[u8; 32]>, parity: Option<ProfileParity>, blobs: u8) {
    let d = std::env::temp_dir().join(format!("p7b-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    let mut codecs = profile.codecs();
    codecs.encrypted = key.is_some();
    let (a, _) = Archive::create(&d, CreateOptions { codecs, blobs, parity, ..Default::default() }, key, Limits::default()).unwrap();
    let mut want = BTreeMap::new();
    let mut w = a.writer().unwrap();
    let items: Vec<(String, Vec<u8>)> = (0..500).map(|i| (format!("s/{:03}", (i * 7919) % 500), data(i, 1 + (i * 37) % 3000))).collect();
    for (p, b) in &items {
        want.insert(p.clone(), b.clone());
    }
    let vers = w.put_batch(items.clone()).unwrap();
    assert_eq!(vers.len(), 500);
    assert!(w.put_batch(vec![("dup".into(), vec![1]), ("dup".into(), vec![2])]).is_err(), "one uncommitted version per path");
    // a single small put is PACKED as well; a large one is not
    w.put("one", 5, &mut Cursor::new(b"hello")).unwrap();
    want.insert("one".into(), b"hello".to_vec());
    let big = data(999, 300_000);
    w.put("big", big.len() as u64, &mut Cursor::new(&big)).unwrap();
    want.insert("big".into(), big.clone());
    w.close().unwrap();
    let payload: u64 = want.values().map(|v| v.len() as u64).sum();
    let size = gen_bytes(&d);
    let per_object_floor = 4096 * (want.len() as u64 - 1);
    // one frame per object would need at least 4 KiB each; with parity the
    // members of a group are padded to the largest and parity adds m/k
    let (num, den) = parity.map_or((1, 1), |p| (u64::from(p.k + p.m), u64::from(p.k)));
    assert!(size < per_object_floor * num / den && size < (payload + payload / 5 + 65536) * 3 * num / den, "{name}: {size} bytes is not packed (payload {payload})");
    let check = |a: &Archive, want: &BTreeMap<String, Vec<u8>>| {
        let mut s = a.snapshot().unwrap();
        assert_eq!(s.len(), want.len(), "{name}");
        for (p, b) in want {
            let mut out = vec![];
            s.read_range(p, 0, b.len() as u64, &mut out).unwrap();
            assert_eq!(&out, b, "{name} {p}");
        }
        assert!(a.verify().unwrap().ok(), "{name}");
    };
    check(&a, &want);
    // deletions leave PACKED frames partly dead: compaction repacks
    let mut w = a.writer().unwrap();
    for i in (0..500).step_by(3) {
        let p = format!("s/{i:03}");
        w.delete(&p).unwrap();
        want.remove(&p);
    }
    w.close().unwrap();
    let (st, _) = a.compact(false).unwrap();
    assert!(st.repacked_objects > 0, "{name}: {st:?}");
    check(&a, &want);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn packed_small_objects() {
    scenario("fast", Profile::Fast, None, None, 1);
    scenario("fast-xor", Profile::Fast, None, Some(ProfileParity { scheme: 1, k: 2, m: 1 }), 3);
    scenario("secure-rs", Profile::Secure, Some([4; 32]), Some(ProfileParity { scheme: 2, k: 2, m: 2 }), 4);
    scenario("baseline", Profile::Baseline, None, None, 2);
    scenario("secure", Profile::Secure, Some([6; 32]), None, 2);
}
