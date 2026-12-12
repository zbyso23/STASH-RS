#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! S2.5 / §10.5: a missing, malformed, stale, identity-mismatched or corrupt
//! index is discarded and rebuilt by scan; a lagging index is completed by a
//! forward scan. The index is never authoritative and never blocks reading.
use stash_rs::{archive::*, profiles::*};
use std::{fs, path::PathBuf};

const KEY: [u8; 32] = [5; 32];
fn tmp(s: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("s2idx-{}-{s}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}
fn all(a: &Archive) -> Vec<(String, Vec<u8>)> {
    let mut s = a.snapshot().unwrap();
    let mut v: Vec<_> = s.list().into_iter().map(|o| {
        let mut b = vec![];
        s.read_range(&o.path, 0, o.length, &mut b).unwrap();
        (o.path, b)
    }).collect();
    v.sort();
    v
}
#[test]
fn damaged_missing_and_lagging_indexes_are_rebuilt_by_scan() {
    for (pname, p) in [("baseline", Profile::Baseline), ("fast", Profile::Fast), ("secure", Profile::Secure)] {
        for damage in ["missing", "empty", "garbage", "wrong-identity", "lagging", "unsorted"] {
            let d = tmp(&format!("{pname}-{damage}"));
            let key = p.codecs().encrypted.then_some(KEY);
            let o = CreateOptions { codecs: p.codecs(), blobs: 2, max_frame_size: 16 << 10, ..Default::default() };
            let (a, _) = Archive::create(&d, o, key, Limits::default()).unwrap();
            let idx = d.join("generation-0000000000000000/index/blob-00.idx");
            let big: Vec<u8> = (0..50_000u32).map(|i| (i % 253) as u8).collect();
            a.put("one", 3, &mut &b"one"[..]).unwrap();
            let early = fs::read(&idx).unwrap();
            a.put("big", big.len() as u64, &mut &big[..]).unwrap();
            a.put("two", 3, &mut &b"two"[..]).unwrap();
            let expect = all(&a);
            match damage {
                "missing" => fs::remove_file(&idx).unwrap(),
                "empty" => fs::write(&idx, b"").unwrap(),
                "garbage" => fs::write(&idx, vec![0xA5; 64 * 3]).unwrap(),
                "wrong-identity" => {
                    let other = d.join("generation-0000000000000000/index/blob-01.idx");
                    fs::copy(other, &idx).unwrap();
                }
                "lagging" => fs::write(&idx, &early).unwrap(),
                "unsorted" => {
                    let mut b = fs::read(&idx).unwrap();
                    if b.len() >= 64 * 3 {
                        let (r1, r2) = (b[64..128].to_vec(), b[128..192].to_vec());
                        b[64..128].copy_from_slice(&r2);
                        b[128..192].copy_from_slice(&r1);
                    } else {
                        b.truncate(70);
                    }
                    fs::write(&idx, b).unwrap();
                }
                _ => unreachable!(),
            }
            let a = Archive::open(&d, key, Limits::default()).unwrap();
            assert_eq!(all(&a), expect, "{pname} {damage}: read");
            let rep = a.verify().unwrap();
            assert!(rep.ok(), "{pname} {damage}: verify {rep:?}");
            a.put("three", 5, &mut &b"three"[..]).unwrap_or_else(|e| panic!("{pname} {damage}: append {e}"));
            a.delete("one").unwrap();
            let mut e2 = expect.clone();
            e2.retain(|x| x.0 != "one");
            e2.push(("three".into(), b"three".to_vec()));
            e2.sort();
            assert_eq!(all(&a), e2, "{pname} {damage}: after append");
            let _ = fs::remove_dir_all(&d);
        }
    }
}
