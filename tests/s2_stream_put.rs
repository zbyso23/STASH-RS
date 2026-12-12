#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P1: streaming put of unknown length (Go `PutReader`): extents are written as
//! the input arrives, allocator ranges are extended in blocks (§2.1.3.1), the
//! manifest transaction is written after EOF; objects may exceed 4096 extents
//! (MAX_TRANSACTION_EXTENTS = 2^32-1, §10.3).
use stash_rs::{archive::*, profiles::*};
use std::{fs, io::Read, path::PathBuf};

const KEY: [u8; 32] = [77; 32];
fn tmp(s: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("s2stream-{}-{s}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}
/// A reader that never reports its length and returns short reads.
struct Trickle<'a>(&'a [u8], usize);
impl Read for Trickle<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.1 += 1;
        let n = b.len().min(self.0.len()).min(1 + self.1 % 7919);
        b[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}
fn data(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n).map(|i| {
        if i % 3 == 0 { b'a' } else { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }
    }).collect()
}
fn read(a: &Archive, p: &str) -> Vec<u8> {
    let mut s = a.snapshot().unwrap();
    let o = s.stat(p).unwrap();
    let mut v = vec![];
    s.read_range(p, 0, o.length, &mut v).unwrap();
    v
}

#[test]
fn streaming_put_unknown_length_all_profiles_with_and_without_parity() {
    for (pname, p) in [("baseline", Profile::Baseline), ("fast", Profile::Fast), ("secure", Profile::Secure), ("custom", Profile::Custom(Codecs { hash_id: 1, codec_id: 3, encrypted: true }))] {
        for (lname, blobs, parity, fixed) in [("plain", 2u8, None, false), ("xorv", 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }), false), ("rsf", 4, Some(ProfileParity { scheme: 2, k: 2, m: 2 }), true)] {
            let d = tmp(&format!("{pname}-{lname}"));
            let key = p.codecs().encrypted.then_some(KEY);
            let o = CreateOptions { codecs: p.codecs(), blobs, max_frame_size: 16 << 10, parity, fixed };
            let (a, _) = Archive::create(&d, o, key, Limits::default()).unwrap();
            for (name, len) in [("empty", 0usize), ("one", 1), ("chunkish", 12_000), ("multi", 300_000)] {
                let v = data(len, len as u32 + 3);
                let ver = a.put_stream(name, &mut Trickle(&v, 0)).unwrap_or_else(|e| panic!("{pname}-{lname} {name}: {e}"));
                assert!(ver > 0);
                assert_eq!(read(&a, name), v, "{pname}-{lname} {name}");
            }
            // replace a streamed object, delete another, compact, reread
            let v2 = data(50_000, 9);
            a.put_stream("multi", &mut &v2[..]).unwrap();
            a.delete("one").unwrap();
            a.compact(false).unwrap();
            assert_eq!(read(&a, "multi"), v2);
            assert!(a.snapshot().unwrap().stat("one").is_none());
            assert!(a.verify().unwrap().ok(), "{pname}-{lname}");
            let _ = fs::remove_dir_all(&d);
        }
    }
}

#[test]
fn objects_beyond_4096_extents_known_and_unknown_length() {
    for (lname, blobs, parity) in [("plain", 2u8, None), ("xor", 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }))] {
        let d = tmp(&format!("big-{lname}"));
        // 8 KiB frames: about 4 KiB of payload per extent
        let o = CreateOptions { codecs: Profile::Fast.codecs(), blobs, max_frame_size: 8 << 10, parity, fixed: false };
        let (a, _) = Archive::create(&d, o, None, Limits::default()).unwrap();
        let v = data(4097 * 4096 + 777, 5);
        a.put("known", v.len() as u64, &mut &v[..]).unwrap_or_else(|e| panic!("{lname} known: {e}"));
        assert_eq!(read(&a, "known"), v);
        assert!(a.snapshot().unwrap().extents("known").unwrap() > 4096);
        a.put_stream("unknown", &mut Trickle(&v, 0)).unwrap_or_else(|e| panic!("{lname} unknown: {e}"));
        assert_eq!(read(&a, "unknown"), v);
        assert!(a.verify().unwrap().ok());
        let _ = fs::remove_dir_all(&d);
    }
}

#[test]
fn failed_stream_leaves_no_visible_version_and_burns_reservations() {
    struct Fail(usize);
    impl Read for Fail {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("source failed"));
            }
            let n = b.len().min(self.0);
            b[..n].fill(1);
            self.0 -= n;
            Ok(n)
        }
    }
    let d = tmp("fail");
    let o = CreateOptions { codecs: Profile::Secure.codecs(), blobs: 2, max_frame_size: 16 << 10, ..Default::default() };
    let (a, _) = Archive::create(&d, o, Some(KEY), Limits::default()).unwrap();
    a.put_stream("x", &mut &b"old"[..]).unwrap();
    assert!(a.put_stream("x", &mut Fail(100_000)).is_err());
    assert_eq!(read(&a, "x"), b"old");
    a.put_stream("x", &mut &b"new"[..]).unwrap();
    assert_eq!(read(&a, "x"), b"new");
    assert!(a.verify().unwrap().ok());
    let _ = fs::remove_dir_all(&d);
}
