#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! S2.1/S2.2: the profile engine selects hash x compression x encryption from
//! wire fields. BASELINE and wire-legal custom combinations use the same tested
//! writer, allocators (kinds 2/3, §2.1.3.2) and reader as FAST/SECURE.
use stash_rs::{profiles::*, wire::*};
use std::{fs, io::Read, path::PathBuf};

const B: usize = 8 << 20;
const KEY: [u8; 32] = [91; 32];
struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("s2codecs-{}-{s}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        Self(p)
    }
    fn gen(&self, id: u64) -> PathBuf {
        self.0.join(format!("generation-{id:016X}"))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn combos() -> Vec<(&'static str, Profile, Codecs)> {
    let c = |hash_id, codec_id, encrypted| Codecs { hash_id, codec_id, encrypted };
    vec![
        ("baseline", Profile::Baseline, c(2, 0, false)),
        ("fast", Profile::Fast, c(1, 1, false)),
        ("secure", Profile::Secure, c(2, 0, true)),
        ("blake3-store", Profile::Custom(c(1, 0, false)), c(1, 0, false)),
        ("sha-zstd3", Profile::Custom(c(2, 2, false)), c(2, 2, false)),
        ("blake3-dense", Profile::Custom(c(1, 3, false)), c(1, 3, false)),
        ("enc-sha-zstd1", Profile::Custom(c(2, 1, true)), c(2, 1, true)),
        ("enc-blake3-store", Profile::Custom(c(1, 0, true)), c(1, 0, true)),
    ]
}
fn objects() -> Vec<(String, Vec<u8>)> {
    let text: Vec<u8> = b"compressible line of text\n".iter().copied().cycle().take(150_000).collect();
    let mut rnd = vec![0u8; 70_000];
    let mut x = 0x1234_5678u32;
    for b in rnd.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
    vec![("a/text.txt".into(), text), ("a/rnd.bin".into(), rnd), ("empty".into(), vec![]), ("z".into(), b"zz".to_vec())]
}
fn header(t: &Temp, gen: u64) -> Header {
    let mut raw = [0u8; 64];
    fs::File::open(t.gen(gen).join("frames/blob-00.stash")).unwrap().read_exact(&mut raw).unwrap();
    Header::decode(&raw).unwrap()
}
fn read_all(dir: &std::path::Path, p: Profile) -> Vec<(String, Vec<u8>)> {
    let mut s = ProfileSnapshot::open(dir, p, &KEY, B, 100_000).unwrap();
    let mut out = vec![];
    for o in s.list() {
        let mut v = vec![];
        s.read_range(&o.path, 0, o.length, &mut v).unwrap();
        out.push((o.path, v));
    }
    out.sort();
    out
}

#[test]
fn codecs_round_trip_with_allocators_mutation_and_compaction() {
    for (name, p, c) in combos() {
        assert_eq!(p.codecs(), c, "{name}");
        for (lname, layout) in [("b1", ProfileLayout { blob_count: 1, linked_manifest: false }), ("b2l", ProfileLayout { blob_count: 2, linked_manifest: true })] {
            let t = Temp::new(&format!("{name}-{lname}"));
            let objs = objects();
            let mut rd: Vec<&[u8]> = objs.iter().map(|o| &o.1[..]).collect();
            let mut list: Vec<(&str, u64, &mut dyn Read)> = objs.iter().zip(rd.iter_mut()).map(|(o, r)| (o.0.as_str(), o.1.len() as u64, r as &mut dyn Read)).collect();
            create_profile_snapshot_stream_layout(&t.0, p, &KEY, 16, &mut list, B, layout).unwrap_or_else(|e| panic!("{name}-{lname}: {e}"));
            let h = header(&t, 0);
            assert_eq!((h.hash_id, h.codec_id, h.encrypted()), (c.hash_id, c.codec_id, c.encrypted), "{name}");
            assert_eq!(t.0.join("key.check").exists(), c.encrypted, "{name}");
            for f in ["alloc/manifest.alloc".to_string()].into_iter().chain((0..layout.blob_count).map(|b| format!("alloc/blob-{b:02X}.alloc"))) {
                assert!(t.gen(0).join(&f).exists(), "{name}: {f}");
            }
            let mut expect = objs.clone();
            expect.sort();
            assert_eq!(read_all(&t.0, p), expect, "{name}");
            assert_eq!(Profile::detect(&t.0).unwrap().codecs(), c, "{name}");
            // a compressible frame is stored with the header codec
            if c.codec_id != 0 {
                let blob = fs::read(t.gen(0).join("frames/blob-00.stash")).unwrap();
                let mut off = 64usize;
                let mut seen = false;
                while off + 16 <= blob.len() {
                    let q = decode_prefix(&blob[off..], &h).unwrap() as usize;
                    let tr = decode_frame_tail(&blob[off..off + q * 4096]).unwrap().trailer;
                    seen |= tr.codec_id == c.codec_id;
                    assert!(tr.codec_id == 0 || tr.codec_id == c.codec_id);
                    assert_eq!(tr.hash_id, c.hash_id);
                    off += q * 4096;
                }
                assert!(seen, "{name}: no frame uses codec {}", c.codec_id);
            }
            let new = vec![7u8; 9000];
            append_profile_transaction(&t.0, p, &KEY, "a/text.txt", new.len() as u64, &mut &new[..], B, 100_000, 16).unwrap();
            delete_profile(&t.0, p, &KEY, "z", B, 100_000).unwrap();
            expect.retain(|o| o.0 != "z");
            expect.iter_mut().find(|o| o.0 == "a/text.txt").unwrap().1 = new.clone();
            assert_eq!(read_all(&t.0, p), expect, "{name}");
            compact_profile(&t.0, p, &KEY, B, 100_000).unwrap();
            assert_eq!(read_all(&t.0, p), expect, "{name} after compaction");
            let h1 = header(&t, 1);
            assert_eq!((h1.hash_id, h1.codec_id, h1.encrypted()), (c.hash_id, c.codec_id, c.encrypted), "{name}");
        }
    }
}

#[test]
fn codecs_parity_and_packed() {
    for (name, p, _) in combos() {
        let t = Temp::new(&format!("par-{name}"));
        let objs = objects();
        let mut rd: Vec<&[u8]> = objs.iter().map(|o| &o.1[..]).collect();
        let mut list: Vec<(&str, u64, &mut dyn Read)> = objs.iter().zip(rd.iter_mut()).map(|(o, r)| (o.0.as_str(), o.1.len() as u64, r as &mut dyn Read)).collect();
        create_profile_parity_snapshot(&t.0, p, &KEY, 16, &mut list, B, ProfileLayout { blob_count: 3, linked_manifest: false }, ProfileParity { scheme: 2, k: 2, m: 1 }).unwrap();
        let mut expect = objs.clone();
        expect.sort();
        assert_eq!(read_all(&t.0, p), expect, "{name}");
        let new = vec![9u8; 30000];
        append_profile_transaction(&t.0, p, &KEY, "n", new.len() as u64, &mut &new[..], B, 100_000, 16).unwrap();
        expect.push(("n".into(), new));
        expect.sort();
        assert_eq!(read_all(&t.0, p), expect, "{name}");
        let t2 = Temp::new(&format!("pk-{name}"));
        // p/4 makes the packed payload compressible, so compressing codecs store it compressed
        let many = vec![b'a'; 3000];
        let small: Vec<(&str, &[u8])> = vec![("p/1", b"one"), ("p/2", b"two two"), ("p/3", b""), ("p/4", &many)];
        create_profile_packed_snapshot(&t2.0, p, &KEY, 16, &small, B).unwrap();
        assert_eq!(read_all(&t2.0, p), vec![("p/1".to_string(), b"one".to_vec()), ("p/2".into(), b"two two".to_vec()), ("p/3".into(), vec![]), ("p/4".into(), many.clone())], "{name}");
    }
}

#[test]
fn reserved_codec_and_hash_ids_fail_closed() {
    for c in [Codecs { hash_id: 0, codec_id: 0, encrypted: false }, Codecs { hash_id: 3, codec_id: 0, encrypted: false }, Codecs { hash_id: 2, codec_id: 4, encrypted: false }] {
        let t = Temp::new(&format!("bad-{}-{}", c.hash_id, c.codec_id));
        assert!(create_profile_snapshot(&t.0, Profile::Custom(c), &KEY, 16, &[("a", b"x")], B).is_err());
        assert!(!t.0.join("root.current").exists());
    }
}
