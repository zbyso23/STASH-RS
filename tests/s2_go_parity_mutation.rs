#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! S2.1c: Rust appends to and deletes from Go-written parity archives in VARIABLE
//! mode (§7.1: one frame_quanta per group) and in configurations where
//! blob-loss-tolerant placement is impossible (§7.4: SHOULD, not MUST).
use stash_rs::profiles::*;
use std::{fs, path::{Path, PathBuf}};
const B: usize = 8 << 20;
fn key() -> [u8; 32] {
    let mut k = [0u8; 32];
    k[30] = 0x5e;
    k[31] = 0xed;
    k
}
fn copy(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let t = dst.join(e.file_name());
        if e.file_type().unwrap().is_dir() { copy(&e.path(), &t) } else { fs::copy(e.path(), t).unwrap(); }
    }
}
fn read_all(dir: &Path, p: Profile) -> Vec<(String, Vec<u8>)> {
    let mut s = ProfileSnapshot::open(dir, p, &key(), B, 100_000).unwrap();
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
fn rust_mutates_go_variable_and_nontolerant_parity_archives() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/go_parity");
    let src = root.join("source");
    let mut base: Vec<(String, Vec<u8>)> = ["a.txt", "d/r.bin", "d/t.txt"].iter().map(|p| (p.to_string(), fs::read(src.join(p)).unwrap())).collect();
    base.sort();
    for prof in ["baseline", "fast", "secure"] {
        for cfg in ["xorv", "rsnt", "fixd"] {
            let name = format!("go-{prof}-{cfg}");
            let d: PathBuf = std::env::temp_dir().join(format!("s2gp-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            copy(&root.join(&name), &d);
            let p = Profile::detect(&d).unwrap();
            assert_eq!(read_all(&d, p), base, "{name}");
            let big: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
            let small = b"rust was here".to_vec();
            append_profile_transaction(&d, p, &key(), "rust/big.bin", big.len() as u64, &mut &big[..], B, 100_000, 8).unwrap_or_else(|e| panic!("{name}: {e}"));
            append_profile(&d, p, &key(), "rust/small.txt", &small, B, 100_000).unwrap_or_else(|e| panic!("{name}: {e}"));
            delete_profile(&d, p, &key(), "d/r.bin", B, 100_000).unwrap_or_else(|e| panic!("{name}: {e}"));
            let mut expect = base.clone();
            expect.retain(|o| o.0 != "d/r.bin");
            expect.push(("rust/big.bin".into(), big));
            expect.push(("rust/small.txt".into(), small));
            expect.sort();
            assert_eq!(read_all(&d, p), expect, "{name}");
            compact_profile(&d, p, &key(), B, 100_000).unwrap_or_else(|e| panic!("{name} compact: {e}"));
            assert_eq!(read_all(&d, p), expect, "{name} after compaction");
            let _ = fs::remove_dir_all(&d);
        }
    }
}
