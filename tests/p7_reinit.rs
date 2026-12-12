#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P7 (SPEC §2.1.3.4, §17.6): conservative re-initialization of every
//! Allocator State kind, deleted or corrupt, in an encrypted parity archive
//! (generation.alloc included): the writer refuses first, `reinit-alloc`
//! logs and repairs, then writes and compaction work, no AEAD nonce is ever
//! produced twice and verify is OK.
use std::{fs, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_stash-rs");

fn cli(nonces: &std::path::Path, args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new(BIN).args(args).env("STASH_KEY", "77".repeat(32)).env("STASH_RS_NONCE_LOG", nonces).output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

#[test]
fn reinit_every_allocator_kind() {
    let d = std::env::temp_dir().join(format!("p7r-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let f = d.join("f");
    fs::write(&f, vec![7u8; 30000]).unwrap();
    let (a, n0) = (d.join("a"), d.join("n0"));
    let av = a.to_str().unwrap();
    let fv = f.to_str().unwrap();
    assert_eq!(cli(&n0, &["create", av, "-profile", "secure", "-blobs", "3", "-parity", "xor", "-k", "2"]).0, Some(0));
    for i in 0..4 {
        assert_eq!(cli(&n0, &["put", "-q", av, fv, "-as", &format!("o{i}")]).0, Some(0));
    }
    assert_eq!(cli(&n0, &["compact", av]).0, Some(0));
    assert_eq!(cli(&n0, &["put", "-q", av, fv, "-as", "after"]).0, Some(0));
    let g = fs::read_dir(&a).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).find(|n| n.starts_with("generation-")).unwrap();
    let files = ["alloc/generation.alloc".to_string(), "alloc/filever.alloc".into(), format!("{g}/alloc/manifest.alloc"), format!("{g}/alloc/blob-00.alloc"), format!("{g}/alloc/blob-02.alloc"), format!("{g}/alloc/groups.alloc")];
    for (i, rel) in files.iter().enumerate() {
        for corrupt in [false, true] {
            let b = d.join(format!("b{i}{corrupt}"));
            assert!(Command::new("cp").arg("-a").arg(&a).arg(&b).status().unwrap().success());
            let n = d.join(format!("n{i}{corrupt}"));
            fs::copy(&n0, &n).unwrap();
            let p = b.join(rel);
            if corrupt { let mut x = fs::read(&p).unwrap(); x[20] ^= 0x55; fs::write(&p, x).unwrap(); } else { fs::remove_file(&p).unwrap(); }
            let bv = b.to_str().unwrap();
            assert_ne!(cli(&n, &["put", "-q", bv, fv, "-as", "x"]).0, Some(0), "{rel}: the writer must refuse a missing or corrupt allocator");
            let (code, out) = cli(&n, &["reinit-alloc", bv]);
            assert!(code == Some(0) && out.contains("re-initializing") && out.contains(rel.rsplit('/').next().unwrap()), "{rel}: {out}");
            assert!(cli(&n, &["reinit-alloc", bv]).1.contains("nothing to do"));
            for args in [vec!["put", "-q", bv, fv, "-as", "y"], vec!["compact", bv], vec!["put", "-q", bv, fv, "-as", "z"], vec!["verify", bv]] {
                let (code, out) = cli(&n, &args);
                assert_eq!(code, Some(0), "{rel} {corrupt} {args:?}: {out}");
            }
            let log = fs::read_to_string(&n).unwrap();
            let mut seen = std::collections::HashSet::new();
            assert!(log.lines().all(|l| seen.insert(l)), "{rel}: a nonce was produced twice");
        }
    }
    fs::remove_dir_all(&d).unwrap();
}
