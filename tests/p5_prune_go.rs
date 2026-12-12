#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P5: Emergency Pruning metadata written by the Go reference is read by Rust:
//! health records (plain and sealed), details, UNRECOVERABLE markers, the
//! lookup error distinct from "not found" (§13.9, R11-1) and acknowledgement
//! of a loss by delete.
use stash_rs::archive::*;
use std::{fs, path::{Path, PathBuf}};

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
fn fixture(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p5go-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    copy(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/go_prune").join(name), &d);
    d
}

#[test]
fn go_prune_records_markers_and_acknowledgement() {
    for (name, k, lost) in [
        ("go-fast", None, vec!["src/a.txt", "src/d/f2.bin", "src/d/f4.bin", "src/d/f6.bin"]),
        ("go-secure", Some(key()), vec!["src/a.txt", "src/d/f2.bin", "src/d/f4.bin", "src/d/f5.bin", "src/d/f6.bin"]),
    ] {
        let d = fixture(name);
        let a = Archive::open(&d, k, Limits::default()).unwrap();
        let (recs, foreign) = a.prune_records().unwrap();
        assert!(foreign.is_empty());
        assert_eq!(recs.len(), 1, "{name}");
        let r = &recs[0];
        assert!(r.committed && !r.sealed);
        assert_eq!((r.from, r.to, r.operator.as_str(), r.reason.as_str()), (0, 768, "alice", "disk died"));
        assert_eq!(r.report.lost_extents as usize, lost.len());
        let mut objects = vec![];
        a.prune_details(r, |dt| { if dt.kind == "object" { objects.push((dt.path, dt.status)); } Ok(()) }).unwrap();
        assert_eq!(objects.iter().map(|o| o.0.as_str()).collect::<Vec<_>>(), lost);
        assert!(objects.iter().all(|o| o.1 == "UNRECOVERABLE"));
        let mut listed = vec![];
        a.unrecoverable(|u| { listed.push(u.path); true }).unwrap();
        assert_eq!(listed, lost, "{name}");
        // lookups: UNRECOVERABLE, not "not found"; a never-existing path is just absent
        let u = a.lookup_unrecoverable("src/d/f2.bin").unwrap().expect("marker");
        assert_eq!((u.file_ver, u.pruned_into), (3, 768));
        assert!(u.to_string().contains("version 3 is UNRECOVERABLE: an emergency prune into generation 768 gave it up"));
        assert!(a.lookup_unrecoverable("src/d/f1.bin").unwrap().is_none(), "live path");
        assert!(a.lookup_unrecoverable("nope").unwrap().is_none());
        // without the key a sealed record shows only the counts
        if k.is_some() {
            let ak = Archive::open_keyless_for_health(&d).unwrap();
            let (recs, _) = ak.prune_records().unwrap();
            assert!(recs[0].sealed && recs[0].report.lost_extents == 5);
        }
        // delete acknowledges the loss durably; a put shadows a marker
        let mut w = a.writer().unwrap();
        w.delete("src/d/f2.bin").unwrap();
        w.put("src/a.txt", 3, &mut &b"new"[..]).unwrap();
        w.close().unwrap();
        let a = Archive::open(&d, k, Limits::default()).unwrap();
        assert!(a.lookup_unrecoverable("src/d/f2.bin").unwrap().is_none());
        let mut listed = vec![];
        a.unrecoverable(|u| { listed.push(u.path); true }).unwrap();
        assert_eq!(listed.len(), lost.len() - 2, "{name}: acknowledged and shadowed paths are not listed");
        let _ = fs::remove_dir_all(&d);
    }
}
