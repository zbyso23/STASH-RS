#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P2: raw recovery (§11) and salvage, Go `stash recover` / `stash salvage`
//! semantics. Go-vs-Rust output comparison: tools/interop/recover-diff.sh.
use stash_rs::{archive::*, profiles::*, rescue::*};
use std::{fs, path::PathBuf};

const KEY: [u8; 32] = [3; 32];
fn tmp(s: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("s2rec-{}-{s}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}
fn content(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}
fn build(d: &PathBuf, p: Profile, blobs: u8, parity: Option<ProfileParity>) -> Archive {
    let key = p.codecs().encrypted.then_some(KEY);
    let (a, _) = Archive::create(d, CreateOptions { codecs: p.codecs(), blobs, max_frame_size: 16 << 10, parity, fixed: false }, key, Limits::default()).unwrap();
    for i in 0..6u8 {
        let v = content(5_000 + 9_000 * i as usize, i);
        a.put(&format!("f{i}"), v.len() as u64, &mut &v[..]).unwrap();
    }
    let v = content(20_000, 99);
    a.put("f1", v.len() as u64, &mut &v[..]).unwrap(); // f1 v7 supersedes v2
    a.delete("f2").unwrap();
    a
}
fn read_all(d: &PathBuf, key: Option<[u8; 32]>) -> Vec<(String, Vec<u8>)> {
    let a = Archive::open(d, key, Limits::default()).unwrap();
    let mut s = a.snapshot().unwrap();
    let mut v: Vec<_> = s.list().into_iter().map(|o| { let mut b = vec![]; s.read_range(&o.path, 0, o.length, &mut b).unwrap(); (o.path, b) }).collect();
    v.sort();
    v
}

#[test]
fn recover_labels_versions_and_salvage_restores_current_state() {
    for (name, p) in [("base", Profile::Baseline), ("fast", Profile::Fast), ("secure", Profile::Secure)] {
        let d = tmp(&format!("ok-{name}"));
        build(&d, p, 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }));
        let key = p.codecs().encrypted.then_some(KEY);
        let expect = read_all(&d, key);
        let rc = recover(&d, &RecoverOptions { key, ..Default::default() }, Limits::default()).unwrap();
        assert!(rc.authoritative && rc.manifest.loaded, "{name}");
        assert_eq!(rc.groups.total, rc.groups.intact);
        // every version is found, labelled; superseded and deleted ones are not current
        let all = rc.all();
        assert_eq!(all.iter().filter(|v| v.path == "f1").count(), 2, "{name}");
        assert!(all.iter().all(|v| v.complete && v.committed), "{name}");
        assert!(all.iter().find(|v| v.path == "f2").map(|v| !v.current).unwrap());
        let sel = rc.default_selection();
        assert_eq!(sel.iter().map(|v| v.path.as_str()).collect::<Vec<_>>(), ["f0", "f1", "f3", "f4", "f5"]);
        let out = tmp(&format!("ok-{name}-salvaged"));
        let r = rc.salvage(&out, &sel, Limits::default()).unwrap();
        assert_eq!((r.written, r.failed.len()), (5, 0));
        assert_eq!(read_all(&out, key), expect, "{name}");
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn lost_blob_is_rebuilt_from_parity_and_damage_is_reported() {
    for (name, p) in [("base", Profile::Baseline), ("secure", Profile::Secure)] {
        let d = tmp(&format!("lost-{name}"));
        build(&d, p, 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }));
        let key = p.codecs().encrypted.then_some(KEY);
        let expect = read_all(&d, key);
        fs::remove_file(d.join("generation-0000000000000000/frames/blob-01.stash")).unwrap();
        let rc = recover(&d, &RecoverOptions { key, ..Default::default() }, Limits::default()).unwrap();
        assert!(rc.blobs[1].error.is_some());
        assert!(rc.groups.rebuilt_frames > 0 && rc.groups.unrecoverable == 0, "{name}: {:?}", rc.groups);
        let sel = rc.default_selection();
        assert_eq!(sel.len(), 5, "{name}");
        let out = tmp(&format!("lost-{name}-salvaged"));
        assert_eq!(rc.salvage(&out, &sel, Limits::default()).unwrap().failed.len(), 0);
        assert_eq!(read_all(&out, key), expect, "{name}: rebuilt content");
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn damaged_manifest_selects_newest_complete_version_and_keyless_scan_is_opaque() {
    let d = tmp("nomani");
    build(&d, Profile::Fast, 2, None);
    let m = d.join("generation-0000000000000000/manifest.jsonl");
    let mut b = fs::read(&m).unwrap();
    let mid = b.len() / 2;
    b[mid..mid + 6].copy_from_slice(b"XXXXXX");
    fs::write(&m, b).unwrap();
    let rc = recover(&d, &RecoverOptions::default(), Limits::default()).unwrap();
    assert!(!rc.manifest.loaded && rc.manifest.records > 0 && rc.manifest.error.is_some());
    // without the live state the deleted f2 comes back, f1 is its newest version
    let sel = rc.default_selection();
    assert_eq!(sel.iter().map(|v| (v.path.as_str(), v.file_ver)).collect::<Vec<_>>(), [("f0", 1), ("f1", 7), ("f2", 3), ("f3", 4), ("f4", 5), ("f5", 6)]);
    let _ = fs::remove_dir_all(&d);

    let d = tmp("keyless");
    build(&d, Profile::Secure, 2, None);
    let rc = recover(&d, &RecoverOptions::default(), Limits::default()).unwrap();
    assert!(rc.keyless);
    assert!(rc.all().iter().all(|v| v.opaque && v.path.is_empty()));
    assert_eq!(rc.all().len(), 7);
    assert!(rc.salvage(&tmp("keyless-out"), &rc.all().iter().collect::<Vec<_>>(), Limits::default()).is_err());
    // a wrong key is refused, not silently treated as keyless
    assert!(recover(&d, &RecoverOptions { key: Some([9; 32]), ..Default::default() }, Limits::default()).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn compaction_repairs_lost_blobs_damaged_frames_and_parity() {
    for (name, p) in [("base", Profile::Baseline), ("fast", Profile::Fast), ("secure", Profile::Secure)] {
        for damage in ["blob0", "blob1", "flip", "parity"] {
            let d = tmp(&format!("rep-{name}-{damage}"));
            build(&d, p, 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }));
            let key = p.codecs().encrypted.then_some(KEY);
            let expect = read_all(&d, key);
            let frames = d.join("generation-0000000000000000/frames");
            match damage {
                "blob0" => fs::remove_file(frames.join("blob-00.stash")).unwrap(),
                "blob1" => fs::remove_file(frames.join("blob-01.stash")).unwrap(),
                "flip" => { let f = frames.join("blob-00.stash"); let mut b = fs::read(&f).unwrap(); b[64 + 200] ^= 0x5a; fs::write(&f, b).unwrap(); }
                _ => { let f = frames.join("blob-02.stash"); let mut b = fs::read(&f).unwrap(); let n = b.len(); b[n - 200] ^= 0x5a; fs::write(&f, b).unwrap(); }
            }
            let a = Archive::open(&d, key, Limits::default()).unwrap();
            assert!(!a.verify().unwrap().ok(), "{name} {damage}: damage visible");
            let (staged, removed) = a.compact(false).unwrap_or_else(|e| panic!("{name} {damage}: {e}"));
            assert!(staged.rebuilt_frames + staged.recomputed_parity > 0, "{name} {damage}: {staged:?}");
            assert_eq!(removed, vec![0]);
            assert!(a.verify().unwrap().ok(), "{name} {damage}: repaired");
            assert_eq!(read_all(&d, key), expect, "{name} {damage}");
            let _ = fs::remove_dir_all(&d);
        }
    }
    // no parity: a lost committed extent fails the compaction and changes nothing
    let d = tmp("rep-noparity");
    build(&d, Profile::Fast, 2, None);
    fs::remove_file(d.join("generation-0000000000000000/frames/blob-01.stash")).unwrap();
    let a = Archive::open(&d, None, Limits::default()).unwrap();
    let e = a.compact(false).unwrap_err().to_string();
    assert!(e.contains("GC-blocked"), "{e}");
    assert_eq!(stash_rs::archive::info(&d).unwrap().generation, 0);
    let _ = fs::remove_dir_all(&d);
}
