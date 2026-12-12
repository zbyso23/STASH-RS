#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P5: Emergency Pruning written by Rust (§13.9): a GC-blocked compaction
//! names the losses, the operator's confirmation must match them, the prune
//! regroups surviving members of UNRECOVERABLE groups, records the losses
//! (sealed when encrypted), stands UNRECOVERABLE markers, lets GC retire the
//! damaged generation; deletes acknowledge, writes restore; later
//! compactions fold the markers. Reader pins of the Go reference keep a
//! generation from GC.
use stash_rs::{
    archive::*,
    profiles::{Profile, ProfileParity, PruneAuth},
};
use std::{fs, io::Cursor, path::{Path, PathBuf}};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p5rs-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}
fn data(i: usize, n: usize) -> Vec<u8> {
    let mut x = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}
/// Zero blob `b` of the current generation after its header.
fn kill_blob(dir: &Path, b: u8) {
    let g = fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("generation-")).unwrap();
    let f = g.join(format!("frames/blob-{b:02X}.stash"));
    let n = fs::metadata(&f).unwrap().len() as usize;
    let mut v = fs::read(&f).unwrap();
    v[4096.min(n)..].fill(0);
    fs::write(&f, v).unwrap();
}
fn auth(expect: u64) -> PruneAuth {
    PruneAuth { operator: "ops".into(), reason: "disk died".into(), expect, time: Some("2026-12-05T10:00:00.5Z".into()) }
}

fn scenario(name: &str, profile: Profile, key: Option<[u8; 32]>) {
    let d = tmp(name);
    let mut codecs = profile.codecs();
    codecs.encrypted = key.is_some();
    let o = CreateOptions { codecs, blobs: 3, max_frame_size: 16 << 10, parity: Some(ProfileParity { scheme: 1, k: 2, m: 1 }), ..Default::default() };
    let (a, _) = Archive::create(&d, o, key, Limits::default()).unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..12).map(|i| (format!("f/{i:02}"), data(i, 3000 + i * 9000))).collect();
    let mut w = a.writer().unwrap();
    for (p, b) in &files {
        w.put(p, b.len() as u64, &mut Cursor::new(b)).unwrap();
    }
    w.close().unwrap();
    kill_blob(&d, 1);
    kill_blob(&d, 2);
    let e = a.compact(false).unwrap_err().to_string();
    assert!(e.contains("cannot be found or rebuilt") && e.ends_with("the generation is GC-blocked (§13.8)"), "{e}");
    let n: u64 = e.split(": ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    assert!(n > 0);
    // confirmations that do not match change nothing
    let gens = generations(&d).unwrap();
    assert!(a.compact_with(false, Some(&auth(n + 1))).unwrap_err().to_string().contains("losses differ"));
    assert!(a.compact_with(false, Some(&PruneAuth { reason: " ".into(), ..auth(n) })).unwrap_err().to_string().contains("reason"));
    assert_eq!(generations(&d).unwrap(), gens);
    let (st, rep, removed) = a.compact_with(false, Some(&auth(n))).unwrap();
    let rep = rep.unwrap();
    assert_eq!(rep.lost_extents, n);
    assert!(rep.unrecoverable_groups > 0 && rep.regrouped_members > 0, "{rep:?}");
    assert_eq!(removed, vec![st.source_generation], "the damaged generation is retired by the prune record");
    let (recs, foreign) = a.prune_records().unwrap();
    assert!(foreign.is_empty());
    assert_eq!(recs.len(), 1);
    assert!(recs[0].committed && recs[0].to == st.generation_id);
    assert_eq!((recs[0].operator.as_str(), recs[0].reason.as_str(), recs[0].time.as_str()), ("ops", "disk died", "2026-12-05T10:00:00.5Z"));
    // the surviving data reads back; the lost versions are UNRECOVERABLE
    let s = a.snapshot().unwrap();
    let mut lost = vec![];
    a.unrecoverable(|u| { lost.push(u.path); true }).unwrap();
    assert_eq!(lost.len() as u64, rep.lost_versions);
    for (p, b) in &files {
        if lost.contains(p) {
            assert!(s.stat(p).is_none());
            let u = a.lookup_unrecoverable(p).unwrap().unwrap();
            assert_eq!(u.pruned_into, st.generation_id);
        } else {
            let mut out = vec![];
            let mut sn = a.snapshot().unwrap();
            sn.read_range(p, 0, b.len() as u64, &mut out).unwrap();
            assert_eq!(&out, b, "{p}");
        }
    }
    drop(s);
    let v = a.verify().unwrap();
    assert!(v.ok(), "{v:?}");
    if key.is_some() {
        let k = Archive::open_keyless_for_health(&d).unwrap();
        let (r, _) = k.prune_records().unwrap();
        assert!(r[0].sealed && r[0].report.lost_extents == n);
    }
    // acknowledge one loss by delete, restore another by a write
    let mut w = a.writer().unwrap();
    w.delete(&lost[0]).unwrap();
    w.put(&lost[1], 3, &mut Cursor::new(b"new")).unwrap();
    w.close().unwrap();
    assert!(a.lookup_unrecoverable(&lost[0]).unwrap().is_none());
    assert!(a.lookup_unrecoverable(&lost[1]).unwrap().is_none());
    let mut left = 0;
    a.unrecoverable(|_| { left += 1; true }).unwrap();
    assert_eq!(left, lost.len() - 2);
    // a pinned old generation stays; markers are folded into the next generation
    let pins = d.join("pins");
    fs::create_dir_all(&pins).unwrap();
    let mut b = b"STPIN\0\0\0".to_vec();
    b.extend_from_slice(&i64::MAX.to_le_bytes());
    let c = stash_rs::wire::crc32c(&[&b]);
    b.extend_from_slice(&c.to_le_bytes());
    let cur = info(&d).unwrap().generation;
    fs::write(pins.join(format!("{cur:016X}-0011223344556677.pin")), &b).unwrap();
    let (st2, rep2, removed2) = a.compact_with(false, None).unwrap();
    assert!(rep2.is_none() && removed2.is_empty(), "pinned generation kept");
    fs::remove_dir_all(&pins).unwrap();
    assert_eq!(a.gc().unwrap(), vec![cur]);
    assert_eq!(info(&d).unwrap().generation, st2.generation_id);
    let mut after = 0;
    a.unrecoverable(|_| { after += 1; true }).unwrap();
    assert_eq!(after, left, "markers folded");
    assert_eq!(a.prune_records().unwrap().0.len(), 1, "the record stays");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn prune_baseline() {
    scenario("baseline", Profile::Baseline, None);
}
#[test]
fn prune_fast() {
    scenario("fast", Profile::Fast, None);
}
#[test]
fn prune_secure() {
    let mut k = [7u8; 32];
    k[0] = 1;
    scenario("secure", Profile::Secure, Some(k));
}
