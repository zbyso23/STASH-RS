#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 1: reads go through parity (SPEC §7.3, §7.4, SPEC_ADDON A6.7) and
//! `verify` classifies groups of live data correctly (SPEC_ADDON A7.1).
use stash_rs::{archive::*, profiles::*};
use std::{
    fs,
    path::{Path, PathBuf},
};

const KEY: [u8; 32] = [7; 32];
const FRAME_AREA: usize = 64;

fn tmp(s: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("f1par-{}-{s}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}
fn content(n: usize, seed: u8) -> Vec<u8> {
    let mut x = 0x9E37_79B9u32 ^ (u32::from(seed) << 8) ^ n as u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}
fn copy(a: &Path, b: &Path) {
    fs::create_dir_all(b).unwrap();
    for e in fs::read_dir(a).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() { copy(&e.path(), &b.join(e.file_name())) } else { fs::copy(e.path(), b.join(e.file_name())).unwrap(); }
    }
}
fn blob(d: &Path, b: u8) -> PathBuf {
    d.join(format!("generation-0000000000000000/frames/blob-{b:02X}.stash"))
}
fn key(p: Profile) -> Option<[u8; 32]> {
    p.codecs().encrypted.then_some(KEY)
}
type Objects = Vec<(String, Vec<u8>)>;
/// Several PACKED batches, single-extent and multi-extent objects.
fn build(d: &Path, p: Profile, blobs: u8, parity: Option<ProfileParity>, fixed: bool) -> Objects {
    let (a, _) = Archive::create(d, CreateOptions { codecs: p.codecs(), blobs, max_frame_size: 16 << 10, parity, fixed }, key(p), Limits::default()).unwrap();
    let mut all: Objects = vec![];
    let mut w = a.writer().unwrap();
    for i in 0..3u8 {
        let items: Vec<_> = (0..12u8).map(|j| (format!("small/{i}-{j:02}"), content(700 + 90 * j as usize, i * 16 + j))).collect();
        all.extend(items.iter().cloned());
        w.put_batch(items).unwrap();
    }
    for (i, n) in [0usize, 9_000, 40_000, 130_000].into_iter().enumerate() {
        let v = content(n, 200 + i as u8);
        w.put(&format!("big/{i}"), n as u64, &mut &v[..]).unwrap();
        all.push((format!("big/{i}"), v));
    }
    w.close().unwrap();
    all.sort();
    all
}
fn check_all(d: &Path, p: Profile, want: &Objects, ctx: &str) {
    let a = Archive::open(d, key(p), Limits::default()).unwrap();
    let mut s = a.snapshot().unwrap_or_else(|e| panic!("{ctx}: open: {e}"));
    for (path, v) in want {
        let mut b = vec![];
        s.read_range(path, 0, v.len() as u64, &mut b).unwrap_or_else(|e| panic!("{ctx}: {path}: {e}"));
        assert!(b == *v, "{ctx}: {path}: wrong bytes");
        if v.len() > 300 {
            let (lo, n) = (v.len() / 3, v.len() / 2);
            let mut b = vec![];
            s.read_range(path, lo as u64, n as u64, &mut b).unwrap();
            assert!(b == v[lo..lo + n], "{ctx}: {path}: wrong range");
        }
    }
}
const DAMAGE: [&str; 8] = ["payloads", "tails", "prefixes", "zeroed", "truncated", "header", "deleted", "deleted+index"];
/// Damage everything one blob holds in the given way.
fn damage(d: &Path, b: u8, how: &str) {
    let p = blob(d, b);
    let mut v = fs::read(&p).unwrap();
    let quanta: Vec<usize> = (FRAME_AREA..v.len()).step_by(4096).collect();
    // frame boundaries from the Prefix chain
    let mut frames = vec![];
    let mut o = FRAME_AREA;
    while o < v.len() {
        let q = u32::from_le_bytes(v[o + 4..o + 8].try_into().unwrap()) as usize;
        assert!(q > 0 && q <= 4, "prefix layout");
        frames.push((o, o + q * 4096));
        o += q * 4096;
    }
    assert!(!quanta.is_empty());
    match how {
        "payloads" => frames.iter().for_each(|(a, _)| v[a + 40] ^= 0x55),
        "tails" => frames.iter().for_each(|(_, z)| v[z - 30] ^= 0x55),
        "prefixes" => frames.iter().for_each(|(a, _)| v[a + 1] ^= 0x55),
        "zeroed" => v[FRAME_AREA..].fill(0),
        "truncated" => v.truncate(FRAME_AREA),
        "header" => v[..FRAME_AREA].fill(0xEE),
        _ => {}
    }
    if how.starts_with("deleted") { fs::remove_file(&p).unwrap() } else { fs::write(&p, v).unwrap() }
    if how == "deleted+index" { fs::remove_file(d.join(format!("generation-0000000000000000/index/blob-{b:02X}.idx"))).unwrap() }
}
fn tree(d: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for e in fs::read_dir(d).unwrap() {
        let e = e.unwrap().path();
        if e.is_dir() { if !e.ends_with("pins") { tree(&e, out) } } else { out.push((e.clone(), fs::read(&e).unwrap())) }
    }
    out.sort();
}

fn matrix(p: Profile, name: &str) {
    for (par, blobs, parity) in [("xor", 3u8, ProfileParity { scheme: 1, k: 2, m: 1 }), ("rs", 3, ProfileParity { scheme: 2, k: 4, m: 2 })] {
        for fixed in [false, true] {
            let base = tmp(&format!("{name}-{par}-{fixed}"));
            let want = build(&base, p, blobs, Some(parity), fixed);
            check_all(&base, p, &want, "undamaged");
            for b in 0..blobs {
                for how in DAMAGE {
                    let ctx = format!("{name} {par} fixed={fixed} blob {b} {how}");
                    let d = tmp(&format!("case-{name}"));
                    copy(&base, &d);
                    damage(&d, b, how);
                    let (mut before, mut after) = (vec![], vec![]);
                    tree(&d, &mut before);
                    check_all(&d, p, &want, &ctx);
                    tree(&d, &mut after);
                    assert!(before.iter().all(|x| after.contains(x)), "{ctx}: a read changed the archive");
                    let r = Archive::open(&d, key(p), Limits::default()).unwrap().verify().unwrap();
                    assert!(!r.ok(), "{ctx}: verify missed the damage");
                    assert!(r.open_error.is_none() && r.failed.is_empty(), "{ctx}: {:?} {:?}", r.open_error, r.failed);
                    assert_eq!(r.versions as usize, want.len(), "{ctx}");
                    assert_eq!((r.groups.unreferenced, r.groups.unrecoverable), (0, 0), "{ctx}: {:?}", r.groups);
                    let _ = fs::remove_dir_all(&d);
                }
            }
            let _ = fs::remove_dir_all(&base);
        }
    }
}
#[test]
fn every_blob_loss_is_read_through_parity_baseline() {
    matrix(Profile::Baseline, "base");
}
#[test]
fn every_blob_loss_is_read_through_parity_fast() {
    matrix(Profile::Fast, "fast");
}
#[test]
fn every_blob_loss_is_read_through_parity_secure() {
    matrix(Profile::Secure, "secure");
}

/// Compaction of an archive that reads only through parity restores it fully:
/// tolerant reads must not make the compactor believe the source is healthy.
#[test]
fn compaction_still_repairs() {
    let p = Profile::Secure;
    for how in ["payloads", "zeroed", "deleted"] {
        let d = tmp(&format!("compact-{how}"));
        let want = build(&d, p, 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }), false);
        damage(&d, 0, how);
        let a = Archive::open(&d, key(p), Limits::default()).unwrap();
        a.compact(false).unwrap();
        let r = a.verify().unwrap();
        assert!(r.ok(), "{how}: {r:?}");
        assert_eq!(r.groups.healthy, r.groups.total);
        check_all(&d, p, &want, how);
        let _ = fs::remove_dir_all(&d);
    }
}

/// More losses than the parity covers: an error, never wrong bytes; what is
/// still intact or repairable stays readable.
#[test]
fn beyond_parity_fails_closed() {
    for p in [Profile::Baseline, Profile::Secure] {
        for how in ["payloads", "zeroed", "deleted"] {
            let d = tmp("beyond");
            let want = build(&d, p, 3, Some(ProfileParity { scheme: 1, k: 2, m: 1 }), false);
            damage(&d, 0, how);
            damage(&d, 1, how);
            let a = Archive::open(&d, key(p), Limits::default()).unwrap();
            let mut s = a.snapshot().unwrap();
            let mut lost = 0;
            for (path, v) in &want {
                let mut b = vec![];
                match s.read_range(path, 0, v.len() as u64, &mut b) {
                    Ok(()) => assert!(b == *v, "{how}: {path}: wrong bytes"),
                    Err(_) => lost += 1,
                }
            }
            assert!(lost > 0, "{how}");
            drop(s);
            let r = a.verify().unwrap();
            // an empty object is readable without its frame, but reported
            let empty = r.failed.iter().filter(|f| want.iter().any(|w| w.0 == f.0 && w.1.is_empty())).count();
            assert!(!r.ok() && r.failed.len() == lost + empty);
            assert_eq!(r.groups.unreferenced, 0, "{how}: {:?}", r.groups);
            assert!(r.groups.unrecoverable > 0, "{how}: {:?}", r.groups);
            let _ = fs::remove_dir_all(&d);
        }
    }
}

/// SPEC_ADDON A7.1 clarification: the only DATA member of a short group is lost
/// whole, so no surviving member names a live extent. The group is degraded.
#[test]
fn verify_counts_a_live_member_lost_whole() {
    for p in [Profile::Baseline, Profile::Secure] {
        let d = tmp("lost-live");
        let (a, _) = Archive::create(&d, CreateOptions { codecs: p.codecs(), blobs: 3, max_frame_size: 16 << 10, parity: Some(ProfileParity { scheme: 2, k: 2, m: 1 }), fixed: false }, key(p), Limits::default()).unwrap();
        let v = content(9_000, 1);
        a.put("only", v.len() as u64, &mut &v[..]).unwrap();
        damage(&d, 0, "zeroed");
        let r = a.verify().unwrap();
        assert!(!r.ok() && r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!((r.groups.total, r.groups.degraded, r.groups.unreferenced), (1, 1, 0), "{:?}", r.groups);
        check_all(&d, p, &vec![("only".into(), v)], "lost whole");
        // a dead group stays "unreferenced": delete the object
        a.delete("only").ok();
        let _ = fs::remove_dir_all(&d);
    }
}

/// Repeated content is legal (SPEC §6): a damaged frame must not hide an intact
/// one with the same payload hash, with or without parity.
#[test]
fn equal_payloads_do_not_hide_each_other() {
    for parity in [None, Some(ProfileParity { scheme: 1, k: 2, m: 1 })] {
        let d = tmp("twins");
        let (a, _) = Archive::create(&d, CreateOptions { codecs: Profile::Baseline.codecs(), blobs: if parity.is_some() { 3 } else { 1 }, max_frame_size: 128 << 10, parity, fixed: false }, None, Limits::default()).unwrap();
        let v = content(80_000, 3);
        for n in ["a", "b", "c"] {
            a.put(n, v.len() as u64, &mut &v[..]).unwrap();
        }
        let p = blob(&d, 0);
        let mut raw = fs::read(&p).unwrap();
        raw[FRAME_AREA + 40] ^= 1; // the first frame only
        fs::write(&p, raw).unwrap();
        let mut s = a.snapshot().unwrap();
        for n in ["a", "b", "c"] {
            let mut b = vec![];
            let r = s.read_range(n, 0, v.len() as u64, &mut b);
            if n == "a" && parity.is_none() { assert!(r.is_err()) } else { r.unwrap_or_else(|e| panic!("{n} {parity:?}: {e}")); assert!(b == v) }
        }
        let _ = fs::remove_dir_all(&d);
    }
}

/// A stored object that contains a valid frame of the same archive (a forged
/// member, SPEC §17.5) must not block the repair of the group it names.
#[test]
fn embedded_frame_does_not_block_repair() {
    let p = Profile::Baseline;
    let d = tmp("forged");
    let (a, _) = Archive::create(&d, CreateOptions { codecs: p.codecs(), blobs: 3, max_frame_size: 128 << 10, parity: Some(ProfileParity { scheme: 1, k: 2, m: 1 }), fixed: false }, None, Limits::default()).unwrap();
    let v = content(70_000, 5);
    a.put("victim", v.len() as u64, &mut &v[..]).unwrap(); // DATA on blob 0, PARITY on blob 1
    let parity = fs::read(blob(&d, 1)).unwrap()[FRAME_AREA..].to_vec();
    let start = fs::metadata(blob(&d, 0)).unwrap().len() as usize;
    let mut evil = vec![0u8; 4080]; // payload starts at 16: the copy lands on the 4 KiB grid
    evil.extend_from_slice(&parity);
    a.put("evil", evil.len() as u64, &mut &evil[..]).unwrap();
    let f = blob(&d, 0);
    let mut raw = fs::read(&f).unwrap();
    assert!(raw.len() > start);
    raw[start + 1] ^= 0xFF; // evil's Prefix: resynchronization now sees the embedded frame
    raw[FRAME_AREA + 40] ^= 0xFF; // victim's payload
    fs::write(&f, raw).unwrap();
    check_all(&d, p, &vec![("evil".into(), evil), ("victim".into(), v)], "forged");
    let _ = fs::remove_dir_all(&d);
}
