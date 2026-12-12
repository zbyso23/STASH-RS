#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P3: archive-scale state under a small working budget: manifest replay, the
//! object map and indexes spill to kvtab scratch runs instead of failing.
use stash_rs::{archive::*, profiles::Profile};
use std::fs;

#[test]
fn many_objects_under_a_small_budget() {
    let d = std::env::temp_dir().join(format!("p3scale-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    let small = Limits { budget: 16 << 20, ..Limits::default() }; // kvtab delta 1 MiB
    let (a, _) = Archive::create(&d, CreateOptions { codecs: Profile::Fast.codecs(), blobs: 2, max_frame_size: 64 << 10, ..Default::default() }, None, small).unwrap();
    let n = 12_000u32;
    let mut w = a.writer().unwrap();
    for i in 0..n {
        let b = format!("o{i}");
        w.put(&format!("p/{:02}/{i:06}", i % 37), b.len() as u64, &mut b.as_bytes()).unwrap();
    }
    w.close().unwrap();
    let a = Archive::open(&d, None, small).unwrap();
    let s = a.snapshot().unwrap();
    let mut count = 0;
    let mut last = String::new();
    s.walk("", |o| {
        assert!(o.path > last, "path order");
        last = o.path;
        count += 1;
        Ok(true)
    })
    .unwrap();
    assert_eq!(count, n);
    let mut under = 0;
    s.walk("p/07/", |_| { under += 1; Ok(true) }).unwrap();
    assert_eq!(under, (0..n).filter(|i| i % 37 == 7).count());
    drop(s);
    let mut w = a.writer().unwrap();
    w.delete("p/00/000000").unwrap();
    w.put("p/00/000037", 3, &mut &b"new"[..]).unwrap();
    w.close().unwrap();
    let mut s = a.snapshot().unwrap();
    let mut v = vec![];
    s.read_range("p/00/000037", 0, 3, &mut v).unwrap();
    assert_eq!(v, b"new");
    assert!(s.stat("p/00/000000").is_none());
    assert!(a.verify().unwrap().ok());
    drop(s); // an open snapshot keeps its generation from GC (lease + reader pin)
    // compaction (fast path), raw recovery and salvage under the same small budget
    let (staged, removed) = a.compact(false).unwrap();
    let live = n - 1; // one deleted above; p/00/000037 was replaced
    assert_eq!(staged.copied_frames as u32, live); // one frame per live object (FAST, no parity)
    assert_eq!(removed.len(), 1);
    assert_eq!(a.snapshot().unwrap().len() as u32, live);
    let rc = stash_rs::rescue::recover(&d, &Default::default(), small).unwrap();
    assert!(rc.manifest.loaded);
    let mut sel = 0u32;
    rc.for_each_default(|v| { assert!(v.complete && v.current); sel += 1; Ok(true) }).unwrap();
    assert_eq!(sel, live);
    let out = std::env::temp_dir().join(format!("p3scale-salv-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);
    let r = rc.salvage_default(&out, small).unwrap();
    assert_eq!((r.written as u32, r.failed.len()), (live, 0));
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&d);
}
