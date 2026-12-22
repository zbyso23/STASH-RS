#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 5: work that must stay linear and in bounded memory. Every test here ran
//! for minutes, or not to the end, when a step was quadratic.
use stash_rs::{archive::*, profiles::*, rescue::*, wire::Root};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const PROFILES: [Profile; 3] = [Profile::Baseline, Profile::Fast, Profile::Secure];
const KEY: [u8; 32] = [21; 32];
const SMALL: Limits = Limits { budget: 16 << 20, max_records: usize::MAX >> 1, batch: 256 };
struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("p5scale-{}-{s}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn key(p: Profile) -> Option<[u8; 32]> {
    p.codecs().encrypted.then_some(KEY)
}
fn create(d: &Path, p: Profile, parity: Option<ProfileParity>) -> Archive {
    Archive::create(d, CreateOptions { codecs: p.codecs(), blobs: 3, max_frame_size: 16 << 10, parity, fixed: false }, key(p), SMALL).unwrap().0
}
fn blob(d: &Path, b: u8) -> PathBuf {
    let g = Root::decode(&fs::read(d.join("root.current")).unwrap()).unwrap().generation_id;
    d.join(format!("generation-{g:016X}/frames/blob-{b:02X}.stash"))
}
/// Every object of the archive, by path order.
fn all(a: &Archive) -> Vec<(String, Vec<u8>)> {
    let mut s = a.snapshot().unwrap();
    s.list().into_iter().map(|o| { let mut b = vec![]; s.read_range(&o.path, 0, o.length, &mut b).unwrap(); (o.path, b) }).collect()
}
fn within(t: Instant, what: &str) {
    assert!(t.elapsed() < Duration::from_secs(if cfg!(debug_assertions) { 400 } else { 60 }), "{what} took {:?}", t.elapsed());
}
fn n(release: usize) -> usize {
    if cfg!(debug_assertions) { release / 8 } else { release }
}

/// The same content under many names: the frames share one payload hash.
#[test]
fn repeated_content_is_linear() {
    for p in [Profile::Baseline, Profile::Fast] {
        for parity in [None, Some(ProfileParity { scheme: 2, k: 2, m: 1 })] {
            let ctx = format!("{p:?} {parity:?}");
            let t = Temp::new("twins");
            let d = t.0.join("a");
            let a = create(&d, p, parity);
            let n = n(3000);
            let mut w = a.writer().unwrap();
            for i in 0..n { w.put(&format!("f{i:06}"), 5, &mut &b"same\n"[..]).unwrap(); }
            w.close().unwrap();
            let at = Instant::now();
            let r = a.verify().unwrap();
            assert!(r.ok() && r.versions == n as u64, "{ctx}");
            let same = |a: &Archive, n: usize, ctx: &str| { let v = all(a); assert!(v.len() == n && v.iter().all(|x| x.1 == b"same\n"), "{ctx}: {}", v.len()) };
            same(&a, n, &ctx);
            // a torn tail makes the writer resolve every live extent
            use std::io::Write;
            fs::OpenOptions::new().append(true).open(blob(&d, 0)).unwrap().write_all(&[7; 4096]).unwrap();
            a.delete("f000000").unwrap();
            // writes during an online compaction are merged from the same set
            let (_, delta, _) = a.compact_online(false, || {
                let mut w = a.writer()?;
                for i in 0..n / 4 { w.put(&format!("g{i:06}"), 5, &mut &b"same\n"[..])?; }
                w.close()
            }).unwrap();
            assert_eq!(delta, n / 4, "{ctx}");
            same(&a, n - 1 + n / 4, &ctx);
            if parity.is_some() {
                fs::remove_file(blob(&d, 0)).unwrap();
                same(&a, n - 1 + n / 4, "lost blob");
                assert!(a.verify().unwrap().failed.is_empty(), "{ctx}");
                a.compact(false).unwrap();
            }
            assert!(a.verify().unwrap().ok(), "{ctx}");
            same(&a, n - 1 + n / 4, &ctx);
            within(at, &ctx);
        }
    }
}

/// A repair of many groups: lost members, half dead groups to regroup, lost
/// parity, repacked PACKED members, all under a small budget.
#[test]
fn a_large_repair_keeps_every_object() {
    for p in PROFILES {
        for (k, m) in [(2u8, 1u8), (4, 2)] {
            let ctx = format!("{p:?} {k}+{m}");
            let t = Temp::new("repair");
            let d = t.0.join("a");
            let a = create(&d, p, Some(ProfileParity { scheme: if m == 1 { 1 } else { 2 }, k, m }));
            let mut w = a.writer().unwrap();
            for i in 0..n(240) {
                // batches make PACKED frames with several objects and full groups
                w.put_batch((0..20).map(|j| (format!("p/{i:04}/{j:02}"), format!("{i} {j} ").repeat(1 + (i + j * 7) % 90).into_bytes())).collect()).unwrap();
            }
            for i in 0..n(80) { let v = vec![i as u8; 20_000 + i * 100]; w.put(&format!("q/{i:04}"), v.len() as u64, &mut &v[..]).unwrap(); }
            for i in (0..n(240)).step_by(3) { w.delete(&format!("p/{i:04}/03")).unwrap(); }
            w.close().unwrap();
            let want = all(&a);
            for b in 0..3 {
                fs::remove_file(blob(&d, b)).unwrap();
                let at = Instant::now();
                assert!(a.verify().unwrap().failed.is_empty(), "{ctx} blob {b}");
                let r = recover(&d, &RecoverOptions { key: key(p), ..Default::default() }, SMALL).unwrap();
                assert_eq!((r.groups.unrecoverable, r.default_selection().len()), (0, want.len()), "{ctx} blob {b}");
                let (s, ..) = a.compact_with(false, None).unwrap();
                assert_eq!(s.versions as usize, want.len());
                assert!(all(&a) == want, "{ctx} blob {b}: content changed");
                let r = a.verify().unwrap();
                assert!(r.ok() && r.groups.total == r.groups.healthy, "{ctx} blob {b}: {r:?}");
                within(at, &ctx);
            }
        }
    }
}

/// `verify` lists a bounded number of failures and counts all.
#[test]
fn many_failures_are_counted_not_listed() {
    let t = Temp::new("failures");
    let d = t.0.join("a");
    let a = create(&d, Profile::Fast, None);
    let mut w = a.writer().unwrap();
    let n = 3 * (VerifyReport::MAX_FAILED + 200);
    for i in 0..n { w.put(&format!("{i:05}"), 5, &mut format!("{i:05}").as_bytes()).unwrap(); }
    w.close().unwrap();
    for b in 0..3 { fs::OpenOptions::new().write(true).open(blob(&d, b)).unwrap().set_len(64).unwrap(); }
    let r = a.verify().unwrap();
    assert_eq!((r.versions, r.failed_count, r.failed.len()), (n as u64, n as u64, VerifyReport::MAX_FAILED));
    assert!(!r.ok());
}
