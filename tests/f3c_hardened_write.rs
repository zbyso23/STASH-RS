#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 3c: writing HARDENED archives (SPEC §2.1.3.5, §10.4.1, the writer part
//! of §17.11).
use stash_rs::{archive::*, hardened::*, profiles::*, wire::{AllocState, Root}};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex},
};

const KEY: [u8; 32] = [7; 32];
struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("f3c-{}-{s}", std::process::id()));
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
type Shared = Arc<dyn GenerationAnchor>;
fn key(p: Profile) -> Option<[u8; 32]> {
    p.codecs().encrypted.then_some(KEY)
}
fn open(d: &Path, p: Profile, a: &Shared) -> std::io::Result<Archive> {
    Archive::open_with(d, OpenOptions { key: key(p), anchor: Some(a.clone()), ..Default::default() })
}
fn read(a: &Archive, path: &str) -> std::io::Result<Vec<u8>> {
    let mut s = a.snapshot()?;
    let n = s.stat(path).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?.length;
    let mut b = vec![];
    s.read_range(path, 0, n, &mut b)?;
    Ok(b)
}
fn kind(e: &std::io::Error) -> &PolicyError {
    e.get_ref().and_then(|e| e.downcast_ref()).unwrap_or_else(|| panic!("not a policy error: {e}"))
}
fn root(d: &Path) -> Root {
    Root::decode(&fs::read(d.join("root.current")).unwrap()).unwrap()
}
const PROFILES: [Profile; 3] = [Profile::Baseline, Profile::Fast, Profile::Secure];
const XOR: ProfileParity = ProfileParity { scheme: 1, k: 2, m: 1 };

fn create(d: &Path, p: Profile, a: &Shared) -> Archive {
    Archive::create_with(d, CreateOptions { codecs: p.codecs(), blobs: 3, max_frame_size: 16 << 10, parity: Some(XOR), fixed: false }, key(p), Limits::default(), Some(a.clone())).unwrap().0
}
fn anchored(d: &Path, a: &Shared) -> Anchor {
    a.load(&root(d).archive_id).unwrap()
}
/// The anchor covers exactly what the archive holds.
fn exact(d: &Path, a: &Shared, ctx: &str) {
    assert_eq!(anchored(d, a), capture(d, &root(d)).unwrap(), "{ctx}");
}
fn blob_bytes(d: &Path) -> u64 {
    (0..3).map(|b| fs::metadata(d.join(format!("generation-0000000000000000/frames/blob-{b:02X}.stash"))).unwrap().len()).sum()
}
fn data(n: usize, s: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(37).wrapping_add(s)).collect()
}

/// Passes on to an anchor; one advance fails, before or after it took effect.
struct Faulty {
    inner: MemoryAnchor,
    calls: AtomicUsize,
    /// (call number, whether the advance takes effect all the same)
    fail: Mutex<Option<(usize, bool)>>,
    log: Mutex<Vec<(Anchor, Anchor)>>,
    /// allocator kinds of the failed reservation advance
    failed: Mutex<Vec<u8>>,
}
impl Faulty {
    fn new() -> Arc<Self> {
        Arc::new(Self { inner: MemoryAnchor::default(), calls: AtomicUsize::new(0), fail: Mutex::new(None), log: Mutex::new(vec![]), failed: Mutex::new(vec![]) })
    }
    fn arm(&self, f: Option<(usize, bool)>) {
        self.calls.store(0, Ordering::SeqCst);
        *self.fail.lock().unwrap() = f;
        self.log.lock().unwrap().clear();
    }
}
impl GenerationAnchor for Faulty {
    fn create(&self, a: &Anchor) -> Result<(), AnchorError> {
        self.inner.create(a)
    }
    fn load(&self, id: &[u8; 32]) -> Result<Anchor, AnchorError> {
        self.inner.load(id)
    }
    fn advance(&self, p: &Anchor, n: &Anchor) -> Result<(), AnchorError> {
        let c = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let fail = self.fail.lock().unwrap().filter(|f| f.0 == c);
        if fail.is_none_or(|f| f.1) {
            self.inner.advance(p, n)?;
            self.log.lock().unwrap().push((p.clone(), n.clone()));
        }
        if fail.is_some() {
            *self.failed.lock().unwrap() = n.reservations.iter().filter(|(k, v)| p.reservations[k] != **v).map(|(k, _)| k.0).collect();
        }
        if fail.is_some() { Err(AnchorError::Unavailable("injected".into())) } else { Ok(()) }
    }
}

#[test]
fn every_commit_is_anchored() {
    for p in PROFILES {
        let t = Temp::new(&format!("commit-{p:?}"));
        let d = t.0.join("a");
        let m = Arc::new(MemoryAnchor::default());
        let a: Shared = m.clone();
        let ar = create(&d, p, &a);
        ar.put("one", 3, &mut &b"one"[..]).unwrap();
        exact(&d, &a, "put");
        ar.put_stream("stream", &mut &data(50_000, 1)[..]).unwrap();
        exact(&d, &a, "put_stream");
        ar.delete("one").unwrap();
        exact(&d, &a, "delete");
        let mut w = ar.writer().unwrap();
        w.put("big", 70_000, &mut &data(70_000, 2)[..]).unwrap();
        exact(&d, &a, "session put");
        // a group commit is one advance
        let n = m.advances();
        w.put_batch((0..20).map(|i| (format!("s/{i}"), data(500, i))).collect()).unwrap();
        assert_eq!(m.advances(), n + 1, "{p:?}");
        exact(&d, &a, "batch");
        w.delete("s/3").unwrap();
        exact(&d, &a, "session delete");
        assert!(w.delete("nothing").is_err());
        w.put("late", 1, &mut &b"x"[..]).unwrap();
        w.close().unwrap();
        exact(&d, &a, "close");
        let ar = open(&d, p, &a).unwrap();
        assert!(ar.verify().unwrap().ok());
        assert_eq!(ar.snapshot().unwrap().list().len(), 22);
        assert_eq!(read(&ar, "big").unwrap(), data(70_000, 2));
    }
}

/// Reservations are anchored before a value of the block is used: when that
/// advance fails, not one frame byte was written. One advance per block.
#[test]
fn reservations_precede_their_use() {
    let t = Temp::new("reserve");
    let d = t.0.join("a");
    let f = Faulty::new();
    let a: Shared = f.clone();
    let ar = create(&d, Profile::Secure, &a);
    f.arm(None);
    let mut w = ar.writer().unwrap();
    for i in 0..30 {
        w.put(&format!("x{i}"), 20_000, &mut &data(20_000, i)[..]).unwrap();
    }
    w.close().unwrap();
    let log = f.log.lock().unwrap().clone();
    let reservations = log.iter().filter(|(p, n)| p.manifest_length == n.manifest_length).count();
    // seq, group ids and the three blobs: one block each for the whole session
    assert_eq!((reservations, log.len()), (5, 35));
    for (p, n) in &log {
        p.validate_advance(n).unwrap();
    }
    // a small object: ordinals on two blobs, a group id, then seq; the fifth is the commit
    for n in 1..=4 {
        for took_effect in [false, true] {
            let before = blob_bytes(&d);
            let man = fs::read(d.join("generation-0000000000000000/manifest.jsonl")).unwrap();
            f.arm(Some((n, took_effect)));
            // a block left unanchored by the last failure is anchored at the open
            match ar.writer() {
                Err(e) => assert!(matches!(kind(&e), PolicyError::Unavailable(_)), "{e}"),
                Ok(mut w) => {
                    let e = w.put("y", 5, &mut &b"hello"[..]).unwrap_err();
                    assert!(matches!(kind(&e), PolicyError::Unavailable(_)), "{e}");
                    f.arm(None);
                    assert!(w.put("z", 1, &mut &b"z"[..]).is_err() && w.delete("x0").is_err(), "a stopped writer goes on");
                }
            }
            f.arm(None);
            // kind 2 (seq) is reserved for the records, after the frames; the others before
            let kinds = f.failed.lock().unwrap().clone();
            assert_eq!(kinds.len(), 1);
            if kinds != [2] {
                assert_eq!(before, blob_bytes(&d), "advance {n}: a frame before its reservation was anchored");
            }
            assert_eq!(fs::read(d.join("generation-0000000000000000/manifest.jsonl")).unwrap(), man);
        }
    }
    assert!(ar.verify().unwrap().ok());
}

/// An outage at any advance: the operation fails, nothing reported durable is
/// lost, and the next writer goes on, whether or not the advance took effect.
#[test]
fn an_outage_at_every_advance_is_recovered() {
    for p in PROFILES {
        for took_effect in [false, true] {
            for n in 1..=12 {
                let ctx = format!("{p:?} advance {n} effect {took_effect}");
                let t = Temp::new(&format!("outage-{p:?}-{took_effect}-{n}"));
                let d = t.0.join("a");
                let f = Faulty::new();
                let a: Shared = f.clone();
                let ar = create(&d, p, &a);
                ar.put("keep", 3, &mut &b"old"[..]).unwrap();
                f.arm(Some((n, took_effect)));
                let mut done: Vec<(String, Vec<u8>)> = vec![("keep".into(), b"old".to_vec())];
                let mut maybe = None;
                if let Ok(mut w) = ar.writer() {
                    for i in 0..6u8 {
                        let v = data(9_000 * (i as usize % 3) + 10, i);
                        let name = format!("o{i}");
                        match w.put(&name, v.len() as u64, &mut &v[..]) {
                            Ok(_) => done.push((name, v)),
                            Err(e) => {
                                assert!(matches!(kind(&e), PolicyError::Unavailable(_)), "{ctx}: {e}");
                                maybe = Some((name, v));
                                break;
                            }
                        }
                    }
                    if maybe.is_none() { w.close().unwrap() }
                }
                f.arm(None);
                let see = |ar: &Archive, when: &str| {
                    for (k, v) in &done {
                        assert_eq!(&read(ar, k).unwrap_or_else(|e| panic!("{ctx} {when}: {k}: {e}")), v);
                    }
                    if let Some((k, v)) = &maybe {
                        match read(ar, k) {
                            Ok(b) => assert!(b == *v && took_effect, "{ctx} {when}"),
                            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{ctx} {when}: {e}"),
                        }
                    }
                };
                see(&open(&d, p, &a).unwrap(), "reader");
                let ar = open(&d, p, &a).unwrap();
                ar.put("after", 5, &mut &b"after"[..]).unwrap_or_else(|e| panic!("{ctx}: {e}"));
                exact(&d, &a, &ctx);
                see(&ar, "next writer");
                assert!(ar.verify().unwrap().ok(), "{ctx}");
            }
        }
    }
}

fn alloc_files(d: &Path) -> Vec<PathBuf> {
    let g = d.join("generation-0000000000000000/alloc");
    let mut v = vec![d.join("alloc/generation.alloc"), g.join("manifest.alloc"), g.join("groups.alloc")];
    v.extend((0..3).map(|b| g.join(format!("blob-{b:02X}.alloc"))));
    v
}
fn reserved(p: &Path) -> u64 {
    AllocState::decode(&fs::read(p).unwrap()).unwrap().reserved_through
}
fn set_reserved(p: &Path, v: u64) {
    let mut a = AllocState::decode(&fs::read(p).unwrap()).unwrap();
    a.reserved_through = v;
    fs::write(p, a.encode().unwrap()).unwrap();
}

#[test]
fn allocator_rollback_needs_an_operator_and_reuses_nothing() {
    let p = Profile::Secure;
    let t = Temp::new("alloc");
    let d = t.0.join("a");
    let a: Shared = Arc::new(MemoryAnchor::default());
    let ar = create(&d, p, &a);
    ar.put("x", 20_000, &mut &data(20_000, 1)[..]).unwrap();
    for f in alloc_files(&d) {
        let good = reserved(&f);
        // below the anchor, though still above every value found on media
        set_reserved(&f, good - 1);
        let e = ar.put("y", 1, &mut &b"y"[..]).unwrap_err();
        assert!(matches!(kind(&e), PolicyError::AllocatorRollback(_)), "{e}");
        assert_eq!(reserved(&f), good - 1, "changed without acknowledgement");
        let ack = Archive::open_with(&d, OpenOptions { key: key(p), anchor: Some(a.clone()), acknowledge_allocator_rollback: true, ..Default::default() }).unwrap();
        ack.put("y", 1, &mut &b"y"[..]).unwrap();
        assert!(reserved(&f) >= good);
        exact(&d, &a, "acknowledged");
        // a block durable but not anchored (a crash in between) is anchored at the open
        let up = reserved(&f) + 10;
        set_reserved(&f, up);
        drop(ar.writer().unwrap());
        exact(&d, &a, "raised");
        assert_eq!(reserved(&f), up);
    }
    assert!(ar.verify().unwrap().ok());
}

/// Commits that never reached the anchor: dropped by default, kept on request.
#[test]
fn unanchored_records_are_dropped_or_adopted() {
    for p in PROFILES {
        for adopt in [false, true] {
            let ctx = format!("{p:?} adopt {adopt}");
            let t = Temp::new(&format!("tail-{p:?}-{adopt}"));
            let d = t.0.join("a");
            let m = Arc::new(MemoryAnchor::default());
            let a: Shared = m.clone();
            let ar = create(&d, p, &a);
            ar.put("x", 3, &mut &b"one"[..]).unwrap();
            let before = anchored(&d, &a);
            ar.put("x", 3, &mut &b"two"[..]).unwrap();
            ar.put("y", 40_000, &mut &data(40_000, 4)[..]).unwrap();
            let after = anchored(&d, &a);
            // as if those advances never happened (reservations are kept: they were used)
            m.set(Anchor { reservations: after.reservations.clone(), ..before.clone() });
            assert_eq!(read(&ar, "x").unwrap(), b"one");
            let ar = Archive::open_with(&d, OpenOptions { key: key(p), anchor: Some(a.clone()), adopt_unanchored: adopt, ..Default::default() }).unwrap();
            let w = ar.writer().unwrap();
            let extra = after.manifest_length - before.manifest_length;
            assert_eq!(w.unanchored(), if adopt { (0, extra) } else { (extra, 0) }, "{ctx}");
            w.close().unwrap();
            exact(&d, &a, &ctx);
            assert_eq!(read(&ar, "x").unwrap(), if adopt { b"two" } else { b"one" }, "{ctx}");
            assert_eq!(read(&ar, "y").is_ok(), adopt, "{ctx}");
            ar.put("z", 1, &mut &b"z"[..]).unwrap();
            assert!(ar.verify().unwrap().ok(), "{ctx}");
        }
    }
}

#[test]
fn invalid_unanchored_records_are_never_adopted() {
    let p = Profile::Baseline;
    let man = "generation-0000000000000000/manifest.jsonl";
    for (ctx, forge) in [
        ("garbage", &(|_: &str| "garbage\n".to_string()) as &dyn Fn(&str) -> String),
        // a well-formed record whose frame does not exist
        ("no frame", &|last| last.replace("\"seq\":\"", "\"seq\":\"9").replace("\"file_ver\":\"", "\"file_ver\":\"9").replace("\"path\":\"x\"", "\"path\":\"forged\"")),
    ] {
        let t = Temp::new(&format!("forged-{}", ctx.replace(' ', "")));
        let d = t.0.join("a");
        let a: Shared = Arc::new(MemoryAnchor::default());
        let ar = create(&d, p, &a);
        ar.put("x", 3, &mut &b"one"[..]).unwrap();
        // room for the forged identifiers
        set_reserved(&d.join("alloc/filever.alloc"), 1_000_000);
        set_reserved(&d.join("generation-0000000000000000/alloc/manifest.alloc"), 1_000_000);
        let good = fs::read_to_string(d.join(man)).unwrap();
        let bad = good.clone() + &forge(&format!("{}\n", good.lines().last().unwrap()));
        assert_ne!(bad, good);
        fs::write(d.join(man), &bad).unwrap();
        let before = anchored(&d, &a);
        let ad = Archive::open_with(&d, OpenOptions { anchor: Some(a.clone()), adopt_unanchored: true, ..Default::default() }).unwrap();
        assert!(ad.writer().is_err(), "{ctx}: adopted");
        assert_eq!(anchored(&d, &a), before, "{ctx}: anchored");
        // dropping them always works
        ar.put("y", 1, &mut &b"y"[..]).unwrap();
        exact(&d, &a, ctx);
        assert_eq!(ar.snapshot().unwrap().list().len(), 2);
    }
}

/// A writer completes an interrupted creation or switch.
#[test]
fn a_writer_installs_the_anchored_root() {
    for p in PROFILES {
        let t = Temp::new(&format!("root-{p:?}"));
        let d = t.0.join("a");
        let a: Shared = Arc::new(MemoryAnchor::default());
        create(&d, p, &a);
        let rb = fs::read(d.join("root.current")).unwrap();
        fs::remove_file(d.join("root.current")).unwrap();
        let ar = open(&d, p, &a).unwrap();
        assert!(!d.join("root.current").exists());
        ar.put("x", 1, &mut &b"x"[..]).unwrap();
        assert_eq!(fs::read(d.join("root.current")).unwrap(), rb);
        exact(&d, &a, "created");
        // damaged data in the anchored generation: no root is installed
        fs::remove_file(d.join("root.current")).unwrap();
        for b in 0..3 {
            let f = d.join(format!("generation-0000000000000000/frames/blob-{b:02X}.stash"));
            let mut v = fs::read(&f).unwrap();
            if v.len() > 64 { v[64 + 20] ^= 1; fs::write(&f, v).unwrap(); }
        }
        assert!(matches!(kind(&ar.put("y", 1, &mut &b"y"[..]).unwrap_err()), PolicyError::Rollback(_)));
        assert!(!d.join("root.current").exists());
    }
}

/// Two copies of an archive share one anchor: only one of them can go on.
#[test]
fn a_second_writer_is_detected() {
    let p = Profile::Fast;
    let t = Temp::new("fork");
    let d = t.0.join("a");
    let m = Arc::new(MemoryAnchor::default());
    let a: Shared = m.clone();
    let ar = create(&d, p, &a);
    let mut w = ar.writer().unwrap();
    w.put("x", 1, &mut &b"x"[..]).unwrap();
    // someone else advances the anchor
    let cur = anchored(&d, &a);
    m.advance(&cur, &Anchor { manifest_length: cur.manifest_length + 7, ..cur.clone() }).unwrap();
    assert!(matches!(kind(&w.put("y", 1, &mut &b"y"[..]).unwrap_err()), PolicyError::Rollback(_)));
    assert!(w.put("z", 1, &mut &b"z"[..]).is_err());
    drop(w);
    assert!(matches!(kind(&ar.writer().err().unwrap()), PolicyError::Rollback(_)));
}

/// Also under STANDARD: input that fails leaves the session usable.
#[test]
fn a_failed_input_does_not_stop_the_session() {
    for hard in [false, true] {
        let t = Temp::new(&format!("input-{hard}"));
        let d = t.0.join("a");
        let a: Shared = Arc::new(MemoryAnchor::default());
        let ar = if hard { create(&d, Profile::Secure, &a) } else { Archive::create(&d, CreateOptions { codecs: Profile::Secure.codecs(), ..Default::default() }, Some(KEY), Limits::default()).unwrap().0 };
        let mut w = ar.writer().unwrap();
        assert!(w.put("short", 90_000, &mut &data(80_000, 1)[..]).is_err());
        w.put("ok", 2, &mut &b"ok"[..]).unwrap();
        w.close().unwrap();
        assert_eq!(read(&ar, "ok").unwrap(), b"ok");
        assert!(ar.verify().unwrap().ok());
    }
}

/// Phase 4: a writer that drops a defective index and starts again keeps the
/// anchor binding.
#[test]
fn a_defective_index_is_rebuilt() {
    for p in PROFILES {
        let t = Temp::new(&format!("index-{p:?}"));
        let d = t.0.join("a");
        let a: Shared = Arc::new(MemoryAnchor::default());
        let ar = create(&d, p, &a);
        for i in 0..4u8 { ar.put(&format!("o{i}"), 6000, &mut &data(6000, i)[..]).unwrap(); }
        for b in 0..3 {
            let idx = d.join(format!("generation-0000000000000000/index/blob-{b:02X}.idx"));
            let mut f = fs::read(&idx).unwrap();
            if f.len() == 64 { continue }
            f[64..96].fill(0); // sorts first: structurally valid, names no frame
            fs::write(&idx, f).unwrap();
        }
        let ar = open(&d, p, &a).unwrap();
        let w = ar.writer().unwrap();
        assert!(w.sealed().is_empty(), "{p:?}");
        w.close().unwrap();
        ar.put("more", 4, &mut &b"more"[..]).unwrap();
        exact(&d, &a, "after the rebuild");
        assert!(ar.verify().unwrap().ok(), "{p:?}");
        for i in 0..4u8 { assert_eq!(read(&ar, &format!("o{i}")).unwrap(), data(6000, i)) }
    }
}
