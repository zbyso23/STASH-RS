#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 3d: compaction, GC and allocator re-initialization of HARDENED archives
//! (SPEC §13.6.1, §2.1.3.5, the switch part of §17.11).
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
        let p = std::env::temp_dir().join(format!("f3d-{}-{s}", std::process::id()));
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

fn gen_dir(d: &Path, g: u64) -> PathBuf {
    d.join(format!("generation-{g:016X}"))
}
/// Live, rewritten and deleted objects; returns the live ones.
fn fill(ar: &Archive) -> Vec<(String, Vec<u8>)> {
    let mut w = ar.writer().unwrap();
    let mut live = vec![];
    for i in 0..8u8 {
        let v = data(6_000 * i as usize + 100, i);
        w.put(&format!("o{i}"), v.len() as u64, &mut &v[..]).unwrap();
        live.push((format!("o{i}"), v));
    }
    w.put_batch((0..12).map(|i| (format!("s{i:02}"), data(300, i))).collect()).unwrap();
    for i in 0..12u8 {
        if i % 3 == 0 { w.delete(&format!("s{i:02}")).unwrap() } else { live.push((format!("s{i:02}"), data(300, i))) }
    }
    w.delete("o3").unwrap();
    live.retain(|x| x.0 != "o3");
    let v = data(20_000, 77);
    w.put("o5", v.len() as u64, &mut &v[..]).unwrap();
    live.iter_mut().find(|x| x.0 == "o5").unwrap().1 = v;
    w.close().unwrap();
    live
}
fn check(d: &Path, p: Profile, a: &Shared, live: &[(String, Vec<u8>)], ctx: &str) {
    let ar = open(d, p, a).unwrap_or_else(|e| panic!("{ctx}: {e}"));
    assert_eq!(ar.snapshot().unwrap().len(), live.len(), "{ctx}");
    for (k, v) in live {
        assert!(read(&ar, k).unwrap_or_else(|e| panic!("{ctx}: {k}: {e}")) == *v, "{ctx}: {k}");
    }
    let r = ar.verify().unwrap();
    assert!(r.ok(), "{ctx}: {r:?}");
}

#[test]
fn compaction_switches_the_anchor() {
    for p in PROFILES {
        let t = Temp::new(&format!("compact-{p:?}"));
        let d = t.0.join("a");
        let f = Faulty::new();
        let a: Shared = f.clone();
        let ar = create(&d, p, &a);
        let live = fill(&ar);
        let before = anchored(&d, &a);
        f.arm(None);
        let (st, removed) = ar.compact(false).unwrap();
        assert_eq!((st.source_generation, removed), (0, vec![0]));
        assert_eq!(root(&d).generation_id, st.generation_id);
        exact(&d, &a, "compact");
        // SECURE: the generation id is anchored before the destination is written
        let log = f.log.lock().unwrap().clone();
        assert_eq!(log.len(), if p == Profile::Secure { 2 } else { 1 });
        assert_eq!(log[0].0, before);
        assert_eq!(log.last().unwrap().1.generation_id, st.generation_id);
        check(&d, p, &a, &live, "compacted");
        // writes go on in the new generation, and it can be compacted again
        ar.put("late", 4, &mut &b"late"[..]).unwrap();
        exact(&d, &a, "after");
        ar.compact(true).unwrap();
        assert!(gen_dir(&d, 1).exists() && gen_dir(&d, 2).exists());
        assert_eq!(ar.gc().unwrap(), [1]);
        exact(&d, &a, "gc");
        assert_eq!(read(&ar, "late").unwrap(), b"late");
    }
}

/// An outage at each advance of a compaction, with and without effect.
#[test]
fn an_outage_during_the_switch_is_recovered() {
    for p in PROFILES {
        let calls = if p == Profile::Secure { 2 } else { 1 };
        for n in 1..=calls {
            for took_effect in [false, true] {
                let ctx = format!("{p:?} advance {n} effect {took_effect}");
                let t = Temp::new(&format!("switch-{p:?}-{n}-{took_effect}"));
                let d = t.0.join("a");
                let f = Faulty::new();
                let a: Shared = f.clone();
                let ar = create(&d, p, &a);
                let live = fill(&ar);
                f.arm(Some((n, took_effect)));
                let e = ar.compact(false).unwrap_err();
                assert!(matches!(kind(&e), PolicyError::Unavailable(_)), "{ctx}: {e}");
                f.arm(None);
                assert_eq!(root(&d).generation_id, 0, "{ctx}: the root moved without the anchor");
                if n < calls {
                    // not one destination frame before its generation id was anchored
                    assert!(!gen_dir(&d, 1).join("frames/blob-00.stash").exists(), "{ctx}");
                }
                let switched = n == calls && took_effect;
                assert_eq!(anchored(&d, &a).generation_id, u64::from(switched), "{ctx}");
                // the source must survive for a reader that the anchor sends there, and vice versa
                check(&d, p, &a, &live, &ctx);
                let ar = open(&d, p, &a).unwrap();
                ar.put("next", 4, &mut &b"next"[..]).unwrap();
                assert_eq!(root(&d).generation_id, u64::from(switched), "{ctx}");
                exact(&d, &a, &ctx);
                let used = root(&d).generation_id.max(1);
                let (st, _) = ar.compact(false).unwrap();
                assert!(st.generation_id > used, "{ctx}: generation id reused");
                exact(&d, &a, &ctx);
                let gens: Vec<_> = fs::read_dir(&d).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("generation-")).collect();
                assert_eq!(gens.len(), 1, "{ctx}");
                assert_eq!(read(&ar, "next").unwrap(), b"next");
            }
        }
    }
}

/// A rolled back generation allocator would repeat destination nonces.
#[test]
fn a_burned_generation_id_is_never_reused() {
    let p = Profile::Secure;
    let t = Temp::new("burned");
    let d = t.0.join("a");
    let f = Faulty::new();
    let a: Shared = f.clone();
    let ar = create(&d, p, &a);
    fill(&ar);
    let old = fs::read(d.join("alloc/generation.alloc")).unwrap();
    f.arm(Some((2, false)));
    ar.compact(false).unwrap_err();
    f.arm(None);
    // the failed attempt and its allocator state vanish
    fs::remove_dir_all(gen_dir(&d, 1)).unwrap();
    fs::write(d.join("alloc/generation.alloc"), old).unwrap();
    let e = ar.compact(false).unwrap_err();
    assert!(matches!(kind(&e), PolicyError::AllocatorRollback(_)), "{e}");
    let ack = Archive::open_with(&d, OpenOptions { key: key(p), anchor: Some(a.clone()), acknowledge_allocator_rollback: true, ..Default::default() }).unwrap();
    assert_eq!(ack.compact(false).unwrap().0.generation_id, 2);
}

#[test]
fn online_compaction_merges_anchored_writes() {
    for p in PROFILES {
        let t = Temp::new(&format!("online-{p:?}"));
        let d = t.0.join("a");
        let a: Shared = Arc::new(MemoryAnchor::default());
        let ar = create(&d, p, &a);
        let mut live = fill(&ar);
        let (st, delta, removed) = ar.compact_online(false, || {
            ar.put("during", 30_000, &mut &data(30_000, 9)[..])?;
            ar.delete("o1")?;
            exact(&d, &a, "during");
            Ok(())
        }).unwrap();
        assert_eq!((delta, removed), (2, vec![0]));
        live.retain(|x| x.0 != "o1");
        live.push(("during".into(), data(30_000, 9)));
        assert_eq!(root(&d).generation_id, st.generation_id);
        exact(&d, &a, "online");
        check(&d, p, &a, &live, "online");
    }
}

/// Unanchored records never reach a compacted generation.
#[test]
fn compaction_drops_what_the_anchor_does_not_cover() {
    for p in PROFILES {
        for adopt in [false, true] {
            let t = Temp::new(&format!("tail-{p:?}-{adopt}"));
            let d = t.0.join("a");
            let m = Arc::new(MemoryAnchor::default());
            let a: Shared = m.clone();
            let ar = create(&d, p, &a);
            let mut live = fill(&ar);
            let before = anchored(&d, &a);
            ar.put("ghost", 5, &mut &b"ghost"[..]).unwrap();
            ar.delete("o2").unwrap();
            m.set(Anchor { reservations: anchored(&d, &a).reservations, ..before });
            let ar = Archive::open_with(&d, OpenOptions { key: key(p), anchor: Some(a.clone()), adopt_unanchored: adopt, ..Default::default() }).unwrap();
            ar.compact(false).unwrap();
            if adopt {
                live.retain(|x| x.0 != "o2");
                live.push(("ghost".into(), b"ghost".to_vec()));
            }
            exact(&d, &a, "tail");
            check(&d, p, &a, &live, &format!("{p:?} adopt {adopt}"));
        }
    }
}

#[test]
fn damage_is_repaired_and_loss_pruned_under_the_anchor() {
    for p in PROFILES {
        let t = Temp::new(&format!("repair-{p:?}"));
        let d = t.0.join("a");
        let f = Faulty::new();
        let a: Shared = f.clone();
        let ar = create(&d, p, &a);
        let live = fill(&ar);
        fs::remove_file(gen_dir(&d, 0).join("frames/blob-00.stash")).unwrap();
        let (st, _) = ar.compact(false).unwrap();
        assert!(st.rebuilt_frames > 0);
        exact(&d, &a, "repair");
        check(&d, p, &a, &live, "repaired");
        // two blobs lost: more than the parity covers
        for b in ["00", "01"] {
            let q = gen_dir(&d, 1).join(format!("frames/blob-{b}.stash"));
            let n = fs::metadata(&q).unwrap().len();
            let h = fs::read(&q).unwrap()[..64].to_vec();
            fs::write(&q, h).unwrap();
            fs::OpenOptions::new().write(true).open(&q).unwrap().set_len(n).unwrap();
        }
        let e = ar.compact(false).unwrap_err().to_string();
        let n: u64 = e.split(": ").nth(1).and_then(|t| t.split(' ').next()).and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("{e}"));
        let auth = PruneAuth { operator: "op".into(), reason: "test".into(), expect: n, time: None };
        // the anchor takes the switch, the answer is lost: the prune stands
        f.arm(Some((if p == Profile::Secure { 2 } else { 1 }, true)));
        ar.compact_with(false, Some(&auth)).unwrap_err();
        f.arm(None);
        assert_eq!(root(&d).generation_id, 1);
        let ar = open(&d, p, &a).unwrap();
        ar.put("after", 5, &mut &b"after"[..]).unwrap();
        exact(&d, &a, "prune");
        assert!(root(&d).generation_id > 1);
        assert_eq!(ar.prune_records().unwrap().0.iter().filter(|r| r.committed).count(), 1);
        assert!(ar.unrecoverable_count().unwrap() > 0);
        assert!(ar.verify().unwrap().ok());
        ar.gc().unwrap();
        assert!(!gen_dir(&d, 1).exists());
    }
}

#[test]
fn allocators_are_reinitialized_above_the_anchor() {
    let p = Profile::Secure;
    let t = Temp::new("reinit");
    let d = t.0.join("a");
    let m = Arc::new(MemoryAnchor::default());
    let a: Shared = m.clone();
    let ar = create(&d, p, &a);
    let live = fill(&ar);
    // reservations far above anything observable on media plus the skip
    let mut high = anchored(&d, &a);
    for (k, v) in high.reservations.iter_mut() { *v += if k.0 == 0 || k.0 == 4 { 1 << 20 } else { 1 << 40 }; }
    let files = alloc_files(&d);
    m.set(high.clone());
    for f in &files {
        let k = AllocState::decode(&fs::read(f).unwrap()).unwrap();
        set_reserved(f, high.reservations[&(k.kind, k.blob_ordinal)]);
    }
    ar.put("x", 1, &mut &b"x"[..]).unwrap();
    for f in &files {
        let was = AllocState::decode(&fs::read(f).unwrap()).unwrap();
        for bytes in [None, Some(vec![0u8; 64])] {
            match bytes { None => fs::remove_file(f).unwrap(), Some(b) => fs::write(f, b).unwrap() }
            assert!(ar.put("y", 1, &mut &b"y"[..]).is_err(), "written without an allocator");
            let log = ar.reinit_allocators().unwrap();
            assert_eq!(log.len(), 1);
            assert!(reserved(f) >= was.reserved_through, "below the anchored reservation");
            exact(&d, &a, "reinit");
            ar.put("y", 1, &mut &b"y"[..]).unwrap();
        }
    }
    assert!(ar.reinit_allocators().unwrap().is_empty());
    assert!(ar.verify().unwrap().ok());
    assert_eq!(read(&ar, "o7").unwrap(), live.iter().find(|x| x.0 == "o7").unwrap().1);
}

/// GC decides by the anchor, never by an unanchored or foreign root.
#[test]
fn gc_never_removes_the_anchored_generation() {
    let p = Profile::Fast;
    let t = Temp::new("gc");
    let d = t.0.join("a");
    let a: Shared = Arc::new(MemoryAnchor::default());
    let ar = create(&d, p, &a);
    let live = fill(&ar);
    let old = fs::read(d.join("root.current")).unwrap();
    ar.compact(true).unwrap();
    let new = fs::read(d.join("root.current")).unwrap();
    // an older root: the anchored generation looks aborted by the root alone
    fs::write(d.join("root.current"), &old).unwrap();
    assert_eq!(ar.gc().unwrap(), [0]);
    assert_eq!(fs::read(d.join("root.current")).unwrap(), new);
    check(&d, p, &a, &live, "gc");
    // a root above the anchor: nothing is touched
    let mut r = root(&d);
    r.generation_id = 9;
    fs::write(d.join("root.current"), r.encode()).unwrap();
    assert!(matches!(kind(&ar.gc().unwrap_err()), PolicyError::Rollback(_)));
    assert!(gen_dir(&d, 1).exists());
}
