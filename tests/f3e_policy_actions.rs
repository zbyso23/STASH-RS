#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
#![allow(dead_code)]
//! Phase 3e: the operator actions on the security policy (SPEC §2.1.2.1,
//! §13.6.1): enrollment, leaving HARDENED, authorized anchor transition.
use stash_rs::{archive::*, hardened::*, profiles::*, wire::{AllocState, Root}};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex},
};

const KEY: [u8; 32] = [7; 32];
struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("f3e-{}-{s}", std::process::id()));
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

fn standard(d: &Path, p: Profile) -> Archive {
    Archive::create(d, CreateOptions { codecs: p.codecs(), blobs: 3, max_frame_size: 16 << 10, parity: Some(XOR), fixed: false }, key(p), Limits::default()).unwrap().0
}
fn do_enroll(d: &Path, p: Profile, a: &Shared) -> std::io::Result<PolicyAction> {
    enroll(d, key(p), Limits::default(), a.as_ref(), "alice")
}
/// Every file of the archive except reader pins and locks.
fn tree(d: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(r: &Path, d: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(r).unwrap().to_path_buf();
            if rel.starts_with("pins") || rel.to_string_lossy().ends_with(".lock") { continue; }
            if p.is_dir() { walk(r, &p, out) } else { out.insert(rel, fs::read(&p).unwrap()); }
        }
    }
    let mut m = BTreeMap::new();
    walk(d, d, &mut m);
    m
}

/// Enrollment trusts the verified state and changes no archive byte; leaving
/// restores the very same files (§17.11).
#[test]
fn enroll_and_leave_change_no_archive_byte() {
    for p in PROFILES {
        let t = Temp::new(&format!("enroll-{p:?}"));
        let d = t.0.join("a");
        let mut live = fill(&standard(&d, p));
        let m = Arc::new(MemoryAnchor::default());
        let a: Shared = m.clone();
        let before = tree(&d);
        let r = do_enroll(&d, p, &a).unwrap();
        let line = r.to_string();
        assert!(line.contains("alice") && line.contains("enrollment") && line.starts_with("20") && !line.contains('\n'), "{line}");
        assert!(matches!(&r.action, PolicyChange::Enrolled { state, resumed: false } if *state == anchored(&d, &a)));
        exact(&d, &a, "enroll");
        let mut after = tree(&d);
        assert_eq!(after.remove(Path::new(POLICY_NAME)).unwrap(), encode_policy(&root(&d).archive_id));
        assert_eq!(before, after, "{p:?}: enrollment changed the archive");
        assert!(Archive::open(&d, key(p), Limits::default()).is_err());
        check(&d, p, &a, &live, "enrolled");
        assert!(do_enroll(&d, p, &a).is_err(), "enrolled twice");
        // it is a full HARDENED archive
        let ar = open(&d, p, &a).unwrap();
        ar.put("more", 4, &mut &b"more"[..]).unwrap();
        ar.compact(false).unwrap();
        exact(&d, &a, "compact");
        live.push(("more".into(), b"more".to_vec()));
        let before = tree(&d);
        let o = OpenOptions { key: key(p), anchor: Some(a.clone()), ..Default::default() };
        let r = leave_hardened(&d, o, "bob").unwrap();
        assert_eq!(r.action, PolicyChange::Left { checked: true });
        let after = tree(&d);
        assert_eq!(before.len(), after.len() + 1);
        assert!(after.iter().all(|(k, v)| before[k] == *v), "{p:?}: leaving changed the archive");
        let s = Archive::open(&d, key(p), Limits::default()).unwrap();
        for (k, v) in &live { assert!(read(&s, k).unwrap() == *v) }
        assert!(s.verify().unwrap().ok());
        // the anchor keeps its state: opening with it is not silently accepted
        assert!(matches!(kind(&open(&d, p, &a).err().unwrap()), PolicyError::Rollback(_)));
        assert!(leave_hardened(&d, OpenOptions::default(), "bob").is_err(), "left twice");
        // unchanged since: enrolling again is the same state
        assert!(matches!(do_enroll(&d, p, &a).unwrap().action, PolicyChange::Enrolled { resumed: true, .. }));
        check(&d, p, &a, &live, "enrolled again");
    }
}

#[test]
fn enrollment_is_refused_without_verification_or_operator() {
    for p in PROFILES {
        let t = Temp::new(&format!("refuse-{p:?}"));
        let d = t.0.join("a");
        let s = standard(&d, p);
        fill(&s);
        let m = Arc::new(MemoryAnchor::default());
        let a: Shared = m.clone();
        let id = root(&d).archive_id;
        for op in ["", "  "] { assert!(enroll(&d, key(p), Limits::default(), a.as_ref(), op).is_err()) }
        let wrong = if p == Profile::Secure { None } else { Some(KEY) };
        assert!(enroll(&d, wrong, Limits::default(), a.as_ref(), "op").is_err());
        // an outage enrolls nothing
        m.set_unavailable(true);
        assert!(do_enroll(&d, p, &a).is_err());
        m.set_unavailable(false);
        // damage that parity can still repair is damage
        let b = gen_dir(&d, 0).join("frames/blob-00.stash");
        let good = fs::read(&b).unwrap();
        let mut bad = good.clone();
        bad[64 + 30] ^= 1;
        fs::write(&b, bad).unwrap();
        assert!(do_enroll(&d, p, &a).is_err(), "damaged archive enrolled");
        assert_eq!(a.load(&id), Err(AnchorError::NotFound));
        assert!(!is_hardened(&d).unwrap());
        fs::write(&b, good).unwrap();
        // another state is anchored already
        let _ = do_enroll(&d, p, &a).unwrap();
        let _ = leave_hardened(&d, OpenOptions::default(), "op").unwrap();
        s.put("changed", 1, &mut &b"c"[..]).unwrap();
        let old = anchored(&d, &a);
        assert!(matches!(kind(&do_enroll(&d, p, &a).unwrap_err()), PolicyError::AnchorRequired(_)));
        assert_eq!(anchored(&d, &a), old);
        assert!(!is_hardened(&d).unwrap());
    }
}

/// The marker is not written when the answer of `create` is lost; repeating the
/// enrollment completes it. A torn manifest tail is settled first.
#[test]
fn an_interrupted_enrollment_is_resumed() {
    struct Lost(MemoryAnchor);
    impl GenerationAnchor for Lost {
        fn create(&self, a: &Anchor) -> Result<(), AnchorError> {
            self.0.create(a)?;
            Err(AnchorError::Unavailable("lost answer".into()))
        }
        fn load(&self, id: &[u8; 32]) -> Result<Anchor, AnchorError> { self.0.load(id) }
        fn advance(&self, p: &Anchor, n: &Anchor) -> Result<(), AnchorError> { self.0.advance(p, n) }
    }
    for p in PROFILES {
        let t = Temp::new(&format!("resume-{p:?}"));
        let d = t.0.join("a");
        let live = fill(&standard(&d, p));
        let man = gen_dir(&d, 0).join("manifest.jsonl");
        let good = fs::read(&man).unwrap();
        fs::write(&man, [&good[..], b"{\"seq\":\"99"].concat()).unwrap();
        let l = Lost(MemoryAnchor::default());
        assert!(enroll(&d, key(p), Limits::default(), &l, "op").is_err());
        assert_eq!(fs::read(&man).unwrap(), good, "torn tail");
        assert!(!is_hardened(&d).unwrap());
        Archive::open(&d, key(p), Limits::default()).unwrap();
        let a: Shared = Arc::new(l.0);
        assert!(matches!(kind(&open(&d, p, &a).err().unwrap()), PolicyError::Rollback(_)));
        assert!(matches!(do_enroll(&d, p, &a).unwrap().action, PolicyChange::Enrolled { resumed: true, .. }));
        check(&d, p, &a, &live, "resumed");
    }
}

/// With the anchor, leaving does not carry a rollback or unreported records
/// into the STANDARD archive.
#[test]
fn leaving_with_the_anchor_checks_the_archive() {
    for p in PROFILES {
        let t = Temp::new(&format!("leave-{p:?}"));
        let d = t.0.join("a");
        let m = Arc::new(MemoryAnchor::default());
        let a: Shared = m.clone();
        let ar = create(&d, p, &a);
        let live = fill(&ar);
        let before = anchored(&d, &a);
        let leave = || leave_hardened(&d, OpenOptions { key: key(p), anchor: Some(a.clone()), ..Default::default() }, "op");
        ar.put("ghost", 5, &mut &b"ghost"[..]).unwrap();
        let after = anchored(&d, &a);
        if p == Profile::Secure {
            let f = &alloc_files(&d)[1];
            let v = reserved(f);
            set_reserved(f, v - 1);
            assert!(matches!(kind(&leave().unwrap_err()), PolicyError::AllocatorRollback(_)));
            set_reserved(f, v);
        }
        m.set_unavailable(true);
        assert!(matches!(kind(&leave().unwrap_err()), PolicyError::Unavailable(_)));
        m.set_unavailable(false);
        // the anchor is ahead: a rollback
        m.set(Anchor { manifest_length: after.manifest_length + 1, ..after.clone() });
        assert!(matches!(kind(&leave().unwrap_err()), PolicyError::Rollback(_)));
        assert!(is_hardened(&d).unwrap());
        // a record that was never anchored is dropped
        m.set(Anchor { reservations: after.reservations.clone(), ..before });
        let _ = leave().unwrap();
        let s = Archive::open(&d, key(p), Limits::default()).unwrap();
        assert_eq!(s.snapshot().unwrap().len(), live.len());
        assert!(read(&s, "ghost").is_err() && s.verify().unwrap().ok());
    }
}

/// §13.6.1: a root beyond the anchor fails closed until an operator authorizes
/// the verified local generation.
#[test]
fn authorize_advances_only_to_a_verified_newer_generation() {
    for p in PROFILES {
        let t = Temp::new(&format!("auth-{p:?}"));
        let d = t.0.join("a");
        let m = Arc::new(MemoryAnchor::default());
        let a: Shared = m.clone();
        let ar = create(&d, p, &a);
        let live = fill(&ar);
        let auth = |op: &str| authorize_transition(&d, key(p), Limits::default(), a.as_ref(), op);
        assert!(auth("op").is_err(), "nothing leads the anchor");
        // the anchor was restored from a backup taken before the compaction
        let old = anchored(&d, &a);
        ar.compact(false).unwrap();
        let new = anchored(&d, &a);
        m.set(old.clone());
        assert!(matches!(kind(&open(&d, p, &a).err().unwrap()), PolicyError::Rollback(_)));
        assert!(auth("").is_err());
        let b = gen_dir(&d, 1).join("frames/blob-00.stash");
        let good = fs::read(&b).unwrap();
        let mut bad = good.clone();
        bad[64 + 30] ^= 1;
        fs::write(&b, bad).unwrap();
        assert!(matches!(kind(&auth("op").unwrap_err()), PolicyError::Rollback(_)), "damaged generation authorized");
        assert_eq!(anchored(&d, &a), old);
        fs::write(&b, good).unwrap();
        let r = auth("carol").unwrap();
        assert!(matches!(r.action, PolicyChange::Authorized { from: 0, .. }) && r.to_string().contains("carol"));
        assert_eq!(anchored(&d, &a), new);
        check(&d, p, &a, &live, "authorized");
        assert!(auth("op").is_err(), "authorized twice");
        // an older root is never authorized
        let mut r = root(&d);
        r.generation_id = 0;
        fs::write(d.join("root.current"), r.encode()).unwrap();
        assert!(auth("op").is_err());
        assert_eq!(anchored(&d, &a), new);
        if p == Profile::Secure {
            // nor a rolled back generation allocator
            let f = &alloc_files(&d)[0];
            open(&d, p, &a).unwrap().compact(false).unwrap();
            let now = anchored(&d, &a);
            m.set(Anchor { reservations: now.reservations.iter().map(|(k, v)| (*k, v + u64::from(k.0 == 0) * 5)).collect(), ..new.clone() });
            assert!(reserved(f) < m.load(&new.archive_id).unwrap().reservations[&(0, 0)]);
            assert!(auth("op").is_err());
        }
    }
}
