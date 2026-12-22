#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 3b: HARDENED creation and authoritative open (SPEC §2.1.2.1, §10.4.1,
//! §11.8, §13.6.1, §15A.2, the reader part of §17.11).
use stash_rs::{archive::*, hardened::*, profiles::*, rescue, wire::Root};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const KEY: [u8; 32] = [7; 32];
struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("f3b-{}-{s}", std::process::id()));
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
fn copy(a: &Path, b: &Path) {
    fs::create_dir_all(b).unwrap();
    for e in fs::read_dir(a).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() { copy(&e.path(), &b.join(e.file_name())) } else { fs::copy(e.path(), b.join(e.file_name())).unwrap(); }
    }
}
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
fn rollback<T>(r: std::io::Result<T>, ctx: &str) {
    match r {
        Ok(_) => panic!("{ctx}: accepted"),
        Err(e) => assert!(matches!(kind(&e), PolicyError::Rollback(_)), "{ctx}: {e}"),
    }
}
fn root(d: &Path) -> Root {
    Root::decode(&fs::read(d.join("root.current")).unwrap()).unwrap()
}
/// A HARDENED archive with objects: written under STANDARD, then anchored.
fn hardened(d: &Path, p: Profile, parity: Option<ProfileParity>) -> (Shared, Arc<MemoryAnchor>) {
    let (a, _) = Archive::create(d, CreateOptions { codecs: p.codecs(), blobs: 3, max_frame_size: 16 << 10, parity, fixed: false }, key(p), Limits::default()).unwrap();
    a.put("a", 3, &mut &b"one"[..]).unwrap();
    a.put("big", 50_000, &mut &vec![9u8; 50_000][..]).unwrap();
    let m = Arc::new(MemoryAnchor::default());
    m.create(&capture(d, &root(d)).unwrap()).unwrap();
    write_policy(d, &root(d).archive_id).unwrap();
    (m.clone(), m)
}
/// Remove the marker for one mutation through the STANDARD API.
fn as_standard(d: &Path, p: Profile, f: impl FnOnce(&Archive)) {
    let id = root(d).archive_id;
    fs::remove_file(d.join(POLICY_NAME)).unwrap();
    f(&Archive::open(d, key(p), Limits::default()).unwrap());
    write_policy(d, &id).unwrap();
}
const PROFILES: [Profile; 3] = [Profile::Baseline, Profile::Fast, Profile::Secure];

#[test]
fn create_is_anchored_from_generation_0() {
    for p in PROFILES {
        let t = Temp::new(&format!("create-{p:?}"));
        let d = t.0.join("a");
        let m = Arc::new(MemoryAnchor::default());
        let a: Shared = m.clone();
        let o = CreateOptions { codecs: p.codecs(), parity: Some(ProfileParity { scheme: 1, k: 2, m: 1 }), ..Default::default() };
        let (ar, _) = Archive::create_with(&d, o, key(p), Limits::default(), Some(a.clone())).unwrap();
        assert!(ar.snapshot().unwrap().is_empty() && ar.verify().unwrap().ok());
        let st = m.load(&root(&d).archive_id).unwrap();
        assert_eq!((st.generation_id, st.manifest_length), (0, 0));
        assert_eq!(st, capture(&d, &root(&d)).unwrap());
        assert_eq!(st.reservations.is_empty(), p != Profile::Secure);
        assert_eq!(fs::read(d.join(POLICY_NAME)).unwrap(), encode_policy(&st.archive_id));
        // no wire byte depends on the policy: without the marker it is a STANDARD archive
        assert!(info(&d).unwrap().hardened);
        as_standard(&d, p, |s| assert!(s.verify().unwrap().ok()));
        // the provider refuses a second creation; nothing becomes current then
        m.set_unavailable(true);
        let d2 = t.0.join("b");
        assert!(Archive::create_with(&d2, o, key(p), Limits::default(), Some(a.clone())).is_err());
        assert!(!d2.join("root.current").exists() && d2.join(POLICY_NAME).exists());
        // without an anchor state the interrupted creation is no archive
        m.set_unavailable(false);
        let e = open(&d2, p, &a).err().unwrap();
        assert!(matches!(kind(&e), PolicyError::Incomplete), "{e}");
    }
}

#[test]
fn anchored_open_reads_and_ignores_unanchored_bytes() {
    for p in PROFILES {
        let t = Temp::new(&format!("read-{p:?}"));
        let d = t.0.join("a");
        let (a, m) = hardened(&d, p, None);
        assert_eq!(read(&open(&d, p, &a).unwrap(), "a").unwrap(), b"one");
        // commits after the last anchor advance are not visible
        as_standard(&d, p, |s| {
            s.put("a", 3, &mut &b"two"[..]).unwrap();
            s.put("new", 3, &mut &b"new"[..]).unwrap();
            s.delete("big").unwrap();
        });
        let ar = open(&d, p, &a).unwrap();
        assert_eq!(read(&ar, "a").unwrap(), b"one", "{p:?}");
        assert_eq!(read(&ar, "big").unwrap().len(), 50_000);
        assert_eq!(ar.snapshot().unwrap().list().len(), 2);
        assert!(ar.verify().unwrap().ok(), "{p:?}");
        // not even garbage there matters
        let man = d.join("generation-0000000000000000/manifest.jsonl");
        let good = fs::read(&man).unwrap();
        let mut bad = good.clone();
        bad.extend_from_slice(b"garbage\n");
        fs::write(&man, &bad).unwrap();
        assert_eq!(read(&ar, "a").unwrap(), b"one");
        fs::write(&man, &good).unwrap();
        // the same open archive follows the anchor
        let old = m.load(&root(&d).archive_id).unwrap();
        m.advance(&old, &capture(&d, &root(&d)).unwrap()).unwrap();
        assert_eq!(read(&ar, "a").unwrap(), b"two");
        assert_eq!(ar.snapshot().unwrap().list().len(), 2);
    }
}

#[test]
fn rollback_and_tampering_fail_closed() {
    for p in PROFILES {
        let t = Temp::new(&format!("roll-{p:?}"));
        let d = t.0.join("a");
        let (a, m) = hardened(&d, p, None);
        let gen0 = t.0.join("gen0");
        copy(&d, &gen0);
        let man = d.join("generation-0000000000000000/manifest.jsonl");
        let good = fs::read(&man).unwrap();
        for (ctx, bytes) in [("truncated", good[..good.len() - 1].to_vec()), ("empty", vec![]), ("changed", { let mut b = good.clone(); b[5] ^= 1; b })] {
            fs::write(&man, bytes).unwrap();
            rollback(open(&d, p, &a), ctx);
        }
        fs::remove_file(&man).unwrap();
        rollback(open(&d, p, &a), "missing");
        fs::write(&man, &good).unwrap();
        open(&d, p, &a).unwrap();
        // the anchor lost its state, or is another one
        let other: Shared = Arc::new(MemoryAnchor::default());
        rollback(open(&d, p, &other), "no anchor state");
        // an outage is not a rollback, and never a downgrade
        let ar = open(&d, p, &a).unwrap();
        m.set_unavailable(true);
        for e in [open(&d, p, &a).err().unwrap(), ar.snapshot().err().unwrap(), ar.verify().err().unwrap()] {
            assert!(matches!(kind(&e), PolicyError::Unavailable(_)), "{e}");
        }
        m.set_unavailable(false);
        // the whole archive replaced by an older state
        let before = m.load(&root(&d).archive_id).unwrap();
        as_standard(&d, p, |s| { s.put("a", 3, &mut &b"two"[..]).unwrap(); });
        m.advance(&before, &capture(&d, &root(&d)).unwrap()).unwrap();
        assert_eq!(read(&open(&d, p, &a).unwrap(), "a").unwrap(), b"two");
        rollback(open(&gen0, p, &a), "namespace rolled back");
        // the local root ahead of the anchor may not advance trust
        as_standard(&d, p, |s| { s.compact(true).unwrap(); });
        assert!(root(&d).generation_id > 0);
        rollback(open(&d, p, &a), "root above the anchor");
    }
}

/// The root and the anchored digest must belong together (§11.8, §13.6.1).
#[test]
fn a_root_digest_mismatch_fails_closed() {
    for p in PROFILES {
        let t = Temp::new(&format!("digest-{p:?}"));
        let d = t.0.join("a");
        let (a, m) = hardened(&d, p, None);
        let good = m.load(&root(&d).archive_id).unwrap();
        let mut bad = good.clone();
        bad.root_digest[7] ^= 1;
        m.set(bad);
        let ar = Archive::open_with(&d, OpenOptions { key: key(p), anchor: Some(a.clone()), ..Default::default() });
        rollback(ar, "anchored digest of another root");
        m.set(good);
        let ar = open(&d, p, &a).unwrap();
        // the root of another archive, same generation
        let mut r = root(&d);
        let own = r.encode();
        r.archive_id[0] ^= 1;
        fs::write(d.join("root.current"), r.encode()).unwrap();
        rollback(ar.snapshot(), "foreign root, reader");
        rollback(ar.put("x", 1, &mut &b"x"[..]), "foreign root, writer");
        fs::write(d.join("root.current"), own).unwrap();
        assert_eq!(read(&ar, "a").unwrap(), b"one");
    }
}

/// A crash between the anchor's switch advance and the root replacement
/// (§13.6.1), and between Create and the first root write (§2.1.2.1).
#[test]
fn an_older_or_missing_root_needs_a_verified_anchored_generation() {
    for p in PROFILES {
        for parity in [None, Some(ProfileParity { scheme: 1, k: 2, m: 1 })] {
            let t = Temp::new(&format!("switch-{p:?}-{}", parity.is_some()));
            let d = t.0.join("a");
            let (a, m) = hardened(&d, p, parity);
            let old_root = fs::read(d.join("root.current")).unwrap();
            let before = m.load(&root(&d).archive_id).unwrap();
            as_standard(&d, p, |s| {
                s.put("a", 3, &mut &b"two"[..]).unwrap();
                s.compact(true).unwrap();
            });
            let new = root(&d);
            m.advance(&before, &capture(&d, &new).unwrap()).unwrap();
            let dest = d.join(format!("generation-{:016X}", new.generation_id));
            for (ctx, r) in [("older", Some(old_root.clone())), ("missing", None), ("damaged", Some(vec![0; 64])), ("short", Some(vec![1; 10]))] {
                let set = || match &r { Some(b) => fs::write(d.join("root.current"), b).unwrap(), None => { let _ = fs::remove_file(d.join("root.current")); } };
                set();
                let ar = open(&d, p, &a).unwrap_or_else(|e| panic!("{p:?} {ctx}: {e}"));
                assert_eq!(read(&ar, "a").unwrap(), b"two", "{ctx}");
                assert!(ar.verify().unwrap().ok());
                // a reader does not install the root
                assert_eq!(fs::read(d.join("root.current")).ok(), r, "{ctx}");
            }
            // the anchored generation damaged or gone: an incident, no fallback
            fs::write(d.join("root.current"), &old_root).unwrap();
            let blob = (0..3).map(|b| dest.join(format!("frames/blob-{b:02X}.stash"))).find(|b| fs::metadata(b).unwrap().len() > 64).unwrap();
            let good = fs::read(&blob).unwrap();
            let mut bad = good.clone();
            bad[64 + 30] ^= 1;
            fs::write(&blob, bad).unwrap();
            rollback(open(&d, p, &a), "damaged destination");
            fs::write(&blob, good).unwrap();
            open(&d, p, &a).unwrap();
            fs::rename(&dest, t.0.join("away")).unwrap();
            rollback(open(&d, p, &a), "destination missing");
        }
    }
}

#[test]
fn policy_never_downgrades() {
    let p = Profile::Fast;
    let t = Temp::new("policy");
    let d = t.0.join("a");
    let (a, _) = hardened(&d, p, None);
    let with = |policy, anchor: Option<&Shared>| Archive::open_with(&d, OpenOptions { policy, anchor: anchor.cloned(), ..Default::default() });
    let required = |r: std::io::Result<Archive>, ctx: &str| { let e = r.err().expect(ctx); assert!(matches!(kind(&e), PolicyError::AnchorRequired(_)), "{ctx}: {e}") };
    required(Archive::open(&d, None, Limits::default()), "marker without anchor");
    required(with(Policy::Hardened, None), "HARDENED without anchor");
    required(with(Policy::Standard, None), "STANDARD expected");
    required(with(Policy::Standard, Some(&a)), "anchor with STANDARD");
    with(Policy::Hardened, Some(&a)).unwrap();
    // the marker removed: the anchor still knows the archive
    fs::remove_file(d.join(POLICY_NAME)).unwrap();
    rollback(with(Policy::Auto, Some(&a)), "marker removed");
    required(with(Policy::Hardened, None), "marker removed, HARDENED configured");
    // a STANDARD archive with an anchor that does not know it
    let s = t.0.join("standard");
    Archive::create(&s, CreateOptions::default(), None, Limits::default()).unwrap();
    required(Archive::open_with(&s, OpenOptions { anchor: Some(a.clone()), ..Default::default() }), "not enrolled");
    Archive::open_with(&s, OpenOptions { policy: Policy::Standard, ..Default::default() }).unwrap();
    // an archive that became HARDENED after it was opened
    let ar = Archive::open(&s, None, Limits::default()).unwrap();
    write_policy(&s, &root(&s).archive_id).unwrap();
    assert!(ar.snapshot().is_err() && ar.put("x", 1, &mut &b"x"[..]).is_err());
}

/// §11.8: raw recovery labels a generation authoritative only by the anchor.
#[test]
fn recovery_is_authoritative_only_by_the_anchor() {
    let p = Profile::Fast;
    let t = Temp::new("recover");
    let d = t.0.join("a");
    let (a, _) = hardened(&d, p, None);
    let run = |o: rescue::RecoverOptions| rescue::recover(&d, &o, Limits::default()).unwrap().authoritative;
    assert!(!run(Default::default()));
    let anchored = a.load(&root(&d).archive_id).unwrap().generation_id;
    assert!(run(rescue::RecoverOptions { anchored: Some(anchored), ..Default::default() }));
    assert!(!run(rescue::RecoverOptions { generation: Some(0), anchored: Some(anchored + 1), ..Default::default() }));
}
