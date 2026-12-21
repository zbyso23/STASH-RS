//! Phase 3a: the Generation Anchor (SPEC §2.1.2) in the format of the Go reference.
use stash_rs::{core::sha256, hardened::*, wire::Root};
use std::{
    fs,
    path::{Path, PathBuf},
};

struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("f3a-{}-{s}", std::process::id()));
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
fn state(id: u8, generation_id: u64, manifest_length: u64, res: &[((u8, u8), u64)]) -> Anchor {
    let archive_id = [id; 32];
    Anchor {
        archive_id,
        generation_id,
        root_digest: sha256(&Root { archive_id, generation_id }.encode()),
        manifest_length,
        manifest_digest: sha256(&manifest_length.to_le_bytes()),
        reservations: res.iter().copied().collect(),
    }
}
const GO: [&[u8]; 2] = [include_bytes!("vectors/go_anchor/create.anchor"), include_bytes!("vectors/go_anchor/commit.anchor")];

#[test]
fn go_anchor_files_decode_and_encode_identically() {
    let root = Root::decode(include_bytes!("vectors/go_anchor/root.current")).unwrap();
    let states: Vec<_> = GO.iter().map(|b| Anchor::decode(b).unwrap()).collect();
    for (a, b) in states.iter().zip(GO) {
        assert_eq!(a.encode().unwrap(), b);
        assert_eq!((a.archive_id, a.generation_id), (root.archive_id, 0));
        assert_eq!(a.root_digest, sha256(&root.encode()));
        assert_eq!(a.reservations.keys().copied().collect::<Vec<_>>(), [(0, 0), (2, 0), (3, 0), (3, 1), (4, 0)]);
    }
    assert!(states[1].manifest_length > states[0].manifest_length);
    states[0].validate_advance(&states[1]).unwrap();
    assert_eq!(encode_policy(&root.archive_id), *include_bytes!("vectors/go_anchor/policy.hardened"));
}

#[test]
fn every_bit_and_every_truncation_is_rejected() {
    for b in GO {
        for i in 0..b.len() * 8 {
            let mut c = b.to_vec();
            c[i / 8] ^= 1 << (i % 8);
            assert!(Anchor::decode(&c).is_err(), "bit {i}");
        }
        for n in 0..b.len() {
            assert!(Anchor::decode(&b[..n]).is_err());
        }
        let mut c = b.to_vec();
        c.push(0);
        assert!(Anchor::decode(&c).is_err());
    }
}

#[test]
fn only_newer_states_advance() {
    let a = state(1, 5, 10, &[((0, 0), 6), ((2, 0), 100)]);
    let r = |g: u64, m: u64| [((0, 0), g), ((2, 0), m)];
    let ok = |n: &Anchor| a.validate_advance(n).is_ok();
    assert!(!ok(&a), "the same state");
    assert!(ok(&state(1, 5, 11, &r(6, 100))), "commit");
    assert!(ok(&state(1, 5, 11, &r(6, 200))), "commit and reservation");
    assert!(ok(&state(1, 5, 10, &r(6, 200))), "reservation");
    assert!(ok(&state(1, 300, 0, &r(301, 1))), "switch: non-consecutive id, a new manifest namespace");
    assert!(!ok(&state(1, 4, 99, &r(6, 100))), "older generation");
    assert!(!ok(&state(1, 5, 9, &r(6, 200))), "shorter manifest");
    assert!(!ok(&state(1, 5, 10, &r(7, 99))), "one reservation decreases");
    assert!(!ok(&state(1, 5, 11, &r(6, 99))), "a commit must not lower a reservation");
    assert!(!ok(&state(1, 6, 0, &r(5, 100))), "the generation allocator never decreases");
    assert!(!ok(&state(1, 5, 11, &[((0, 0), 6)])), "a reservation disappears");
    assert!(!ok(&state(2, 9, 99, &r(9, 999))), "another archive");
    let mut n = state(1, 5, 10, &r(6, 200));
    n.manifest_digest[0] ^= 1;
    assert!(!ok(&n), "same length, other digest");
    let mut n = state(1, 6, 0, &r(7, 1));
    n.root_digest[0] ^= 1;
    assert_eq!(a.validate_advance(&n), Err(AnchorError::Invalid), "a digest of another root");
}

fn provider(p: &dyn GenerationAnchor) {
    let s0 = state(7, 0, 0, &[]);
    assert_eq!(p.load(&s0.archive_id), Err(AnchorError::NotFound));
    let s1 = state(7, 0, 100, &[]);
    assert_eq!(p.advance(&s0, &s1), Err(AnchorError::NotFound));
    p.create(&s0).unwrap();
    assert_eq!(p.create(&s0), Err(AnchorError::Exists));
    p.advance(&s0, &s1).unwrap();
    assert_eq!(p.advance(&s0, &s1), Err(AnchorError::Stale), "replay");
    assert_eq!(p.advance(&s1, &s0), Err(AnchorError::NotNewer), "backwards");
    let s2 = state(7, 300, 0, &[]);
    p.advance(&s1, &s2).unwrap();
    assert_eq!(p.load(&s0.archive_id).unwrap(), s2);
    assert_eq!(p.load(&[8; 32]), Err(AnchorError::NotFound), "archives are separate");
}
#[test]
fn providers_compare_and_advance() {
    let t = Temp::new("providers");
    provider(&FileAnchor::open(&t.0.join("new/dir")).unwrap());
    let names: Vec<_> = fs::read_dir(t.0.join("new/dir")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.starts_with("07")).collect();
    assert_eq!(names.len(), 2, "the anchor and its lock, no temporary file: {names:?}");
    let m = MemoryAnchor::default();
    provider(&m);
    assert_eq!(m.advances(), 2);
}

/// Whatever is not a definite answer is an outage, never "no anchor".
#[test]
fn outage_and_damage_are_not_absence() {
    let t = Temp::new("outage");
    let p = FileAnchor::open(&t.0.join("trust")).unwrap();
    let a = state(9, 0, 0, &[]);
    p.create(&a).unwrap();
    let file = t.0.join("trust").join(format!("{}.anchor", "09".repeat(32)));
    let good = fs::read(&file).unwrap();
    let down = |ctx: &str| {
        for r in [p.load(&a.archive_id).map(|_| ()), p.create(&a), p.advance(&a, &state(9, 0, 1, &[]))] {
            assert!(matches!(r, Err(AnchorError::Unavailable(_))), "{ctx}: {r:?}");
        }
    };
    let mut bad = good.clone();
    bad[50] ^= 1;
    fs::write(&file, &bad).unwrap();
    down("damaged");
    fs::write(&file, b"").unwrap();
    down("empty");
    fs::write(&file, state(8, 0, 0, &[]).encode().unwrap()).unwrap();
    down("another archive's state");
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    down("not a file");
    #[cfg(unix)]
    {
        fs::remove_dir(&file).unwrap();
        std::os::unix::fs::symlink(t.0.join("nowhere"), &file).unwrap();
        down("dangling link");
    }
    fs::remove_dir_all(t.0.join("trust")).unwrap();
    down("directory gone");
    let m = MemoryAnchor::default();
    m.create(&a).unwrap();
    m.set_unavailable(true);
    assert!(matches!(m.load(&a.archive_id), Err(AnchorError::Unavailable(_))));
    m.set_unavailable(false);
    assert_eq!(m.load(&a.archive_id).unwrap(), a);
}

#[test]
fn concurrent_advances_have_one_winner() {
    let t = Temp::new("race");
    let p = FileAnchor::open(&t.0).unwrap();
    let a = state(3, 0, 0, &[]);
    p.create(&a).unwrap();
    let wins: usize = std::thread::scope(|s| {
        let hs: Vec<_> = (1..=8).map(|i| { let (p, a) = (&p, &a); s.spawn(move || p.advance(a, &state(3, 0, i, &[])).is_ok() as usize) }).collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(wins, 1);
}

#[test]
fn policy_marker_fails_closed() {
    let t = Temp::new("policy");
    assert!(!is_hardened(&t.0).unwrap());
    write_policy(&t.0, &[5; 32]).unwrap();
    assert_eq!(fs::read(t.0.join(POLICY_NAME)).unwrap(), encode_policy(&[5; 32]));
    assert_eq!(fs::read_dir(&t.0).unwrap().count(), 1);
    assert!(is_hardened(&t.0).unwrap());
    fs::write(t.0.join(POLICY_NAME), b"garbage").unwrap();
    assert!(is_hardened(&t.0).unwrap());
    #[cfg(unix)]
    {
        fs::remove_file(t.0.join(POLICY_NAME)).unwrap();
        std::os::unix::fs::symlink("nowhere", t.0.join(POLICY_NAME)).unwrap();
        assert!(is_hardened(&t.0).unwrap(), "a dangling link must not look STANDARD");
    }
}

/// Live interchange with the Go CLI: `STASH_GO=/path/to/stash`.
#[test]
fn go_and_rust_share_one_anchor() {
    let Some(go) = std::env::var_os("STASH_GO") else {
        eprintln!("skipped: set STASH_GO");
        return;
    };
    let t = Temp::new("go");
    let run = |args: &[&str]| {
        let mut c = std::process::Command::new(&go);
        c.args(args).current_dir(&t.0).env_remove("STASH_KEY");
        // Go refuses a key for an unencrypted archive
        if args.contains(&"secure") {
            c.env("STASH_KEY", "07".repeat(32));
        }
        let o = c.output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let must = |args: &[&str]| { let (ok, e) = run(args); assert!(ok, "{args:?}: {e}") };
    let current = |a: &Path| Root::decode(&fs::read(a.join("root.current")).unwrap()).unwrap();
    fs::write(t.0.join("f"), vec![3; 30_000]).unwrap();
    for (n, flags) in [("plain", &["-profile", "fast", "-blobs", "3"][..]), ("secure", &["-profile", "secure", "-blobs", "3", "-parity", "xor", "-k", "2"])] {
        let arch = t.0.join(n);
        let mut c = vec!["create", "-anchor", "trust"];
        c.extend_from_slice(flags);
        c.push(n);
        must(&c);
        let p = FileAnchor::open(&t.0.join("trust")).unwrap();
        // every state Go stores is the state Rust computes from the archive
        for step in [&["put", "-q", "-anchor", "trust", n, "f"][..], &["put", "-q", "-as", "g", "-anchor", "trust", n, "f"], &["rm", "-anchor", "trust", n, "g"], &["compact", "-anchor", "trust", n]] {
            must(step);
            let root = current(&arch);
            assert_eq!(p.load(&root.archive_id).unwrap(), capture(&arch, &root).unwrap(), "{n} {step:?}");
            assert_eq!(verify_local(&arch, &p, &root.archive_id).unwrap(), LocalState::Exact);
        }
        // an anchor created by Rust is accepted by Go, for reading and writing
        let root = current(&arch);
        let mine = format!("rust-{n}");
        let r = FileAnchor::open(&t.0.join(&mine)).unwrap();
        r.create(&capture(&arch, &root).unwrap()).unwrap();
        must(&["verify", "-anchor", &mine, n]);
        must(&["put", "-q", "-as", "h", "-anchor", &mine, n, "f"]);
        assert_eq!(r.load(&root.archive_id).unwrap(), capture(&arch, &root).unwrap());
        // the first anchor is now behind the archive's manifest: an unanchored tail
        assert_eq!(verify_local(&arch, &p, &root.archive_id).unwrap(), LocalState::UnanchoredTail);
        // Rust ahead of the archive: Go sees the rollback
        let a = r.load(&root.archive_id).unwrap();
        let ahead = Anchor { manifest_length: a.manifest_length + 1, ..a.clone() };
        r.advance(&a, &ahead).unwrap();
        assert!(!run(&["ls", "-anchor", &mine, n]).0);
    }
}
