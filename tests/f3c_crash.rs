#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 3c/3d crash lab: `put`, `rm`, `compact` and `gc` on a HARDENED archive abort at every
//! durability boundary they cross (src/failpoint.rs), the anchor's own included.
//! After each crash: what the command reported is there, the next writer goes
//! on, no nonce was produced twice, and the Go reference agrees (`STASH_GO`).
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    path::Path,
    process::Command,
};

fn run(bin: &str, dir: &Path, key: bool, env: &[(&str, &str)], args: &[&str]) -> (Option<i32>, String, String) {
    let mut c = Command::new(bin);
    c.args(args).current_dir(dir).envs(env.iter().copied()).env_remove("STASH_KEY").env_remove("STASH_POLICY");
    if key { c.env("STASH_KEY", "7a".repeat(32)); }
    let o = c.output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}
fn data(i: usize, n: usize) -> Vec<u8> {
    let mut x = (i as u64 + 3).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

/// The reader pin of a crashed process expires after ten minutes (§13.1.1).
fn expire_pins(a: &Path) {
    for e in fs::read_dir(a.join("pins")).into_iter().flatten() {
        let e = e.unwrap().path();
        if e.extension().is_some_and(|x| x == "pin") { fs::remove_file(e).unwrap() }
    }
}

#[test]
fn a_crash_at_every_boundary_keeps_what_was_reported() {
    let rs = env!("CARGO_BIN_EXE_stash-rs");
    let go = std::env::var("STASH_GO").ok();
    let d = std::env::temp_dir().join(format!("f3crash-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("src")).unwrap();
    fs::create_dir_all(d.join("more")).unwrap();
    let mut content = BTreeMap::new();
    for (dir, i, n) in [("src", 0, 900), ("src", 1, 30_000), ("src", 2, 80_000), ("more", 3, 1_200), ("more", 4, 70_000), ("more", 5, 90_000)] {
        let b = data(i, n);
        fs::write(d.join(format!("{dir}/f{i}")), &b).unwrap();
        content.insert(format!("{dir}/f{i}"), b);
    }
    let mut seen_points = BTreeSet::new();
    let mut checked = 0;
    for (prof, key, flags) in [("secure", true, &["-parity", "xor", "-k", "2"][..]), ("fast", false, &[])] {
        let base = format!("base-{prof}");
        let mut c = vec!["create", "-anchor", "base-anc", "-profile", prof, "-blobs", "3", "-frame-size", "16K"];
        c.extend_from_slice(flags);
        c.push(&base);
        let nonces = format!("{base}.n");
        fs::write(d.join(&nonces), "").unwrap();
        let env = [("STASH_RS_NONCE_LOG", nonces.as_str())];
        assert_eq!(run(rs, &d, key, &env, &c).0, Some(0));
        let r = run(rs, &d, key, &env, &["put", "-q", "-anchor", "base-anc", &base, "src"]);
        assert_eq!(r.0, Some(0), "{}", r.2);
        // something to reclaim and to rewrite, and a retired generation for gc
        for args in [&["put", "-q", "-as", "src/f1", "-anchor", "base-anc", &base, "src/f1"][..], &["compact", "-keep-old", "-anchor", "base-anc", &base], &["put", "-q", "-as", "src/f0", "-anchor", "base-anc", &base, "src/f0"], &["put", "-q", "-as", "src/f2", "-anchor", "base-anc", &base, "src/f2"]] {
            let r = run(rs, &d, key, &env, args);
            assert_eq!(r.0, Some(0), "{args:?}: {}", r.2);
        }
        for op in [&["put", "-anchor", "anc", "arch", "more"][..], &["rm", "-anchor", "anc", "arch", "src/f1", "src/f2"], &["compact", "-anchor", "anc", "arch"], &["gc", "-anchor", "anc", "arch"]] {
            let fresh = || {
                for x in ["arch", "anc", "out"] { let _ = fs::remove_dir_all(d.join(x)); }
                for (a, b) in [(base.as_str(), "arch"), ("base-anc", "anc")] {
                    assert!(Command::new("cp").current_dir(&d).args(["-a", a, b]).status().unwrap().success());
                }
                fs::copy(d.join(&nonces), d.join("n")).unwrap();
            };
            // the boundaries the operation crosses
            fresh();
            let _ = fs::remove_file(d.join("log"));
            assert_eq!(run(rs, &d, key, &[("STASH_RS_FAILPOINT_LOG", "log")], op).0, Some(0));
            let mut hits = BTreeMap::<String, usize>::new();
            for l in fs::read_to_string(d.join("log")).unwrap().lines() { *hits.entry(l.into()).or_default() += 1; }
            let mut cases = vec![];
            for (name, n) in hits {
                for at in 1..=n {
                    // long runs: both ends are enough
                    if at <= 3 || at + 2 > n {
                        cases.push(format!("{name}:{at}"));
                        if name == "frame.write" || name == "manifest.append" { cases.push(format!("{name}:{at}:torn")); }
                    }
                }
                seen_points.insert(name);
            }
            for case in cases {
                let ctx = format!("{prof} {} {case}", op[0]);
                fresh();
                let (code, out, _) = run(rs, &d, key, &[("STASH_RS_FAILPOINT", &case), ("STASH_RS_NONCE_LOG", "n")], op);
                assert_eq!(code, None, "{ctx}: did not abort");
                // a reader needs no repair, and sees everything that was reported
                let (code, ls, e) = run(rs, &d, key, &[], &["ls", "-anchor", "anc", "arch"]);
                assert_eq!(code, Some(0), "{ctx}: reader: {e}");
                let live: BTreeSet<_> = ls.lines().map(str::to_string).collect();
                for l in out.lines().filter(|l| l.contains('\t')) {
                    assert!(live.contains(l.split('\t').next().unwrap()), "{ctx}: reported but lost: {l}");
                }
                for f in ["src/f0", "src/f1", "src/f2"] {
                    assert!(live.contains(f) || op[0] == "rm" && f != "src/f0", "{ctx}: {f} lost");
                }
                // the Go writer takes over from the same crash state
                if let Some(go) = &go {
                    for x in ["g-arch", "g-anc"] { let _ = fs::remove_dir_all(d.join(x)); }
                    for (a, b) in [("arch", "g-arch"), ("anc", "g-anc")] {
                        assert!(Command::new("cp").current_dir(&d).args(["-a", a, b]).status().unwrap().success());
                    }
                    let r = run(go, &d, key, &[], &["put", "-q", "-as", "probe", "-anchor", "g-anc", "g-arch", "src/f0"]);
                    assert_eq!(r.0, Some(0), "{ctx}: Go writer: {}", r.2);
                    let r = run(rs, &d, key, &[], &["verify", "-anchor", "g-anc", "g-arch"]);
                    assert_eq!(r.0, Some(0), "{ctx}: verify after Go: {}{}", r.1, r.2);
                }
                let r = run(rs, &d, key, &[("STASH_RS_NONCE_LOG", "n")], &["put", "-q", "-as", "probe", "-anchor", "anc", "arch", "src/f0"]);
                assert_eq!(r.0, Some(0), "{ctx}: next writer: {}", r.2);
                let r = run(rs, &d, key, &[], &["verify", "-anchor", "anc", "arch"]);
                assert_eq!(r.0, Some(0), "{ctx}: verify: {}{}", r.1, r.2);
                assert_eq!(run(rs, &d, key, &[], &["export", "-anchor", "anc", "arch", "out"]).0, Some(0), "{ctx}");
                for f in &live { assert!(fs::read(d.join("out").join(f)).unwrap() == content[f], "{ctx}: {f}"); }
                expire_pins(&d.join("arch"));
                // nothing but the current generation is left after a compaction
                let r = run(rs, &d, key, &[("STASH_RS_NONCE_LOG", "n")], &["compact", "-anchor", "anc", "arch"]);
                assert_eq!(r.0, Some(0), "{ctx}: compact: {}", r.2);
                let gens = fs::read_dir(d.join("arch")).unwrap().filter(|e| { let n = e.as_ref().unwrap().file_name().into_string().unwrap(); n.starts_with("generation-") || n.starts_with("retired-") }).count();
                assert_eq!(gens, 1, "{ctx}");
                if let Some(go) = &go {
                    let r = run(go, &d, key, &[], &["verify", "-anchor", "anc", "arch"]);
                    assert_eq!(r.0, Some(0), "{ctx}: Go verify: {}{}", r.1, r.2);
                }
                let log = fs::read_to_string(d.join("n")).unwrap();
                let mut seen = HashSet::new();
                for l in log.lines() { assert!(seen.insert(l), "{ctx}: nonce produced twice: {l}"); }
                assert_eq!(seen.is_empty(), !key);
                checked += 1;
            }
        }
    }
    for p in ["alloc.replace", "anchor.reserve", "anchor.reserved", "frame.write", "blob.sync", "manifest.append", "manifest.sync", "anchor.commit", "anchor.committed", "index.publish", "sweep.copy", "anchor.switch", "anchor.switched", "root.switch", "gc.retire", "gc.delete"] {
        assert!(seen_points.contains(p), "{p} was never crossed: {seen_points:?}");
    }
    eprintln!("{checked} crashes");
    assert!(checked > 100, "{checked}");
    fs::remove_dir_all(&d).unwrap();
}

/// STANDARD too: an attempt that crashed does not stop the GC of later compactions.
#[test]
fn an_aborted_compaction_is_removed_by_the_next_one() {
    let rs = env!("CARGO_BIN_EXE_stash-rs");
    let d = std::env::temp_dir().join(format!("f3aborted-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("f"), data(1, 50_000)).unwrap();
    for prof in ["fast", "secure"] {
        let key = prof == "secure";
        assert_eq!(run(rs, &d, key, &[], &["create", "-profile", prof, "-blobs", "3", prof]).0, Some(0));
        assert_eq!(run(rs, &d, key, &[], &["put", "-q", prof, "f"]).0, Some(0));
        for case in ["sweep.copy:1", "sweep.copy:1:torn", "root.switch:1", "alloc.replace:1"] {
            let (code, _, _) = run(rs, &d, key, &[("STASH_RS_FAILPOINT", case)], &["compact", prof]);
            assert_eq!(code, None, "{prof} {case}");
            expire_pins(&d.join(prof));
            let r = run(rs, &d, key, &[], &["compact", prof]);
            assert_eq!(r.0, Some(0), "{prof} {case}: {}", r.2);
            let gens = fs::read_dir(d.join(prof)).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("generation-")).count();
            assert_eq!(gens, 1, "{prof} {case}");
            assert_eq!(run(rs, &d, key, &[], &["verify", prof]).0, Some(0));
        }
    }
    fs::remove_dir_all(&d).unwrap();
}
