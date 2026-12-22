#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 3e crash lab: `create -anchor`, `enroll`, `leave-hardened` and
//! `authorize` abort at every durability boundary. Afterwards the archive is
//! STANDARD or HARDENED, never something in between that opens by accident, and
//! repeating the command completes it. With `STASH_GO` the actions of both
//! implementations are interchangeable.
use std::{
    collections::BTreeMap,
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

fn cp(d: &Path, a: &str, b: &str) {
    let _ = fs::remove_dir_all(d.join(b));
    if d.join(a).exists() { assert!(Command::new("cp").current_dir(d).args(["-a", a, b]).status().unwrap().success()) }
}

#[test]
fn a_crash_in_an_operator_action_can_be_repeated() {
    let rs = env!("CARGO_BIN_EXE_stash-rs");
    let d = std::env::temp_dir().join(format!("f3ecrash-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("f"), data(1, 60_000)).unwrap();
    let mut checked = 0;
    for (prof, key) in [("fast", false), ("secure", true)] {
        let ok = |args: &[&str]| { let r = run(rs, &d, key, &[], args); assert_eq!(r.0, Some(0), "{prof} {args:?}: {}", r.2); r.1 };
        for x in ["std", "none", "none-anc", "hard", "hard-anc", "lag", "lag-anc"] { let _ = fs::remove_dir_all(d.join(x)); }
        ok(&["create", "-profile", prof, "-blobs", "2", "-parity", "xor", "-k", "1", "std"]);
        ok(&["put", "-q", "std", "f"]);
        cp(&d, "std", "hard");
        ok(&["enroll", "-operator", "op", "-anchor", "hard-anc", "hard"]);
        cp(&d, "hard", "lag");
        cp(&d, "hard-anc", "lag-anc"); // the anchor stays behind the compaction
        cp(&d, "hard-anc", "tmp-anc");
        ok(&["compact", "-anchor", "tmp-anc", "lag"]);
        let create = ["create", "-anchor", "anc", "-profile", prof, "-blobs", "2", "-parity", "xor", "-k", "1", "arch"];
        for (name, arch, anc, args) in [
            ("create", "none", "none-anc", &create[..]),
            ("enroll", "std", "none-anc", &["enroll", "-operator", "op", "-anchor", "anc", "arch"]),
            ("leave", "hard", "hard-anc", &["leave-hardened", "-operator", "op", "-anchor", "anc", "arch"]),
            ("authorize", "lag", "lag-anc", &["authorize", "-operator", "op", "-anchor", "anc", "arch"]),
        ] {
            let fresh = || { cp(&d, arch, "arch"); cp(&d, anc, "anc"); };
            fresh();
            let _ = fs::remove_file(d.join("log"));
            assert_eq!(run(rs, &d, key, &[("STASH_RS_FAILPOINT_LOG", "log")], args).0, Some(0), "{prof} {name}");
            let mut hits = BTreeMap::<String, usize>::new();
            for l in fs::read_to_string(d.join("log")).unwrap().lines() { *hits.entry(l.into()).or_default() += 1; }
            let need = match name { "create" => &["create.policy", "create.anchor", "create.root"][..], "enroll" => &["enroll.anchor", "enroll.policy"], "leave" => &["policy.remove"], _ => &["authorize.anchor"] };
            for n in need { assert!(hits.contains_key(*n), "{name}: {n} not crossed: {hits:?}") }
            for (point, n) in hits { for at in 1..=n {
                let ctx = format!("{prof} {name} {point}:{at}");
                fresh();
                assert_eq!(run(rs, &d, key, &[("STASH_RS_FAILPOINT", &format!("{point}:{at}"))], args).0, None, "{ctx}");
                let ls = |a: &[&str]| run(rs, &d, key, &[], &[&["ls"], a, &["arch"]].concat());
                let (plain, anchored) = (ls(&[]), ls(&["-anchor", "anc"]));
                // never both: a policy is in force or it is not
                assert!(!(plain.0 == Some(0) && anchored.0 == Some(0)), "{ctx}");
                match name {
                    // complete once the anchor exists, otherwise no archive
                    "create" => {
                        assert_ne!(plain.0, Some(0), "{ctx}: opened as STANDARD");
                        if anchored.0 == Some(0) {
                            ok(&["put", "-q", "-anchor", "anc", "arch", "f"]);
                            ok(&["verify", "-anchor", "anc", "arch"]);
                        } else {
                            assert_ne!(point, "create.root", "{ctx}: {}", anchored.2);
                        }
                    }
                    "enroll" => { assert_eq!((plain.0, plain.1.trim()), (Some(0), "f"), "{ctx}"); ok(args); ok(&["verify", "-anchor", "anc", "arch"]); }
                    "leave" => { assert_eq!((anchored.0, anchored.1.trim()), (Some(0), "f"), "{ctx}: {}", anchored.2); ok(args); ok(&["verify", "arch"]); }
                    _ => { assert!(plain.0 != Some(0) && anchored.2.contains("rollback"), "{ctx}"); ok(args); ok(&["verify", "-anchor", "anc", "arch"]); }
                }
                checked += 1;
            }}
        }
    }
    eprintln!("{checked} crashes");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn operator_commands_match_go() {
    let Ok(go) = std::env::var("STASH_GO") else {
        eprintln!("skipped: set STASH_GO");
        return;
    };
    let rs = env!("CARGO_BIN_EXE_stash-rs").to_string();
    let d = std::env::temp_dir().join(format!("f3ego-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("f"), data(1, 60_000)).unwrap();
    for (prof, key) in [("fast", false), ("secure", true), ("baseline", false)] {
        for (a, b) in [(&rs, &go), (&go, &rs)] {
            let ok = |bin: &str, args: &[&str]| { let r = run(bin, &d, key, &[], args); assert_eq!(r.0, Some(0), "{prof} {bin} {args:?}: {}", r.2); r.1 };
            for x in ["arch", "anc", "old"] { let _ = fs::remove_dir_all(d.join(x)); }
            ok(b, &["create", "-profile", prof, "-blobs", "2", "arch"]);
            ok(b, &["put", "-q", "arch", "f"]);
            // same output, and the other implementation goes on
            let out = ok(a, &["enroll", "-operator", "op", "-anchor", "anc", "arch"]);
            assert!(out.starts_with("HARDENED: anchored generation 0, manifest length "), "{out}");
            ok(b, &["verify", "-anchor", "anc", "arch"]);
            cp(&d, "anc", "old");
            ok(b, &["compact", "-anchor", "anc", "arch"]);
            cp(&d, "old", "anc");
            assert_ne!(run(b, &d, key, &[], &["ls", "-anchor", "anc", "arch"]).0, Some(0));
            assert_eq!(ok(a, &["authorize", "-operator", "op", "-anchor", "anc", "arch"]).trim(), "anchor advanced to the verified local state");
            ok(b, &["put", "-q", "-as", "g", "-anchor", "anc", "arch", "f"]);
            assert_eq!(ok(a, &["leave-hardened", "-operator", "op", "arch"]).trim(), "STANDARD: the archive no longer needs its anchor");
            ok(b, &["verify", "arch"]);
            ok(a, &["put", "-q", "-as", "h", "arch", "f"]);
            assert_eq!(ok(b, &["ls", "arch"]).split_whitespace().collect::<Vec<_>>(), ["f", "g", "h"]);
        }
    }
    fs::remove_dir_all(&d).unwrap();
}
