#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 3b on the command line. Apart from f3b_hardened_open.rs: a child process
//! inherits the archive locks of other test threads until it calls exec.
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        let p = std::env::temp_dir().join(format!("f3bcli-{}-{s}", std::process::id()));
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

fn cli(bin: &std::ffi::OsStr, dir: &Path, key: bool, args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new(bin);
    c.args(args).current_dir(dir).env_remove("STASH_KEY").env_remove("STASH_POLICY");
    if key { c.env("STASH_KEY", "07".repeat(32)); }
    let o = c.output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn command_line() {
    let t = Temp::new("cli");
    let rs = |args: &[&str]| cli(env!("CARGO_BIN_EXE_stash-rs").as_ref(), &t.0, false, args);
    let ok = |args: &[&str]| { let r = rs(args); assert_eq!(r.0, 0, "{args:?}: {}", r.2); r.1 };
    let no = |args: &[&str], want: &str| { let r = rs(args); assert!(r.0 == 1 && r.2.contains(want), "{args:?}: {r:?}") };
    assert!(ok(&["create", "arch", "-anchor", "anc"]).contains("HARDENED"));
    ok(&["ls", "arch", "-anchor", "anc"]);
    ok(&["ls", "arch", "-anchor", "anc", "-policy", "hardened"]);
    assert!(ok(&["verify", "-anchor", "anc", "arch"]).contains("result    OK"));
    no(&["ls", "arch"], "pass -anchor");
    no(&["health", "arch"], "pass -anchor");
    no(&["ls", "arch", "-policy", "hardened"], "anchor");
    no(&["ls", "arch", "-anchor", "other"], "rollback");
    no(&["ls", "arch", "-policy", "bogus"], "policy");
    no(&["create", "c", "-policy", "hardened"], "anchor");
    assert!(!t.0.join("c").exists());
    fs::write(t.0.join("f"), b"x").unwrap();
    no(&["put", "arch", "f"], "pass -anchor");
    ok(&["put", "-anchor", "anc", "arch", "f"]);
    no(&["compact", "arch"], "pass -anchor");
    ok(&["compact", "-anchor", "anc", "arch"]);
    ok(&["gc", "-anchor", "anc", "arch"]);
    assert!(ok(&["reinit-alloc", "-anchor", "anc", "arch"]).contains("nothing to do"));
    assert!(ok(&["recover", "arch"]).contains("not checked against the generation anchor"));
    assert!(ok(&["recover", "-anchor", "anc", "arch"]).contains("generation 1 (generation anchor)"));
    fs::remove_file(t.0.join("arch/policy.hardened")).unwrap();
    no(&["ls", "arch", "-anchor", "anc"], "rollback");
    no(&["ls", "arch", "-policy", "hardened"], "anchor");
    ok(&["create", "plain"]);
    ok(&["ls", "plain", "-policy", "standard"]);
    no(&["ls", "plain", "-anchor", "anc"], "STANDARD");
}

/// Live interchange with the Go CLI (`STASH_GO`).
#[test]
fn go_and_rust_open_each_others_hardened_archives() {
    let Some(go) = std::env::var_os("STASH_GO") else {
        eprintln!("skipped: set STASH_GO");
        return;
    };
    let t = Temp::new("go");
    let rs: std::ffi::OsString = env!("CARGO_BIN_EXE_stash-rs").into();
    fs::create_dir(t.0.join("src")).unwrap();
    for i in 0..6u8 { fs::write(t.0.join(format!("src/f{i}")), vec![i; 9_000 * i as usize]).unwrap(); }
    for (n, sec, flags) in [("fast", false, &["-profile", "fast"][..]), ("secure", true, &["-profile", "secure", "-parity", "xor", "-k", "2"]), ("base", false, &["-profile", "baseline", "-parity", "rs", "-k", "2", "-m", "1"])] {
        let must = |bin: &std::ffi::OsString, args: &[&str]| { let r = cli(bin, &t.0, sec, args); assert_eq!(r.0, 0, "{n} {args:?}: {}", r.2); r.1 };
        for (w, creator) in [("g", &go), ("r", &rs)] {
            let (arch, anc) = (format!("{n}-{w}"), format!("anc-{n}-{w}"));
            let mut c = vec!["create", "-anchor", &anc, "-blobs", "3"];
            c.extend_from_slice(flags);
            c.push(&arch);
            must(creator, &c);
            for step in [&["put", "-q", "-anchor", &anc, &arch, "src"][..], &["rm", "-anchor", &anc, &arch, "src/f1"], &["compact", "-anchor", &anc, &arch], &["put", "-q", "-as", "late", "-anchor", &anc, &arch, "src/f3"]] {
                // both implementations change the same archive in turn
                must(&go, step);
                if step[0] != "rm" { must(&rs, step); }
                must(&go, &["verify", "-anchor", &anc, &arch]);
                assert_eq!(must(&rs, &["ls", "-l", "-anchor", &anc, &arch]), must(&go, &["ls", "-l", "-anchor", &anc, &arch]), "{arch}");
                must(&rs, &["verify", "-anchor", &anc, &arch]);
            }
            let out = format!("out-{arch}");
            must(&rs, &["export", "-anchor", &anc, &arch, &out]);
            for f in ["f0", "f2", "f3", "f4", "f5"] {
                assert_eq!(fs::read(t.0.join(&out).join("src").join(f)).unwrap(), fs::read(t.0.join("src").join(f)).unwrap());
            }
        }
    }
}
