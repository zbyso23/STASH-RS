#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! S2.4: `stash-rs` end-to-end (no Go needed). Go-vs-Rust CLI differential
//! testing lives in tools/interop/cli-diff.sh.
use std::{fs, path::PathBuf, process::Command};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_stash-rs"));
    c.env_remove("STASH_KEY").env_remove("STASH_POLICY");
    c
}
fn run(args: &[&str]) -> (i32, String, String) {
    let o = bin().args(args).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}
fn tmp(s: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("s2cli-{}-{s}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn cli_round_trip_all_profiles_and_damage_exit_code() {
    let t = tmp("rt");
    let data = t.join("data");
    fs::create_dir_all(data.join("d/e")).unwrap();
    fs::write(data.join("a.txt"), b"alpha\n").unwrap();
    fs::write(data.join("d/e/big.bin"), (0..200_000u32).map(|i| (i % 241) as u8).collect::<Vec<_>>()).unwrap();
    fs::write(data.join("d/empty"), b"").unwrap();
    let key = t.join("k.hex");
    assert_eq!(run(&["keygen", key.to_str().unwrap()]).0, 0);
    assert_ne!(run(&["keygen", key.to_str().unwrap()]).0, 0, "keygen never overwrites");
    let k = key.to_str().unwrap();
    for (name, flags) in [
        ("base", vec!["-profile", "baseline", "-blobs", "1"]),
        ("fast", vec!["-profile", "fast", "-frame-size", "64K"]),
        ("sec", vec!["-profile", "secure", "-key-file", k, "-blobs", "3", "-parity", "xor", "-k", "2", "-frame-size", "64K"]),
        ("custom", vec!["-hash", "blake3", "-compression", "zstd-dense", "-blobs", "4", "-parity", "rs", "-k", "2", "-m", "2", "-mode", "fixed", "-frame-size", "64K"]),
    ] {
        let a = t.join(name);
        let a = a.to_str().unwrap();
        let kf: Vec<&str> = if name == "sec" { vec!["-key-file", k] } else { vec![] };
        let with = |cmd: &str, rest: &[&str]| -> Vec<String> {
            let mut v = vec![cmd.to_string()];
            v.extend(kf.iter().map(|s| s.to_string()));
            v.extend(rest.iter().map(|s| s.to_string()));
            v
        };
        let r = |v: Vec<String>| run(&v.iter().map(String::as_str).collect::<Vec<_>>());
        let mut c = vec!["create"];
        c.extend(flags.iter());
        c.push(a);
        let (code, out, err) = run(&c);
        assert_eq!(code, 0, "{name}: {err}");
        assert!(out.contains("policy") && out.contains("STANDARD"), "{name}: {out}");
        assert_eq!(r(with("put", &["-q", a, data.to_str().unwrap()])).0, 0, "{name}");
        let (code, out, _) = r(with("ls", &[a]));
        assert_eq!((code, out.as_str()), (0, "data/a.txt\ndata/d/e/big.bin\ndata/d/empty\n"), "{name}");
        let got = t.join(format!("got-{name}"));
        assert_eq!(r(with("get", &["-o", got.to_str().unwrap(), a, "data/d/e/big.bin"])).0, 0, "{name}");
        assert_eq!(fs::read(&got).unwrap(), fs::read(data.join("d/e/big.bin")).unwrap(), "{name}");
        assert_eq!(r(with("rm", &[a, "data/a.txt"])).0, 0);
        assert_eq!(r(with("stat", &[a, "data/a.txt"])).0, 1, "{name}: deleted path");
        let (code, out, _) = r(with("verify", &[a]));
        assert_eq!(code, 0, "{name}: {out}");
        assert_eq!(r(with("compact", &[a])).0, 0, "{name}");
        let exp = t.join(format!("exp-{name}"));
        assert_eq!(r(with("export", &[a, exp.to_str().unwrap()])).0, 0);
        assert_eq!(fs::read(exp.join("data/d/e/big.bin")).unwrap(), fs::read(data.join("d/e/big.bin")).unwrap());
        assert!(!exp.join("data/a.txt").exists());
        // damage one payload byte of the current generation: verify exits 3
        let gen = fs::read_dir(a).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().into_string().unwrap()).filter(|n| n.starts_with("generation-")).max().unwrap();
        let blob = PathBuf::from(a).join(gen).join("frames/blob-00.stash");
        let mut b = fs::read(&blob).unwrap();
        b[64 + 100] ^= 0xff;
        fs::write(&blob, b).unwrap();
        let (code, out, _) = r(with("verify", &[a]));
        assert_eq!(code, 3, "{name}: {out}");
        assert!(out.contains("PROBLEMS FOUND"));
    }
    // usage and key errors
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["nosuch"]).0, 2);
    assert_eq!(run(&["ls", "-bogus", "x"]).0, 2);
    let (code, _, err) = run(&["ls", t.join("sec").to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("key"), "{err}");
    let (code, _, err) = run(&["ls", "-policy", "hardened", t.join("fast").to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    let _ = fs::remove_dir_all(&t);
}
