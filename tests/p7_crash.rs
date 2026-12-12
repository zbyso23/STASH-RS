#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P7 crash lab (SPEC §17.6, §10.4.2): the CLI is run in a child process
//! that aborts at a named durability boundary (STASH_RS_FAILPOINT, see
//! src/failpoint.rs), optionally after a torn write. After every crash the
//! next writer recovers, the live state is a committed state with exact
//! contents, no AEAD nonce was ever produced twice (STASH_RS_NONCE_LOG,
//! torn writes included), verify is OK and GC leaves nothing behind.
use std::{collections::BTreeMap, fs, path::{Path, PathBuf}, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_stash-rs");

fn run(env: &[(&str, &str)], args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new(BIN).args(args).envs(env.iter().copied()).env("STASH_KEY", "7a".repeat(32)).output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}
fn data(i: usize, n: usize) -> Vec<u8> {
    let mut x = (i as u64 + 3).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}
fn copy(a: &Path, b: &Path) {
    assert!(Command::new("cp").arg("-a").arg(a).arg(b).status().unwrap().success());
}
fn live(a: &Path) -> BTreeMap<String, Vec<u8>> {
    let (_, out) = run(&[], &["ls", a.to_str().unwrap()]);
    let x = a.with_extension("x");
    let _ = fs::remove_dir_all(&x);
    run(&[], &["export", a.to_str().unwrap(), x.to_str().unwrap()]);
    out.lines().filter_map(|l| l.split_whitespace().last()).filter(|p| !p.starts_with("probe/")).map(|p| (p.to_string(), fs::read(x.join(p)).unwrap())).collect()
}

struct Case { op: &'static [&'static str], points: &'static [&'static str] }

#[test]
fn crash_at_every_boundary_class() {
    let d = std::env::temp_dir().join(format!("p7-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("src")).unwrap();
    fs::create_dir_all(d.join("more")).unwrap();
    let mut want = BTreeMap::new();
    for i in 0..10 {
        let b = data(i, 3000 + i * 11000);
        fs::write(d.join(format!("src/f{i}")), &b).unwrap();
        want.insert(format!("src/f{i}"), b);
    }
    let mut more = BTreeMap::new();
    for i in 0..3 {
        let b = data(50 + i, 70000);
        fs::write(d.join(format!("more/m{i}")), &b).unwrap();
        more.insert(format!("more/m{i}"), b);
    }
    let base = d.join("base");
    let b = base.to_str().unwrap();
    let nonces = d.join("nonces");
    let nl = nonces.to_str().unwrap();
    assert_eq!(run(&[("STASH_RS_NONCE_LOG", nl)], &["create", b, "-profile", "secure", "-blobs", "3", "-parity", "xor", "-k", "2", "-frame-size", "16K"]).0, Some(0));
    std::env::set_current_dir(&d).unwrap();
    assert_eq!(run(&[("STASH_RS_NONCE_LOG", nl)], &["put", "-q", b, "src"]).0, Some(0));
    let cases = [
        Case { op: &["put", "-q", "{A}", "more"], points: &["frame.write:1", "frame.write:1:torn", "frame.write:3", "blob.sync:1", "manifest.append:1:torn", "manifest.append:2", "manifest.sync:2", "index.publish:1", "alloc.replace:1"] },
        Case { op: &["rm", "{A}", "src/f2", "src/f7"], points: &["manifest.append:1:torn", "manifest.sync:1", "index.publish:1"] },
        Case { op: &["compact", "{A}"], points: &["alloc.replace:1", "sweep.copy:1:torn", "sweep.copy:9", "root.switch:1", "gc.retire:1", "gc.delete:1"] },
    ];
    let mut checked = 0;
    for c in &cases {
        for p in c.points {
            let a = d.join(format!("c-{}-{}", c.op[0], p.replace(':', "-")));
            copy(&base, &a);
            let n = a.with_extension("n");
            fs::copy(&nonces, &n).unwrap();
            let (av, nv) = (a.to_str().unwrap().to_string(), n.to_str().unwrap().to_string());
            let args: Vec<String> = c.op.iter().map(|x| x.replace("{A}", &av)).collect();
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let (code, out) = run(&[("STASH_RS_FAILPOINT", p), ("STASH_RS_NONCE_LOG", &nv)], &args);
            assert_eq!(code, None, "{p}: the child must abort at the failpoint: {out}");
            // recovery by the next writer
            let (code, out) = run(&[("STASH_RS_NONCE_LOG", &nv)], &["put", "-q", &av, "src/f0", "-as", "probe/after"]);
            assert_eq!(code, Some(0), "{p}: writer recovery: {out}");
            let (code, out) = run(&[], &["verify", &av]);
            assert_eq!(code, Some(0), "{p}: verify: {out}");
            // a committed state with exact contents: before ∪ (a part of) the operation
            let got = live(&a);
            for (k, v) in &got {
                assert_eq!(Some(v), want.get(k).or(more.get(k)), "{p}: content of {k}");
            }
            for k in want.keys() {
                assert!(got.contains_key(k) || c.op[0] == "rm" && (k == "src/f2" || k == "src/f7"), "{p}: {k} lost");
            }
            let log = fs::read_to_string(&n).unwrap();
            let mut seen = std::collections::HashSet::new();
            for l in log.lines() {
                assert!(seen.insert(l), "{p}: nonce produced twice: {l}");
            }
            assert_eq!(run(&[], &["gc", &av]).0, Some(0), "{p}: gc");
            assert!(!fs::read_dir(&a).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("retired-")), "{p}: GC leftovers");
            assert_eq!(run(&[], &["verify", &av]).0, Some(0), "{p}: verify after gc");
            checked += 1;
        }
    }
    assert_eq!(checked, 18);
    let _: PathBuf = d.clone();
    std::env::set_current_dir(std::env::temp_dir()).unwrap();
    fs::remove_dir_all(&d).unwrap();
}
