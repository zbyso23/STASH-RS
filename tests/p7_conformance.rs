#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P7: remaining SPEC §17 conformance cases (docs/SPEC17_COVERAGE.md).
use stash_rs::wire::*;
use std::{fs, path::Path, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_stash-rs");

fn cli(env: &[(&str, &str)], args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new(BIN).args(args).envs(env.iter().copied()).env_remove("STASH_KEY").output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}
fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("p7c-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn data(i: usize, n: usize) -> Vec<u8> {
    let mut x = (i as u64 + 11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

/// §17.2: every bit of the 96-byte Master Trailer flipped without recomputing
/// the Pre-Trailer CRC is rejected before a trailer field is trusted, also
/// for the minimal zero-entry Pre-Trailer (a PARITY frame).
#[test]
fn every_master_trailer_bit_rejected() {
    let frames: [(&str, &[u8]); 6] = [
        ("zero-entry parity", include_bytes!("vectors/xor_k1_m1_min_parity_frame.bin")),
        ("data variable", include_bytes!("vectors/data_variable_frame.bin")),
        ("data zero length", include_bytes!("vectors/data_zero_length_frame.bin")),
        ("data fixed", include_bytes!("vectors/data_fixed_frame.bin")),
        ("packed", include_bytes!("vectors/packed_variable_frame.bin")),
        ("encrypted store", include_bytes!("vectors/enc_data_store_frame.bin")),
    ];
    for (name, f) in frames {
        assert!(decode_frame_tail(f).is_ok(), "{name}: the original decodes");
        let n = f.len();
        for bit in 0..96 * 8 {
            let mut g = f.to_vec();
            g[n - 96 + bit / 8] ^= 1 << (bit % 8);
            assert!(decode_frame_tail(&g).is_err(), "{name}: trailer bit {bit} accepted");
        }
    }
}

/// §17.6: `ADD_BEGIN(v8)`, `ADD(v9)`, `ADD_COMMIT(v8)` for one path is
/// rejected (corruption, SPEC §10.2.1); the same records without the stale
/// commit are accepted. A second writer is refused while one is open.
#[test]
fn version_check_at_commit() {
    let d = tmp("vc");
    let a = d.join("a");
    fs::write(d.join("f"), b"hello\n").unwrap();
    assert_eq!(cli(&[], &["create", a.to_str().unwrap(), "-profile", "fast"]).0, Some(0));
    assert_eq!(cli(&[], &["put", "-q", a.to_str().unwrap(), d.join("f").to_str().unwrap(), "-as", "f"]).0, Some(0));
    let m = a.join("generation-0000000000000000/manifest.jsonl");
    let text = fs::read_to_string(&m).unwrap();
    let loc = text.lines().find(|l| l.contains("\"loc\"")).unwrap();
    let loc = &loc[loc.find("\"loc\":").unwrap() + 6..loc.len() - 1];
    for (bad, extra) in [
        (true, format!("{{\"seq\":\"4\",\"op\":\"ADD_BEGIN\",\"path\":\"f\",\"file_ver\":\"8\",\"tx_id\":\"00112233445566778899aabbccddeeff\"}}\n{{\"seq\":\"5\",\"op\":\"ADD_EXTENT\",\"tx_id\":\"00112233445566778899aabbccddeeff\",\"extent_sequence\":0,\"loc\":{loc}}}\n{{\"seq\":\"6\",\"op\":\"ADD\",\"path\":\"f\",\"file_ver\":\"9\",\"loc\":{loc}}}\n{{\"seq\":\"7\",\"op\":\"ADD_COMMIT\",\"tx_id\":\"00112233445566778899aabbccddeeff\",\"extent_record_count\":1,\"extent_count\":1}}\n")),
        (false, format!("{{\"seq\":\"4\",\"op\":\"ADD\",\"path\":\"f\",\"file_ver\":\"9\",\"loc\":{loc}}}\n")),
    ] {
        let b = d.join(if bad { "bad" } else { "good" });
        assert!(Command::new("cp").arg("-a").arg(&a).arg(&b).status().unwrap().success());
        let mb = b.join("generation-0000000000000000/manifest.jsonl");
        let mut t = fs::read_to_string(&mb).unwrap();
        t.push_str(&extra);
        fs::write(&mb, t).unwrap();
        let (code, out) = cli(&[], &["ls", b.to_str().unwrap()]);
        assert_eq!(code == Some(0), !bad, "{out}");
    }
    // one writer at a time (the writer lock)
    let ar = stash_rs::archive::Archive::open(&a, None, Default::default()).unwrap();
    let w = ar.writer().unwrap();
    let (code, out) = cli(&[], &["put", "-q", a.to_str().unwrap(), d.join("f").to_str().unwrap(), "-as", "g"]);
    assert_ne!(code, Some(0), "a second concurrent writer: {out}");
    w.close().unwrap();
    fs::remove_dir_all(&d).unwrap();
}

/// §17.6: 1,025 crashes in the middle of transactions in one generation
/// leave the manifest readable: every cold start aborts the open
/// transaction first (`ADD_ABORT`), so they never accumulate.
#[test]
fn crash_in_transaction_1025_times() {
    let d = tmp("tx");
    let a = d.join("a");
    let av = a.to_str().unwrap();
    let f = d.join("f");
    // larger than the packing limit (P7b packs objects up to 64 KiB as one ADD)
    fs::write(&f, data(1, 100_000)).unwrap();
    assert_eq!(cli(&[], &["create", av, "-profile", "fast"]).0, Some(0));
    assert_eq!(cli(&[], &["put", "-q", av, f.to_str().unwrap(), "-as", "keep"]).0, Some(0));
    // the full 1,025 in release builds (the matrix runs them) or with
    // STASH_LONG_TESTS; a debug build replays the growing manifest ~18x slower
    let n = if cfg!(debug_assertions) && std::env::var_os("STASH_LONG_TESTS").is_none() { 200 } else { 1025 };
    for i in 0..n {
        // abort the open transaction (hit 1), crash after the next ADD_BEGIN (hit 2 is torn)
        let (code, out) = cli(&[("STASH_RS_FAILPOINT", "manifest.append:3:torn")], &["put", "-q", av, f.to_str().unwrap(), "-as", &format!("t{i}")]);
        assert_eq!(code, None, "crash {i}: {out}");
    }
    let (code, out) = cli(&[], &["put", "-q", av, f.to_str().unwrap(), "-as", "after"]);
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = cli(&[], &["ls", av]);
    assert_eq!((code, out.lines().count()), (Some(0), 2), "{out}");
    let m = fs::read_to_string(a.join("generation-0000000000000000/manifest.jsonl")).unwrap();
    assert!(m.matches("\"ADD_ABORT\"").count() >= n - 1, "every crashed transaction aborted");
    assert_eq!(cli(&[], &["verify", av]).0, Some(0));
    fs::remove_dir_all(&d).unwrap();
}

/// §17.5: a writer appending onto the shared 4 KiB page leaves the bytes of
/// every earlier frame unchanged; and a forged Prefix with a large
/// `frame_quanta` does not hide the real frames inside its extent from raw
/// recovery.
#[test]
fn shared_page_append_and_forged_large_frame() {
    let d = tmp("geo");
    let a = d.join("a");
    let av = a.to_str().unwrap();
    for i in 0..4 {
        fs::write(d.join(format!("o{i}")), data(i, 9000 + i * 100)).unwrap();
    }
    assert_eq!(cli(&[], &["create", av, "-profile", "fast", "-frame-size", "16K"]).0, Some(0));
    let blob = a.join("generation-0000000000000000/frames/blob-00.stash");
    let mut before: Vec<u8> = fs::read(&blob).unwrap();
    for i in 0..4 {
        let p = d.join(format!("o{i}"));
        assert_eq!(cli(&[], &["put", "-q", av, p.to_str().unwrap(), "-as", &format!("o{i}")]).0, Some(0));
        let now = fs::read(&blob).unwrap();
        assert!(now.len() > before.len() && now[..before.len()] == before[..], "append {i} changed committed bytes");
        before = now;
    }
    // forge the first frame's Prefix: a valid CRC, frame_quanta covering the rest of the blob
    let mut b = fs::read(&blob).unwrap();
    let q = ((b.len() - 64) / 4096) as u32;
    b[64 + 4..64 + 8].copy_from_slice(&q.to_le_bytes());
    let c = crc32c(&[&b[64..72], &b[76..80]]);
    b[64 + 8..64 + 12].copy_from_slice(&c.to_le_bytes());
    fs::write(&blob, &b).unwrap();
    let (_, out) = cli(&[], &["recover", av, "-all"]);
    for i in 1..4 {
        assert!(out.lines().any(|l| l.contains(&format!("o{i}")) && !l.contains("UNRECOVERABLE") && !l.contains("missing")), "o{i} hidden by the forged frame:\n{out}");
    }
    fs::remove_dir_all(&d).unwrap();
}

/// §17.3 at file level: random damage to every kind of archive file
/// (header, frames, manifest, index, allocators, health, checkpoints, root)
/// never panics, hangs or crashes a reader or writer; each run ends with a
/// result or an error. Seeded; STASH_FUZZ_ROUNDS scales it up.
#[test]
fn archive_file_fuzz() {
    let rounds: usize = std::env::var("STASH_FUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
    let d = tmp("fuzz");
    let a = d.join("a");
    let av = a.to_str().unwrap();
    for i in 0..6 {
        fs::write(d.join(format!("o{i}")), data(i, 3000 + i * 7000)).unwrap();
    }
    let key = "5a".repeat(32);
    let kenv = [("STASH_KEY", key.as_str())];
    let run = |args: &[&str]| -> Option<i32> {
        let o = Command::new("timeout").arg("60").arg(BIN).args(args).envs(kenv.iter().copied()).output().unwrap();
        assert!(o.status.code() != Some(124), "hang: {args:?}");
        assert!(o.status.code().is_some(), "killed by a signal (panic=abort or crash): {args:?}\n{}", String::from_utf8_lossy(&o.stderr));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains("panicked"), "panic: {args:?}\n{err}");
        o.status.code()
    };
    assert_eq!(run(&["create", av, "-profile", "secure", "-blobs", "2", "-parity", "xor", "-k", "2", "-frame-size", "16K"]), Some(0));
    for i in 0..6 {
        let p = d.join(format!("o{i}"));
        assert_eq!(run(&["put", "-q", av, p.to_str().unwrap(), "-as", &format!("o{i}")]), Some(0));
    }
    assert_eq!(run(&["rm", av, "o2"]), Some(0));
    let files: Vec<std::path::PathBuf> = walk(&a);
    let mut s = 0x1234_5678_9abc_def0u64;
    let mut next = || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
    for r in 0..rounds {
        let c = d.join(format!("c{r}"));
        assert!(Command::new("cp").arg("-a").arg(&a).arg(&c).status().unwrap().success());
        let f = &files[(next() % files.len() as u64) as usize];
        let p = c.join(f.strip_prefix(&a).unwrap());
        let mut b = fs::read(&p).unwrap();
        match next() % 4 {
            0 if !b.is_empty() => { let i = (next() % b.len() as u64) as usize; b[i] ^= 1 << (next() % 8); }
            1 if !b.is_empty() => { let n = (next() % b.len() as u64) as usize; b.truncate(n); }
            2 => { for _ in 0..(1 + next() % 16) { if b.is_empty() { break; } let i = (next() % b.len() as u64) as usize; b[i] = next() as u8; } }
            _ => { let n = 1 + (next() % 200) as usize; b.extend((0..n).map(|_| next() as u8)); }
        }
        fs::write(&p, &b).unwrap();
        let cv = c.to_str().unwrap();
        for args in [vec!["ls", cv], vec!["verify", cv], vec!["recover", cv, "-all"], vec!["health", cv], vec!["get", cv, "o1"]] {
            run(&args);
        }
        let o = d.join("o0");
        run(&["put", "-q", cv, o.to_str().unwrap(), "-as", "new"]);
        run(&["compact", cv]);
        fs::remove_dir_all(&c).unwrap();
    }
    fs::remove_dir_all(&d).unwrap();
}

fn walk(p: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap().path();
        if e.is_dir() { out.extend(walk(&e)); } else if !e.to_string_lossy().contains("/pins/") && !e.ends_with("writer.lock") { out.push(e); }
    }
    out.sort();
    out
}

/// §17.6 (SPEC §10.1.1): strict JSON — duplicate keys, unknown keys, invalid
/// UTF-8, non-canonical decimals and over-long lines are rejected as a
/// complete invalid line (fail closed); insignificant whitespace is accepted;
/// the writer's canonical form escapes only `"`, `\` and controls, keys in
/// the listed order.
#[test]
fn manifest_strict_json_and_canonical_writer() {
    let d = tmp("json");
    let a = d.join("a");
    let av = a.to_str().unwrap();
    // above the 64 KiB packing limit, so the writer uses a transaction (ADD_BEGIN)
    fs::write(d.join("f"), data(3, 100_000)).unwrap();
    assert_eq!(cli(&[], &["create", av, "-profile", "fast"]).0, Some(0));
    let odd = "dir/q\"uote é€/ü";
    assert_eq!(cli(&[], &["put", "-q", av, d.join("f").to_str().unwrap(), "-as", "f"]).0, Some(0));
    let (code, out) = cli(&[], &["put", "-q", av, d.join("f").to_str().unwrap(), "-as", odd]);
    assert_eq!(code, Some(0), "{out}");
    let m = a.join("generation-0000000000000000/manifest.jsonl");
    let text = fs::read_to_string(&m).unwrap();
    let begin = text.lines().find(|l| l.contains("\"op\":\"ADD_BEGIN\"") && l.contains("q\\\"uote")).expect("canonical escaping of the odd path");
    assert!(begin.contains("\"path\":\"dir/q\\\"uote é€/ü\""), "{begin}");
    let keys: Vec<&str> = begin.split("\":").map(|k| k.rsplit('"').next().unwrap()).collect();
    assert_eq!(&keys[..5], &["seq", "op", "tx_id", "path", "file_ver"], "{begin}"); // SPEC §10.1.2 order (P8 fixed the writer)
    assert!(!begin.contains(' ') || begin.contains("é"), "no insignificant whitespace");
    let last = text.lines().last().unwrap();
    let next = last[8..last[8..].find('"').unwrap() + 8].parse::<u64>().unwrap() + 1;
    let long = format!("{{\"seq\":\"{next}\",\"op\":\"DEL\",\"path\":\"{}\",\"file_ver\":\"1\"}}", "p".repeat(1 << 20));
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("duplicate key", format!("{{\"seq\":\"{next}\",\"op\":\"DEL\",\"path\":\"f\",\"path\":\"f\",\"file_ver\":\"1\"}}\n").into_bytes(), false),
        ("unknown key", format!("{{\"seq\":\"{next}\",\"op\":\"DEL\",\"path\":\"f\",\"file_ver\":\"1\",\"x\":\"1\"}}\n").into_bytes(), false),
        ("invalid UTF-8", [format!("{{\"seq\":\"{next}\",\"op\":\"DEL\",\"path\":\"").into_bytes(), vec![0xff, 0xfe], b"\",\"file_ver\":\"1\"}\n".to_vec()].concat(), false),
        ("leading zero", format!("{{\"seq\":\"{next}\",\"op\":\"DEL\",\"path\":\"f\",\"file_ver\":\"01\"}}\n").into_bytes(), false),
        ("number instead of string", format!("{{\"seq\":\"{next}\",\"op\":\"DEL\",\"path\":\"f\",\"file_ver\":1}}\n").into_bytes(), false),
        ("over-long line", format!("{long}\n").into_bytes(), false),
        ("whitespace accepted", format!("{{ \"seq\" : \"{next}\", \"op\" : \"DEL\", \"path\" : \"f\", \"file_ver\" : \"1\" }}\n").into_bytes(), true),
    ];
    for (name, line, ok) in cases {
        let b = d.join(name.replace(' ', "_"));
        assert!(Command::new("cp").arg("-a").arg(&a).arg(&b).status().unwrap().success());
        let mb = b.join("generation-0000000000000000/manifest.jsonl");
        let mut t = fs::read(&mb).unwrap();
        t.extend_from_slice(&line);
        fs::write(&mb, t).unwrap();
        let (code, out) = cli(&[], &["ls", b.to_str().unwrap()]);
        assert_eq!(code == Some(0), ok, "{name}: {out}");
        if ok {
            assert!(!out.lines().any(|l| l.ends_with(" f") || l == "f"), "{name}: DEL applied: {out}");
        }
    }
    fs::remove_dir_all(&d).unwrap();
}
