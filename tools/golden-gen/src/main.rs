//! stash-golden — P8 golden-vector generator for STASH-RS (SPEC §17.1).
//!
//! Independent of the production encoder: this crate does not depend on
//! stash-rs and implements every structure from SPEC.md with RustCrypto,
//! the reference BLAKE3 crate and its own CRC32C / GF(2^8) code.
//!
//!   stash-golden write [REPO]   regenerate every generated file in REPO
//!   stash-golden check [REPO]   regenerate in memory, cross-check against the
//!                               Go fixtures and compare with REPO byte for byte
//!
//! REPO defaults to the repository containing this tool. Generated files:
//! tests/structured_golden.rs, tests/vectors/*_frame.bin (from the Go
//! fixtures), tests/vectors/paths_spec.tsv, tests/vectors/scalars_spec.bin,
//! src/unicode15_tables.rs and tests/vectors/p8/*.
mod gocheck;
mod prim;
mod py_paths;
mod py_structured;
mod py_unicode;
mod spec17;
mod wire;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Default)]
pub struct Out(BTreeMap<String, Vec<u8>>);
impl Out {
    pub fn put(&mut self, rel: &str, bytes: Vec<u8>) {
        assert!(self.0.insert(rel.to_string(), bytes).is_none(), "{rel} generated twice");
    }
}

fn read(repo: &Path, rel: &str) -> Vec<u8> {
    std::fs::read(repo.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("check");
    let repo = args.get(2).map(PathBuf::from).unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    if !matches!(mode, "write" | "check") {
        eprintln!("usage: stash-golden write|check [REPO]");
        return ExitCode::from(2);
    }
    let original = read(&repo, "tests/vectors/original.json");
    let frame_json = read(&repo, "tests/vectors/frame-original.json");
    let seal_json = read(&repo, "tests/vectors/seal-original.json");
    let canonpath = read(&repo, "tests/vectors/canonpath-original.json");

    let checks = gocheck::run(
        &original,
        &frame_json,
        &seal_json,
        &String::from_utf8(read(&repo, "tests/vectors/rs5/cases.txt")).unwrap(),
        &String::from_utf8(read(&repo, "tests/vectors/rs5/matrix.txt")).unwrap(),
    );
    println!("cross-check against the Go fixtures: {} equal, {} different", checks.passed, checks.failed.len());
    for f in &checks.failed {
        println!("  DIFFERENT {f}");
    }

    let mut out = Out::default();
    py_structured::generate(&original, &frame_json, &seal_json, &mut out);
    py_paths::generate(&canonpath, &mut out);
    py_unicode::generate(&canonpath, &mut out);
    spec17::generate(&mut out);

    let mut bad = checks.failed.len();
    for (rel, bytes) in &out.0 {
        let path = repo.join(rel);
        if mode == "write" {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
                std::fs::write(&path, bytes).unwrap();
                println!("wrote {rel}");
            }
        } else if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
            println!("  MISMATCH {rel}");
            bad += 1;
        }
    }
    if mode == "check" {
        // no stale vector may remain in the P8 directory
        if let Ok(rd) = std::fs::read_dir(repo.join("tests/vectors/p8")) {
            for e in rd.flatten() {
                let rel = format!("tests/vectors/p8/{}", e.file_name().to_string_lossy());
                if !out.0.contains_key(&rel) {
                    println!("  STALE {rel}");
                    bad += 1;
                }
            }
        }
        println!("generated files: {} compared, {} mismatched", out.0.len(), bad - checks.failed.len());
    }
    if bad == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
