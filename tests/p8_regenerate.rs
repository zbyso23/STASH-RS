//! P8: the golden vectors and generated tables are reproducible. Runs the
//! independent generator (tools/golden-gen, its own crate and lock file) in
//! check mode: it re-derives every Go fixture with its own encoders, then
//! regenerates tests/structured_golden.rs, tests/vectors/*_frame.bin,
//! tests/vectors/paths_spec.tsv, tests/vectors/scalars_spec.bin,
//! src/unicode15_tables.rs and tests/vectors/p8/* in memory and compares
//! them with the files in the repository byte for byte.
use std::process::Command;

#[test]
fn golden_vectors_regenerate_identically() {
    let root = env!("CARGO_MANIFEST_DIR");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let o = Command::new(cargo)
        .args(["run", "--offline", "--quiet", "--manifest-path", &format!("{root}/tools/golden-gen/Cargo.toml"), "--", "check", root])
        .env("CARGO_TARGET_DIR", format!("{root}/tools/golden-gen/target"))
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("0 different") && out.contains("0 mismatched"), "{out}");
}
