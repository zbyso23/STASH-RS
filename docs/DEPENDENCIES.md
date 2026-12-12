# Dependencies

Policy (user decision 2026-12-05): well-maintained crates.io dependencies and
system native libraries are allowed. The crate root keeps `#![forbid(unsafe_code)]`;
`unsafe` lives only in dependencies and the thin FFI crates under `crates/`.
Crates are vendored in `vendor/` (`.cargo/config.toml`) so `cargo --offline` builds work.

| Dependency | Version | Kind | Why |
|---|---|---|---|
| `blake3` | 1.x (see Cargo.lock) | crates.io | P3: keyed BLAKE3 MACs authenticating kvtab scratch blocks (Go uses zeebo/blake3 keyed the same way); SIMD speed for archive-scale scratch I/O |
| (transitive) `arrayvec`, `constant_time_eq`, `cfg-if`, `cpufeatures`, `cc`, `shlex`, `find-msvc-tools`, `libc`, `rustversion` | Cargo.lock | crates.io | dependencies of `blake3` (`cc` builds its assembly) |
| `serde_json` | 1.x (see Cargo.lock) | crates.io | P5: health records (`health/prune-*.jsonl`) are Go `encoding/json` lines; parsing them (and Go's record fields with unknown extras) without a hand-written JSON parser |
| (transitive) `serde`, `serde_core`, `serde_derive`, `syn`, `quote`, `proc-macro2`, `unicode-ident`, `itoa`, `memchr`, `zmij` | Cargo.lock | crates.io | dependencies of `serde_json` |
| `fuser` | 0.19 (see Cargo.lock) | crates.io | P6: FUSE session for `stash-rs mount` (SPEC §18.2); default features off (pure-Rust session over /dev/fuse, mounted with `fusermount3`); optional feature `fuse` |
| `signal-hook` | 0.4 (see Cargo.lock) | crates.io | P6: unmount cleanly on SIGINT/SIGTERM through its safe flag API; feature `fuse` |
| (transitive, `fuse`) `libc`, `nix`, `log`, `memchr`, `page_size`, `parking_lot`, `smallvec`, `bitflags`, `num_enum`, `ref-cast`, `signal-hook-registry`, `errno` and their proc-macro/build helpers | Cargo.lock | crates.io | dependencies of `fuser` / `signal-hook`; Windows-only crates are vendored but not built on Linux |
| libcrypto (OpenSSL 3) | system | native, feature `crypto-system` | AES-256-GCM, HMAC/HKDF (existing) |
| libzstd | system | native, feature `zstd-system` | Zstandard (existing) |
