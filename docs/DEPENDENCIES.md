# Dependencies

Policy (user decision 2026-12-05): well-maintained crates.io dependencies and
system native libraries are allowed. The crate root keeps `#![forbid(unsafe_code)]`;
`unsafe` lives only in dependencies and the thin FFI crates under `crates/`.
Crates are vendored in `vendor/` (`.cargo/config.toml`) so `cargo --offline` builds work.

| Dependency | Version | Kind | Why |
|---|---|---|---|
| `blake3` | 1.x (see Cargo.lock) | crates.io | P3: keyed BLAKE3 MACs authenticating kvtab scratch blocks (Go uses zeebo/blake3 keyed the same way); SIMD speed for archive-scale scratch I/O. Since 2026-12-22 also payload hashes (`hw-accel`); without it the own portable code |
| (transitive) `arrayvec`, `constant_time_eq`, `cfg-if`, `cpufeatures`, `cc`, `shlex`, `find-msvc-tools`, `libc`, `rustversion` | Cargo.lock | crates.io | dependencies of `blake3` (`cc` builds its assembly) |
| `serde_json` | 1.x (see Cargo.lock) | crates.io | P5: health records (`health/prune-*.jsonl`) are Go `encoding/json` lines; parsing them (and Go's record fields with unknown extras) without a hand-written JSON parser |
| (transitive) `serde`, `serde_core`, `serde_derive`, `syn`, `quote`, `proc-macro2`, `unicode-ident`, `itoa`, `memchr`, `zmij` | Cargo.lock | crates.io | dependencies of `serde_json` |
| `fuser` | 0.19 (see Cargo.lock) | crates.io | P6: FUSE session for `stash-rs mount` (SPEC §18.2); default features off (pure-Rust session over /dev/fuse, mounted with `fusermount3`); optional feature `fuse` |
| `signal-hook` | 0.4 (see Cargo.lock) | crates.io | P6: unmount cleanly on SIGINT/SIGTERM through its safe flag API; feature `fuse` |
| (transitive, `fuse`) `libc`, `nix`, `log`, `memchr`, `page_size`, `parking_lot`, `smallvec`, `bitflags`, `num_enum`, `ref-cast`, `signal-hook-registry`, `errno` and their proc-macro/build helpers | Cargo.lock | crates.io | dependencies of `fuser` / `signal-hook`; Windows-only crates are vendored but not built on Linux |
| libcrypto (OpenSSL 3) | system | native, feature `crypto-system` | AES-256-GCM, HMAC/HKDF (existing) |
| libzstd | system | native, feature `zstd-system` | Zstandard (existing) |

## tools/golden-gen (P8, not linked into stash-rs)

The golden-vector generator is a separate crate with its own `Cargo.lock`; its
crates are vendored in the same `vendor/` directory. It must stay independent of
the production encoder (SPEC §17.1), so it uses other implementations of every
primitive.

| Dependency | Version | Why |
|---|---|---|
| `sha2`, `hmac`, `hkdf` | 0.10 / 0.12 / 0.12 | RustCrypto SHA-256, HMAC-SHA-256, HKDF-SHA-256 (production: own SHA-256, own HMAC/HKDF) |
| `aes-gcm` | 0.10 | RustCrypto AES-256-GCM (production: OpenSSL) |
| `blake3` | 1.x | reference BLAKE3 (production uses the same crate with `hw-accel`; the own portable code is compared with it in tests/rs6q_blake3_stream.rs) |
| `unicode-normalization` | =0.1.22 | Unicode 15.0.0 NFC/NFD, combining classes, compositions (replaces Python unicodedata) |
| `serde_json` (`preserve_order`) | 1.x | reads the Go fixture JSON in key order |
| (transitive) `aead`, `aes`, `cipher`, `ctr`, `ghash`, `polyval`, `universal-hash`, `digest`, `block-buffer`, `crypto-common`, `generic-array`, `typenum`, `inout`, `subtle`, `opaque-debug`, `cpufeatures` 0.2, `rand_core`, `getrandom` 0.2, `wasi`, `version_check`, `tinyvec`, `indexmap`, `hashbrown`, `foldhash` | see tools/golden-gen/Cargo.lock | dependencies of the above |

