# Dependencies

Policy (user decision 2026-12-05): well-maintained crates.io dependencies and
system native libraries are allowed. The crate root keeps `#![forbid(unsafe_code)]`;
`unsafe` lives only in dependencies and the thin FFI crates under `crates/`.
Crates are vendored in `vendor/` (`.cargo/config.toml`) so `cargo --offline` builds work.

| Dependency | Version | Kind | Why |
|---|---|---|---|
| `blake3` | 1.x (see Cargo.lock) | crates.io | P3: keyed BLAKE3 MACs authenticating kvtab scratch blocks (Go uses zeebo/blake3 keyed the same way); SIMD speed for archive-scale scratch I/O |
| (transitive) `arrayvec`, `constant_time_eq`, `cfg-if`, `cpufeatures`, `cc`, `shlex`, `find-msvc-tools`, `libc`, `rustversion` | Cargo.lock | crates.io | dependencies of `blake3` (`cc` builds its assembly) |
| libcrypto (OpenSSL 3) | system | native, feature `crypto-system` | AES-256-GCM, HMAC/HKDF (existing) |
| libzstd | system | native, feature `zstd-system` | Zstandard (existing) |
