# 🌀 STASH-RS

**A native Rust implementation of STASH 2.0 — a resilient, transactional archive format built for integrity, recoverability and long-term storage.**

[![CI](https://github.com/zbyso23/STASH-RS/actions/workflows/ci.yml/badge.svg)](https://github.com/zbyso23/STASH-RS/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2021-CE422B?logo=rust&logoColor=white)
![Specification](https://img.shields.io/badge/STASH-R11-blue)
![Wire](https://img.shields.io/badge/wire-0x0006-blue)
![Platform](https://img.shields.io/badge/validated%20on-Linux-FCC624?logo=linux&logoColor=black)
![Status](https://img.shields.io/badge/status-active%20development-orange)

[Original STASH (Go)](http://github.com/zbyso23/STASH) · [Features](#-features) · [Build](#-build) · [CLI](#-command-line-interface) · [Testing](#-testing) · [Benchmarks](#-benchmarks)

---

## 📦 About

🌀 STASH-RS is an independent implementation of the original [STASH Go project](http://github.com/zbyso23/STASH), targeting the same **STASH 2.0 R11 specification and wire version `0x0006`**.

It combines transactional object storage, compression, authenticated encryption, erasure coding and archive maintenance in a single engine. The goal is to preserve the original on-disk format while providing a Rust-native library and command-line interface.

The implementation prioritizes explicit resource limits, predictable I/O, minimal dependencies and safe Rust. Performance-sensitive and system-library integrations are isolated from the archive core, which forbids `unsafe` code.

## ✨ Features

| Area | Capabilities |
| --- | --- |
| 📂 Archive storage | DATA and PACKED frames, small-object packing, streaming I/O, multi-blob storage |
| 📝 Transactions | Object versions, append, logical deletion, staged ADD transactions, commit/abort and manifest replay |
| 🔗 Manifests | Linked manifests, global sequence ordering and authenticated SECURE records |
| ⚡ Compression | STORE and Zstandard (ZSTD) |
| 🔍 Integrity | CRC32C, SHA-256, BLAKE3, structural and payload validation |
| 🔐 Encryption | AES-256-GCM, HMAC-SHA256, HKDF-SHA256 and durable identifier reservations |
| 🛡️ Recovery | XOR and systematic Reed–Solomon parity; damaged or lost frames are rebuilt while reading, by compaction, and by raw recovery without a manifest |
| 🧭 Virtual filesystem | Logical snapshots, listing, metadata, directory navigation, range reads and a read-only FUSE mount |
| ♻️ Maintenance | Online and repairing compaction, garbage collection, Emergency Pruning with health records |
| 🧠 Resource management | Bounded working buffers and shared resource controls in supported APIs |
| 🖥️ CLI | Go-compatible command names, key files, environment variable, flags and exit codes |
| 🦀 Library | Unified Rust API via `stash_rs::archive::Archive` |

HARDENED archives detect rollback with an external generation anchor. See [Project status](#-project-status).

## 🎛️ Archive profiles

| | BASELINE | FAST | SECURE |
| --- | --- | --- | --- |
| Primary purpose | Simple, portable storage | Efficient compressed storage | Authenticated encrypted storage |
| Default payload hash | SHA-256 | BLAKE3 | SHA-256 |
| Default compression | STORE | ZSTD / STORE | STORE |
| Default encryption | None | None | AES-256-GCM |
| STANDARD archives | Supported | Supported | Supported |

The profiles are presets, not a restriction on custom hash, compression and encryption combinations. Archives are interchangeable with the Go implementation for all STANDARD profiles and custom combinations. See the [roadmap and interoperability evidence](docs/ROADMAP_S2.md).

**STANDARD and HARDENED are security modes, distinct from the BASELINE, FAST and SECURE profiles.** HARDENED protects against rollback with an external generation anchor; see [Project status](#-project-status) for what is supported.

## 🧱 Architecture

```text
                  STASH-RS CLI
                       │
              archive::Archive
                       │
        ┌──────────────┼──────────────┐
        │              │              │
     BASELINE         FAST          SECURE
        └──────────────┼──────────────┘
                       │
        Wire format · Manifests · Transactions
        Streaming · Indexes · VFS · Recovery
        Compaction · Generation management
                       │
                  Archive files
```

- Rust 2021 edition; archive core uses `#![forbid(unsafe_code)]`.
- Optimized scalar SHA-256 and optional native x86-64 SHA-NI acceleration with runtime CPU detection.
- Optional system `libzstd` and OpenSSL `libcrypto` backends; no need to run the Go archivator for normal Rust archive operations.
- Independent golden-vector tools and the Go interoperability harness have their own requirements, separate from the archive core.

## 💻 Supported platforms

| Platform | Status |
| --- | --- |
| Linux x86-64 | Validated development target; CI runs the full and scalar test suites with Rust 1.97.0 |
| Linux ARM64 | Candidate for scalar builds; current full build and archive test matrix not confirmed |
| macOS | Not yet verified |
| Windows | Not yet verified; filesystem locking, durability and native-library integration require validation |

Linux is the recommended environment for building and testing. Scalar Rust code is designed for portability, but this does not imply that archive locking, recovery staging or durability semantics have been validated on every platform.

## 🔨 Build

### Prerequisites

- Rust and Cargo (CI uses Rust 1.97.0; no minimum supported version is declared).
- A native linker / C development toolchain.
- OpenSSL development libraries (`libcrypto`) and Zstandard development libraries (`libzstd`) for the full CLI.
- `fuse3` (`fusermount3`) at run time for `stash-rs mount`.
- Bash for the supplied test and benchmark scripts.

On Debian / Ubuntu, install the native build dependencies:

```bash
sudo apt update
sudo apt install build-essential libssl-dev libzstd-dev fuse3
```

Run the following commands from the STASH-RS crate root (the directory containing `Cargo.toml`).

### Full release build

```bash
cargo build --release --features crypto-system,zstd-system --bin stash-rs
```

The executable is available at:

```bash
./target/release/stash-rs help
```

### Minimal / scalar library build

Disable default features to build the scalar implementation without the optional system crypto and compression backends:

```bash
cargo build --release --no-default-features --lib
```

### Cargo features

| Configuration | Description |
| --- | --- |
| Default | Core archive implementation with CPU-detected SHA-NI acceleration (`hw-accel`) and the FUSE mount (`fuse`) |
| `--no-default-features` | Scalar-only core |
| `zstd-system` | System ZSTD backend |
| `crypto-system` | System OpenSSL cryptographic backend |
| `crypto-system,zstd-system` | Full profile engine and CLI build |

### Offline builds

All crates are vendored in `vendor/`, so a build needs only the toolchain and the native libraries:

```bash
cargo build --offline --release --features crypto-system,zstd-system --bin stash-rs
```

For manually installed offline toolchains whose executables cannot locate their sysroot:

```bash
export PATH="/path/to/rust/bin:$PATH"
export RUSTFLAGS="--sysroot /path/to/rust"
export RUSTDOCFLAGS="--sysroot /path/to/rust"
```

## ⌨️ Command-line interface

The `stash-rs` CLI mirrors the original Go reference interface, including key files, `STASH_KEY`, command flags and exit codes.

```bash
./target/release/stash-rs help
```

| Command | Purpose |
| --- | --- |
| `keygen` | Generate an archive encryption key |
| `create` | Create an archive |
| `info` | Display archive parameters (no key needed) |
| `put` | Store files, directories or stdin (`-`) |
| `get` | Write one object to stdout or a file |
| `export` | Export every live object |
| `ls` | List objects (`-pruned`: paths an emergency prune gave up) |
| `stat` | Show object versions |
| `rm` | Logically delete objects |
| `verify` | Read and check everything |
| `compact` | Copy live data into a new generation, repairing damage from parity |
| `gc` | Remove unused old generations |
| `health` | Show emergency prunes and UNRECOVERABLE data |
| `mount` | Mount a read-only snapshot (FUSE) |
| `reinit-alloc` | Re-initialize missing or corrupt allocator files |
| `enroll` | Make an archive HARDENED (`-anchor DIR -operator NAME`) |
| `leave-hardened` | Make a HARDENED archive STANDARD again |
| `authorize` | Accept a verified local generation that leads the anchor |
| `recover` | Raw recovery scan from the blob files, read-only |
| `salvage` | Recover the current versions into a new archive |

Exit codes: 0 ok, 1 error, 2 usage, 3 damage found.

```bash
stash-rs keygen archive.key
stash-rs create -profile secure -key-file archive.key -blobs 3 -parity xor -k 2 photos.stash
stash-rs put -key-file archive.key photos.stash ~/Photos
stash-rs verify -key-file archive.key photos.stash
```

If a blob is damaged or lost, reads go through parity and `verify` reports the
damage. `compact` makes the repair permanent.

Consult the CLI help for the exact argument order, flags and key-file options before operating on an archive. Do not infer destructive command syntax from another archiver.

## 🦀 Use as a Rust library

The entry point is `stash_rs::archive::Archive` (features `crypto-system,zstd-system`):

```rust,no_run
use stash_rs::archive::{Archive, CreateOptions, Limits};
use stash_rs::profiles::{Profile, ProfileParity};
use std::path::Path;

fn main() -> std::io::Result<()> {
    let dir = Path::new("demo.stash");
    let options = CreateOptions {
        codecs: Profile::Fast.codecs(),
        blobs: 3,
        parity: Some(ProfileParity { scheme: 1, k: 2, m: 1 }), // XOR 2+1
        ..Default::default()
    };
    let (archive, _loss_tolerant) = Archive::create(dir, options, None, Limits::default())?;

    let data = b"Hello STASH!";
    archive.put("hello.txt", data.len() as u64, &mut &data[..])?;

    let mut bytes = Vec::new();
    archive.snapshot()?.read_range("hello.txt", 0, data.len() as u64, &mut bytes)?;
    assert_eq!(bytes, data);
    Ok(())
}
```

Use a new archive path when running this example. For encrypted archives, prefer the high-level archive API rather than invoking low-level AEAD primitives directly. Never reuse an AES-GCM key/nonce pair.

## 🧪 Testing

### Standard test suite

```bash
bash tools/test.sh
```

### Full regression matrix

```bash
# Full backend configuration — debug and release
cargo test --offline --features crypto-system,zstd-system
cargo test --offline --release --features crypto-system,zstd-system

# Scalar-only configuration — debug and release
cargo test --offline --no-default-features
cargo test --offline --release --no-default-features
```

The same matrix runs in CI. Set `STASH_FUSE_TEST=1` to include the real FUSE mount
(needs `/dev/fuse` and `fusermount3`; otherwise that test does nothing). The supplied
regression helper can also be used:

```bash
bash tools/rs6-regression.sh
```

The repository includes golden vectors and regression fixtures; running the ordinary Rust suite does not require Go or Python. Independent oracle and fixture regeneration tools have separate requirements.

### Golden vectors

The independent generator in `tools/golden-gen` cross-checks Go fixtures and generated test data against the R11 specification:

```bash
cargo run --offline --manifest-path tools/golden-gen/Cargo.toml -- check
```

Use `-- write` only when intentionally regenerating fixtures. The generator is a separate crate using RustCrypto and reference BLAKE3, rather than the production STASH-RS implementations.

### Go reference interoperability

The S2 interoperability harness is located in `tools/interop/`. To build the Go CLI from public Git repositories, and compare with it:

```bash
tools/interop/build-go-git.sh /tmp/go
export STASH_GO=/tmp/go/stash
tools/interop/parity-read.sh /tmp/parity-read
```

Offline, from the reference source and vendored Go dependencies:

```bash
bash tools/interop/build-go.sh \
  ../reference/STASH-master.zip \
  ../reference/stash-vendor.zip \
  /tmp/go
```

Adjust the paths to your local reference archives and consult [docs/ROADMAP_S2.md](docs/ROADMAP_S2.md) for the corresponding interoperability procedures and evidence.

Additional independent wire and parity checks:

```bash
bash tools/verify-wire.sh /path/to/STASH-master.zip
bash tools/rs5-go.sh /path/to/STASH-master.zip
```

## 📊 Benchmarks

STASH-RS includes benchmark scripts for measuring individual algorithms and comparing selected operations with the original Go implementation.

| Script | Purpose |
| --- | --- |
| `tools/bench-cli.sh` | CLI against Go: time and memory, one large file and many small ones |
| `tools/minibench.sh` | Core Go/Rust performance laboratory |
| `tools/rs6-minibench.sh` | Profile and cryptographic primitive benchmarks |

```bash
bash tools/minibench.sh
bash tools/rs6-minibench.sh
```

Historical measurements and logs are available under `reports/`. For reproducible comparisons, record the CPU, OS, compiler versions, build features, native library versions, input size and data distribution. Compare release builds under equivalent conditions; system-library acceleration is not a pure Rust-versus-Go language comparison.

No universal performance advantage is claimed. Run the benchmarks on your own hardware.

## 🚧 Project status

**STANDARD and HARDENED archives are implemented end to end.**

- Done: writing, reading, recovery, compaction, garbage collection, Emergency Pruning, the FUSE mount and crash tests for STANDARD archives, checked against the Go implementation.
- HARDENED: `-anchor DIR` creates, reads and writes an archive, interchangeably with Go. Writes (`put`, `rm`) advance the anchor before they are reported. A compaction switches the anchor first, then `root.current`. `enroll` makes an existing archive HARDENED after verifying it completely, `leave-hardened` reverts that, and `authorize` accepts a verified newer generation when the anchor was restored from a backup. The anchor directory must lie on storage that cannot be rolled back together with the archive.
- Open work is listed in [TODO.md](TODO.md), test coverage of the specification in [SPEC §17 coverage](docs/SPEC17_COVERAGE.md).
- Cross-platform validation and an independent production security audit are not established by this README.

This is an actively developed archive engine. Keep independent backups and verify recovery on representative data before relying on it for irreplaceable files.

## 📚 Documentation

| Document | Contents |
| --- | --- |
| [TODO](TODO.md) | Open work |
| [Roadmap](docs/ROADMAP_S2.md) | Milestones, evidence and known limits |
| [SPEC_ADDON](SPEC_ADDON.md) | Rules for what the specification leaves open |
| [SPEC §17 coverage](docs/SPEC17_COVERAGE.md) | Conformance requirements and their tests |
| [Dependencies](docs/DEPENDENCIES.md) | Every crate and why it is used |
| [Early roadmap](docs/ROADMAP.md) | History up to RS.7 |
| [Archive core](docs/ARCHIVE_CORE.md) | Core storage and durability design |
| [Wire laboratory](docs/RS1B-F.md) | Wire validation and test methodology |
| [Unicode](docs/UNICODE.md) | Canonical paths and normalization compatibility |
| [Parity and recovery](docs/RS5.md) | Erasure coding and recovery contracts |
| [RS.6 audit](docs/RS6_FINAL_AUDIT.md) | Historical profile, resource and security audit |
| `reports/` | Regression logs and benchmark evidence |

Historical checkpoint documents describe the scope at the time they were written. The roadmap and TODO are current.

## 🤝 Original project

🌀 STASH-RS follows the specification and on-disk format of the original Go implementation:

**[STASH — original Go repository](http://github.com/zbyso23/STASH)**

The historical reference source archive used in the wire laboratory was identified by SHA-256 `0043e2594fa08b532a0d07129051583914061b5f30282f47a45349e370d53bae`.

---

**STASH-RS · Rust-native archive engineering · Integrity by design.**

## License

🌀 STASH-RS is open-source software licensed under the [MIT License](LICENSE).

**Author:** © 2025-2026 Zbigniew Lipka
