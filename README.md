# 🌀 STASH-RS

**A native Rust implementation of STASH 2.0 — a resilient, transactional archive format built for integrity, recoverability and long-term storage.**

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
| 🛡️ Recovery | XOR and systematic Reed–Solomon parity, shard reconstruction and recovery discovery |
| 🧭 Virtual filesystem | Logical snapshots, listing, metadata, directory navigation and range reads |
| ♻️ Maintenance | Generation-based compaction, opaque frame relocation and garbage collection |
| 🧠 Resource management | Bounded working buffers and shared resource controls in supported APIs |
| 🖥️ CLI | Go-compatible command names, key files, environment variable, flags and exit codes |
| 🦀 Library | Unified Rust API via `stash_rs::archive::Archive` |

Some advanced maintenance and recovery paths remain under development. See [Project status](#-project-status) and the project audits for exact coverage.

## 🎛️ Archive profiles

| | BASELINE | FAST | SECURE |
| --- | --- | --- | --- |
| Primary purpose | Simple, portable storage | Efficient compressed storage | Authenticated encrypted storage |
| Default payload hash | SHA-256 | BLAKE3 | SHA-256 |
| Default compression | STORE | ZSTD / STORE | STORE |
| Default encryption | None | None | AES-256-GCM |
| STANDARD archives | Supported | Supported | Supported |

The profiles are presets, not a restriction on custom hash, compression and encryption combinations. The S2.4 implementation reports Go/Rust archive interchange for all STANDARD profiles and custom combinations. See [S2 roadmap and interoperability evidence](docs/ROADMAP_S2.md).

**STANDARD and HARDENED are security modes, distinct from the BASELINE, FAST and SECURE profiles.** HARDENED archives are currently refused by the unified API/CLI; experimental anchor components do not constitute full HARDENED support.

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
| Linux x86-64 | Validated development target; Rust 1.100.1 used for historical regression runs |
| Linux ARM64 | Candidate for scalar builds; current full build and archive test matrix not confirmed |
| macOS | Not yet verified |
| Windows | Not yet verified; filesystem locking, durability and native-library integration require validation |

Linux is the recommended environment for building and testing. Scalar Rust code is designed for portability, but this does not imply that archive locking, recovery staging or durability semantics have been validated on every platform.

## 🔨 Build

### Prerequisites

- Rust and Cargo (Rust 1.100.1 is the documented tested toolchain, not a declared minimum supported version).
- A native linker / C development toolchain.
- OpenSSL development libraries (`libcrypto`) and Zstandard development libraries (`libzstd`) for the full CLI.
- Bash for the supplied test and benchmark scripts.

On Debian / Ubuntu, install the native build dependencies:

```bash
sudo apt update
sudo apt install build-essential libssl-dev libzstd-dev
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
| Default | Core archive implementation with optional CPU-detected SHA-NI acceleration enabled by default |
| `--no-default-features` | Scalar-only core |
| `zstd-system` | System ZSTD backend |
| `crypto-system` | System OpenSSL cryptographic backend |
| `crypto-system,zstd-system` | Full profile engine and CLI build |

### Offline builds

Once the toolchain, required native libraries and any necessary Cargo inputs are available locally, add `--offline`:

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
| `info` | Display archive information |
| `put` | Store an object / new object version |
| `get` | Retrieve an object |
| `export` | Export archive contents |
| `ls` | List objects |
| `stat` | Inspect object metadata |
| `rm` | Logically delete an object |
| `verify` | Verify archive integrity |
| `compact` | Compact the archive into a new generation |
| `gc` | Collect eligible obsolete generations |

Consult the CLI help for the exact argument order, flags and key-file options before operating on an archive. Do not infer destructive command syntax from another archiver.

## 🦀 Use as a Rust library

The unified entry point for application integration is:

```rust
use stash_rs::archive::Archive;
```

For a minimal BASELINE example using the documented core API:

```rust
use stash_rs::{baseline::extract, core::create_snapshot};
use std::path::Path;

fn main() {
    let dir = Path::new("demo.stash");
    create_snapshot(dir, 1024, &[("hello.txt", b"Hello STASH!")]).unwrap();

    let mut bytes = Vec::new();
    extract(dir, "hello.txt", 4 * 1024 * 1024, 1000, &mut bytes).unwrap();
    assert_eq!(bytes, b"Hello STASH!");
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

The supplied regression helper can also be used:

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

The S2 interoperability harness is located in `tools/interop/`. To build the Go oracle using the reference source and vendored Go dependencies:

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
| `tools/minibench.sh` | Core Go/Rust performance laboratory |
| `tools/rs6-minibench.sh` | Profile and cryptographic primitive benchmarks |

```bash
bash tools/minibench.sh
bash tools/rs6-minibench.sh
```

Historical measurements and logs are available under `reports/`. For reproducible comparisons, record the CPU, OS, compiler versions, build features, native library versions, input size and data distribution. Compare release builds under equivalent conditions; system-library acceleration is not a pure Rust-versus-Go language comparison.

No universal performance advantage is claimed. Run the benchmarks on your own hardware.

## 🚧 Project status

**Current documented checkpoint: Session 2, S2.1–S2.4 — interoperable STANDARD writer, unified API and CLI.**

- STANDARD archive interchange with the original Go implementation is reported in the S2 documentation.
- HARDENED archives are not supported by the current unified CLI/API.
- Advanced compaction, GC, recovery, resource accounting and crash-consistency guarantees must be evaluated against the current roadmap and audit reports.
- Cross-platform validation and an independent production security audit are not established by this README.

This is an actively developed archive engine. Keep independent backups and verify recovery on representative data before relying on it for irreplaceable files.

## 📚 Documentation

| Document | Contents |
| --- | --- |
| [S2 roadmap](docs/ROADMAP_S2.md) | Current unified API, CLI and Go interoperability status |
| [Development roadmap](docs/ROADMAP.md) | Implementation history and remaining work |
| [Archive core](docs/ARCHIVE_CORE.md) | Core storage and durability design |
| [Wire laboratory](docs/RS1B-F.md) | Wire validation and test methodology |
| [Unicode](docs/UNICODE.md) | Canonical paths and normalization compatibility |
| [Parity and recovery](docs/RS5.md) | Erasure coding and recovery contracts |
| [RS.6 audit](docs/RS6_FINAL_AUDIT.md) | Historical profile, resource and security audit |
| `reports/` | Regression logs and benchmark evidence |

Historical checkpoint documents describe the scope at the time they were written. Use the S2 roadmap for the latest documented interoperability and CLI status.

## 🤝 Original project

🌀 STASH-RS follows the specification and on-disk format of the original Go implementation:

**[STASH — original Go repository](http://github.com/zbyso23/STASH)**

The historical reference source archive used in the wire laboratory was identified by SHA-256 `0043e2594fa08b532a0d07129051583914061b5f30282f47a45349e370d53bae`.

---

**STASH-RS · Rust-native archive engineering · Integrity by design.**

## License

🌀 STASH-RS is open-source software licensed under the [MIT License](LICENSE).

**Author:** © 2025-2026 Zbigniew Lipka
