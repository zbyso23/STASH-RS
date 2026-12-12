# STASH-RS — RS.1B–RS.1F / Wire Laboratory
Independent Rust implementation of STASH 2.0 R11, wire `0x0006`.
Reference: user-supplied STASH-master.zip, SHA-256 `0043e2594fa08b532a0d07129051583914061b5f30282f47a45349e370d53bae`.
Rust 2021, standard library only, `#![forbid(unsafe_code)]`.

## Run offline

```sh
bash tools/test.sh
```

All 30 Rust tests passed in debug and release on Rust 1.100.1, with no ignored tests; doctests ran but none are defined. The test corpus is included and requires neither Go nor Python at runtime. To regenerate and verify the live Go oracle (unmodified reference functions copied into isolated modules):

```sh
bash tools/verify-wire.sh /path/to/STASH-master.zip
```

Golden vectors (SPEC §17.1, P8): `tools/golden-gen` is an independent generator (its own crate, RustCrypto + reference BLAKE3, no stash-rs code). `cargo run --offline --manifest-path tools/golden-gen/Cargo.toml -- check` cross-checks it against the Go fixtures and compares every generated file (tests/vectors/p8, tests/structured_golden.rs, the canonical-path corpus, src/unicode15_tables.rs) byte for byte; `-- write` regenerates them. tests/p8_golden.rs checks the production encoders and decoders against the vectors; the former Python generators are retired.

The context oracle uses the Unicode 15.0 normalization package bundled with the local Go toolchain; it reports its dependency version explicitly. Exact STASH `x/text v0.20.0` and the complete Go archivator remain unavailable offline. See `docs/RS1B-F.md` and `docs/UNICODE.md` for the three observed strict-NFC versus stream-safe discrepancies.

For an offline Rust installation whose executable symlink cannot locate its sysroot automatically, set `PATH`, `RUSTFLAGS` and `RUSTDOCFLAGS` using the local installed toolchain prefix:

```sh
export PATH="/path/to/rust/bin:$PATH"
export RUSTFLAGS="--sysroot /path/to/rust"
export RUSTDOCFLAGS="--sysroot /path/to/rust"
```

## Scope
Header, geometry, prefix, trailer, reverse tail parser, outer CRC, plaintext entry lists, canonical Unicode paths, root, allocator-state and index codecs. Context validation covers frame geometry, group fields, basic placement and bounded index counts. Opaque encrypted tails can be checked for structure and CRC, not authenticated. No complete archive read/write, payload hash validation, compression, AEAD, durable allocation, manifest, recovery, or complete index reader yet. See roadmap and spec coverage. No format changes; original Go ZIP untouched.

### RS.1F follow-up
`wire::parse_plain_frame` performs integrated structural validation of an already buffered plaintext frame. Returned payload is borrowed and **not cryptographically verified**. See `docs/ROADMAP.md` and `reports/RS1F-followup-*.log`. RS.2 will add payload hashing and streaming I/O.

### RS.2 / RS.3 experimental archive core

```rust
use stash_rs::{core::create_snapshot, baseline::extract};
let dir = std::path::Path::new("demo.stash");
create_snapshot(dir, 1024, &[("hello.txt", b"Hello STASH!")]).unwrap();
let mut bytes = Vec::new();
extract(dir, "hello.txt", 4 * 1024 * 1024, 1000, &mut bytes).unwrap();
assert_eq!(bytes, b"Hello STASH!");
```

Fresh single-blob Linux snapshots and ADD/DEL extraction only. This is not complete BASELINE conformance; see `docs/ARCHIVE_CORE.md` for limits and test evidence.

### RS.2–3 hardening
`core::repair_manifest_tail(dir, frame_budget, max_records)` explicitly removes only a verified STANDARD manifest torn suffix. It uses the cooperating writer lock, checks all committed ADD references against intact blobs, and syncs any truncation. Complete malformed records and damaged blobs are refused. Call before clean append if necessary. No automatic blob repair or allocator repair. `tools/minibench.sh` and `reports/minibench*` contain the preceding Go/Rust benchmark laboratory. SHA-256 remains unchanged.

### RS.3–4 checkpoint
`baseline::list_objects` lists verified committed objects, `core::delete_object` appends a logical DEL. Transaction replay handles staged ADD operations; normal append remains single ADD. Full transaction writer and VFS remain future work.
SHA-256 uses the supplied optimized scalar and optional native x86-64 SHA-NI implementation in a local crate; core public API is unchanged. Build with `cargo test --offline --no-default-features` for a completely safe scalar-only build. Default build uses CPU detection. See reports/rs4* and docs/ROADMAP.md.

### RS.4B–4F experimental APIs

- `core::append_transaction(dir, path, length, reader, buffer_budget, max_records, batch_size)` explicitly writes an ADD transaction to a clean single-manifest BASELINE archive. `batch_size` 1..=4096. Frame bytes are flushed before manifest publication. `append_transaction_observed` exposes fault injection stages; `TransactionStaged` cancellation appends and flushes ABORT.
- `baseline::VfsSnapshot::open(dir, frame_budget, max_records)` captures a logical snapshot during a quiescent open. `generation_id()`, `manifest_length()`, `stat(path)`, `list()`, `children(prefix)`, `read_range(path, offset, length, writer)` use that snapshot, not subsequent manifest changes. Drop/reopen for refresh. Not a FUSE mount or reader lease. Callers must discard partial output on error.
- `baseline::list_children` and `baseline::extract_range` are one-shot helpers.
- Read-only linked manifests are merged in global sequence order using streaming SHA-256 verification and one lookahead line per active cursor. Writer operations still reject LINK_MANIFEST graphs. Limits and unresolved conformance items are in `docs/ROADMAP.md`.

### RS.5 parity core
`parity::Code` implements XOR and systematic Reed–Solomon; `parity::recover_group` reconstructs verified missing DATA/PACKED frames without modifying inputs. See `docs/RS5.md` for limits and golden-vector discrepancy. Run `bash tools/rs5-go.sh /path/to/STASH-master.zip` for isolated original Go parity comparison.

### RS.5D–5F experimental recovery
`core::create_parity_snapshot` creates a fresh single-frame-per-object STORE parity archive. `recovery::discover` inventories parity groups from supplied blobs, `recover_discovered` reconstructs missing DATA frames in memory, and `inventory_versions` / `salvage_version` report/export observed bytes of explicit versions (not committed/live or guaranteed complete). `parity::Code::reconstruct_stripes` provides bounded stripe arithmetic for verified canonical input streams. See `docs/RS5.md` for limits and provenance rules.

### RS.6 experimental FAST primitives
`cargo test --offline --features zstd-system` requires system libzstd development linker files. The default build does not link ZSTD. FAST DATA API is experimental and does not publish an archive. See docs/ROADMAP.md for limitations.

### Experimental SECURE primitives (RS.6E–6H)
`cargo test --offline --features crypto-system,zstd-system` requires system libcrypto and libzstd. `secure::open_frame` authenticates stored payload and metadata; it returns compressed bytes for compressed frames. `secure::open_manifest` authenticates a decoded envelope, not the JSON or chain. `secure::seal` is a low-level primitive, not a nonce allocator: never call with repeated key/nonce. Do not use this checkpoint as a production encrypted archive writer. See docs/ROADMAP.md.

### RS.6I–J fresh profile subset
Enable `crypto-system,zstd-system` to use `profiles::{create_profile_snapshot,extract_profile,Profile}`. Fresh single-blob DATA snapshots only (FAST or SECURE); indexed extraction returns an owned byte vector. The supplied key is used for SECURE; use a random 256-bit DEK in real deployments. Do not use this as a production encrypted archive system yet. See roadmap for limitations. Benchmark: `bash tools/rs6-minibench.sh`.

### RS.6M–6N checkpoint (branch from RS.6I–6J)

With `crypto-system,zstd-system`, `unified_vfs::UnifiedSnapshot` offers common
read-only stat/list/children/read_range methods. Use
`profiles::create_profile_snapshot_stream` for exact-length fresh streams and
`profiles::create_profile_packed_snapshot` for explicit small-object packing.
`profile_recovery` provides profile-aware group construction, verification,
raw discovery, reconstruction and Unix disk staging. Low-level SECURE group
construction requires caller-reserved nonce identifiers; it is not a durable
archive writer. See `docs/ROADMAP.md` for limits and merge requirements.

**Important:** this checkpoint is based on the last released RS.6I–6J ZIP,
not the unavailable unpublished RS.6K–6L working tree. Merge carefully; it
must not replace any surviving authenticated transaction/append changes.

### RS.6O–6P checkpoint (supersedes the older M/N branch warning)

The reconstructed K/L transaction writer and replay are included. FAST/SECURE
single-blob STANDARD mutation supports streaming transaction append and DEL;
all necessary reservation ranges are preflighted before durable reservations.
The local four-configuration regression passes. Run `bash tools/rs6-regression.sh`.
This is not full RS.6 conformance or a production security audit. Linked manifests,
multi-blob and parity publication, aggregate resource quotas and HARDENED anchors
remain outstanding; see the latest ROADMAP.md entry for exact scope.

### RS.6 final implementation checkpoint

See [RS.6 final audit](docs/RS6_FINAL_AUDIT.md) for tested profile scope, shared resource API limits, crash consistency and remaining interoperability/security gates. Reproduce the local matrix with `bash tools/rs6-regression.sh`.

### Session 2 (S2.1–S2.4): interoperable writer, unified API, CLI

Build with system libcrypto and libzstd:

```sh
cargo build --release --features crypto-system,zstd-system --bin stash-rs
target/release/stash-rs help
```

`stash-rs` mirrors the Go reference CLI (`keygen create info put get export ls stat rm verify compact gc`), including key files, `STASH_KEY`, flags and exit codes. Library users: `stash_rs::archive::Archive`. Archives are interchangeable with the Go reference for every STANDARD profile and custom hash/compression/encryption combination; HARDENED archives are refused. Interop harness: `tools/interop/` (build the Go oracle with `tools/interop/build-go.sh ../reference/STASH-master.zip ../reference/stash-vendor.zip /tmp/go`). Status and evidence: `docs/ROADMAP_S2.md`.
