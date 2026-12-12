# STASH-RS — RESUME / RS.1B–RS.1F

| Phase | Status | Scope |
|---|---|---|
| RS.0 | Done | Bootstrap, compiled and tested |
| RS.0A | Done | TDD foundation |
| RS.0B | Done | Go differential laboratory, 86,548 cases |
| RS.1A | Done | Checked primitives, incremental CRC, LEB128; +2,251 cases |
| RS.1B | Done | Header identity, legacy detection, geometry |
| RS.1C | Done | Master Trailer, reverse parsing, outer CRC |
| RS.1D | Done, wire scope | Root, allocator state, index records, entry codec, strict Unicode NFC |
| RS.1E | Done, bounded deterministic campaign | Corruption, boundary, mutation fuzzing and golden cases |
| RS.1F | Wire validation complete with documented exception | Live isolated Go oracle; 3 known NFC differences; exact-dependency and full-archive conformance gates open |
| RS.2 | Next | Frame integrity, payload hash, object identity, Blob I/O, resource ceiling, verified padding |
| RS.3 | Planned | BASELINE archive, complete cross-archive tests when Go vendor available |
| RS.4 | Planned | Manifest, durable allocation, full index, transactions, VFS |
| RS.5 | Planned | Recovery, XOR, Reed–Solomon |
| RS.6 | Planned | FAST and SECURE |
| RS.7 | Planned | Compaction, GC, HARDENED |
| RS.8 | Planned | CLI, FUSE, benchmarks, audit |

## Current verified results
- 30/30 Rust tests per profile (debug/release), 0 ignored; 0 defined doctests.
- 1,385,842 distinct Go comparison cases across all accumulated corpora: 1,385,839 agreements, 3 documented strict-NFC vs stream-safe Go rejections. Path/entry cases counted once each, scalar cases separately. Repeating the corpus with the second x/text version does not inflate this count.
- 45,056 new deterministic arbitrary/mutated input buffers; existing 12,416-buffer campaign retained. Per-buffer multiple parser calls; not a claim of exhaustive fuzzing.
- 0 Cargo dependencies; unsafe forbidden by compiler at crate root. Production code has no network or Go/Python dependency.

## Obstacles and decisions
- Original Rust bootstrap predated observed TDD; subsequent checkpoints use tests-first, with RED compile failures from missing API and GREEN results, then formatting and final regression.
- User-supplied offline Rust 1.100.1 and Go 1.26.11 AMD64 work. ARM64 Go was unsuitable for this host. Explicit Rust sysroot flags used; rustfmt fixed by providing `LD_LIBRARY_PATH` to the local Rust lib directory.
- Exact Go dependency vendor tree unavailable. Original isolated wire/checked/canonpath test packages passed with toolchain-bundled x/text v0.32.0 and v0.16.0 (both Unicode 15.0). Exact v0.20.0 remains unverified. Full Go CLI/archives remain blocked.
- Three reproducible NFC differences: strict SPEC admits `x` followed by 31, 32, or 100 U+0301 marks; the observed Go library variants reject these under their stream-safe behavior. Rust follows SPEC §6.4.5; no change to original Go or normative format. See UNICODE.md.
- Unicode Rust tables generated offline from Python Unicode 15.1.0, restricted to independent 15.0 assigned ranges; verified against both Go variants and independent normalization reference.
- Go corpus checks accept/reject and canonical bytes or values, not exact error class. Rust checks logical range overflow and empty DATA placement early, per specification; isolated Go trailer validation does not include those early checks.
- Wire golden JSON is labeled R10 + Erratum E1; additional original frame and seal fixtures supplement coverage. Encrypted golden tests validate only opaque envelope geometry and CRC, not AEAD/key correctness.
- CRC32C remains bitwise; performance optimization deferred. Index readers/durability, 64 MiB production memory policy, payload hash/object identity and complete frame parsing deferred to later phases.

## RS.1F follow-up — structural frame gate
- New borrowed `parse_plain_frame` API integrates prefix, exact physical length, reverse tail CRC, header agreement, zero padding, entry decoding and placement. Rejects encrypted DATA/PACKED rather than treating ciphertext as plaintext. PARITY is structurally supported, not reconstructed.
- Added four tests, including all 8192 strict truncations of a golden DATA frame, metadata mutation with valid recalculated CRC, prefix disagreement, encrypted rejection and parity padding 111/112/113 bytes. RED compile failure observed; GREEN 4/4; full debug/release 34/34. Live Go regression regenerated all previous corpora with Go 1.23.2 and bundled x/text 0.16.0, unchanged. No new Go differential cases for integrated gate.
- Strict nonzero-padding rejection is an intentional implementation choice consistent with SPEC recommendation. No payload hash verification, object identity, decompression or full streaming memory policy yet. Exact Go dependencies and WIRE-001 remain open.
- RS.2 planning correction: BASELINE uses SHA-256 (hash_id 2), STORE; BLAKE3 is for FAST, not necessary for BASELINE (SPEC §§5, 6.5).
