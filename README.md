# STASH-RS — RS.0 / partial RS.1
Independent Rust implementation of STASH 2.0 R11, wire 0x0006.
Source reference: STASH-master commit 5d731f5c3250ad3bbfc804009c640fe46df7498b.
No external dependencies, no unsafe. Rust 2021.
Implemented: archive header, frame prefix, scalar CRC32C, geometry, canonical path-length LEB128.
Golden fixtures copied from Go repository's independent generator output. Tests cover header, prefix and path lengths; other fixtures retained for later work.
Run `cargo test --offline`. Rust/Cargo unavailable in authoring environment; compilation and tests NOT verified. Not an archive reader/writer yet. Next: root, allocator, trailer, index and pre-trailer structures; corruption tests. No format changes intended.

## Differential laboratory (RS.0B)

Run `bash tools/test.sh` (offline Rust). To regenerate and verify the reference corpus, run `bash tools/differential.sh /path/to/STASH-master.zip` with Go, Rust and unzip available. See docs/RS0B.md and reports/ for scope and actual results.

RS.1A: `bash tools/primitive-differential.sh /path/STASH-master.zip` checks the new Go corpus. See docs/RS1A.md.
