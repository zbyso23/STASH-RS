# TODO

Open work only. What is done is recorded in [docs/ROADMAP_S2.md](docs/ROADMAP_S2.md).

## Phase 3 — HARDENED (SPEC §2.1.3.5, §10.4.1, §13.6.1, §15A.2, §16.7)

- [x] 3a. Anchor provider: the Go file format and advance rules (`STANCHOR`, CRC32C), `policy.hardened` marker. Replaces the private `STANCH01` format.
- [x] 3b. `create -anchor`; authoritative open (root digest, manifest prefix); a reader ignores unanchored bytes; no open without the anchor.
- [x] 3c. Writer: reservation advance before the first use of a block, commit advance before success is reported, adopt or truncate an unanchored tail.
- [x] 3d. Anchored switch (compaction, online, repairing, prune), GC, `reinit-alloc`.
- [x] 3e. `enroll`, `leave-hardened`, `authorize`; crash points at every step; every item of SPEC §17.11; Go interoperability.

## Phase 4 — remaining conformance

- [x] SPEC §17.4, §17.5 and §17.10 compared clause by clause (docs/SPEC17_COVERAGE.md).
- [x] `verify` counts and text as in Go; inconsistent parity groups.
- [x] Empty objects with a lost frame, PARITY ordinals at the cold start, STANDARD GC without a deletion history.
- [x] Go reference: conflicting frames in `recover`, placement after a repair, reads of a lost blob in linear time (STASH `4d22e6d`).

## Phase 5 — performance and memory

- [x] Healthy compaction, `verify`, `recover` and repair faster than Go in wall time or close to it, with a fraction of its memory (docs/ROADMAP_S2.md, phase 5).
- [x] No O(frames) state in memory: `verify`, the repairing Mark, rebuilt frames.
- [x] Repeated content (many frames with one payload hash) is linear everywhere.
- [x] Finding a lost small object starts at the place the index gives.
- [ ] Extents that are lost for good are listed in memory by an Emergency Pruning.

## Phase 5b — speed

Measured with `tools/bench-cli.sh` (docs/ROADMAP_S2.md). A step is done when the script shows the target and no test changed its meaning. In this order:

- [x] **S3. BLAKE3 with SIMD.** Payload hashes used our scalar code. FAST, 600 MB: `get` 2.4 s → 0.3 s (Go 0.4 s), `put` 3.5 s → 1.0 s (Go 0.9 s).
- [ ] **S1. Read a frame with many small objects once.** ~690 small files share one PACKED frame; every read verifies and decodes the whole frame again. `verify` of 20,000 files 80–100 s, Go 1–4 s; `export` alike. Fix: keep the last decoded frames in the snapshot, bounded by the budget. Target: not slower than Go.
- [ ] **S2. No second full read after a compaction.** GC reads the whole new generation again although the compaction has just verified it (`compact` 87 s, Go 2 s; most of it is S1). Fix: GC in the same session trusts that check.
- [ ] **S5. Faster opening.** Every command replays the manifest: 200,000 objects 1.2–1.6 s, Go 0.6–0.7 s. Fix: bulk-load the tables, parse lines without a tree of values.
- [ ] **S6. Faster `recover`.** Large archive 6–9 s, Go 4 s. Fix: cheaper iterators, one pass for the manifest labels.
- [ ] **S7. Use several threads for `put`, `get` and `export`.** Reading, compression and encryption, and writing run one after another.
- [ ] **S4. Faster parity.** After S3 only a little behind: XOR `put` 1.8 s, Go 1.6 s; RS 4+2 2.5 s, Go 2.0 s. Fix: SIMD GF(256) in an isolated crate, fewer copies.
- [ ] **S8. A guard in CI** that fails when a command gets twice as slow relative to Go as recorded.

## Phase 6 — release

- [ ] Audit of resource limits and of filesystem races (handoff FIX.G–FIX.I).
- [ ] Linux ARM64, then macOS and Windows.
- [ ] Independent security audit.
