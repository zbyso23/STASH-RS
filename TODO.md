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

## Phase 5b — speed (measured 2026-12-22, details in docs/ROADMAP_S2.md)

In this order; each step is done when `tools/bench-cli.sh` shows the target and no test changed its meaning.

- [ ] S1. Small objects: a PACKED frame is verified and decoded again for every object in it (~690 per frame). `verify` over 80 s against 1–1.6 s in Go, GC after `compact` 87 s against 2 s. Keep the last decoded frames in the snapshot, bounded by the budget. Target: `verify`, `export`, `compact` not slower than Go.
- [ ] S2. GC after a compaction reads the whole new generation again. The compaction has just verified it: let GC trust that check in the same session.
- [ ] S3. BLAKE3 of payloads uses our scalar code although the SIMD crate is already linked. FAST: `get` of 600 MB 2.3 s against 0.4 s, `put` 3.2 s against 0.8 s. Use the crate in the full build, keep the scalar code for the build without native libraries, compare both in a test.
- [ ] S4. `put` with parity: 8.1 s against 1.7 s for 600 MB. SIMD or table-of-nibbles GF(256) without `unsafe` outside the isolated crates, parity of a group on several threads, fewer copies.
- [ ] S5. Manifest replay (every open): 200,000 objects 1.2–1.6 s against 0.6–0.7 s. Half of it is inserting into scratch tables: bulk-load in memory, parse without a tree of `J` values per line.
- [ ] S6. `recover` of a large archive: 6–9 s against 4 s. A quarter is opening iterators (`kvtab::MergeIter::new`), a quarter the manifest labels.
- [ ] S7. Pipeline on several threads: read, compress/seal, write of `put`; decode ahead for `get` and `export`.
- [ ] S8. A CI job that fails when a command gets more than twice as slow relative to Go as recorded.

## Phase 6 — release

- [ ] Audit of resource limits and of filesystem races (handoff FIX.G–FIX.I).
- [ ] Linux ARM64, then macOS and Windows.
- [ ] Independent security audit.
