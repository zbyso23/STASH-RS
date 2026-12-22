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
- [ ] Go reference: `recover` silently picks one of two different frames for the same place of a version (SPEC §17.5 wants a conflict).

## Phase 5 — performance and memory

- [x] Healthy compaction, `verify`, `recover` and repair faster than Go in wall time or close to it, with a fraction of its memory (docs/ROADMAP_S2.md, phase 5).
- [x] No O(frames) state in memory: `verify`, the repairing Mark, rebuilt frames.
- [x] Repeated content (many frames with one payload hash) is linear everywhere.
- [x] Finding a lost small object starts at the place the index gives.
- [ ] `ls` and the raw scan of a large healthy archive are slower than Go (200k objects: 1.2 s against 0.6 s, `recover` 6.3 s against 4.7 s): one thread, manifest replay.
- [ ] Extents that are lost for good are listed in memory by an Emergency Pruning.

## Phase 6 — release

- [ ] Audit of resource limits and of filesystem races (handoff FIX.G–FIX.I).
- [ ] Linux ARM64, then macOS and Windows.
- [ ] Independent security audit.
