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
- [ ] Go reference: patches/go/0003 (`verify` checks the frame of an empty object), and `recover` silently picks one of two different frames for the same place of a version (SPEC §17.5 wants a conflict).

## Phase 5 — performance and memory

- [ ] The repairing Mark of a damaged generation holds an O(frames) plan in memory.
- [ ] `verify` holds O(frames) state in memory.
- [ ] Healthy compaction: 200k objects 18.5 s, Go 12.3 s.
- [ ] Finding a lost small object may search every damaged group once per snapshot.

## Phase 6 — release

- [ ] Audit of resource limits and of filesystem races (handoff FIX.G–FIX.I).
- [ ] Linux ARM64, then macOS and Windows.
- [ ] Independent security audit.
