# TODO

Open work only. What is done is recorded in [docs/ROADMAP_S2.md](docs/ROADMAP_S2.md).

## Phase 3 — HARDENED (SPEC §2.1.3.5, §10.4.1, §13.6.1, §15A.2, §16.7)

- [x] 3a. Anchor provider: the Go file format and advance rules (`STANCHOR`, CRC32C), `policy.hardened` marker. Replaces the private `STANCH01` format.
- [x] 3b. `create -anchor`; authoritative open (root digest, manifest prefix); a reader ignores unanchored bytes; no open without the anchor.
- [x] 3c. Writer: reservation advance before the first use of a block, commit advance before success is reported, adopt or truncate an unanchored tail.
- [x] 3d. Anchored switch (compaction, online, repairing, prune), GC, `reinit-alloc`.
- [x] 3e. `enroll`, `leave-hardened`, `authorize`; crash points at every step; every item of SPEC §17.11; Go interoperability.

## Phase 4 — remaining conformance

- [ ] SPEC §17.4 arithmetic boundaries (partial today).
- [ ] SPEC §17.5 and §17.10 compared clause by clause.
- [ ] `verify` text against Go (tools/interop/parity-read.sh): Go counts unreadable versions in `versions`; a group whose members are all damaged with intact tails is not counted by Rust.
- [ ] Decide with the Go reference what an empty object with a lost frame means: Go serves it from the manifest and calls its group unreferenced, Rust reports the loss.
- [ ] Copied and native PARITY ordinals cannot be told apart at the cold start (SPEC is silent; see docs/SPEC_TRACE_P5.md).
- [ ] STANDARD GC keeps an old generation when a later compaction dropped the history that proves a deletion (`-keep-old`, or a generation pinned during two compactions). HARDENED is not affected: the anchor is the proof.

## Phase 5 — performance and memory

- [ ] The repairing Mark of a damaged generation holds an O(frames) plan in memory.
- [ ] `verify` holds O(frames) state in memory.
- [ ] Healthy compaction: 200k objects 18.5 s, Go 12.3 s.
- [ ] Finding a lost small object may search every damaged group once per snapshot.

## Phase 6 — release

- [ ] Audit of resource limits and of filesystem races (handoff FIX.G–FIX.I).
- [ ] Linux ARM64, then macOS and Windows.
- [ ] Independent security audit.
