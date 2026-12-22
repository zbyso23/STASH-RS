# STASH-RS — Session 2 roadmap (2026-12-05)

This document supersedes the *ordering* in `docs/TODO_HANDOFF.md` §2–§8. The open
items listed there remain valid and are mapped into the milestones below;
nothing is dropped. Historical audits are unchanged.

## Why a new order

Session 2 obtained the exact Go vendor tree (`go.mod` versions, including
`x/text v0.20.0`). For the first time the complete original Go `stash` CLI
builds offline and its whole test suite passes (`reports/session2/go-reference-tests.log`).
That turns the Go binary into an end-to-end oracle, and end-to-end
cross-archive results were measured before planning:

| Direction | Result |
|---|---|
| Go writes → Rust reads (named profiles BASELINE/FAST/SECURE × blobs 1/2/4 × none/XOR/RS × VARIABLE/FIXED, mutation, rm, Go compaction) | **63/63 PASS**, byte-identical to Go export |
| Go writes custom wire combos (blake3+STORE, sha256+ZSTD, blake3+ZSTD_DENSE, AES+ZSTD) → Rust reads | **0/4** — Rust reader is locked to three named profiles |
| Rust writes FAST/SECURE (b1, b4, linked, XOR, RS, PACKED, mutation, compaction) → Go `verify` + `export` | **22/22 PASS** |
| Rust writes BASELINE → Go | export correct, **Go `verify` fails**: no `alloc/manifest.alloc` (kinds 2/3 are RECOMMENDED for unencrypted archives, §2.1.3.2; Go requires them) |
| Go create → Rust append+DEL → Go verify/put → both read | FAST/SECURE single blob PASS; **BASELINE and Go multi-blob parity archives: Rust refuses to mutate** (fails closed, archive intact) |
| Go HARDENED archive → Rust | fails closed (no silent STANDARD downgrade) |

Conclusion: the core codecs, crypto, parity and readers are sound. The
largest gaps toward a usable product are (1) writer generality/interop,
(2) a fragmented API (≈40 special-purpose `create_*`/`append_*` entry points,
each with a different capability subset, split by a `Profile` enum rather
than by wire fields), and (3) no CLI/FUSE. RS.7 internals are deep but
mostly not reachable end-to-end yet. So: generalise and unify first, expose
through a CLI that mirrors the Go CLI, then drive every RS.7 item end-to-end
against the Go oracle.

## Milestones

Status legend: DONE, NEXT, PLANNED. Each milestone ends with the four-configuration
matrix, the interop matrices (`tools/interop/*.sh`) and a full ZIP checkpoint.

### S2.0 — Baseline and P0 (DONE)
- Four-configuration matrix on unchanged input: 184/184 full debug+release, 132/132 scalar debug+release (Rust 1.97.0).
- P0 `root_torn_tail_ignored…`: runtime RED 8/400 reproduced; root cause proven (random `tx_id` hex / base64 AEAD envelope contains `"999"`, once inside the pre-existing prefix). Implementation correct. Assertion changed with user approval to check only the bytes after the committed prefix; new independent structural test `tests/p0_torn_tail_structural.rs`; after fix 0/400.
- Go oracle build from vendor; interop harness `tools/interop/{go2rs,rs2go,mixed}.sh`.

### S2.1 — Writer interop (DONE)
- a. BASELINE writers create and maintain `manifest.alloc` and `blob-NN.alloc` with the §2.1.3.1 reservation rule; Go `verify` PASS on every Rust BASELINE scenario.
- b. Rust append/DEL on Go-created BASELINE archives; when the archive has kind 2/3 allocators Rust MUST advance them (otherwise a later Go writer fails its cold-start check).
- c. Rust FAST/SECURE append/DEL on Go multi-blob and parity archives.
- d. Mixed-writer chains in all directions, including compaction by the other implementation.

### S2.2 — Wire-driven codec selection (DONE)
- Reader and writer select hash × compression × encryption from header fields (§5.2: "readers determine compatibility from actual wire fields"). Named profiles become presets. Go custom-combo archives readable; reserved IDs still fail closed.

### S2.3 — Unified `Archive` API (DONE, `src/archive.rs`)
- One `Archive::open/create` with options (geometry, blobs, parity, hash, codec, key, policy, resource limits) and methods `put` (streaming, PACKED batching), `rm`, `get`/`read_range`, `ls`/`stat`/`children`, `verify`, `compact`, `gc`, `recover`, `salvage`. Thin wrappers over existing tested code; old entry points stay (no expectation changes).

### S2.4 — CLI `stash-rs` (RS.8 part 1) (DONE for the listed commands except health/recover/salvage)
- Command and flag surface of the Go CLI: keygen, create, info, put, get, export, ls, stat, rm, verify (exit 3 on damage), compact, gc, health, recover, salvage. Same key-file format and `STASH_KEY`.
- CLI-vs-CLI differential tests against Go.

### S2.5 — Damage, verify, recovery parity (RS.7G.2/G.3 subset) (IN PROGRESS: verify parity + index rebuild done)
- Damage-injection matrix (bit flips, truncation, deleted blob, torn manifest, deleted index) with Go and Rust `verify`/`recover`/`salvage` verdicts compared; repair compaction.

### S2.6 — RS.7 completion (handoff §3–§6)
- D.3 incremental delta merge and regrouping; E.3–E.6 GC retirement, history proof, Emergency Pruning + `health`; F.3–F.5 production HARDENED (`enroll`, `leave-hardened`, `authorize`, anchor CAS before nonce use); G.3 crash/fault lab. Each verified end-to-end through the CLI against Go.

### S2.7 — Read-only FUSE mount (RS.8 part 2)

### S2.8 — Performance, resource audit, release (RS.8 part 3, FIX.G/I residuals)

## Mapping of handoff items

| Handoff | Milestone |
|---|---|
| §2 P0 | S2.0 (done) |
| Interop row (§7) | S2.0 harness, S2.1, S2.4 |
| WIRE-001 / FIX.B (exact x/text) | S2.1 side task: rerun Unicode oracle with vendored v0.20.0 |
| FIX.D/E, FIX.F | S2.1, S2.3 |
| RECOVERY-001, FIX.C, G.2 | S2.5 |
| §3 RS.7D, §4 RS.7E, §5 RS.7F, G.3/G.4 | S2.6 |
| FIX.G, FIX.H, FIX.I, performance | S2.8 |
| §8 RS.8 | S2.4, S2.7, S2.8 |

## Status log

### 2026-12-05 — S2.1–S2.4 done, S2.5 started
- `Profile::{Baseline, Custom(Codecs)}`, `Profile::detect`, `UnifiedSnapshot::open_detected`; all frame builders/verifiers dispatch on `hash_id`/`codec_id`/ENCRYPTED (§4, §5, §6.5, §15).
- Writer accepts existing VARIABLE parity archives (§7.1 per-group quanta), configurations without blob-loss-tolerant placement (§7.4 SHOULD), any member placement, FIXED without parity.
- Bugs fixed: encrypted `LINK_MANIFEST_ENC` with BLAKE3 rejected (§10.6); encrypted compressed PACKED unreadable (PACKED logical length comes from entries); profile reader rejected damaged/missing/lagging indexes instead of rebuilding by scan (§10.5, §10.5.1).
- `archive::Archive` (create/open/put/delete/snapshot/verify/compact/gc/info) and `stash-rs` CLI: keygen, create, info, put (files, dirs, stdin), get, export, ls, stat, rm, verify (exit 3), compact (-keep-old), gc. Same flags, key file, `STASH_KEY`, output formats and exit codes as Go.
- Evidence (`reports/session2/interop/*-s2.4.tsv`): Go→Rust 67/67; Rust→Go 88/96 (the 8 failures are the legacy `core::*` BASELINE writer, see below); mixed writers 24/24; CLI-vs-CLI 14/14; damage verdicts 20/21 equal (deleted blob without parity: Go exit 1, Rust exit 3 — both fail).
- Legacy note: `core::create_snapshot*`/`append_*` (the original BASELINE writer) do not write the RECOMMENDED kind 2/3 allocators; the Go reference refuses to `verify` such archives (reads/exports them fine). Old APIs are kept unchanged for their tests; new code should use `Profile::Baseline` or `archive::Archive`.
- Known limits: profile reader caps `max_records` at 1,000,000; `put -` buffers stdin up to the working budget; HARDENED archives are refused (S2.6); no recover/salvage/health/mount/enroll commands yet.

## 2026-12-05 — Target redefined: full functional parity with the Go reference

User decision: STASH-RS must reach the complete functionality of the Go
reference (library + CLI), not a subset. Milestones from here, in order:

| # | Milestone | Content | Go reference |
|---|---|---|---|
| P1 | Streaming `put -` | ADD transaction of unknown length, extents streamed, COMMIT at EOF; no temporary plaintext | `PutReader` |
| P2 | recover / salvage / repair compaction | raw scan CLI with Go-equal verdicts (exit 3), salvage into a new archive, compaction rebuilding damaged frames from parity (§7.3, §11, §13.7) | `internal/recovery`, `archive/repair.go`, `lost.go` |
| P3 | Archive-scale memory | port of disk-backed table, external sort and memory budget; manifest state, indexes, compaction, GC, recovery streamable under `-memory-mib` (§16.1 MUST); removes the 1,000,000-record cap | `kvtab`, `extsort`, `membudget` |
| P4 | HARDENED | authoritative anchored open, commit anchoring (§10.4.1), reservation binding (§2.1.3.5), anchored switch + crash recovery (§13.6.1), `enroll`/`leave-hardened`/`authorize`, operator flags, Go-identical anchor file format | `archive/hardened.go`, `internal/anchor` |
| P5 | RS.7D/E completion | incremental online delta merge, regrouping, GC retirement evidence, Emergency Pruning, `health`, `ls -pruned` | `archive/compact.go`, `prune.go` |
| P6 | FUSE `mount` | read-only, one pinned verified generation, EROFS, via system libfuse3 (thin FFI crate, core stays `forbid(unsafe_code)`) | `fusefs` |
| P7 | Crash lab and final conformance | fault injection at every durability boundary, R11 §17/§19 checklists, full Go↔Rust matrix, release audit | `internal/vfs/crashfs.go` |

The legacy `core::*` BASELINE writer stays for its tests; all new paths use the profile engine.

## 2026-12-05 01:49 — user decisions (supersede the table above where they differ)

- Dependency policy changed: well-maintained ("healthy") crates.io dependencies are allowed in the Rust port (system native libraries too). The core keeps `#![forbid(unsafe_code)]`; unsafe stays inside dependencies or thin FFI crates. Each new dependency is listed with version and reason in `docs/DEPENDENCIES.md`.
- P1 streaming `put -`: approved, DONE (see status below).
- Order from here: P2 recover/salvage/repair compaction → P3 archive-scale memory (may use crates instead of a line-by-line port of kvtab/extsort/membudget) → P5 RS.7D/E incl. Emergency Pruning and `health` → P6 FUSE `mount` (crate or libfuse3) → P7 crash lab and final conformance → **then** P4 HARDENED as the next roadmap.
- `health` belongs to P5 (agreed).

### P1 status (2026-12-05)
`profiles::append_profile_stream`, `Archive::put_stream`, CLI `put -` streams stdin; objects above 4096 extents (known or unknown length) use the streaming writer; block-wise reservations (1024 ordinals, 64 group ids per durable extension). Tests `tests/s2_stream_put.rs` (3; RED was compile-level, missing API, not logged). 300 MB stdin: peak RSS 13 MiB, Go `verify` OK, Go `get` byte-identical.

### P8 (end of the current roadmap, before HARDENED) — Rust golden-vector generator — DONE, see P8 status below
User request (2026-12-05 01:50): replace the Python golden-vector tooling (`tools/gen_structured_golden.py`, `tools/gen_path_cases.py`, `tools/gen_unicode_tables.py`) with a Rust generator (e.g. `cargo run --bin stash-golden` or an `xtask`), producing byte-identical vectors to the current corpus, with a test that regenerates and compares. Python stays only as historical reference until the Rust output is proven identical.

### P2 status (2026-12-05) — DONE
- `rescue` module + CLI `recover` (`-no-manifest -generation -all -work-dir`) and `salvage`: raw scan with resynchronization, parity rebuild of lost DATA/PACKED members, manifest labels (committed / current, lengths), gaps, provenance (scanned/resynced/rebuilt, unverified), conflicts, keyless opaque scan of encrypted archives, Go `Default` selection, salvage into a new archive with the source parameters (streaming).
- Manifest graph replay now applies every record before a damaged line (lookahead errors are deferred): matches Go record counts and labels.
- Repairing compaction (Go compactor `group`): raw-scan Mark; lost/damaged live DATA/PACKED frames rebuilt from parity and copied byte for byte to the blob their `loc` (or, encrypted, their nonce) names; lost PARITY recomputed with fresh ordinals; works with a lost blob 00; unrepairable committed extents fail as GC-blocked without changes. GC of a damaged old generation works.
- Evidence: recover-diff 29 scenarios: exit codes 29/29 equal, output byte-identical 25/29 (the 4 differ only in the detail text of the manifest parse error), salvage content identical and Go-verifiable 28/28; repair compaction vs Go 45/45 equal outcome (39 repaired + Go `verify` OK + identical content, 6 GC-blocked in both: non-tolerant RS k=4 m=2 on 2 blobs losing a blob). Tests `tests/s2_recover.rs` (4, written after the implementation as characterization tests). Matrix 198/198 + 132/132 debug and release.
- Known differences: Go's per-record parse error details are not reproduced (Rust reports `Invalid`); keyless scans do not rebuild groups (Go does, structure only); recovery state is in memory until P3.

### P3 progress (2026-12-05) — P3a checkpoint
- `kvtab` (src/kvtab.rs): bounded-memory LSM table (memory delta, immutable sorted runs in scratch, size-tiered merges, newest-wins iteration, tombstones), every block authenticated with keyed BLAKE3 (random per-table key, `blake3` crate), runs removed on drop, `clean_scratch`. Tests `tests/p3_kvtab.rs` (model test with forced spills/merges, prefix scans, limits, tamper detection).
- Writer cold start no longer re-reads and re-decrypts the whole archive: manifest graph + allocator checks against index records and frame tails (§2.1.3.1, §10.5.1); damaged/lagging indexes are completed by a verified scan.
- Writer sessions (`profiles::ProfileWriter`, `archive::Archive::writer`, CLI `put`/`rm`): one cold start, block reservations across operations, indexes written at close (lagging index otherwise). 3000-file `put`: 154 s → 3.3 s (Go 2.0 s). Tests `tests/p3_writer_session.rs`.
- Dependencies: `blake3` (+ transitive), vendored in `vendor/`, `.cargo/config.toml`; see docs/DEPENDENCIES.md.
- Matrix 202/202 full + 135/135 scalar, debug and release (p3a-matrix/). Interop mixed 24/24, CLI-vs-CLI 14/14.
- Next in P3: file-backed indexes (binary search on disk), kvtab-backed manifest replay state and object map, recovery/compaction tables, removal of the 1,000,000-record cap, large-archive tests under a small memory limit.

### P3 progress — P3b checkpoint
- Indexes stay on disk (`BlobIndex`): binary search by positional reads; a lagging tail is completed by a verified forward scan; a missing/invalid index is rebuilt by a verified scan (into a scratch file when large); writer sessions merge new records into the index file by streaming (atomic durable replacement).
- Manifest replay state machine is generic over `ReplayStore`: legacy BASELINE paths keep the in-memory store; the profile engine uses kvtab tables (live objects `ObjectMap` with chunked location lists, `applied_max`, used file_vers, used tx ids). Graph replay no longer charges per-record state to the working budget.
- The fixed 1,000,000-record ceiling is removed from the profile engine, `Archive` and the CLI (`max_records` is a sanity parameter, default unbounded); reads/writes use bounded memory (`-memory-mib`).
- `ProfileSnapshot::walk`/`walk_from`, `UnifiedSnapshot::walk`; CLI `ls`, `ls -l`, `export` stream; BASELINE reads go through the profile engine (Go→Rust interop still 67/67).
- kvtab: bloom filters per run and an LRU cache of decoded blocks (ls on 200k objects at 64 MiB: 23 s → 2.9 s).
- Measurements: reports/session2/p3-scale-200k.txt. Tests: tests/p3_scale.rs.
- Matrix 203/203 full + 135/135 scalar, debug and release (p3b-matrix/). Interop unchanged: go2rs 67/67, rs2go 88/96 (legacy writer), mixed 24/24, CLI 14/14, damage 20/21, recover 25/29 (error text only).
- Residual P3 work (P3d): compaction plan and raw-recovery tables are still O(frames) in memory (measured below Go's usage: compact 115 MiB vs Go 453 MiB, recover 228 MiB vs 220 MiB) and compaction re-verifies frames several times (57.7 s vs Go 12.3 s on 200k objects).

### P3 status — DONE (2026-12-05)
- P3d compaction: fast path for healthy generations (Mark through the object map and the on-disk index, plan in kvtab, every planned frame fully verified once and its BLAKE3 kept, copy by digest comparison, whole-file BLAKE3 readback of every destination blob and index, independent open of the destination with object-map equality); any irregularity falls back to the repairing Mark before a generation is reserved. 200k objects: 57.7 s/115 MiB → 18.5 s/50 MiB (Go 12.3 s/453 MiB).
- P3d recovery: `scan_recovery_each` streams validated frames (resynchronization candidates held only until their overlap status is final); discovery verifies each frame once; `rescue` keeps versions, extents, groups and manifest labels in kvtab tables and rebuilt frames in one scratch spool; `for_each`/`for_each_default`/`salvage_default` stream; CLI `recover` lists in 4096-row blocks (like Go's tabwriter flushes). 200k objects: recover 42 MiB (Go 220 MiB), salvage 52 MiB (Go 310 MiB).
- Writer sessions merge their new index records into the index files every 65,536 records and no longer charge per-record state to the working budget (a 200k-version salvage session failed before this fix).
- Matrix 203/203 full + 135/135 scalar, debug and release (p3-matrix/).
- Tests: tests/p3_scale.rs (12,000 objects at a 16 MiB budget: walk, writes, verify, compaction, recovery, salvage). Interop unchanged (go2rs 67/67, rs2go 88/96 legacy writer, mixed 24/24, CLI 14/14, damage 20/21, recover 25/29 error text only); new tools/interop/repair-diff.sh 45/45.
- Remaining memory that is not archive-scale-bounded: the repairing Mark of a *damaged* generation (O(frames) plan, measured below Go) and legacy `core::*`/BASELINE-reader APIs (kept unchanged for their tests; the CLI and `Archive` do not use them).

### P5 status (2026-12-05) — Emergency Pruning, health, GC evidence DONE; sparse regrouping and incremental delta merge OPEN
- `src/health.rs`: Go-identical health metadata — `health/prune-%016x[.prepared].jsonl` (HKDF-derived AEAD/MAC keys, sealed lines with AAD, `{"end":…}` trailer), UNRECOVERABLE marker index `unrecoverable-%016x.idx` ("STUNREC2", sorted digests, SHA-256) and `cleared-%016x.log`; prepared → committed settlement by `root.current`; foreign health files reported.
- Compaction with Emergency Pruning (`Archive::compact_with`, `profiles::compact_profile_prune`, CLI `compact -emergency-prune N -operator -reason`): the confirmed count must equal the current losses; lost versions leave the live state; surviving live members of UNRECOVERABLE groups are regrouped by frame size with fresh ordinals/nonces, the compressed bytes kept (Go `addRegroup`); every incomplete group is noted (DEGRADED/UNRECOVERABLE, held-live flag, present after rebuild — Go `noteGroup`); the prepared record is written before the switch and committed after it; markers are folded into every new generation (acknowledged ones dropped).
- CLI: `health [-v]`, `ls -pruned`, `get`/`stat` report UNRECOVERABLE (Go text), `verify` prints the `pruned`/`unknown` lines, GC-blocked errors carry the Go hint with the count; flags may follow positional arguments (Go `parseInterspersed`).
- GC: retirement evidence accepts versions a committed prune gave up (the damaged generation is collected after a prune); Go reader pins (`pins/*.pin`) are honoured; aborted generations above `root.current` are collected; only collected generations are reported (before: blocked ones were listed as removed). Rust readers now also hold a Go-compatible pin (renewed, removed on drop), so a Go `gc` keeps a generation a Rust reader uses.
- Writer cold start: frame-ordinal uniqueness is checked per nonce namespace (origin generation + origin blob from the stored nonce; PARITY frames carry none) — before, a Go-repaired or Go-pruned encrypted archive whose rebuilt frame sits in another blob than its nonce names was refused.
- Evidence: Go-vs-Rust prune matrix on identical damaged inputs, 16 configurations (plain/AES, BASELINE/FAST/SECURE, zstd/blake3, FIXED/VARIABLE, XOR and RS, up to 3 lost blobs): identical loss counts, `health -v` and `ls -pruned` output identical in all four reader/writer combinations, `export` identical, both `verify` OK; lifecycle (delete acknowledges, write restores, compaction by the other implementation, then by the same) identical (reports/session2/p5/). Tests `tests/p5_prune_go.rs`, `tests/p5_prune_rs.rs`.
- Known differences: Rust `health` without the key on an encrypted archive shows the sealed counts (Go requires the key); Rust GC keeps a generation whose retirement it cannot prove (Go removes every unpinned non-current generation); the compact summary line keeps the Rust wording; a PACKED member of an UNRECOVERABLE group is regrouped whole (Go repacks its live entries); a prune is offline (under the writer gate), so the SUPERSEDED case of a concurrent writer does not arise.
- OPEN (proposed P5b): regrouping of sparse groups in ordinary compaction (Go reclaims dead members of partly dead groups, §13.7.1; Rust copies such groups whole), and the incremental online delta merge (Go merges writes made during compaction; Rust's online compaction redoes the copy under the exclusive gate when the source changed).

### P5b status (2026-12-05) — DONE
Working rule from 2026-12-05: SPEC.md is normative; what SPEC leaves open is fixed in SPEC_ADDON.md (decided with the user); Go is a differential oracle only, and Go changes are proposed only after the Rust step is finished.
- SPEC_ADDON.md: A1 health metadata format, A1.4 detail lines and parity-impact rule (incl. `DROPPED`), A2 UNRECOVERABLE listing, A3 operator texts, A4 reader pins, A5 compaction rewrite policy. Traceability: docs/SPEC_TRACE_P5.md.
- Regrouping and repacking (SPEC §13.7.1, §8, A5): `src/regroup.rs` (`Rewriter`): sparse parity groups and partly dead PACKED frames are rewritten in the regular (fast) and the repairing compaction; stored payload bytes kept, fresh ordinals/IDs/nonces only below durable destination reservations (SPEC §2.1.3.1, §15.6 — a violation found by the SPEC audit and fixed); PACKED entries sorted bytewise.
- Online delta merge (SPEC §13.2.1, §13.4, §13.5): `merge_profile_delta`; `Archive::compact_online`; `OnlineCompaction.delta`.
- Destination allocator writes are atomic replacements that never decrease (SPEC §2.1.3).
- CLI aligned with A3 (compaction summary with versions and sizes, `removed generations [a b]`).
- Evidence: prune matrix 16/16 identical with Go; sparse compaction (Go batched puts, deletions, with and without damage) — same rewrite counts as Go, both verify OK, exports identical, cross re-compaction OK; tests p5b_delta (5 profiles/parity combinations, Go verify OK), p5_prune_rs, p5_prune_go; repair-diff 45/45.
- Go patch prepared (A1.4 `DROPPED`): patches/go/0001-prune-dropped-groups.patch (made before the Rust step was finished — not to be repeated).
- Follow-up (2026-12-05, after P5b): Rust fix found by the Go differential run for patch 0002 — the repairing Mark tracked lost locations by (blob, frame hash) only, so rebuilding one frame cleared every lost location with the same payload hash (repeated content is legal, SPEC §6); losses are now keyed by location (blob, hash, path, file_ver, offset) and a rebuilt frame clears only the entries it carries. Rust `regrouped_members` now sums UNRECOVERABLE groups only (A1.4). Go patch 0002 (DEGRADED group rewritten → `REGROUPED`) made after the Rust step: patches/go/0002-prune-degraded-regrouped.patch; prune matrix 16/16, sparse+damage+prune scenarios identical, repair-diff 45/45.

### P6 status (2026-12-05) — DONE
- `stash-rs mount <archive> <mountpoint> [-allow-other]` (feature `fuse`, default on): `src/mount.rs` over `fuser` 0.19, read-only view of one pinned generation per SPEC §18.2 and SPEC_ADDON A6; listings streamed from the sorted live state (subtrees skipped), shadowing and UNRECOVERABLE paths (`EIO`) handled; SIGINT/SIGTERM unmount.
- Reader lease lock moved to `pins/<GEN>.readers.lock` (a reader no longer creates a file inside a generation, SPEC §18.2); GC removes it with the generation. kvtab block cache uses `Arc` (the snapshot can be served from the FUSE thread).
- Incident during development: the first directory listing looped forever (next start key `path\0` sorts below the key `path\0chunk`) and the hung mount stalled the environment; fixed (strictly-after guard), and every mount test now runs each call under `timeout` with forced unmount.
- Evidence: tests/p6_mount.rs (STASH_FUSE_TEST=1: tree, 200-entry directory, 3 MB content hash, shadowing, modes, EROFS for 5 mutations, ENOENT, archive unchanged, pin removed); smoke script on Rust- and Go-created (encrypted, parity) archives; Go vs Rust mount of the same archive: `ls -lRn` identical, all contents identical, xattrs identical, statfs aligned; UNRECOVERABLE paths listed with `EIO`.

### P7 status (2026-12-05) — crash lab DONE; conformance audit recorded, open items to P8
- `src/failpoint.rs`: named failpoints at every SPEC §17.6 durability boundary (frame write, blob flush, manifest append/flush, Allocator State replacement, index publication, Sweep copy, merge append, root Switch, GC retire/delete, health record, blob truncation); abort or torn write (`name:N[:torn]`); hit log; AEAD nonce log (fingerprint + nonce) before every seal. Inactive unless the environment asks.
- Crash matrix (reports/session2/p7): put / rm / compact (with rewrites) / gc × every boundary, first/middle/last occurrences, abort and torn; 6 configurations (SECURE XOR/RS FIXED/1 blob, FAST RS, BASELINE, blake3+zstd XOR): **370/370** — next writer recovers, live state is a committed state with exact contents, no nonce produced twice, Rust verify OK, GC leaves nothing behind. tests/p7_crash.rs keeps 18 cases as a regression test.
- Rust bugs found and fixed: (1) a torn or never-committed blob tail made the next writer refuse the archive (it required an explicit repair) — SPEC §10.4.2 settlement at writer open (truncate never-committed bytes; referenced frame or group beyond E → SEALED); (2) an interrupted GC left `retired-*` forever — GC now removes leftovers; (3) verify reported a never-committed incomplete group as damage — counted separately (SPEC_ADDON A7).
- Go findings (to patch after the Rust step): verify reports the never-committed incomplete group as damage (24 crash cases), `retired-*` unknown (Rust-only name, A7.2), UNRECOVERABLE in mount = ENOENT (from P6).
- SPEC §17 coverage: docs/SPEC17_COVERAGE.md (open items carried into P8).
- P7 completion (2026-12-05): SEALED blobs with writes continuing on the writable blobs (group placement over `writable[i mod n]`, `build_profile_group_on`); the uninterrupted frame walk at writer open with verified checkpoints (SPEC §10.4.2, Go-compatible `generation-*/health/verified.bin`, SPEC_ADDON A8; written at clean close, after the open-time walk and for compaction destinations) — this also closed a gap: before, a damaged frame inside the indexed region went unnoticed at writer open; `reinit_allocators` / `stash-rs reinit-alloc` (SPEC §2.1.3.4, every kind); tests p7_conformance.rs (768-bit trailer sweep, version check at commit, 1,025 crashes in transactions, shared-page append, forged large frame, strict JSON + canonical writer, archive-file fuzz) and p7_reinit.rs. docs/SPEC17_COVERAGE.md: everything covered except §17.1 (P8) and §17.11 (HARDENED).

### P7b status (2026-12-05) — DONE: small objects in PACKED frames
- `ProfileWriter::put_packed` / `ArchiveWriter::put_batch` (one group commit: frames durable, an `ADD` per object with `loc [blob, frame_hash, 0, length]`, one manifest flush) and `ArchiveWriter::put` packing every object up to `pack_max` (64 KiB and the empty-frame capacity, Go `packMax`); CLI `put` batches the small files of a directory (≤ 4096 objects / 8 MiB per commit). Layout per SPEC_ADDON A9: sorted by path, greedy up to the capacity and MAX_PACKED_ENTRIES, with parity spread over parity_k frames ≥ 16 KiB and grouped by parity_k with members sized to the largest; writable blobs only.
- Evidence: 305-object tree in 6 configurations — Rust and Go verify OK, Go export identical to the source; size e.g. FAST 1.13 MB vs 1.91 MB for the Go CLI (which stores sequential puts one per frame); crash matrix with packing 218/218 (4 configurations); compaction of Rust-packed archives with deletions: the same repack counts as Go, exports identical, both verify OK; tests/p7b_pack.rs.

### P8 status (2026-12-05) — DONE: independent golden-vector generator (SPEC §17.1)
- `tools/golden-gen` (`stash-golden write|check [REPO]`): its own crate and lock file, never depends on stash-rs; RustCrypto sha2/hmac/hkdf/aes-gcm, the reference `blake3` crate, `unicode-normalization` 0.1.22 (Unicode 15.0.0), own CRC32C, LEB128, base64, GF(2^8)/Vandermonde code — every structure written from the SPEC tables.
- Cross-check first: the generator rebuilds all 161 values of the independent Go fixtures byte for byte (incl. encrypted and zstd frames, manifest envelopes, RS matrices/parity) — two independent implementations agree before its new vectors are used.
- Replaces the Python tools (removed): tests/structured_golden.rs, tests/vectors/*_frame.bin, paths_spec.tsv (33,590 cases, CPython Mersenne Twister reproduced), scalars_spec.bin (1,112,064 scalars) and src/unicode15_tables.rs are byte-identical to the Python output (only the "@generated by" comment line names the new tool).
- New §17.1 vectors in tests/vectors/p8 (INDEX.txt lists inputs, trailers.tsv the structured trailer values); tests/p8_golden.rs checks the three forms against the production encoders/decoders; tests/p8_regenerate.rs regenerates and compares everything.
- Bug found and fixed: the profile writer and the compactor emitted `ADD_BEGIN` keys as `path, file_ver, tx_id` (SPEC §10.1.2 canonical order: `tx_id, path, file_ver`; Go is canonical). One codec `stash_rs::manifest` (`Record`, `*_fields` builders, strict `decode_plain_line` / `decode_envelope_plaintext`) is now used by every profile/compaction writer; `writer_emits_canonical_records` decodes and re-encodes every line written by the CLI (BASELINE/SECURE/FAST, crash + ADD_ABORT, DEL, compaction).
- Two P7 tests had been broken by P7b packing (their small objects became packed ADDs, so no ADD_BEGIN was written); they now use objects above the 64 KiB packing limit.


### Phase 1 status (2026-12-21) — DONE: reads through parity, verify of live groups
- Bug: a snapshot read never used parity. An object whose frame was damaged or whose blob was lost could not be read (`get`, `export`, `mount`), although `recover` and `compact` rebuilt it. The damage comparison with Go missed it because it compared `verify` exit codes only.
- `src/parity_read.rs`: when a normal read fails, the blobs are walked by Prefix and tail (complete scan only from a damaged region on), the parity group is found and the frame rebuilt in unlinked scratch files; it is accepted only for the hash, path, version and range the manifest names. The archive is not written (SPEC §7.3.1). An unavailable blob of a parity archive no longer prevents the open (§7.4).
- Compaction, its destination check and the online merge open the source strictly, so parity cannot hide a damaged copy.
- A damaged frame no longer hides an intact one with the same payload hash (§6), with or without parity.
- `verify`: SPEC_ADDON A7.1 clarification (a live member lost whole keeps its group referenced); new line `repairs   N extents read through parity, M failed`. Damage still ends with exit 3.
- Evidence: tests/f1_parity_read.rs (3 profiles x XOR/RS x VARIABLE/FIXED x every blob x 8 kinds of damage), RED and GREEN logs and the four-configuration matrix in reports/phase1/. 3000 objects / 341 MiB, SECURE, the DATA blob lost: export 5.8 s (1.4 s without rebuilding), peak RSS 12 MiB.
- Not done: comparison with the Go binary (its vendor archive was not available in this session).
- Known cost: a lost small object names no group, so finding it may search every damaged group once per open snapshot.

### Phase 2 status (2026-12-21) — DONE: repository cleanup
- 21 crates were vendored twice (byte-identical `name` and `name-version` directories); only `name-version` is kept.
- The Python generators, replaced in P8 but still present, are removed. `.gitignore` and CI (`.github/workflows/ci.yml`, full and scalar, debug and release, with the real FUSE mount) added.
- `TODO_HANDOFF.md` closed and moved to `docs/`; open work is in `TODO.md`. README describes the current commands; its Rust example is a doctest.
- `SPEC_ADDON.md` is identical to the copy in the Go repository. `patches/go/` is history: both patches are merged there.

### Phase 3a status (2026-12-22) — DONE: Generation Anchor in the Go format
- `src/anchor.rs`: state, encoding, advance rules, `FileAnchor` (`<hex id>.anchor`, `flock` on `.anchor.lock`, exclusive temporary file, fsync, rename, directory fsync) and `MemoryAnchor` for tests. Byte-identical to the Go files; both implementations can use one directory. The private `STANCH01` format is gone (it was never used by a released writer).
- An outage, a damaged file, a link or another archive's state is `Unavailable`, never "no anchor". Stricter than Go: a commit advance must not lower a reservation, and a state must carry the digest of the root it names.
- `policy.hardened` marker as in Go. A dangling link under that name no longer makes `Archive::open` treat the archive as STANDARD.
- Evidence: tests/f3a_anchor.rs with vectors written by Go, and live interchange (`STASH_GO`): the state Go stores after put, rm and compact equals the one Rust computes; Go verifies and writes with an anchor Rust created, and refuses one that is ahead of the archive.
- The Go CLI is now built from public Git repositories (`tools/interop/build-go-git.sh`); the vendor archive is not needed. CI compares with it.
- Phase 1 against Go (`tools/interop/parity-read.sh`, 96 damaged archives from both writers): exit codes and contents of `get` are equal for every non-empty object. An empty object whose frame is lost beyond parity is served by Go and reported as lost by Rust. `verify` differs in counts (TODO.md), never in its result.

### Phase 3b status (2026-12-22) — DONE: HARDENED creation and authoritative open
- `Archive::create_with` / `create -anchor`: generation 0 durable, policy marker, the anchor's first state, then `root.current` (SPEC §2.1.2.1).
- `Archive::open_with(OpenOptions { anchor, policy, .. })` / `-anchor`, `-policy`, `STASH_POLICY`: the checks of §11.8 (root digest, manifest prefix, older, newer, missing or damaged root). They run again for every snapshot, so an open archive follows the anchor and stops when it is unavailable. Errors carry `hardened::PolicyError`.
- A reader applies only `manifest.jsonl[0..manifest_length]`; what follows is neither applied nor validated.
- When the root does not name the anchored generation, that generation is verified completely (once per state and open archive) and read. The root is not installed by a reader (3d).
- Writes, compaction, GC and allocator re-initialization are refused for HARDENED archives until 3c/3d.
- Raw recovery calls a generation of a HARDENED archive authoritative only when `-anchor` names it (§11.8); Go labels it by `root.current`. `salvage` warns that its output is STANDARD.
- Evidence: tests/f3b_hardened_open.rs, tests/f3b_cli.rs (with `STASH_GO`: archives created by either side, written by Go, read identically after put, rm, compact).

### Phase 3c status (2026-12-22) — DONE: HARDENED writes
- `hardened::Writer` is the anchor side of a writer session. A new allocator block is usable only after its file is durable and the anchor covers it (§2.1.3.5); a commit is reported only after the anchor covers the manifest (§10.4.1). Blocks are 2^16 (2^8 for group ids), so a session makes one reservation advance per allocator; a batch is one commit advance.
- Cold start: local allocators below the anchor stop the writer (`-acknowledge-allocator-rollback` continues from the anchored values); local values above it are anchored first. Unanchored manifest bytes are dropped with a warning, or kept with `-adopt-unanchored` after every version they make live was read completely.
- After an anchor error the writer refuses everything until it is reopened, because the outcome of the advance is unknown. New for STANDARD too: a session stops after a frame or manifest write that failed half-way instead of appending behind the torn bytes.
- A writer verifies the anchored generation and installs `root.current` when it is missing or older (interrupted creation or switch).
- Still refused on HARDENED archives: compaction, GC (3d), `reinit-alloc`.
- Evidence: tests/f3c_hardened_write.rs (an outage at each of the first 12 advances, with and without effect), tests/f3c_crash.rs (126 process crashes at every boundary of put and rm, SECURE with parity and FAST; what was reported is there, no nonce twice; with `STASH_GO` the Go writer also takes over from each crash state and Go verifies the Rust recovery).

### Phase 3d status (2026-12-22) — DONE: anchored switch, GC, allocator re-initialization
- `sweep::publish` is the one switch: destination complete, verified, durable; root bytes prepared; the anchor advances to the destination (root digest, manifest, its reservations); then `root.current` is replaced (§13.6.1). After a crash or an unknown outcome in between, readers follow the anchor and the next writer installs the root (3c).
- The destination's generation id is part of its nonces, so it is anchored before the first destination frame is sealed.
- Offline, online (the freeze binds to the state that the writes during the copy left), repairing compaction and Emergency Pruning. Records the anchor does not cover never reach the destination.
- GC and `reinit-alloc` check the anchor under the writer lock. Under HARDENED an older generation is removed once the current one validates; the anchored digest proves its manifest complete. `reinit-alloc` never goes below the anchored reservations and anchors the new values.
- Bugs found by the crash lab, fixed for STANDARD too: (1) a crash while the generation id was being reserved left `generation.sweep.tmp`, and every later compaction failed with "File exists"; (2) an attempt that crashed before its first blob made GC fail once a later generation was current. A compaction now removes earlier aborted attempts first.
- Evidence: tests/f3d_hardened_switch.rs, tests/f3c_crash.rs (158 crashes over put, rm, compact, gc, each followed by a compaction; Go takes over from every state with `STASH_GO`), tests/f3b_cli.rs (Go and Rust write and compact the same archive in turn).

### Phase 3e status (2026-12-22) — DONE: operator actions; HARDENED complete
- `archive::enroll`, `leave_hardened`, `authorize_transition`; CLI `enroll`, `leave-hardened`, `authorize` with `-operator` (options and stdout as in Go). Each returns or prints one line with time, operator and state, to be recorded outside the archive (§2.1.2.1).
- Beyond Go: an interrupted enrollment (anchor created, marker missing) is completed when the anchor holds exactly the verified state; any other existing state is refused. `leave-hardened -anchor` first opens the archive against its anchor, so a rollback, a rolled back allocator or an unreported record is not carried into STANDARD. Without `-anchor` it warns and only removes the marker, as Go does.
- To enroll an archive again that was changed under STANDARD after leaving: remove its old anchor state after review, or compact, `authorize`, `enroll`.
- SPEC §17.11 is mapped clause by clause in docs/SPEC17_COVERAGE.md. Evidence of this step: tests/f3e_policy_actions.rs, tests/f3e_crash.rs (22 crashes; Go and Rust exchange every action with `STASH_GO`).

### Phase 4 status (2026-12-22) — DONE: remaining conformance
- New tests: tests/f4_wire_bounds.rs (§17.4, also in the scalar build), tests/f4_conformance.rs (§17.4, §17.5, §17.10 and the points below).
- Bugs found by them and fixed:
  - A stored index that lacks the record of an existing frame, or has a wrong hash in it, made the object unreadable, and a writer SEALED the blob or refused the archive. A failed lookup now falls back to one scan of the blob per snapshot (§10.5.1); a writer rebuilds the index.
  - `recover` silently chose one of two different frames for the same place of a version. It is a conflict now, except that a mere resync candidate cannot discredit a scanned frame.
  - `verify` did not check that the PARITY of a complete group matches its members ("inconsistent", as Go). This reads every complete group once more.
- `verify` counts failed versions, groups known only by the tails of damaged members and resync candidates like Go; same text.
- Empty objects: the manifest states that there are no bytes, so a read succeeds without the frame (as in Go). The frame is still committed data: `verify` reports its loss and compaction is GC-blocked (§13.8). Go's `verify` misses it: patches/go/0003.
- STANDARD GC: a path that the current manifest does not name at all blocks GC only when a frame of the current generation names it, or when that generation is damaged. The Switch verified the whole live state in the destination (§13.5), so a path without a frame there was deleted before.
- PARITY ordinals at the cold start: see docs/SPEC_TRACE_P5.md, §2.1.3.1.
- Evidence: `parity-read.sh` 96/96 equal reads; `EMPTY=0 parity-read.sh` 96/96 equal reads and `verify` output, now both in CI; with patch 0003 also with the empty object.

### Phase 5 status (2026-12-22) — DONE: performance and memory
Measured with tools/measure.py on 2 CPUs, FAST, 64 KiB frames; archives from `examples/bigarchive`: A = 200,000 small objects, 4 blobs, no parity; B = 60,000 small objects, 4 blobs, XOR k=2; C = 15,000 objects with the same content. Wall time and peak RSS:

| Operation | before | after | Go |
|---|---|---|---|
| A `compact` | 11.6 s, 105 MiB | 8.1–8.8 s, 105 MiB | 8.6–9.4 s, 475 MiB |
| A `verify` | 5.0 s, 113 MiB | 3.2 s, 77 MiB | 3.5 s, 134 MiB |
| B `compact` | 7.3 s | 4.8 s, 101 MiB | 10.0 s, 473 MiB |
| B `verify` | 2.4 s (no parity check) | 1.7 s, 36 MiB (with it) | 3.4 s, 228 MiB |
| B, a parity blob lost, `compact` | 18.8 s, 313 MiB | 8.0 s, 99 MiB | 9.1 s, 422 MiB |
| B, a data blob lost, `compact` | not measured | 5.2 s, 90 MiB | 8.6 s, 359 MiB |
| B, a data blob lost, `verify` | not measured | 5.4 s, 54 MiB | over 90 s |
| B, a data blob lost, `get` of the last object | 2.0 s | 0.4 s | over 120 s |
| C `verify` | over 250 s | 0.3 s | 0.3 s |

- Index lookups read one block (a sample of every 64th hash is in memory) instead of 18 records; a sequential walk of a blob reads ahead; the manifest parser copies runs of characters.
- `src/par.rs`: verification of the live frames, the copy, the raw scans and the parity check run on up to 8 threads, as many as the budget allows. kvtab tables can be read by several threads.
- Repeated content: frames with one payload hash are told apart once per table (`profiles::Twins`), not at every lookup. This was quadratic in reads, compaction, delta merge and the writer's tail check.
- The repairing Mark keeps its plan in scratch tables and rebuilt frames in a spool file, runs once instead of twice, and has no linear searches left. It copies with the code of the fast path (BLAKE3 of every frame, read back). `sweep::copy_frames_planned` is gone.
- Small parity groups are rebuilt in memory instead of through several scratch files each.
- Found by the new tests and fixed: after a repair, members without a home could end on a blob that already held `m` members of their group, so the next lost blob was not survivable. They now go where the group has the fewest members (§7.4). Go uses the formula Rust had before.
- `verify` lists at most 1,000 failed paths and counts all (`failed_count`), as Go.
- Tests: tests/p5_scale.rs (repeated content with an online compaction, a torn tail and a lost blob; three repairs in a row of large archives under a 16 MiB budget). tools/sample.py is a small sampling profiler over gdb.

### Phase 5b (planned 2026-12-22): speed
`tools/bench-cli.sh`, 2 CPUs, one file of 600 MB and 20,000 files of 117 MB together, 4 blobs. Wall seconds, Rust / Go `4d22e6d`:

| | FAST | SECURE | BASELINE | FAST + XOR 3+1 |
|---|---|---|---|---|
| `put` 600 MB | **3.2** / 0.8 | 1.1 / 0.8 | 1.0 / 0.7 | **8.1** / 1.7 |
| `get` 600 MB | **2.3** / 0.4 | 0.6 / 0.7 | 0.6 / 0.6 | **2.6** / 0.4 |
| `put` 20,000 files | 0.7 / 9.0 | 0.6 / 9.8 | 0.4 / 9.7 | 0.9 / 16.5 |
| `verify` | **over 100** / 1.0 | **85** / 1.6 | **80** / 1.3 | **over 100** / 3.9 |

Where the time goes (tools/sample.py):
- `verify` and `collect_profile_generation` (GC after a compaction): all of it in `ProfileSnapshot::candidate`, which verifies and decodes the whole PACKED frame for one object. The benchmark has 29 frames for 20,000 objects. The archives of phase 5 (examples/bigarchive) hold one object per frame, which is why this did not show there.
- FAST reads and writes: `blake3::Output::compress`, our scalar implementation.
- Opening: `kvtab::Table::put` half, the parser a fifth.
- `recover`: `kvtab::MergeIter::new` 27 %, manifest labels 27 %, `record_frame` 16 %.

Rust is ahead where a command stores many small files: they share PACKED frames and one commit, Go commits file by file.

The Go reference had the same kind of defect elsewhere: reads of a lost blob were quadratic (fixed in `4d22e6d`: 60,000 objects, a lost data blob, `get` of the last object over 120 s to 0.3 s, `verify` over 90 s to 7 s; Rust 0.4 s and 5.4 s). It also placed rebuilt members by the formula Rust had: an archive written by Rust lost 28 extents after repairs of two lost blobs with the old Go, none with the new one.

S3 done (2026-12-22): `crate::blake3` uses the vendored `blake3` crate with `hw-accel` (default), the portable code otherwise; tests/rs6q_blake3_stream.rs compares both at all lengths up to 2,100 bytes and around chunk and tree boundaries up to 1 MiB. 600 MB, FAST, before / after / Go: `put` 3.5 / 1.0 / 0.9 s, `get` 2.4 / 0.3 / 0.4 s; with XOR 3+1 `put` 8.3 / 1.8 / 1.6 s. So most of what the table charges to parity (S4) was hashing.
