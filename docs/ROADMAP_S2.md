# STASH-RS — Session 2 roadmap (2026-12-05)

This document supersedes the *ordering* in `TODO_HANDOFF.md` §2–§8. The open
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

### S2.1 — Writer interop (NEXT, P0 for interop)
- a. BASELINE writers create and maintain `manifest.alloc` and `blob-NN.alloc` with the §2.1.3.1 reservation rule; Go `verify` PASS on every Rust BASELINE scenario.
- b. Rust append/DEL on Go-created BASELINE archives; when the archive has kind 2/3 allocators Rust MUST advance them (otherwise a later Go writer fails its cold-start check).
- c. Rust FAST/SECURE append/DEL on Go multi-blob and parity archives.
- d. Mixed-writer chains in all directions, including compaction by the other implementation.

### S2.2 — Wire-driven codec selection (P1)
- Reader and writer select hash × compression × encryption from header fields (§5.2: "readers determine compatibility from actual wire fields"). Named profiles become presets. Go custom-combo archives readable; reserved IDs still fail closed.

### S2.3 — Unified `Archive` API (P1)
- One `Archive::open/create` with options (geometry, blobs, parity, hash, codec, key, policy, resource limits) and methods `put` (streaming, PACKED batching), `rm`, `get`/`read_range`, `ls`/`stat`/`children`, `verify`, `compact`, `gc`, `recover`, `salvage`. Thin wrappers over existing tested code; old entry points stay (no expectation changes).

### S2.4 — CLI `stash-rs` (RS.8 part 1)
- Command and flag surface of the Go CLI: keygen, create, info, put, get, export, ls, stat, rm, verify (exit 3 on damage), compact, gc, health, recover, salvage. Same key-file format and `STASH_KEY`.
- CLI-vs-CLI differential tests against Go.

### S2.5 — Damage, verify, recovery parity (RS.7G.2/G.3 subset)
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
