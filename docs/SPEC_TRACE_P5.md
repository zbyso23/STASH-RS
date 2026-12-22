# SPEC traceability — P5 / P5b (compaction rewrites, Emergency Pruning, GC)

SPEC.md is normative. The Go reference is a differential oracle only: where
Go and Rust differ, SPEC decides; a Go deviation from SPEC is recorded as a
finding about Go and is not copied.

Columns: **Rust** = conforms / deviation / open; **Go** = observed Go behaviour
against the same clause (conforms / finding / not checked).

| SPEC clause | Requirement | Rust (where) | Rust | Go |
|---|---|---|---|---|
| §2.1.3.1 | a value is handed out only below a durable `reserved_through`; one replacement extends by at most 2^16 (kind 3) / 2^8 (kind 4) | `regroup::Rewriter::take_ord/take_gid` (blocks 4096 / 256), `sweep::write_alloc` | conforms (fixed 2026-12-05: before, rewritten frames were sealed before the destination reservation was durable) | not checked |
| §2.1.3.1 | cold start: `reserved_through` > every value of the namespace | `profiles::Mutation::open` ordinal check per nonce namespace `(origin generation, origin blob)` | conforms (PARITY since 2026-12-22: a PARITY ordinal beyond the reservation is refused when a DATA/PACKED member of its group carries a nonce of this generation; a group copied whole names an older one. `profiles::native_parity`) | checks stored nonces only: a rollback that leaves only a PARITY ordinal beyond the reservation is not noticed (no nonce is reused by it) |
| §2.1.3 / §2.1.3.2 | atomic durable replacement; `reserved_through` never decreases | `sweep::write_alloc` (tmp + rename + dir sync, refuses a decrease) | conforms | not checked |
| §7 | a byte-copied group keeps its ID; destination `groups.alloc` above every copied ID before new ones | fast path: copied groups keep IDs, new groups from the source `reserved_through` | conforms | conforms (observed) |
| §7 / §7.4 | group spans ≥ 2 blobs; blob-loss-tolerant placement SHOULD | `build_regroup`: member `i` on blob `i mod blob_count` | conforms (spread); tolerant placement when the geometry allows it | not checked |
| §7.1 | equal `frame_quanta` in a group | regroup batches by `frame_quanta` | conforms | — |
| §7.2 | ≥ 112 B zero padding for parity-protected DATA/PACKED | repacked frames sized with +112 B in parity archives; regrouped members keep their size | conforms | — |
| §8 | PACKED entries sorted bytewise, unique, dense from 0; 1..65535 entries | `Rewriter::flush_pack` sorts; `MAX_PACKED_ENTRIES` | conforms (bug found by verification: unsorted repack was refused by our own validator, fixed) | — |
| §13.2 | VARIABLE byte-copy MUST NOT resize; repacking is a rewrite | copied frames byte-for-byte; repack only through `Rewriter` | conforms | — |
| §13.2.1 | destination manifest: one committed record per live path, bytewise order; `loc` names destination blob and frame hash | `write_manifest_and_check` over the (rewritten) object map | conforms | — |
| §13.3 / §15.7 | encrypted frames copied byte-for-byte; no re-encryption for relocation | copy path; re-sealing only in regroup/repack | conforms | — |
| §13.7.1 | regrouping MAY; fresh nonces from the destination allocator; equal `frame_quanta`; without the key byte-copy whole groups | `Rewriter` | conforms. **Policy is ours, not SPEC's:** a group is copied whole iff every DATA member is wholly live (same policy as Go; to be confirmed) | — |
| §15.6 | encryption only after creation coordinates are fixed (step 3) | `Rewriter` reserves durably before `seal_member` | conforms (fixed, see §2.1.3.1) | not checked |
| §13.2.1 / §13.4 | post-Mark delta as net effect appended after the Mark records (`DEL` for gone paths, then `ADD`/transactions for changed ones, path order); post-Mark groups never copied with their ID (all rewritten, SPEC_ADDON A5 rule 8); ungrouped frames byte-copied | `profiles::merge_profile_delta`, `sweep::online`, `Archive::compact_online` | conforms (tests/p5b_delta.rs; Go `verify` OK on the merged destinations) | not checked |
| §13.5 | freeze (exclusive gate), capture, merge, verify every reference, durable flush before Switch | `sweep::online` → `merge_profile_delta` (independent reopen of the destination, state equal to the source, every delta object read back; `finish` fsyncs) | conforms | not checked |
| §13.1.1 | reader pins; every implementation sharing an archive MUST use the same mechanism | `leases::ReaderPin` writes the Go pin files; GC honours them | conforms (same mechanism as Go, as SPEC requires) | conforms |
| §13.8 | a required extent that cannot be found/verified → GC-blocked, not deleted | repairing Mark error; GC retirement check | conforms (fixed 2026-12-05: losses keyed by location, equal payload hashes no longer hide a lost extent) | conforms |
| §13.9 | operator-authorized prune; durable event (generation, blobs/frames, reason, time) before deletion | prepared record before the switch, committed after | conforms | conforms |
| §13.9 | parity impact analysis over every group touched by a lost frame: HEALTHY / DEGRADED / UNRECOVERABLE | `profile_mark_repairing` impacts | conforms to SPEC_ADDON A1.4 (a group with a missing/damaged member = touched; HEALTHY groups unchanged and not recorded; `DROPPED` for groups without live data) | conforms after patches/go/0001 |
| §13.9 items 4–5 | schedule parity rebuild for repairable groups or mark them UNPROTECTED/DEGRADED until repaired | repaired immediately in the destination (rebuilt / recomputed) | conforms (rebuild happens in the same compaction) | conforms |
| §13.9 | given-up version: lookup fails distinct from "not found" until rewritten or deleted; delete persists the acknowledgement first | markers, `Archive::lookup_unrecoverable`, writer delete | conforms | conforms |
| §13.9 | health format implementation-defined; foreign metadata ⇒ protection unknown | `src/health.rs` | conforms; format fixed in SPEC_ADDON.md A1 (decision 2026-12-05: Go-compatible) | conforms to A1 |

## Rust behaviour without SPEC basis (taken from Go, to be confirmed or changed)

- Order of detail lines and CLI wording: now specified in SPEC_ADDON.md A1.4 and A3 (decision 2026-12-05). Rust aligned: compaction summary line with versions and sizes, `removed generations [a b]`.
- Group-impact rule: specified in SPEC_ADDON A1.4 (decision 2026-12-05), Go patched (patches/go/0001).
- Rewrite policy: SPEC_ADDON A5 (confirmed 2026-12-05), regular and repairing compaction.
- Memory note: the delta merge holds the rewritten delta frames in memory until they are appended (bounded by the post-Mark writes), and the repairing compaction keeps its O(frames) plan (unchanged from P3).
- GC removes generations above `root.current` (aborted attempts); SPEC defines no such rule explicitly.
- Prune confirmation by the expected number of lost extents (SPEC requires operator authorization, not this form).

## P6 — read-only mount (SPEC §18.2, SPEC_ADDON A6)

| SPEC clause | Requirement | Rust (where) | Rust | Go |
|---|---|---|---|---|
| §18.2 | read-only, `EROFS` for every mutation | `mount.rs` (`ro` option + explicit `EROFS` handlers) | conforms (tests/p6_mount.rs, smoke script) | conforms |
| §18.2 | public library API only | `Archive::snapshot`, `UnifiedSnapshot` | conforms | conforms |
| §18.2 / §13.1.1 | one validated generation pinned for the lifetime | snapshot (lease + reader pin) owned by the session | conforms (pin removed at unmount, tested) | conforms |
| §18.2 | never modify blobs, manifests, indexes, generations, root | lease lock moved from the generation directory to `pins/` | conforms (fixed 2026-12-05; archive checksums equal before/after a mount, tested) | conforms |
| §13.9 (R11-1) | an UNRECOVERABLE path fails distinct from not found | listed; `EIO` on lookup/read | conforms | **finding:** `ENOENT` (path absent from the tree) |
| §7 | reads verified, repair from parity | library `read_range`; `EIO` on failure | conforms (fixed 2026-12-21: before, a read never used parity; `src/parity_read.rs`, tests/f1_parity_read.rs) | conforms |

## P7 — crash durability (SPEC §10.4.2, §17.6, SPEC_ADDON A7)

| SPEC clause | Requirement | Rust (where) | Rust | Go |
|---|---|---|---|---|
| §10.4.2 | torn blob tail truncated to E; valid unreferenced frames MAY be truncated; referenced frame / group member beyond E → SEALED | `profiles::settle_blob_tails` (writer open) | conforms except: SEALED stops the writer instead of continuing on other blobs (SPEC_ADDON A7.3) | not checked |
| §17.6 | crash injection at every listed boundary; no nonce/seq reuse | `failpoint.rs`, tests/p7_crash.rs, crash matrix | conforms (370/370) | n/a |
| SPEC_ADDON A7.1 | never-committed incomplete group is not damage | `Archive::verify` | conforms | **finding**: reported as damage |
| SPEC_ADDON A7.2 | GC removes interrupted deletions | `sweep::collect_retired` | conforms | removes `generation-*` only |
