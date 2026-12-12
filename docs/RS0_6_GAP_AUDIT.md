# Pre-RS.7 gap closure — checkpoint A

Base: STASH-RS_RS6S-6V_20261204214039.zip. Review of RS6_FINAL_AUDIT.md, historical ROADMAP.md and original R11 SPEC (not a fresh independent security certification).

## Closed in this checkpoint

- RESOURCE: all ProfileIo fresh creation variants now pass the configured record ceiling into the common writer. Before directory creation or reading payload, check total physical frame count and total manifest record count (including LINK). The old public writer ceiling remains 65536 physical frames. Packed fallback retains the same limit. This fixes record-limit inconsistency, not every possible metadata-budget inconsistency or process RSS limit.
- PACKED parity: explicit sorted borrowed-input FAST/SECURE fresh snapshot with one PACKED frame in a short group (actual k=1), XOR or RS parity, required 112 byte padding, fixed frame size, per-blob ordinal and group reservations before encryption, all members flushed before manifest publication. Uses existing parity encoder shared with DATA writer. Linked manifest and multiple blobs supported, including wraparound placement for multiple parity members. Oversize group falls back to existing DATA parity writer. ProfileIo variant honors record limits and cooperative RAM reservation. Append and DEL on these archives tested; appended data remains DATA. No automatic multi-PACKED group packing or PACKED append API, no BASELINE PACKED parity writer.
- RED record-limit: runtime assertion failure before fix. PACKED parity initial RED: missing API. The new wraparound test initially incorrectly expected reconstructed PARITY frame output; existing recovery contract emits only missing DATA/PACKED frames, so corrected this newly introduced assertion, preserving all prior test files. All three new test functions pass. No changes to Go code, wire format, SHA-256, registry dependencies or unsafe policy.

## Remaining pre-RS.7 work (not completed)

| Area | Remaining | Reason / acceptance |
|---|---|---|
| RS.1 | WIRE-001; exact Go dependencies and full Go-Rust cross-archive tests | Strict NFC decision preserved; exact x/text v0.20.0 unavailable in previous offline run. Do not silently rewrite paths or change expectations. |
| RS.2–3 | Safe torn-blob classification/repair or sealed handling | SPEC 10.4.2 requires full identity for all historical committed references, later valid-grid frame scan, parity group preservation and durable flush. Current writer fails closed. Never truncate merely on first invalid frame. |
| RS.2–4 | BASELINE archive-level PACKED writer and automatic batching, linked graph creation/mutation and oversized fresh ADD transaction selection | Low-level PACKED and graph read exist; baseline mutation refuses linked graphs. Need independent tests for each mode and crash boundary. |
| RS.4 | Coherent snapshot opening, immutable linked open transactions, reader/writer leases | Currently quiescent-open assumptions; no safe concurrent GC. Lease protocol must precede destructive RS.7 operations. |
| RS.5 | BASELINE parity streaming append, transaction integration and PACKED parity | Existing baseline parity append accepts a slice. FAST/SECURE support DATA streaming and explicit fresh PACKED parity as above. |
| RS.5 | Provenance-aware export, persistent repair, verify committed-group completeness before publication | Existing raw recovery restores DATA/PACKED only; never claims historical/current commit status without manifest. Permanent repaired generation belongs to RS.7, not in-place repair. |
| RS.6 | Aggregate budgets across legacy/BASELINE paths and replay/metadata/native overhead | ResourcePool is cooperative logical admission, not RSS. Caller data, OS cache and legacy interfaces are outside it. Need exact accounting or documented scope, plus writer-reader budget tests. |
| RS.6 | Key lifecycle / filesystem security and real power-loss testing | Best effort wipe, no guarantees about caller/returned copies, registers or swap. Trusted archive tree, no adversarial concurrent rename protection. Independent audit pending. |

RS.7 remains STOP. Coordinated rollback/HARDENED anchor and compaction are not implemented here.

## Final regression of this checkpoint

Full feature debug 140/140, full feature release 140/140, scalar debug 99/99, scalar release 99/99; total 478 invocations, all final commands exit 0. Release builds each timed out once during compilation, then completed on retry. Scalar emits existing open_linked dead_code warning. Actual logs in reports/rs6-gap-*.log. All 92 previous tests/ files byte-identical. Four production files changed: profiles.rs, profile_packed.rs, profile_recovery.rs, resources.rs. No previous files removed. No fresh full Go run or new benchmark in this checkpoint.
