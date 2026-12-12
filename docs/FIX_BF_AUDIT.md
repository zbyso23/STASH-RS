# FIX.B–F implementation checkpoint

Base: STASH-RS_preRS7_FIX-GHI_20261204220309.zip. No format revision or new registry dependency. Existing tests retained.

- B: opt-in Go stream-safe canonical path policy; strict normative NFC unchanged. Generated Unicode 15.0 tables from toolchain bundled x/text v0.32.0, not exact v0.20.0. All 33,590 existing path cases match. No full Go archive interoperability claim.
- C: explicit conservative STANDARD tail repair for BASELINE, FAST, SECURE. Exclusive writer and generation locks; bounded resynchronization; reject later valid frames, incomplete scans, historic references (including aborted/open transaction extents), index references and incomplete parity groups. Profile repair additionally verifies key, nonce, ordinal and allocator ceilings; never rewrites reservations. Refuses unsupported or ambiguous layouts instead of destructive guessing. No automatic SEALED redirect, no general media repair, no power-loss certification. Trusted filesystem and cooperative local lock protocol assumed.
- D: BASELINE greedy multi-PACKED fresh snapshot, oversized DATA fallback, durable linked fresh writer and explicit graph-aware append/delete, automatic fresh transaction for large extent lists. Transaction staging metadata is spooled off-manifest until referenced frames are durable. Old append API deliberately retains its linked-graph refusal contract.
- E: BASELINE group-bounded streaming transactional parity append, fresh explicit single-PACKED short group with XOR/RS and DATA fallback. No fresh streaming parity API or automatic multi-PACKED parity packing. No changes to original GF arithmetic.
- F: shared writer gate during VFS open and RAII generation lease throughout snapshot lifetime for BASELINE/FAST/SECURE. Existing snapshots survive append; exclusive lease refuses while readers exist; OS releases lease after process death. Cooperative local file locks, lockfile creation requires writable archive tree; not guaranteed interoperable with Go or network filesystems. RS.7 must acquire writer gate and exclusive generation lease before destructive operations. No GC implemented.

Resource admission remains cooperative; legacy API, staging scratch, returned buffers and OS/native overhead are not fully accounted. Adversarial filesystem audit, independent security audit, exact Go dependencies, coordinated rollback/HARDENED anchor and real power-loss tests remain open. RS.7 not started.

New test suite: tests/fix_bf.rs; 13 full-feature tests pass in targeted debug run. RED/GREEN evidence in reports/fixbf-*.
