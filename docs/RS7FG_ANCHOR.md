# RS.7F/G — external anchor and rollback laboratory (partial)

Implemented `hardened::GenerationAnchor`, reference `FileAnchor`, monotonic CAS, streaming SHA-256 committed manifest prefix validation, root digest and encrypted allocator high-water checks. `FileAnchor` uses a stable per-ID cooperative file lock, temp file fsync, rename and directory fsync. Its directory MUST be externally trusted and outside the archive rollback domain; it is not a network service or hardware trust root. The provider file format is private, not STASH wire. `capture` only constructs a candidate: it is NOT verification, enrollment or authorization to trust a generation. The caller must coordinate durability and verification. Provider CAS checks ordering, not the underlying archive content. Explicit trusted archive identity is required.

Read-only `VfsSnapshot::open_anchored` and `ProfileSnapshot::open_anchored` hold the cooperative snapshot gate across freshness checks and snapshot construction. They reject all unanchored tails instead of replaying them. `verify_local` distinguishes exact and extra tail; it is not full archive verification. These APIs do not enforce policy for all legacy APIs. A local marker is not a trusted security policy. Deployment must explicitly select anchored open and forbid STANDARD mutations. Archive and trust directory operations assume cooperative writers and trusted path resolution; hostile concurrent filesystem mutation, symlink races, anchor rollback and externally concurrent non-cooperative anchor updates are not solved. Existing STANDARD operations remain unchanged.

## Remaining mandatory gates
- Integrated HARDENED creation/enrollment with operator identity and complete verification; durable commit and allocator CAS before identifiers are used, including switch reservation ordering; prevent all legacy mutation paths from bypassing policy.
- Fully verify and recover anchored destination on missing/stale local root, never silently adopt a higher root; read anchored prefix while ignoring extra bytes, writer adopt/truncate protocol.
- HARDENED compaction and GC; incremental delta merge, interrupted GC cleanup, emergency pruning, repair compaction and parity regrouping.
- Full project regression, original Go interoperability, actual process/power loss fault injection, independent security audit. Prior FIX.B–F flaky/failed release gate remains open.

## Tests
8 new full-feature tests, 6 in scalar. Targeted RS7 matrix (anchor, mark, sweep, switch, GC): full 28/28 debug and release, scalar 19/19 debug and release. Logs in reports/rs7fg-*. Initial RED is compilation (also initially incorrect import fixed in new test). No original test changed. This checkpoint is not production HARDENED conformance.
