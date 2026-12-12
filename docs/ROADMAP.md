# STASH-RS — RESUME / RS.1B–RS.1F

| Phase | Status | Scope |
|---|---|---|
| RS.0 | Done | Bootstrap, compiled and tested |
| RS.0A | Done | TDD foundation |
| RS.0B | Done | Go differential laboratory, 86,548 cases |
| RS.1A | Done | Checked primitives, incremental CRC, LEB128; +2,251 cases |
| RS.1B | Done | Header identity, legacy detection, geometry |
| RS.1C | Done | Master Trailer, reverse parsing, outer CRC |
| RS.1D | Done, wire scope | Root, allocator state, index records, entry codec, strict Unicode NFC |
| RS.1E | Done, bounded deterministic campaign | Corruption, boundary, mutation fuzzing and golden cases |
| RS.1F | Wire validation complete with documented exception | Live isolated Go oracle; 3 known NFC differences; exact-dependency and full-archive conformance gates open |
| RS.2 | Next | Frame integrity, payload hash, object identity, Blob I/O, resource ceiling, verified padding |
| RS.3 | Planned | BASELINE archive, complete cross-archive tests when Go vendor available |
| RS.4 | Planned | Manifest, durable allocation, full index, transactions, VFS |
| RS.5 | Planned | Recovery, XOR, Reed–Solomon |
| RS.6 | Planned | FAST and SECURE |
| RS.7 | Planned | Compaction, GC, HARDENED |
| RS.8 | Planned | CLI, FUSE, benchmarks, audit |

## Current verified results
- 30/30 Rust tests per profile (debug/release), 0 ignored; 0 defined doctests.
- 1,385,842 distinct Go comparison cases across all accumulated corpora: 1,385,839 agreements, 3 documented strict-NFC vs stream-safe Go rejections. Path/entry cases counted once each, scalar cases separately. Repeating the corpus with the second x/text version does not inflate this count.
- 45,056 new deterministic arbitrary/mutated input buffers; existing 12,416-buffer campaign retained. Per-buffer multiple parser calls; not a claim of exhaustive fuzzing.
- 0 Cargo dependencies; unsafe forbidden by compiler at crate root. Production code has no network or Go/Python dependency.

## Obstacles and decisions
- Original Rust bootstrap predated observed TDD; subsequent checkpoints use tests-first, with RED compile failures from missing API and GREEN results, then formatting and final regression.
- User-supplied offline Rust 1.100.1 and Go 1.26.11 AMD64 work. ARM64 Go was unsuitable for this host. Explicit Rust sysroot flags used; rustfmt fixed by providing `LD_LIBRARY_PATH` to the local Rust lib directory.
- Exact Go dependency vendor tree unavailable. Original isolated wire/checked/canonpath test packages passed with toolchain-bundled x/text v0.32.0 and v0.16.0 (both Unicode 15.0). Exact v0.20.0 remains unverified. Full Go CLI/archives remain blocked.
- Three reproducible NFC differences: strict SPEC admits `x` followed by 31, 32, or 100 U+0301 marks; the observed Go library variants reject these under their stream-safe behavior. Rust follows SPEC §6.4.5; no change to original Go or normative format. See UNICODE.md.
- Unicode Rust tables generated offline from Python Unicode 15.1.0, restricted to independent 15.0 assigned ranges; verified against both Go variants and independent normalization reference.
- Go corpus checks accept/reject and canonical bytes or values, not exact error class. Rust checks logical range overflow and empty DATA placement early, per specification; isolated Go trailer validation does not include those early checks.
- Wire golden JSON is labeled R10 + Erratum E1; additional original frame and seal fixtures supplement coverage. Encrypted golden tests validate only opaque envelope geometry and CRC, not AEAD/key correctness.
- CRC32C remains bitwise; performance optimization deferred. Index readers/durability, 64 MiB production memory policy, payload hash/object identity and complete frame parsing deferred to later phases.

## RS.1F follow-up — structural frame gate
- New borrowed `parse_plain_frame` API integrates prefix, exact physical length, reverse tail CRC, header agreement, zero padding, entry decoding and placement. Rejects encrypted DATA/PACKED rather than treating ciphertext as plaintext. PARITY is structurally supported, not reconstructed.
- Added four tests, including all 8192 strict truncations of a golden DATA frame, metadata mutation with valid recalculated CRC, prefix disagreement, encrypted rejection and parity padding 111/112/113 bytes. RED compile failure observed; GREEN 4/4; full debug/release 34/34. Live Go regression regenerated all previous corpora with Go 1.23.2 and bundled x/text 0.16.0, unchanged. No new Go differential cases for integrated gate.
- Strict nonzero-padding rejection is an intentional implementation choice consistent with SPEC recommendation. No payload hash verification, object identity, decompression or full streaming memory policy yet. Exact Go dependencies and WIRE-001 remain open.
- RS.2 planning correction: BASELINE uses SHA-256 (hash_id 2), STORE; BLAKE3 is for FAST, not necessary for BASELINE (SPEC §§5, 6.5).

## RS.2 / RS.3 — first working BASELINE subset
| Checkpoint | Status | Scope |
|---|---|---|
| RS.2A | Implemented/tested | SHA-256 incremental and one-shot; DATA object identity |
| RS.2B | Implemented/tested, STORE subset | Exact stored payload hash, no compression |
| RS.2C | Partial | DATA writer, DATA/PACKED verifier; no PACKED writer |
| RS.2D | Partial | Bounded whole-frame seek/read and snapshot writer; not zero-copy streaming or global memory budget |
| RS.2E | Partial | Payload corruption, forged ID with valid CRC, truncation, frame budget; broader fuzzing pending |
| RS.2F | Partial | Original golden frames and live Go standard SHA-256 corpus; no full Go frame/archiver differential |
| RS.3A–B | Partial | Fresh single-blob Linux generation 0, CSPRNG identity, required allocation state; no cold-start writer |
| RS.3C–E | Partial | Canonical ADD output, strict ADD/DEL replay, raw uninterrupted index rebuild, extraction by full extent identity |
| RS.3F | Partial | Sync ordering, root last, torn-tail rejection; no crash injection, repair or append |
| RS.3G | Partial | Rust snapshot roundtrip; complete Go cross-archive test blocked |

Current regression: 43 tests passed in debug and 43 in release; 0 defined doctests. 9 new integration tests. 1,024 SHA-256 reference messages generated by Go 1.23.2 crypto/sha256; 8,192 incremental comparisons (same messages, eight chunk sizes), not counted as new distinct messages. Existing wire Go corpus replayed in Rust; not freshly regenerated in this run. No dependencies; unsafe remains forbidden. No original files removed; prior tests unchanged. New API is experimental and not a complete conformant BASELINE reader/writer. See ARCHIVE_CORE.md.

## RS.2–3 hardening checkpoint
- RS.2: tested streaming input, DATA/PACKED encoder and extraction, multi-blob read/write, bounded resynchronization inventory and safe Slicing-by-8 CRC32C. SHA-256 implementation unchanged by request. Global metadata memory budget remains open.
- RS.3: tested clean append, writer lock, durable file-version reservation, rollback rejection, orphan frames after interrupted append; explicit `repair_manifest_tail` verifies every committed ADD before truncating a non-LF or NUL suffix under writer lock and syncing. Complete malformed lines and damaged blobs fail closed. No automatic blob truncation, allocator repair or power-loss claim. Automatic PACKED grouping remains open.
- Regression: 56 tests per debug/release profile, zero failures, no defined doctests; previous wire corpus replayed, not regenerated. Two new repair tests observed RED (missing API) then GREEN. All tests from the previous published archive preserved.
- The complete Go archiver is still blocked on exact vendor dependencies. Full conformance and manifest-free reconstruction remain open. RS.4 and RS.5 will address remaining transaction and recovery scope; RS.2–3 are not formally complete.

## RS.3–4 / native SHA checkpoint
- Single-manifest transaction replay supports ADD_BEGIN/EXTENT/COMMIT/ABORT, ignores unfinished/aborted/count-mismatched transactions, logical DEL and verified object inventory; cold-start writer closes open transactions before appending. Six new transaction tests. This is not yet a transaction writer, linked manifest graph or full VFS; byte-level global budget, full recovery and original Go archiver compatibility remain open.
- SHA acceleration explicitly authorized: supplied unrolled scalar and SHA-NI compression adopted; original fallible streaming API retained, core still forbids unsafe, optional local path crate isolates intrinsics and checks CPU features and complete blocks. Default hw-accel; --no-default-features excludes local crate. No external dependencies. Old hash source preserved as reference text. Two new backend tests; old known vectors and Go SHA corpus retained. Non-x86 execution not verified.
- 64 tests each in debug/release with default features and without default features. RED missing API logs retained. New benchmark logs record same-host scalar vs default backend, not a new Go run. Full Go archiver remains blocked on vendor.

## RS.4B–4F checkpoint — transaction writer, graph, VFS
| Checkpoint | Status | Scope |
|---|---|---|
| RS.4B | Tested subset | Explicit append_transaction, bounded batches, anonymous Linux scratch spool, frames synced before BEGIN/EXTENT/COMMIT, observed staged cancellation produces durable ABORT |
| RS.4C | Tested read-only subset | LINK_MANIFEST SHA-256 exact bytes, LF count, canonical path, symlink/Unix inode aliases, depth one, strict per-file and global seq, transactions stay in their source file; graph mutation rejected |
| RS.4D | Tested subset | VfsSnapshot, generation_id/manifest_length, stat/list/children/read_range, old snapshot survives append and DEL; quiescent open, no reader leases or GC coordination |
| RS.4E | Tested subset | Streaming k-way graph merge: 128 simultaneous cursors, 16 MiB lookahead lines, 16 MiB linked path bytes, max_records <= 1,000,000; append/DEL preflight cumulative manifest/extent/physical count ceilings |
| RS.4F | Local regression passed | 76 tests each in default debug/release and no-default-features debug/release; no defined doctests; original test files retained; no new Go differential corpus |

Remaining: full graph writer and linked cold-start aborts, durable cross-process reader leases, coherent opening during concurrent writer/compaction, global RAM budget including replay state, complete allocation rollback checks for all write paths, automatic transaction selection for oversized simple ADD/fresh snapshots, failure during physical manifest write (explicit repair/cold-start needed), torn blob repair, full Go cross-archive conformance. Graph reader trusts immutable linked files and a quiescent trusted archive tree; symlink checks are not a defense against concurrent adversarial directory replacement. The 128 active cursor cap may reject a legal large graph with a resource error. File/directory name collisions are exposed as two distinct logical entries, not resolved for FUSE. No atomic rename implemented. SHA-256 unchanged from previous release.

## RS.5 checkpoint — parity core (partial)
- RS.5A XOR/GF(256)/systematic RS: local golden PASS; isolated Go oracle PASS.
- RS.5B canonical shard and byte reconstruction: PASS on six groups, strict rejection of invalid zero-length nonzero-offset golden member.
- RS.5C verified group recovery in memory: PASS on five conforming groups, no blob mutation.
- RS.5D–F open: parity writer, raw multi-blob discovery, object/version reconstruction without manifest, stripe memory budget, compaction repair and full interoperability. Existing RS.2–4 caveats unchanged.

## RS.5D–5F checkpoint — disaster laboratory (partial)
- RS.5D: explicit DATA/PARITY group builder, short groups, round-robin placement and blob-loss tolerance reporting; fresh on-disk parity snapshot with durable group allocator, manifest, indices, root last. One DATA frame per object, borrowed inputs, at most 256 groups; snapshot creation rejects configurations unable to tolerate a whole blob loss. Clean STORE read supports parity/FIXED; mutation of parity/FIXED archives remains explicitly rejected. Raw group discovery supports VARIABLE and FIXED, shared resync work/count limits, rejects conflicting group metadata/duplicate indices/overlaps and refuses groups from incomplete scans.
- RS.5E: manifest-independent inventory and observed-byte export keyed by (path,file_ver), never claims committed/current or complete data. Recovered frames are staged in memory, no source modification. Disk disaster test removes manifest and blob; recovery restores missing DATA frame. Missing trailing extents cannot be inferred. Caller must preserve provenance of scanned/reconstructed frames when passing them to salvage APIs.
- RS.5F: stripe reconstruction from independently verified canonical shard streams, k input buffers and one output buffer, budget (k+1)*stripe bytes; matrix/metadata and caller buffers excluded. Not yet integrated with disk frame conversion or compaction; output is staging, caller must validate reconstructed complete frames before publication. No new Go differential cases; existing isolated parity oracle rerun (365 comparisons). 87 tests per profile, 4 profiles, no failures.
- Remaining: parity streaming/multi-extent/PACKED writer and append group allocator lifecycle, fully integrated stripe-based disk recovery, provenance-aware disk export pipeline, parity group repair through compaction (RS.7), globally shared metadata budget, full Go cross-archive conformance; no new performance benchmark. Full RS.5 not formally closed.

### RS.5G follow-up
Multi-extent parity snapshot and redundant-survivor consistency validation implemented. RS.5 remains partial: disk stripe integration, parity append, provenance, global RAM budget and compaction/Go integration remain open. See RS5.md and rs5g logs; scalar full runs not completed in this checkpoint.

### RS.5H–5K — Recovery Finalization (tested subset)
- H: two-pass stripe consistency checks before any emission; Unix private unlinked scratch files for verified canonical shards and reconstructed DATA frames; one frame plus one shard peak payload buffer during conversion. Whole-frame verification remains required. Source unchanged. Scratch directory must be trusted and inputs stable. Staged outputs conservatively marked unverified provenance.
- I: explicit clean parity append for single-generation, unencrypted SHA-256 STORE archives, borrowed input slice, at most 4096 extents per ADD. Writer lock, checks global observed group ID and file version against allocator bounds, durable reservations (group extensions <=256), sync frames before manifest. Fault injection demonstrates old version remains visible and IDs skipped. Existing generic append/DEL still reject parity; no torn-blob repair, streaming parity append, linked graph mutation, or parity transaction writer. Index lag allowed.
- J: conservative staged provenance and scoped payload-buffer bounds implemented. Global RAM ceiling (including matrix, parser/replay metadata, caller buffers, OS cache), scratch disk quota and fully integrated provenance-aware export remain open. No automatic claims about completeness or commit status.
- K: 92 tests passed each in default debug/release and scalar debug/release; doctest run (0 defined). Original Go parity oracle 365 comparisons passed. New parity minibench RS 10+4, single-thread, 4KiB and 64KiB per shard, five median runs after warmup. Rust recovery verifies redundant survivors while Go does not, so recovery timings are not equivalent work. No full Go archive interoperability.
- RS.5 is usable for tested recovery subset, not full conformance. Permanent repaired-generation publication belongs to RS.7. RS.6 may proceed independently; unresolved cross-cutting resource limits and parity mutation scope must be tracked for final audit.

## RS.6A–6D checkpoint
- RS.6A: scalar one-shot BLAKE3, 284 LLVM reference vectors, PASS debug.
- RS.6B: optional system libzstd 1.5.7 via local FFI crate; single-frame/content-size/window/dictionary checks. Output bound is not a total library memory quota.
- RS.6C: standalone plaintext FAST DATA build/decode; archive writer, PACKED, parity, VFS integration pending.
- RS.6D: HMAC/HKDF and four domain keys; RFC and independent Python vectors. Key erasure and AEAD pending.
- Full debug with zstd-system: 98 passed, zero failures. Release interrupted by execution timeout during compilation; scalar regression not run. RED logs are compilation failures for missing APIs.
- No new registry dependencies; optional native libzstd dependency and isolated FFI unsafe. Existing archive core remains forbid(unsafe_code).
- RS.6E–6J pending. Previous recovery and interoperability caveats remain.

## RS.6E–6H partial checkpoint
- RS.6E: optional OpenSSL EVP AES-256-GCM backend (`crypto-system`), isolated FFI, authenticated output only; low-level seal requires caller-supplied unique nonce.
- RS.6F: numeric nonce codecs, namespace bounds, key.check generation/verification; durable allocation binding and secure DEK lifecycle remain OPEN. No encrypted archive writer is exposed.
- RS.6G: authenticated encrypted DATA/PACKED stored representation and decoded manifest envelope; original five frame and six manifest vectors pass. Compressed payload is returned compressed. Manifest JSON/base64/prev-chain, secure writer, archive/VFS/recovery integration remain OPEN.
- RS.6H: seven tests, including 136 Go AES-GCM cases (both directions), 2048 deterministic malformed envelopes, wrong keys, nonce/AAD mutations and key-check mutations. No coverage-guided fuzzing or independent security audit.
- RS.6I–J pending. Budget is a per-buffer bound, not total memory. Keys and successfully returned plaintext not zeroized; failed EVP output is cleansed. No protection against allocator rollback added here.

## RS.6I–6J — tested subset, not complete profile conformance
- I: reproducible Rust/Go microbenchmark, 4KiB and 64KiB, five-run median after warmup. Go 1.23.2 std crypto only; Rust AES-GCM uses OpenSSL 3.5.5, ZSTD system backend. No Go BLAKE3/ZSTD comparator (vendor absent). Context setup and allocation included; GCM open has different output wrapping; no claim of language-only comparison. Synthetic compressible input, one environment.
- J: fresh single-blob VARIABLE STANDARD FAST and SECURE DATA snapshot creation and indexed extraction, multiple extents, empty objects, random archive ID, four initial durable allocator bounds before encryption, key.check, root last. Failed creation cannot resume in same directory. No append, linked manifests, transactional profile replay, parity, PACKED, secure recovery, VFS integration, full streaming, global RAM budget, or hardened rollback protection. Both optional system features required for profile API. Fresh creation only; no reusable durable allocator extension engine yet. Per-file encrypted manifest envelope with strict Base64, authenticated prev and monotonic seq, strict JSON for six operations; LINK unsupported. Low-level seal_record requires externally reserved unique seq, not a general writer. Tail truncation is not detected by the chain. Keys Drop calls OpenSSL cleanse for four live derived buffers; copies, DEK, intermediate secrets and returned plaintext not comprehensively erased.
- 109 tests passed each full-feature debug/release before final index hardening; final index change targeted release 4/4 passed. Scalar debug interrupted during parity (69 completed); scalar release complete (96 passed). No fresh Go differential corpus except performance comparison. Original tests unchanged. No security audit, no full Go cross-archive tests. RS.6I complete for measured scope; RS.6J partial. RS.7 may proceed with these explicit gates, or finish profile mutation/recovery first.

## RS.6M–6N — independent checkpoint on released RS.6I–6J

The unpublished RS.6K–6L working tree was not present in this session. This release intentionally branches from the available `STASH-RS_RS6I-6J_20261204183858.zip`; it does not contain K/L append or authenticated transaction writer/replay. Do not overwrite any surviving K/L work with this release. Merge the source-only delta and rerun transaction/nonce regressions first. RS.7 remains blocked.

- RS.6M (tested subset): `UnifiedSnapshot` provides common BASELINE/FAST/SECURE stat, list, children, and streamed range reads. `ProfileSnapshot` captures ADD-only manifest/index state from a quiescent fresh archive, verifies selected extents on read (inventory alone is not full content verification), supports DATA and PACKED, and rejects range overflow. It does not provide reader leases or concurrent compaction safety. `create_profile_snapshot_stream` supports declared-length input streams without materializing the whole object. `create_profile_packed_snapshot` attempts one packed frame for sorted unique small objects, with DATA fallback if it cannot fit. A failed fresh creation does not publish the root, and the directory cannot be reused. Profile VFS and fresh writers still assume one blob, no parity, no profile mutation or linked graph. Estimated metadata/index budget preflight prevents a writer from creating a snapshot unreadable under the same metadata cap. The cap is not process RSS; individual buffers, parser overhead and FFI allocations remain separate.
- RS.6N (tested subset): `verify_member`, `build_profile_group`, `recover_profile_group`, `discover_profile`, `recover_profile_discovered_staged` share existing parity arithmetic, raw scanner and scratch staging machinery. DATA/PACKED recovery validates stored hashes, metadata, decompression and AEAD where relevant before returning recovered data. Group builder accepts DATA only and caller-reserved identifiers; no persistent allocation or archive publication. Caller MUST reserve and burn each encrypted nonce namespace ordinal before calling. Group recovery rejects invalid supplied members rather than guessing erasures; disk discovery identifies absent/invalid frames. A wrong key may hide encrypted data during discovery, so verify key.check when root is available. Tests reconstruct a golden SECURE member, a FAST compressed member, and recover after deleting an actual blob in a synthetic multi-blob group for both profiles. No manifest/current-version claims, no source modification. Disk staging is Unix-only. Archive-level parity snapshot publication, parity append, profile parity VFS, scratch quota, provenance-aware export and full global memory accounting remain open.
- Verification: full-feature debug/release 119/119 each, scalar debug/release 96/96 each. Ten new integration tests. Existing tests unchanged. Real compilation RED logs and one assertion RED (metadata budget) retained. No fresh Go differential run; previous vectors and Go-derived corpora remain in regression. No new registry dependencies; existing optional OpenSSL/libzstd and SHA-NI backends unchanged. No security audit. RS.6O–6P and integration of K/L remain open. No RS.7 work.

## RS.6K–6L reconstructed checkpoint
Recovered functionality (not original unpublished bytes) on top of M/N is preserved in this snapshot. Targeted rs6_restore tests and full-feature debug regression pass (121 tests, zero failures). Full release/scalar regression not rerun in this checkpoint. RS.6O/P remain open; RS.7 blocked. Linked encrypted manifests, multi-blob profile writer, persistent parity allocation, total memory/scratch quotas and independent security audit remain open. No new production changes in this diagnostic checkpoint.

## RS.6O–6P — reservation preflight and final local regression checkpoint

Base: released RS6KL_reconstructed_20261204192853 (contains reconstructed K/L plus M/N). RS.6O: all three required reservation ranges are checked before the first durable reservation of a profile append. Rejects exclusive frame bounds above 2^56 for SECURE; checked additions for file versions and manifest sequences. Runtime RED 2 passed/1 failed, GREEN 3 passed/0 failed. New tests also verify observed-state rollback rejection for all four allocators in FAST/SECURE and a rollback below unindexed orphan frame ordinals after simulated interruption. Rejected operations preserve allocator, manifest, blob and index bytes; creation/opening of writer.lock is not covered by this byte comparison. Reservations already made during real I/O failures remain burned; preflight does not make multi-file updates atomic. No claim of detecting a coordinated rollback or reservations lost without observable frames: STANDARD caveat; HARDENED anchor remains RS.7.

RS.6P local regression PASS on final changed code: 124 full-feature debug + 124 full-feature release + 96 no-default-features debug + 96 no-default-features release = 440 passing test invocations. Each command cargo test --offline -j 1 (default optimization settings, no reduced release optimization). Earlier release compilation attempts timed out; completed retries and raw logs retained. Doc test runners executed, zero defined. No fresh Go corpus generation, no new benchmark. No new dependencies/unsafe. Existing test expectations untouched. See reports/rs6o-* and reports/rs6p-*. Reproduce via tools/rs6-regression.sh.

RS.6O remains PARTIAL; RS.6P local regression is COMPLETE for this implementation subset, not full profile conformance. Remaining: authenticated linked manifest graph mutation; multi-blob profile archive/VFS writer; durable integration of parity group allocation and publication with profile writer; global aggregate RAM and scratch disk quotas; full key/temporary plaintext lifecycle; crash/power-loss and adversarial filesystem audit; Go cross-archive conformance (vendor missing). Current writer assumes trusted quiescent archive structure, supports only one STANDARD generation with one blob and no parity. Do not label production SECURE/HARDENED ready. RS.7 still gated per user direction; do not silently reclassify remaining RS.6 work as completed.

## RS.6Q–6V — final implementation checkpoint

Q/R linked manifest graph and multi-blob profile writer/VFS implemented. S durable profile parity writer and append implemented for DATA; T cooperative shared logical RAM/scratch admission and static ZSTD workspace implemented; U torn root-manifest tail, group exhaustion, crash injection and internal secret lifecycle improvements. See RS6_FINAL_AUDIT.md for current scope and remaining acceptance gates; see reports/rs6v-* for actual completed test runs. No claim of complete R11 or independent security certification. RS.7 not started.

## Pre-RS.7 gap closure A

See RS0_6_GAP_AUDIT.md for current gap inventory and verification. Fixed ProfileIo fresh record ceiling and implemented explicit fresh FAST/SECURE PACKED parity (short group, DATA fallback, linked/multi-blob support). Full local matrix 140/140, 140/140, 99/99, 99/99. RS.7 still gated; older BASELINE and torn-blob gaps remain.

## Pre-RS.7 FIX.B–F

See FIX_BF_AUDIT.md: explicit Go path policy, conservative three-profile blob-tail repair, BASELINE PACKED/linked writers and streaming parity transactions, cooperative VFS generation leases. These are implemented subsets, not certification of every R11 behavior. FIX.G–I residuals remain; RS.7 is still gated.

## RS.7A — BASELINE Global Mark

See RS7A_MARK.md. Read-only mark plan and four targeted tests in each debug configuration; Sweep/Switch/GC/HARDENED pending. Prior FIX.B–F full release failure remains open.

## RS.7B–C — Offline staged opaque Sweep

See RS7BC_SWEEP.md. New shared destination builder, BASELINE and FAST/SECURE stage APIs, byte-preserving frame copy, rebuilt physical indexes, flattened destination manifest with destination SECURE manifest nonce namespace, and explicit-generation destination replay. Targeted debug Mark+Sweep 7/7 full features and 5/5 scalar; full-feature debug incomplete after 86 completed passes due to time limit. No publication or GC. Existing writer limitations and incomplete source/destination validation gates are documented. RS.7D remains next, including generation-aware mutation and Freeze/Merge/verified durable Switch; RS.7E–G pending.

### RS.7D checkpoint — STANDARD offline switch
Implemented continuous writer gate through Mark/Sweep/verified atomic root publication; active-generation append (BASELINE and FAST/SECURE), retained pins and repeated parity compaction. See `RS7D_SWITCH.md` for precise scope and remaining online delta merge, verification and crash gates. Targeted debug RS7 tests passed 12 full feature / 8 scalar. RS.7D is partial until concurrent Freeze/Merge is implemented and complete regression performed.

### RS.7D.3 / RS.7E checkpoint — concurrent opaque Sweep + explicit conservative GC
See RS7DE_ONLINE_GC.md. Online copy releases writer gate after Mark/reservations, revalidates source at Freeze and rebuilds under lock if changed. Incremental bounded delta merge remains open. Explicit older-generation collection protects active roots and reader/compactor leases, validates live extents and parity, and requires cross-generation version-history proof. Retirement rename is durable, interrupted-retirement cleanup remains open. Targeted RS7 matrix 20/20 full-feature debug/release and 13/13 scalar debug/release; whole-project regression not rerun. No HARDENED or emergency prune. No new dependencies/unsafe. RS7D.3/E implemented subsets, not fully conformant.

### RS.7F/G partial — external freshness primitives and anchored read-only snapshots
See RS7FG_ANCHOR.md. Reference trusted file anchor with monotonic CAS, prefix/root/allocator freshness checks, explicit anchored read-only snapshot APIs and eight rollback laboratory tests. Targeted RS7 debug/release 28 full-feature and 19 scalar in each mode. HARDENED write/creation/anchor-before-use/automatic root recovery/GC remain OPEN; RS.7G full fault laboratory and full regression OPEN. Do not claim production conformance.
