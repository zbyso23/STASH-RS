# Archive core — RS.2 + RS.3 first working subset

SPEC R11 §§2,3,4,5,6,9,10,11. BASELINE = SHA-256 / STORE / unencrypted. This checkpoint does not claim complete R11 conformance.

## APIs
- `core::Sha256`: incremental hash using a 64-byte pending block; checked input length. `sha256` one-shot wrapper.
- `core::object_id`: canonical path and version, domain-separated SHA-256, first 16 bytes.
- `core::verify_store`: structural gate, stored payload SHA-256 and DATA identity. PACKED verification supported; not PACKED extraction/writing.
- `core::build_data`: DATA frame construction, explicit allocation ceiling, FIXED/VARIABLE geometry (snapshot writer only VARIABLE).
- `core::BlobReader`: `Read + Seek`, bounded whole-frame reads, strict uninterrupted physical index scan. A malformed tail fails closed, no repair.
- `core::create_snapshot`: fresh Linux directory, single blob, generation 0, `/dev/urandom` archive ID, generation and file version reservations, immutable DATA extents, canonical ADD records, physical index, sync and root publication last. Objects are borrowed slices, not streaming input. No overwrite of an existing directory, no append. An error may leave an incomplete directory; never adopt it automatically.
- `baseline::extract`: strict JSONL ADD/DEL subset, duplicate-key rejection, decimal-string checks, Unicode escapes including surrogate pairs, per-path version monotonicity and global version reuse rejection, bounded manifest lines, exact path/version/logical offset/length/hash candidate matching, writes to caller's `Write`. Index rebuilt from raw frames, not trusted from disk. Discard output on error; may be partially written. Requires quiescent archive (no concurrent modifications). Rejects local Go HARDENED marker, encryption, parity, multi-blob and FIXED archive extraction. A missing marker cannot prove an archive was never HARDENED.

## TDD evidence
- `rs2-red.log`: missing API compile failure; `rs2-green.log`: 3 tests pass.
- `rs3-red.log`: missing API and test slice type mismatch. Test inputs corrected to slices. `rs3-test-expectation.log`: first runtime failure expected 7 frames, actual 6. SPEC §9.6 allows final extent larger than 4096 when it fits: 20,000 bytes = 4096+4096+4096+7712; two other objects = six frames. Corrected only the new erroneous test expectation, not previous regressions.
- `rs3-green.log`: snapshot and SHA reference tests pass.
- `rs3-reader-red.log` / `rs3-reader-green.log`: manifest reader and extraction.
- `rs2-stream-red.log` / `rs2-stream-green.log`: incremental hash.
- `rs2-3-regression.log`: final 43 debug + 43 release tests, all pass. Additional negative tests are characterization tests, not separate RED/GREEN checkpoints.
- `tools/sha-oracle/main.go`: live Go standard-library reference generator; regenerate with `go run tools/sha-oracle/main.go > tests/vectors/sha256_go.txt`. Not the complete STASH Go implementation. Original wire golden DATA and zero DATA bytes reproduce exactly, PACKED golden verified.

## Open gates
Full Go dependency tree and cross-archive tests; exact Unicode WIRE-001; production cryptographic audit; streaming input/output with aggregate RAM budget; PACKED writer; multi-blob support; raw grid resync and manifest-independent recovery; transaction and LINK_MANIFEST support; append, durable allocator cold-start validation, writer locks, crash/fault-injection, torn-tail repair; physical index hot path and lagging index reconciliation. Current strict reader rejects torn tails instead of salvaging. Allocation ceiling bounds individual frames, not aggregate process RAM. No production security/durability claim. No CLI yet. Error categories are coarse. Snapshot inputs and metadata must fit in caller's RAM. Frame count limit 1,000,000 and fresh snapshot object limit 65,535; ADD line <= 1 MiB. Reader requires caller-specified max records and frame budget.
