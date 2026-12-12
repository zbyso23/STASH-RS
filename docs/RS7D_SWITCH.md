# RS.7D — offline Freeze + verified atomic Switch (STANDARD)

Implemented subset of R11 §13.4–13.6.1. `baseline::compact` and `profiles::compact_profile` hold the cooperative exclusive `writer.lock` continuously from before Mark to after root-directory fsync. There is no post-Mark commit window, hence no delta to merge in this offline implementation. No public API can publish a previously returned `StagedGeneration`; a fresh stage is always constructed under the same gate. A writer after switch opens current root inside its exclusive gate. Existing pinned readers remain on the old generation, which is not deleted. A failed stage consumes its generation ID. STANDARD only; HARDENED policy marker is rejected.

## Publication order
1. Mark and stage under gate, validate source references and retained parity groups.
2. Reserve destination generation durably; copy raw frames and rebuild sorted index. Read back every persisted index record and referenced raw frame, checking trailer identity and frame validation. Replay destination manifest and compare live mappings.
3. Flush destination files/directories. Check current root and destination header identity.
4. Create and fsync a generation-specific root temporary file; atomically rename onto `root.current`; fsync the archive directory.
5. Release gate. Source generation remains intact. No GC.

The `*_observed` functions are fault-injection hooks (trusted callback; not a sandbox). A returned error after rename can mean the new root is already authoritative; reopen before retrying. Callback errors simulate interruptions, not power loss. Abandoned root temporary files and unreferenced generation directories remain for later cleanup.

## Continued mutation
BASELINE clean nonparity and parity append now derive the active generation from root. Root-global allocator states keep generation 0; per-generation group allocator validates current generation. BASELINE index remains rebuildable by scan; ordinary BASELINE append does not refresh its optional index. Existing BASELINE parity DEL restriction remains.
FAST/SECURE mutation derives manifest nonce chain and generation paths from active root. Sweep carries each source blob allocator high-water mark to destination rather than resetting to zero; source/destination blob ordinals are preserved. This conservative policy avoids duplicate creation ordinals within the current physical blob, including opaque historical frames. SECURE checks stored origin generation is no later than current generation, and stored nonce matches origin, unchanged blob and preserved ordinal; new frames use current generation. This does not support arbitrary externally relocated cross-blob frames with duplicate ordinal values. Manifest nonce namespace is new, as before. No DEK rotation.

## Tests
Five added test functions: baseline switch + failed prepublication injection + pinned old reader + append and DEL; stale staged generation cannot be used to publish obsolete mapping (fresh stage includes later append); interruption after root preparation and after atomic rename; baseline parity append after switch and repeat compaction; FAST/SECURE repeat switch and append, including linked multi-blob parity. Initial RED is compile failure (missing APIs), GREEN integration tests run in debug. Targeted RS7 Mark+Sweep+Switch: 12 full feature and 8 scalar debug passes. No whole-project release or full regression claimed in this checkpoint.

## Remaining gates
True concurrent Mark/Sweep, bounded Freeze/Merge and online delta/regrouping remain open. This checkpoint deliberately blocks cooperating writers for the entire compaction. No independent full destination parity-codeword replay after copy (source codewords verified; each copied frame individually verified on readback). Full source allocator audit against discarded history, allocator rollback threat model, crash cleanup, repair compaction, HARDENED anchor and GC remain open. Full regression and Go archive interoperability not rerun. No real power-loss validation. No new external dependencies or unsafe.
