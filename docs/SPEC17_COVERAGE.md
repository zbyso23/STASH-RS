# SPEC §17 (R11 conformance harness) — coverage by the Rust test suite

Status of 2026-12-05 (P8 complete), §17.11 of 2026-12-22. Legend: **✓** covered (test named);
**partial** — some of the required cases; **gap** — not yet covered;
**→ P8** / **→ HARDENED** — planned there. 
| § | Requirement | Status | Evidence / plan |
|---|---|---|---|
| 17.1 | independent golden vectors for every listed structure, three forms (value→bytes, bytes→value, round trip) | ✓ (P8) | tools/golden-gen (`stash-golden`): own crate, no stash-rs dependency, RustCrypto SHA-256/HMAC/HKDF/AES-GCM, reference BLAKE3, own CRC32C and GF(2^8); first rebuilds all 161 Go fixture values byte for byte (headers, root, prefixes, trailers, allocators ×5, index, LEB128, plaintext/encrypted/zstd frames, HKDF keys, keyed object_id, nonces, encrypted manifest envelopes + chain, RS matrices and parity), then writes tests/vectors/p8 (INDEX.txt, trailers.tsv): minimum / VARIABLE (SHA-256, BLAKE3) / FIXED / PACKED frames, encrypted DATA + PACKED frames and the stored nonce‖ciphertext‖tag, encrypted XOR group and RS short group (k=3 of parity_k=4, m=2) with canonical shards and PARITY frames, RS (1,1) (2,1) (4,2) (10,4) (3,2) + XOR codes and the (10,4) matrix, plaintext records of every op incl. ADD_ABORT, PARITY_GROUP, LINK_MANIFEST and `ts`, `*_ENC` envelopes incl. ADD_ABORT_ENC with plaintexts and a ≥3-record prev chain (root + linked file), HKDF keys + key.check, SHA-256/BLAKE3/keyed object_ids, nonces, allocator kinds 0–4, index header/record. tests/p8_golden.rs: production encoders (`build_fast_data`, `build_data`, `build_packed`, `seal_member`, `build_secure_data`, `build_profile_group`, `Code`, `manifest::Record`, `ManifestChain::seal_record`, `derive_keys`, `key_check`) give the exact bytes; production decoders give the generator's values; round trips; plus every record the CLI writer emits (BASELINE/SECURE/FAST, incl. compaction) is canonical. tests/p8_regenerate.rs regenerates everything and compares byte for byte |
| 17.2 | every bit of the 16-byte Prefix and of the 96-byte Master Trailer flipped, incl. zero-entry Pre-Trailer | ✓ | foundation.rs `every_prefix_single_bit_corruption_rejected` (128 bits); p7_conformance.rs `every_master_trailer_bit_rejected` (768 bits × 6 frames incl. the zero-entry PARITY Pre-Trailer) |
| 17.3 | fuzzing of every untrusted decoder | ✓ (mutation-based) | wire_fuzz.rs (seeded + arbitrary binary decoders), rs6_secure.rs `parser_fuzz`, p7_conformance.rs `archive_file_fuzz` (random damage to every archive file kind — header, frames, manifest, index, allocators, health, checkpoints, root — then ls/verify/recover/health/get/put/compact under a timeout: no panic, crash or hang; STASH_FUZZ_ROUNDS scales). Coverage-guided fuzzing (cargo-fuzz) is not used: it needs a nightly toolchain |
| 17.4 | arithmetic boundaries (0, max, max+1, MaxUint32/64, overflow, truncation) | ✓ (phase 4) | tests/f4_wire_bounds.rs (every numeric field of header, Prefix, trailer, entries, path lengths, root, allocator, index; layout, frame end, FIXED slots; parity geometry; nonces; every truncation), f4_conformance.rs `exhausted_identifiers_fail_closed`, `manifest_numbers_are_bounded`; wire_context_bounds.rs, foundation.rs |
| 17.5 | geometry and recovery cases | ✓ (phase 4) | every clause below |
| 17.6 | crash injection at frame write, blob flush, manifest append/flush, Allocator State replacement, Sweep, Switch, GC deletion | ✓ (P7) | src/failpoint.rs + tests/p7_crash.rs (18 points incl. torn writes) + reports/session2/p7 crash matrix: 370/370 cases over 6 configurations, each verified by recovery, live-state, contents, nonce log, verify and GC |
| 17.6 | torn blob tail truncated; valid frame after invalid region blocks truncation; referenced frame → SEALED; writes continue on other blobs; verified checkpoint | ✓ | §10.4.2 at writer open: uninterrupted walk (full validation, or Prefix/trailer/CRC below a verified checkpoint, SPEC_ADDON A8), `settle_blob_tails`, writable-blob placement; archive_tail_repair.rs, p0_torn_tail_*.rs, crash matrix, reports/session2/p7 SEALED scenarios |
| 17.6 | no ordinal / `seq` reuse after crashes with torn encrypted frames and records (against every nonce ever produced) | ✓ (P7) | STASH_RS_NONCE_LOG over every crash case and the recovery runs; rs6u_crash.rs |
| 17.6 | torn manifest line ignored and truncated; complete invalid last line fails closed | ✓ | rs6u_crash.rs `root_torn_tail_ignored_then_durably_trimmed_but_complete_corruption_refused`; P7 `manifest.append:*:torn` |
| 17.6 | live-state fold rules, strict JSON, canonical writer form | ✓ | rs4_transactions.rs, rs4c_graph.rs, rs6q_graph.rs, rs6_finalize.rs `chain_strict_envelope`; p7_conformance.rs `manifest_strict_json_and_canonical_writer` (duplicate/unknown keys, invalid UTF-8, leading zero, number for string, over-long line rejected; whitespace accepted; canonical escaping and key order) |
| 17.6 | ADD_ABORT after injected I/O error; **1,025 crashes** in one generation; aborted tx_id rejected | ✓ | rs4_transactions.rs; p7_conformance.rs `crash_in_transaction_1025_times` (1,025 in release builds, 200 in debug unless STASH_LONG_TESTS) |
| 17.6 | version check at commit (`ADD_BEGIN(v8)`, `ADD(v9)`, `ADD_COMMIT(v8)`), second concurrent write to one path refused | ✓ | p7_conformance.rs `version_check_at_commit` (the Rust writer is one session per process under the writer lock: a second writer is refused) |
| 17.6 | crash between DATA and PARITY frames of a group: no commit references them | ✓ (P7) | crash matrix `frame.write` cases with parity; verify classifies the leftover group (SPEC_ADDON A7) |
| 17.6 | Allocator State re-initialization (§2.1.3.4) of every kind | ✓ | `reinit_allocators` / `stash-rs reinit-alloc`; tests/p7_reinit.rs (each of the 6 allocator kinds deleted and corrupted, encrypted archive incl. generation.alloc: writer usable, no nonce reuse, Rust and Go verify OK) |
| 17.7 | STORE / ZSTD_FAST / DEFAULT / DENSE round trip; unknown IDs and malformed streams fail closed | ✓ | s2_codecs.rs (`codecs_round_trip…`, `reserved_codec_and_hash_ids_fail_closed`) |
| 17.8 | parity golden vectors, reconstruction, NONE/XOR/RS, reserved IDs, spread, short groups, regrouping, 112-byte padding, group_id conflicts, repair incl. lost PARITY, Emergency Pruning parity health and UNRECOVERABLE | ✓ / partial | rs5_parity.rs, rs6s_parity_writer.rs, rs6_gap_packed_parity.rs, s2_recover.rs, p5_prune_rs.rs, p5_prune_go.rs, p5b_delta.rs, prune interop matrix (reports/session2/p5) |
| 17.9 | HKDF vectors, keyed object_id, nonce layouts and uniqueness, numeric limits, tag/AAD/nonce tampering, encrypted compaction byte identity, recovery by stored nonce, KEK rewrap, DEK change rejected, manifest nonce mismatch, chain deletion/insertion/reordering/cross-file, plaintext record rejected | ✓ / → P8 | rs6_primitives.rs, rs6_secure.rs, rs6o_nonce.rs, rs6_finalize.rs, rs6q_graph.rs. KEK rewrap: outside the format (SPEC §15.1, §15.9.1, SPEC_ADDON A7.4) — no archive byte depends on a KEK. Golden HKDF / keyed object_id vectors from the independent generator: P8 |
| 17.10 | BLAKE3 and SHA-256, reserved hash IDs, detection does not imply repair | ✓ (phase 4) | f4_conformance.rs `detection_is_not_repair` (both hashes and AEAD, with and without parity, four damage positions: no data returned, nothing repaired in place, compaction refused; every reserved ID in header, trailer and index); rs6_primitives.rs, rs6q_blake3_stream.rs, s2_codecs.rs |
| 17.11 | Generation Anchor (HARDENED) | ✓ (phase 3) | every clause below |

Status of 2026-12-22: every row is covered and compared with its clauses.
P8 found one SPEC deviation through the golden vectors: the profile writer
emitted `ADD_BEGIN` keys as `path, file_ver, tx_id` instead of the §10.1.2
order `tx_id, path, file_ver` (the P7 canonical-writer test had recorded the
wrong order); fixed with one codec (`stash_rs::manifest`) used by every
profile/compaction writer. 
## §17.11 clause by clause (2026-12-22)

"crash lab" is tests/f3c_crash.rs: the process aborts at the named point and the
archive is reopened by a reader, by the Rust writer and, with `STASH_GO`, by the Go writer.

| # | Clause | Test |
|---|---|---|
| 1 | anchor creation for generation 0; refusal when one exists | f3b_hardened_open `create_is_anchored_from_generation_0`; f3a_anchor `providers_compare_and_advance` |
| 2 | enrollment after full verification | f3e_policy_actions `enroll_and_leave_change_no_archive_byte`, `enrollment_is_refused_without_verification_or_operator`, `an_interrupted_enrollment_is_resumed` |
| 3 | monotonic advance, non-consecutive generation ids | f3a_anchor `only_newer_states_advance`, `providers_compare_and_advance` |
| 4 | commit advance per group commit; manifest shorter than anchored is a rollback | f3c_hardened_write `every_commit_is_anchored`; f3b_hardened_open `rollback_and_tampering_fail_closed` |
| 5 | unanchored bytes after a crash before the commit advance: adopted or truncated | crash lab `anchor.commit`; f3c_hardened_write `unanchored_records_are_dropped_or_adopted`, `invalid_unanchored_records_are_never_adopted` |
| 6 | stale or replayed update rejected | f3a_anchor `providers_compare_and_advance`, `concurrent_advances_have_one_winner`; f3c_hardened_write `a_second_writer_is_detected` |
| 7 | root == anchor opens | every HARDENED test |
| 8 | root < anchor is a rollback | f3b_hardened_open `rollback_and_tampering_fail_closed` (older copy of the archive), `an_older_or_missing_root_needs_a_verified_anchored_generation` |
| 9 | root > anchor fails closed | f3b_hardened_open `rollback_and_tampering_fail_closed`; f3e_policy_actions `authorize_advances_only_to_a_verified_newer_generation` |
| 10 | crash after destination durability, before the anchor advance | crash lab `anchor.switch`; f3d_hardened_switch `an_outage_during_the_switch_is_recovered` |
| 11 | crash after the anchor advance, before the root switch | crash lab `anchor.switched`, `root.switch` |
| 12 | reopen completes the switch | the same; f3c_hardened_write `a_writer_installs_the_anchored_root` |
| 13 | anchored generation missing or corrupt: no fallback | f3b_hardened_open `an_older_or_missing_root_needs_a_verified_anchored_generation` |
| 14 | anchor unavailable: no downgrade for open or write | f3b_hardened_open `rollback_and_tampering_fail_closed`, `policy_never_downgrades`; f3c_hardened_write `an_outage_at_every_advance_is_recovered`; f3a_anchor `outage_and_damage_are_not_absence` |
| 15 | root_digest mismatch | f3b_hardened_open `a_root_digest_mismatch_fails_closed` |
| 16 | root reconstruction after a crash between Create and the first root write | f3e_crash `create.root`; f3c_hardened_write `a_writer_installs_the_anchored_root` |
| 17 | allocator rollback detected, no nonce reused | f3c_hardened_write `allocator_rollback_needs_an_operator_and_reuses_nothing`; f3d_hardened_switch `a_burned_generation_id_is_never_reused`; nonce log of the crash lab |
| 18 | reservation advance before first use | f3c_hardened_write `reservations_precede_their_use`; f3d_hardened_switch `an_outage_during_the_switch_is_recovered` |
| 19 | a reader ignores unanchored manifest bytes | f3b_hardened_open `anchored_open_reads_and_ignores_unanchored_bytes` |
| 20 | enabling or disabling changes no archive bytes | f3e_policy_actions `enroll_and_leave_change_no_archive_byte` |

## §17.5 clause by clause (2026-12-22)

Tests without a file name are in tests/f4_conformance.rs; they run for BASELINE, FAST and SECURE where the clause allows it.

| # | Clause | Test |
|---|---|---|
| 1 | minimum 4 KiB frame; mixed VARIABLE sizes; `MAX_FRAME_SIZE` | `frame_sizes_and_discovery_order` |
| 2 | `MAX_FRAME_SIZE + BASE_QUANTUM` and FIXED `frame_quanta != max_frame_quanta` rejected | f4_wire_bounds.rs `prefix_and_geometry` |
| 3 | modification, append and rename: complete versions, no shared frame, recovered independently | `versions_share_no_frame` |
| 4 | repartition into several grid-aligned immutable frames | `frame_sizes_and_discovery_order` |
| 5 | arbitrary physical discovery order; manifest and index deleted | `frame_sizes_and_discovery_order` (reversed, rotated) |
| 6 | overlapping logical ranges are a conflict | `overlaps_conflict_and_uncommitted_versions_are_labelled` |
| 7 | missing or lagging index, lookup miss | `index_gaps_fall_back_to_a_scan`, `a_defective_index_is_not_damage`; f3c_hardened_write.rs `a_defective_index_is_rebuilt`; s2_index_rebuild.rs |
| 8 | resynchronization after a corrupted Prefix, forged frame in a payload, inherited label, exhausted budget | `resynchronized_frames_are_candidates`; archive_hardening.rs `recovery_grid_budget_and_provenance` |
| 9 | a forged frame with a large `frame_quanta` hides nothing; append leaves the shared 4 KiB page unchanged | p7_conformance.rs `shared_page_append_and_forged_large_frame` |
| 10 | `logical_length = MAX_FRAME_SIZE` accepted, one more rejected before decompression | `logical_length_limit_precedes_decompression` |
| 11 | a never-committed version is labelled | `overlaps_conflict_and_uncommitted_versions_are_labelled` |
