# SPEC §17 (R11 conformance harness) — coverage by the Rust test suite

Status of 2026-12-05 (end of P7). Legend: **✓** covered (test named);
**partial** — some of the required cases; **gap** — not yet covered;
**→ P8** / **→ HARDENED** — planned there. "Unverified" means a test with a
matching name exists but its full scope against the clause was not audited
line by line yet; the audit is part of P8.

| § | Requirement | Status | Evidence / plan |
|---|---|---|---|
| 17.1 | independent golden vectors for every listed structure, three forms (value→bytes, bytes→value, round trip) | partial → P8 | tests/golden.rs, structured_golden.rs, rs5_parity.rs (RS/XOR from Go), rs6_secure.rs, rs6_primitives.rs; vectors come from the Go reference (independent of the Rust encoder). P8: Rust golden-vector generator independent of the production encoder, complete list incl. RS (1,1),(2,1),(4,2),(10,4)+short group, ADD_ABORT(_ENC), keyed object_id, minimum/VARIABLE/FIXED frames |
| 17.2 | every bit of the 16-byte Prefix and of the 96-byte Master Trailer flipped, incl. zero-entry Pre-Trailer | partial (unverified for the full trailer) | foundation.rs `every_prefix_single_bit_corruption_rejected`; wire_tail.rs, wire_fuzz.rs `every_crc_bound_root_and_allocator_bit`; → P8: explicit 768-bit trailer sweep with the minimal Pre-Trailer |
| 17.3 | fuzzing of every untrusted decoder | partial | wire_fuzz.rs (seeded + arbitrary), rs6_secure.rs `parser_fuzz`; gap: coverage-guided fuzzing (cargo-fuzz) of manifest, index, allocator, health and frame decoders |
| 17.4 | arithmetic boundaries (0, max, max+1, MaxUint32/64, overflow, truncation) | partial | wire_context_bounds.rs, wire_records.rs, foundation.rs `every_truncation_rejected`, `geometry_boundaries` |
| 17.5 | geometry and recovery cases | partial | wire_geometry.rs, s2_recover.rs, s2_index_rebuild.rs (missing/lagging index), fix_bf.rs and archive_hardening.rs (resync); gaps: explicit "forged frame with large frame_quanta does not hide real frames", "writer append onto a shared 4 KiB page leaves committed bytes unchanged" |
| 17.6 | crash injection at frame write, blob flush, manifest append/flush, Allocator State replacement, Sweep, Switch, GC deletion | ✓ (P7) | src/failpoint.rs + tests/p7_crash.rs (18 points incl. torn writes) + reports/session2/p7 crash matrix: 370/370 cases over 6 configurations, each verified by recovery, live-state, contents, nonce log, verify and GC |
| 17.6 | torn blob tail truncated; valid frame after invalid region blocks truncation; referenced frame → SEALED | ✓ / partial | §10.4.2 at writer open (`settle_blob_tails`, P7); archive_tail_repair.rs, p0_torn_tail_*.rs; **deviation**: a SEALED blob stops the writer (SPEC: writes continue on other blobs) — open |
| 17.6 | no ordinal / `seq` reuse after crashes with torn encrypted frames and records (against every nonce ever produced) | ✓ (P7) | STASH_RS_NONCE_LOG over every crash case and the recovery runs; rs6u_crash.rs |
| 17.6 | torn manifest line ignored and truncated; complete invalid last line fails closed | ✓ | rs6u_crash.rs `root_torn_tail_ignored_then_durably_trimmed_but_complete_corruption_refused`; P7 `manifest.append:*:torn` |
| 17.6 | live-state fold rules, strict JSON, canonical writer form | ✓ (unverified in full) | rs4_transactions.rs, rs4c_graph.rs, rs6q_graph.rs, rs6_finalize.rs `chain_strict_envelope`, record_differential.rs |
| 17.6 | ADD_ABORT after injected I/O error; **1,025 crashes** in one generation; aborted tx_id rejected | partial | rs4_transactions.rs `cold_start_aborts_before_append`, `unknown_or_reused_transaction_rejected`; gap: the 1,025-crash case |
| 17.6 | version check at commit (`ADD_BEGIN(v8)`, `ADD(v9)`, `ADD_COMMIT(v8)`), second concurrent write to one path refused | unverified | rs4_transactions.rs; → P8 audit |
| 17.6 | crash between DATA and PARITY frames of a group: no commit references them | ✓ (P7) | crash matrix `frame.write` cases with parity; verify classifies the leftover group (SPEC_ADDON A7) |
| 17.6 | Allocator State re-initialization (§2.1.3.4) of every kind | gap | to add (P8 audit) |
| 17.7 | STORE / ZSTD_FAST / DEFAULT / DENSE round trip; unknown IDs and malformed streams fail closed | ✓ | s2_codecs.rs (`codecs_round_trip…`, `reserved_codec_and_hash_ids_fail_closed`) |
| 17.8 | parity golden vectors, reconstruction, NONE/XOR/RS, reserved IDs, spread, short groups, regrouping, 112-byte padding, group_id conflicts, repair incl. lost PARITY, Emergency Pruning parity health and UNRECOVERABLE | ✓ / partial | rs5_parity.rs, rs6s_parity_writer.rs, rs6_gap_packed_parity.rs, s2_recover.rs, p5_prune_rs.rs, p5_prune_go.rs, p5b_delta.rs, prune interop matrix (reports/session2/p5) |
| 17.9 | HKDF vectors, keyed object_id, nonce layouts and uniqueness, numeric limits, tag/AAD/nonce tampering, encrypted compaction byte identity, recovery by stored nonce, KEK rewrap, DEK change rejected, manifest nonce mismatch, chain deletion/insertion/reordering/cross-file, plaintext record rejected | partial | rs6_primitives.rs, rs6_secure.rs, rs6o_nonce.rs, rs6_finalize.rs, rs6q_graph.rs; gap: KEK rewrap is not implemented in the Rust port (no test) |
| 17.10 | BLAKE3 and SHA-256, reserved hash IDs, detection does not imply repair | ✓ (unverified in full) | rs6_primitives.rs, rs6q_blake3_stream.rs, s2_codecs.rs |
| 17.11 | Generation Anchor (HARDENED) | → HARDENED | next roadmap |

Open items carried into P8: full trailer bit sweep, coverage-guided fuzzing,
the 1,025-crash ADD_ABORT case, Allocator State re-initialization, KEK rewrap,
the two §17.5 gaps, SEALED blob with writes continuing on other blobs, and a
line-by-line audit of the "unverified" rows.
