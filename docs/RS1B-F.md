# RS.1B–RS.1F — COMPLETE WIRE LABORATORY (bounded scope)

## Source and checkpoints
Base: STASH-RS_RS1A_20261204032800.zip SHA-256 `4697db5d065fe05335e3222cff988513b5dd9979a8f9c7c19dfac7f0013bcd46`. Normative input: original SPEC.md in supplied STASH-master.zip, reference source SHA-256 recorded in README.

- RS.1B: `wire_geometry.rs` before header identity / legacy and geometry API. `RS1B-red.log` compile failure; `RS1B-green.log` pass.
- RS.1C: `wire_tail.rs` before trailer / tail codecs. RED and GREEN logs.
- RS.1D: `wire_records.rs` before Root, allocator and index codecs; `wire_entries.rs` before path/entry codecs. RED and GREEN logs.
- RS.1E: structured golden/context tests written before new encoding and context APIs. Missing-API RED, GREEN. New bounded fuzz suite and all previous tests retained. Formatting applied after GREEN; final regression after formatting. No assertion weakened to accommodate a bug. Targeted phase runs, not claims that a full regression was run after every intermediate edit.
- RS.1F: live Go corpus regeneration and byte-for-byte comparison, final full debug/release/doc runs. `RS1F-context-first.log` records a preliminary invocation before its Rust test target existed; final `RS1F-context-differential.log` passed. Previous tests preserved.

## Differential corpus
| Corpus | Cases | Agreements | Differences |
|---|---:|---:|---:|
| RS.0B primitives | 86548 | 86548 | 0 |
| RS.1A primitives | 2251 | 2251 | 0 |
| fixed records and CRC-resealed mutations | 120832 | 120832 | 0 |
| geometry, trailer context, tails | 30557 | 30557 | 0 |
| canonical paths + entry codec, one case per sequence | 33590 | 33587 | 3 |
| Unicode scalar values | 1112064 | 1112064 | 0 |
| Total | 1385842 | 1385839 | 3 |

The three differences are asserted individually as spec-valid and Go-rejected; all other mismatches fail tests. Go variants v0.16.0 and v0.32.0 produced identical new reference corpora and passed their original isolated test packages. The original exact x/text v0.20.0 is not available, so this is not a claim about a fully built original STASH binary. No external dependencies fetched. Go source copies remain unmodified; local isolated module files and oracle adapters are test scaffolding only.

## Added modules
- `wire.rs`: header identity, checked geometry, legacy version recognition and exports.
- `tail.rs`: master trailer structural codec, contextual validation, reverse parser, outer CRC, tail assembly. CRC is not cryptographic authentication.
- `records.rs`: root, all five allocator-state kinds, index records and header, file length/count bounds, reservation constants. No durable IO yet.
- `canonpath.rs`, `unicode15_tables.rs`: strict path validation, canonical ordering, composition, algorithmic Hangul, Unicode 15.0 repertoire. Tables are generated, not hand-entered.
- `entries.rs`: bounded count, canonical path length, zero-copy borrowed paths, entry codec, DATA/PACKED/PARITY placement constraints. DATA object_id verification requires hashing and is deferred.

## Golden tests and fuzz
Original independent JSON fixtures copied without edits. Structured expected fields translated to Rust with `tools/gen_structured_golden.py` (since P8: `tools/golden-gen`, byte-identical output); original plaintext and encrypted frame bytes included. The encrypted tests compare trailer fields, geometry and CRC using opaque stored ciphertext only. The original wire vectors include synthetic sentinel values that are structurally encodable but not semantically valid frames; semantic validation is separate. No claim of AEAD authentication. 45,056 deterministic random and mutated inputs across wire decoders; all 128 prefix bit flips, every bit of minimal parity tail, all bits of two root and five allocator goldens, resealed record mutations and boundary cases. Existing tests are untouched. Full parser and manifest fuzzing will continue in later phases; no coverage-guided fuzzer installed.

## Remaining gates
Complete archive reader/writer, payload hashes (SHA256/BLAKE3), AEAD/decompression, object ID, verified physical padding, full index order/duplicates and IO, durable allocator use, memory-budget policy, recovery and manifest are outside the completed wire scope. No exact error taxonomy mapping yet. No conformance claim for complete R11 archives. No deliberate change to the original format.
