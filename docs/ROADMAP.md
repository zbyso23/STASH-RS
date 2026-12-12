# STASH-RS — RESUME / RS.1A

- RS.0: bootstrap compiled and tested.
- RS.0A: foundation suite passed in debug and release; broader audit continues in RS.1.
- RS.0B: differential harness completed; 86,548 cases, zero mismatches; golden JSON verified byte-identical; see RS0B.md.
- RS.1A: complete; checked arithmetic, incremental CRC, exhaustive LEB128; 88,799 Go comparisons, zero mismatches.
- RS.1B: archive header and geometry.
- RS.1C: frame prefix and trailer.
- RS.1D: root, allocator, index.
- RS.1E: wire fuzz laboratory.
- RS.1F: wire interoperability.
- RS.2: frame integrity, blob I/O.
- RS.3: BASELINE archive.
- RS.4: manifest, index, transactions, VFS.
- RS.5: recovery, XOR, Reed–Solomon.
- RS.6: FAST and SECURE.
- RS.7: compaction, GC, HARDENED.
- RS.8: CLI, FUSE, benchmarks, audit.

## Obstacles
- Rust 1.100.1 offline toolchain supplied by user and functional; Go 1.23.2 cannot build the full Go 1.24 module offline; isolated unmodified Go primitives work.
- Existing RS.0 was not created under observed RED/GREEN TDD.
- New tests characterize existing behavior; they are not evidence of an observed RED/GREEN cycle.
- No production source changed during RS.0A.
- Golden vectors beyond initial wire primitives remain untested.

- Next: RS.1B, archive header and geometry. Exact error taxonomy and broader geometry differential coverage remain open.
- RS.1A: offline toolchain needed re-extraction and explicit sysroot; resolved. Observed RED (missing API) then GREEN; 13 tests per profile. New Go primitive oracle: 2,251 cases. Full Go build and exact error taxonomy still open.
