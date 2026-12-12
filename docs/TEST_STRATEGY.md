# TDD protocol
1. Write tests from SPEC.md before new production behavior.
2. Run and record expected RED (a meaningful assertion failure or missing API).
3. Implement minimum change; run full suite to obtain GREEN.
4. Refactor and run again. Never change expectations merely to pass.
5. Keep reproducible seeds and immutable golden vectors. Use Go differential tests after RS.0B; SPEC is normative.
6. No unsafe in core; no uncontrolled allocation or panic on malformed input.
7. Run `bash tools/test.sh` from any working directory. Exit 127 means BLOCKED, never PASS.

RS.0A adds six characterization tests: all 4096 valid lengths, all 65536 two-byte combinations, truncations, 128 single-bit prefix mutations, geometry boundaries, 12416 deterministic parser smoke inputs. Existing tests preserved. None executed in Rust in this environment.

Subsequent RS.0A tests were executed successfully after the supplied offline Rust toolchain became available. RS.1B–1F final verified state is in `RS1B-F.md`; 30 tests per debug/release profile, no ignored tests. Phase RED logs are observed compile failures for missing APIs; subsequent GREEN runs target each new test. Full regression was executed after all changes and formatting. Live Go regeneration verifies stored corpora and reports exact substitute dependency versions. The strict NFC divergence is an explicit test expectation backed by SPEC, not a blanket exception. No full Go archive or crypto claims.
