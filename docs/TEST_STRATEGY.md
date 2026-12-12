# TDD protocol
1. Write tests from SPEC.md before new production behavior.
2. Run and record expected RED (a meaningful assertion failure or missing API).
3. Implement minimum change; run full suite to obtain GREEN.
4. Refactor and run again. Never change expectations merely to pass.
5. Keep reproducible seeds and immutable golden vectors. Use Go differential tests after RS.0B; SPEC is normative.
6. No unsafe in core; no uncontrolled allocation or panic on malformed input.
7. Run `bash tools/test.sh` from any working directory. Exit 127 means BLOCKED, never PASS.

RS.0A adds six characterization tests: all 4096 valid lengths, all 65536 two-byte combinations, truncations, 128 single-bit prefix mutations, geometry boundaries, 12416 deterministic parser smoke inputs. Existing tests preserved. None executed in Rust in this environment.
