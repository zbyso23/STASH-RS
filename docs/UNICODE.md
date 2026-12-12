# Unicode 15.0 canonical paths

Normative source: SPEC §6.4.5. Input bytes must already be NFC; readers reject invalid UTF-8, controls, backslash, empty/dot/dot-dot components, unassigned 15.0 characters and lengths outside 1..4096 bytes. No rewriting stored paths.

`tools/golden-gen` (`stash-golden`, P8; replaces the former `tools/gen_unicode_tables.py`) uses the independent original STASH canonpath fixture's 707 assigned ranges (Unicode 15.0), and the Unicode 15.0.0 data of the `unicode-normalization` 0.1.22 crate for canonical combining classes, canonical decomposition and composition (the Python tool used unicodedata 15.1.0; both produce byte-identical tables). The normalization stability guarantee for already-assigned code points makes the restriction valid; unassigned 15.0 input is rejected before NFC. Hangul decomposition and composition are algorithmic. 922 nonzero combining-class entries, 2061 non-Hangul decomposition entries, 3406 decomposition scalars, 941 canonical composition pairs. No runtime Python/ICU/Rust crate. The maximum path length bounds normalization work; stable sorting combining runs avoids quadratic insertion sorting.

Verification: original 26 independent path fixtures; 33,590 sequence cases (decomposition/NFC including Hangul, deterministic mixed marks, invalid UTF-8, length boundaries); all 1,112,064 Unicode scalar values checked against both an independent Python bitmap and original Go canonpath.Validate using toolchain-bundled x/text norm. Single-scalar bitmap agrees exactly. All strict-NFC Rust sequence and wire entry checks agree with Python. Table and corpus generation: `tools/golden-gen` (Rust, its own crate; byte-identical to the former Python tools, checked by tests/p8_regenerate.rs); the runtime needs neither.

## WIRE-001 — strict NFC versus stream-safe Go

For `x` followed by n U+0301 COMBINING ACUTE ACCENT characters:

| n | UTF-8 bytes | Strict NFC/spec | Observed Go x/text v0.16.0 & v0.32.0 |
|---:|---:|---|---|
| 29 | 59 | accept | accept |
| 30 | 61 | accept | accept |
| 31 | 63 | accept | reject |
| 32 | 65 | accept | reject |
| 100 | 201 | accept | reject |

U+0078 does not compose with U+0301; equal combining classes remain in canonical order, and all code points are assigned in 15.0. The sequence is strict NFC. The original Go canonpath.Validate calls x/text norm.NFC.IsNormalString, which applies a stream-safe nonstarter constraint in both tested toolchain versions. Original go.mod pins x/text v0.20.0; that exact dependency has not been available, so the exact-version full archive behavior still needs confirmation. This is an observed discrepancy in the isolated reference, not a confirmed full-archive defect under the original lockfile.

Decision: follow the specification in Rust, assert each of these three discrepancies explicitly and fail on any additional discrepancy. Do not normalize/insert CGJ into stored paths or change the wire format. Cross-implementation writer policy or Go fix requires a separate explicit decision; verify with the exact original dependency when vendor becomes available.

## FIX.B: explicit compatibility policy

`validate_go_compatible_path` first applies normative strict validation, then checks the stream-safe nonstarter constraint using generated Go Unicode 15.0 tables (`tools/gen_go_stream_safe.sh`, bundled x/text v0.32.0). All 33,590 existing Go path corpus cases agree. The default wire validator remains strict NFC; no path rewriting, no implicit CGJ insertion. Exact v0.20.0 verification remains pending.
