# Checkpoint S2.4 (session 2)
See docs/ROADMAP_S2.md "Status log".
- Matrix (Rust 1.97.0): full debug 191/191 (+1 ignored diagnostic), full release 191/191, scalar debug 132/132, scalar release 132/132 (s2.4-matrix/).
- Interop vs Go reference (interop/*-s2.4.tsv): go2rs 67/67, rs2go 88/96 (8 = legacy core BASELINE writer), mixed 24/24, CLI-vs-CLI 14/14, damage 20/21 equal verdicts.
- New since S2.1: archive API, stash-rs CLI, index rebuild by scan (§10.5), FIXED-without-parity appends, CLI/index tests.
