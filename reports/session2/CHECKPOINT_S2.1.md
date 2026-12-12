# Checkpoint S2.1/S2.2 (session 2)
- P0 flaky test fixed (approved), structural test added: 0/400 after fix (8/400 before).
- Profile engine: hash x compression x encryption from wire fields; Profile::{Baseline,Custom}, Codecs, detect(); BASELINE through the profile engine with allocators kinds 2/3.
- Fixes: encrypted LINK_MANIFEST with BLAKE3; encrypted compressed PACKED read; appends to Go VARIABLE parity, non-tolerant parity placement, Go member placement.
- Matrix (Rust 1.97.0): full debug 189/189 (+1 ignored diagnostic), full release 189/189, scalar debug 132/132, scalar release 132/132. See s2.1-matrix/.
- Interop vs Go reference (vendored, exact go.mod deps): go2rs 67/67, rs2go 86 PASS (failures only legacy core BASELINE writer), mixed 24/24. See interop/*s2.1*.
