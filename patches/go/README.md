# Go patches

0001 and 0002 are part of the Go reference since 2026-12-10 (its
`IMPLEMENTATION.md`, "Findings from STASH-RS"). They do not apply to its current
tree and need no further action.

0003 (`verify` checks the frame of an empty object) is part of the Go reference
since 2026-12-22, with a test. `tools/interop/parity-read.sh` finds no difference
in 96 damaged archives.
