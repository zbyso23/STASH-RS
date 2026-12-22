# Go patches

0001 and 0002 are part of the Go reference since 2026-12-10 (its
`IMPLEMENTATION.md`, "Findings from STASH-RS"). They do not apply to its current
tree and need no further action.

0003 is **open** (against `0eb1087`): `verify` never looks at the frame of an
empty object, so a lost one is not reported and its parity group is called "not
referenced", although compaction then refuses the archive as GC-blocked. With the
patch `tools/interop/parity-read.sh` finds no difference in 96 damaged archives.
