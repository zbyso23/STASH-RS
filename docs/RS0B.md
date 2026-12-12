# RS.0B — differential laboratory

Actual results: 86,548 cases; no mismatches; debug and release 9/9 each. Doctests ran, zero defined. Original golden JSON byte-identical to reference archive.

Reference: STASH-master.zip SHA256 0043e2594fa08b532a0d07129051583914061b5f30282f47a45349e370d53bae. Corpus SHA256 9c6cb205deb0549d6d0114ae1a5c5d2ec7a17f4814d06258bd6c400ab1030f4f.

`tools/differential.sh /path/to/STASH-master.zip` extracts the selected original Go files into a temporary module, regenerates the corpus, compares it byte for byte, and runs the Rust differential test. Go 1.23.2 works for this subset; the original module requires Go 1.24 and unavailable network dependencies. No original source modifications. `tools/test.sh` runs all Rust regression tests offline, even without Go, using the checked-in corpus.

Coverage: 65,536 two-byte LEB128 decodes; 4,098 path length encodes; 16,384 single-byte header substitutions on one valid header (includes repeats of the original); 18 prefix decodes under two geometries; 512 CRC32C cases. Only success/error category, not precise error classification, is compared. Geometry helper parity, combined header mutations, reverse Go decoding of independently generated Rust archives, remaining golden structures and full Go suite are deferred. The corpus is characterization of existing code, not a RED/GREEN production change. No production code changed. No claim of full archive interoperability.
