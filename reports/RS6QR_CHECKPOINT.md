# RS.6Q–R checkpoint

Base: STASH-RS_RS6O-6P_20261204193709.zip. Added bounded graph merge, per-file authenticated chain, linked file hash/line validation, streaming BLAKE3, immutable linked snapshot writer, multi-blob DATA snapshot and transactional append. Targeted tests: 18 profile tests and one streaming BLAKE3 corpus test passed. RED logs are retained (graph runtime failure, new API compilation failures). No complete regression yet. Parity publication and scratch quota still open. No new dependencies or unsafe in archive core.
