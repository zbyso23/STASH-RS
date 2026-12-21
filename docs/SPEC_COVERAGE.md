> **Historical (RS.1 wire laboratory).** Limits marked "later" or "deferred" here
> were implemented afterwards. Current: [SPEC17_COVERAGE.md](SPEC17_COVERAGE.md),
> [SPEC_TRACE_P5.md](SPEC_TRACE_P5.md).

# Wire scope vs R11 SPEC

| Section | Current implementation / limits |
|---|---|
| 2.1.1 | Root codec + CRC; not atomic durable replacement |
| 2.1.3 | AllocState codec, kind/zero rules, CRC, reservation constants; durable reservations later |
| 2.2–2.3 | Header codec, validation, identity agreement |
| 3 | Geometry, fixed slots, checked offsets and layout |
| 4–5 | Algorithm identifiers only; actual hashes/codecs deferred |
| 6.1 | Prefix codec + CRC + header quanta |
| 6.2–6.3 | Trailer codec, context/group rules, checked budget |
| 6.4 | Outer CRC and reverse parsing; plaintext entries; opaque encrypted envelope structure only |
| 6.4.5 | Strict NFC paths, placement; object identity and object-wide extent rules deferred |
| 6.6 | DATA logical limits, STORE lengths, checked logical range; object-wide completeness deferred |
| 7 | Group field validation and shard length, not parity reconstruction |
| 8 | PACKED entry order/density/count/length/STORE checks; actual payload decoding later |
| 10.5 | Index wire codecs, identity/count/size bounds; full streaming index order, duplicates, actual frame check and rebuild later |
| 14 | Legacy header recognition |
| 15 | Identifier/shape checks only; no AEAD, nonce or key authentication |
| 16 | Bounded wire parsing and checked arithmetic; production IO/64 MiB policy and archive-scale collections later |
| 17 | Available independent wire + frame goldens, deterministic bounded decoder tests, live isolated Go comparison; complete archive test matrix remains open |
