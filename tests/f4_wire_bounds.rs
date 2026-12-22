//! Phase 4, SPEC §17.4: every numeric field and size of the wire decoders at
//! 0, its maximum, maximum + 1, MaxUint32 and MaxUint64; overflowing additions
//! and multiplications; every truncation. Runs in the scalar build too.
use stash_rs::{checked, core::build_data, wire::*};

fn header(q: u32) -> Header {
    Header { mode: 0, hash_id: 2, codec_id: 0, parity_scheme: 0, parity_k: 0, parity_m: 0, blob_count: 1, flags: 0, max_frame_quanta: q, generation_id: 0, archive_id: [5; 32] }
}
fn parity(k: u8, m: u8) -> Header {
    Header { parity_scheme: 2, parity_k: k, parity_m: m, blob_count: 255, ..header(4) }
}
fn trailer(h: &Header, q: u32, len: u64) -> MasterTrailer {
    MasterTrailer { hash_id: h.hash_id, codec_id: 0, block_type: 0, group_id: 0, group_index: 0, group_k: 0, group_m: 0, data_len: len as u32, frame_quanta: q, object_id: [1; 16], logical_offset: 0, logical_length: len, frame_ordinal: 0, hash_payload: [0; 32] }
}

#[test]
fn checked_arithmetic() {
    use checked::*;
    const M: u64 = u64::MAX;
    assert_eq!((add(0, 0), add(M, 0), add(M - 1, 1), add(M, 1), add(M, M)), (Ok(0), Ok(M), Ok(M), Err(Error::Overflow), Err(Error::Overflow)));
    assert_eq!((sub(0, 0), sub(M, M), sub(0, 1)), (Ok(0), Ok(0), Err(Error::Overflow)));
    let r = 1u64 << 32;
    assert_eq!((mul(0, M), mul(1, M), mul(u32::MAX as u64, u32::MAX as u64), mul(r, r), mul(2, M)), (Ok(0), Ok(M), Ok(0xFFFF_FFFE_0000_0001), Err(Error::Overflow), Err(Error::Overflow)));
    assert_eq!((sum(&[]), sum(&[M - 2, 1, 1]), sum(&[M - 2, 1, 2])), (Ok(0), Ok(M), Err(Error::Overflow)));
    assert_eq!((range_end(0, 0, 0), range_end(5, 5, 10), range_end(5, 6, 10)), (Ok(0), Ok(10), Err(Error::Overflow)));
    assert_eq!((range_end(M, 0, M), range_end(M, 1, M)), (Ok(M), Err(Error::Overflow)));
    assert_eq!((to_slice_len(0), to_slice_len(isize::MAX as u64)), (Ok(0), Ok(isize::MAX as usize)));
    assert!(to_slice_len(isize::MAX as u64 + 1).is_err() && to_slice_len(M).is_err());
}

#[test]
fn archive_header_fields() {
    let quanta = |q: u32| header(q).validate();
    assert_eq!((quanta(1), quanta(MAX_QUANTA)), (Ok(()), Ok(())));
    for q in [0, MAX_QUANTA + 1, u32::MAX] { assert!(quanta(q).is_err(), "{q}") }
    assert_eq!(header(MAX_QUANTA).max_frame_size(), 1 << 32);
    let h = Header { generation_id: u64::MAX, blob_count: 255, ..header(1) };
    let b = h.encode().unwrap();
    assert_eq!(Header::decode(&b), Ok(h));
    for n in 0..64 { assert!(Header::decode(&b[..n]).is_err(), "{n}") }
    assert!(Header { blob_count: 0, ..header(1) }.validate().is_err());
    // k + m <= 256 in fields that each hold up to 255
    for (k, m, ok) in [(1, 1, true), (255, 1, true), (1, 255, true), (128, 128, true), (255, 2, false), (129, 128, false), (255, 255, false), (0, 1, false), (1, 0, false)] {
        assert_eq!(parity(k, m).validate().is_ok(), ok, "{k}+{m}");
    }
    // every value of the one-byte identifiers, from the raw bytes
    for (at, valid) in [(6, 0..=1), (7, 1..=2), (8, 0..=3), (13, 0..=1)] {
        for v in 0..=255u8 {
            let mut b = header(1).encode().unwrap();
            b[at] = v;
            assert_eq!(Header::decode(&b).is_ok(), valid.contains(&v), "byte {at} = {v}");
        }
    }
}

#[test]
fn prefix_and_geometry() {
    let h = header(MAX_QUANTA);
    for q in [1, MAX_QUANTA] { assert_eq!(decode_prefix(&encode_prefix(q).unwrap(), &h), Ok(q)) }
    for q in [0, MAX_QUANTA + 1, u32::MAX] {
        assert!(encode_prefix(q).is_err());
        // the same value behind a valid CRC
        let mut b = encode_prefix(1).unwrap();
        b[4..8].copy_from_slice(&q.to_le_bytes());
        let c = crc32c(&[&b[..8], &b[12..]]);
        b[8..12].copy_from_slice(&c.to_le_bytes());
        assert_eq!(decode_prefix(&b, &h), Err(Error::Invalid), "{q}");
        assert!(frame_end(64, q, u64::MAX).is_err() && layout(q, 0, 0).is_err() && parity_shard_len(q).is_err(), "{q}");
    }
    // MAX_FRAME_SIZE of the archive, one quantum more, and FIXED mode
    let h = header(4);
    let p = |q| encode_prefix(q).unwrap();
    assert_eq!((decode_prefix(&p(4), &h), decode_prefix(&p(5), &h)), (Ok(4), Err(Error::Invalid)));
    let fixed = Header { mode: 1, ..h };
    assert_eq!(decode_prefix(&p(4), &fixed), Ok(4));
    for q in [1, 3, 5] { assert_eq!(decode_prefix(&p(q), &fixed), Err(Error::Invalid)) }
    // slot n of FIXED mode: 64 + n * size
    let size = 4 * QUANTUM;
    let last = (u64::MAX - 64) / size;
    assert_eq!((fixed_slot(0, &fixed), fixed_slot(last, &fixed)), (Ok(64), Ok(64 + last * size)));
    for n in [last + 1, u64::MAX / size + 1, u64::MAX] { assert_eq!(fixed_slot(n, &fixed), Err(Error::Overflow), "{n}") }
    // frame end: offsets below the frame area, off the grid, at the limit
    for off in [0, 63, 65, 4096, u64::MAX] { assert!(frame_end(off, 1, u64::MAX).is_err(), "{off}") }
    let top = (u64::MAX - 64) / QUANTUM * QUANTUM + 64;
    assert_eq!(frame_end(top - QUANTUM, 1, u64::MAX), Ok(top));
    assert_eq!((frame_end(top, 1, u64::MAX), frame_end(top - QUANTUM, 2, u64::MAX)), (Err(Error::Overflow), Err(Error::Overflow)));
    // the sections of a frame fill it exactly, one byte more does not fit
    for (q, size) in [(1, 4096u64), (MAX_QUANTA, 1 << 32)] {
        assert_eq!(layout(q, size - 124, 8).unwrap().padding_len, 0);
        assert_eq!(layout(q, 0, 8).unwrap().padding_len, size - 124);
        for (d, p) in [(size - 123, 8), (size - 124, 9), (u32::MAX as u64 + 1, 8), (u64::MAX, 0), (0, u64::MAX), (u64::MAX, u64::MAX), (u64::MAX - 115, 0)] {
            assert!(layout(q, d, p).is_err(), "{q} {d} {p}");
        }
    }
}

#[test]
fn trailer_fields() {
    let h = header(4);
    let max = h.max_frame_size();
    let ok = |t: &MasterTrailer| t.validate(&h, t.frame_quanta).is_ok();
    assert!(ok(&trailer(&h, 1, 0)));
    // data_len: up to the frame less the fixed sections
    assert!(ok(&trailer(&h, 4, max - 124)) && !ok(&trailer(&h, 4, max - 123)));
    assert!(!ok(&MasterTrailer { data_len: u32::MAX, ..trailer(&h, 4, 0) }));
    // logical_length of a compressed payload: MAX_FRAME_SIZE, and one more
    let packed = |n| MasterTrailer { codec_id: 1, data_len: 30, logical_length: n, ..trailer(&h, 1, 0) };
    assert!(ok(&packed(1)) && ok(&packed(max)));
    for n in [max + 1, u32::MAX as u64, u64::MAX] { assert!(!ok(&packed(n)), "{n}") }
    // logical_offset: on the grid, and the end must not overflow
    let at = |o, n| MasterTrailer { logical_offset: o, ..packed(n) };
    let top = u64::MAX / QUANTUM * QUANTUM;
    assert!(ok(&at(QUANTUM, 1)) && ok(&at(top, 4095)));
    for (o, n) in [(1, 1), (top, 4096), (u64::MAX, 1), (QUANTUM, 0)] { assert!(!ok(&at(o, n)), "{o}+{n}") }
    // any ordinal is a valid stored value
    let t = MasterTrailer { frame_ordinal: u64::MAX, ..trailer(&h, 1, 0) };
    assert!(ok(&t) && MasterTrailer::decode(&t.encode().unwrap()) == Ok(t));
    for n in 0..96 { assert!(MasterTrailer::decode(&trailer(&h, 1, 0).encode().unwrap()[..n]).is_err()) }
    // group fields
    let h = parity(4, 2);
    let g = |id, i, k, m| MasterTrailer { group_id: id, group_index: i, group_k: k, group_m: m, ..trailer(&h, 1, 0) }.validate(&h, 1).is_ok();
    assert!(g(1, 0, 1, 2) && g(u32::MAX, 3, 4, 2) && g(0, 0, 0, 0));
    for (id, i, k, m) in [(0, 1, 0, 0), (0, 0, 4, 2), (1, 0, 0, 2), (1, 4, 4, 2), (1, 0, 5, 2), (1, 0, 255, 2), (1, 0, 4, 1), (1, 0, 4, 3), (1, 255, 4, 2)] {
        assert!(!g(id, i, k, m), "{id} {i} {k} {m}");
    }
    let p = |i, len| MasterTrailer { block_type: 1, object_id: [0; 16], group_id: 1, group_index: i, group_k: 4, group_m: 2, data_len: len, ..trailer(&h, 1, 0) }.validate(&h, 1).is_ok();
    assert!(p(4, 3972) && p(5, 3972));
    for (i, len) in [(3, 3972), (6, 3972), (4, 3971), (4, 3973), (4, 0), (4, u32::MAX)] { assert!(!p(i, len), "{i} {len}") }
}

#[test]
fn frame_tail_lengths() {
    let h = header(2);
    let f = build_data(&h, "p", 1, 0, 0, b"data", 8192).unwrap();
    assert!(decode_frame_tail(&f).is_ok());
    for n in 0..f.len() { assert!(decode_frame_tail(&f[..n]).is_err(), "{n}") }
    let size = f.len() as u64;
    let with = |len: u32| { let mut b = f[f.len() - 100..].to_vec(); b[..4].copy_from_slice(&len.to_le_bytes()); b };
    assert_eq!((tail_len(&with(8), size), tail_len(&with(size as u32 - 116), size)), (Ok(108), Ok(size as usize - 16)));
    for n in [0, 7, size as u32 - 115, u32::MAX] { assert!(tail_len(&with(n), size).is_err(), "{n}") }
    for s in [0, 4095, 4097, (1 << 32) + QUANTUM, u64::MAX] { assert!(tail_len(&with(8), s).is_err(), "{s}") }
    assert!(tail_len(&with(8), 1 << 32).is_ok());
}

#[test]
fn entry_lists() {
    let e = |path, offset, length, file_ver| Entry { path, offset, length, file_ver };
    let b = encode_entries(&[e("a", u64::MAX, u64::MAX, u64::MAX), e("b", 0, 0, 0)]).unwrap();
    assert_eq!(decode_entries(&b).unwrap()[0], e("a", u64::MAX, u64::MAX, u64::MAX));
    for n in 0..b.len() { assert!(decode_entries(&b[..n]).is_err(), "{n}") }
    for n in [0u32, 1, 3, 65535, 65536, u32::MAX] {
        let mut x = b.clone();
        x[..4].copy_from_slice(&n.to_le_bytes());
        assert!(decode_entries(&x).is_err(), "count {n}");
    }
    let paths: Vec<_> = (0..65536).map(|i| format!("{i:05}")).collect();
    let list = |n: usize| encode_entries(&paths[..n].iter().map(|p| e(p, 0, 0, 1)).collect::<Vec<_>>());
    assert_eq!(decode_entries(&list(65535).unwrap()).unwrap().len(), 65535);
    assert!(list(65536).is_err());
    // path length: 1..=4096 in at most two LEB128 bytes
    for n in [1, 127, 128, 4096] { let (b, l) = encode_path_len(n).unwrap(); assert_eq!(decode_path_len(&b[..l]), Ok((n, l))) }
    for n in [0, 4097, u16::MAX] { assert!(encode_path_len(n).is_err(), "{n}") }
    for b in [&[][..], &[0], &[0x80], &[0x80, 0], &[0x81, 0x20], &[0xFF, 0x7F], &[0xFF, 0xFF], &[0x80, 0x80, 1]] { assert!(decode_path_len(b).is_err(), "{b:?}") }
    // PACKED placement: sums that exceed the frame limit or 2^64
    let h = header(4);
    let t = MasterTrailer { block_type: 2, object_id: [0; 16], codec_id: 1, data_len: 30, ..trailer(&h, 1, 0) };
    let max = h.max_frame_size();
    assert_eq!(validate_entry_placement(&[e("a", 0, max, 1)], &t, &h), Ok(max));
    for l in [[max, 1], [1, max], [1, u64::MAX], [u64::MAX, 1]] {
        assert!(validate_entry_placement(&[e("a", 0, l[0], 1), e("b", l[0], l[1], 1)], &t, &h).is_err(), "{l:?}");
    }
}

#[test]
fn root_allocator_and_index_records() {
    let id = [9; 32];
    for g in [0, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
        let r = Root { generation_id: g, archive_id: id };
        assert_eq!(Root::decode(&r.encode()), Ok(r.clone()));
        for n in 0..64 { assert!(Root::decode(&r.encode()[..n]).is_err()) }
        for (kind, blob, generation_id) in [(0, 0, 0), (1, 0, 0), (2, 0, g), (3, 254, g), (4, 0, g)] {
            let a = AllocState { kind, blob_ordinal: blob, generation_id, reserved_through: g, archive_id: id };
            let b = a.encode().unwrap();
            assert_eq!(AllocState::decode(&b), Ok(a.clone()));
            for n in 0..64 { assert!(AllocState::decode(&b[..n]).is_err()) }
        }
    }
    let alloc = |kind, blob_ordinal, generation_id| AllocState { kind, blob_ordinal, generation_id, reserved_through: 1, archive_id: id }.validate().is_ok();
    assert!(alloc(3, 0, 0) && alloc(3, 254, u64::MAX));
    for (k, b, g) in [(3, 255, 0), (2, 1, 0), (0, 0, 1), (1, 0, u64::MAX), (5, 0, 0), (255, 0, 0)] { assert!(!alloc(k, b, g), "{k} {b} {g}") }

    let h = header(4);
    let idx = |record_count| IndexHeader { generation_id: 0, archive_id: h.archive_id, blob_ordinal: 0, hash_id: 2, record_count };
    let top = (u64::MAX - 64) / 64;
    assert_eq!((idx(0).file_size(), idx(1).file_size(), idx(top).file_size()), (Ok(64), Ok(128), Ok(64 + top * 64)));
    for n in [top + 1, 1 << 58, u64::MAX] { assert_eq!(idx(n).file_size(), Err(Error::Overflow), "{n}") }
    let b = idx(u64::MAX).encode().unwrap();
    assert_eq!(IndexHeader::decode(&b), Ok(idx(u64::MAX)));
    for n in 0..64 { assert!(IndexHeader::decode(&b[..n]).is_err()) }
    let rec = |physical_offset, frame_quanta| IndexRecord { frame_hash: [1; 32], physical_offset, frame_quanta, block_type: 0, frame_ordinal: u64::MAX };
    let good = rec(64, 4).encode().unwrap();
    assert_eq!(IndexRecord::decode(&good, &h), Ok(rec(64, 4)));
    for n in 0..64 { assert!(IndexRecord::decode(&good[..n], &h).is_err()) }
    for (o, q) in [(0, 1), (63, 1), (65, 1), (u64::MAX, 1), (64, 0), (64, 5), (64, u32::MAX)] {
        let mut b = good;
        b[32..40].copy_from_slice(&o.to_le_bytes());
        b[40..44].copy_from_slice(&q.to_le_bytes());
        assert!(IndexRecord::decode(&b, &h).is_err(), "{o} {q}");
    }
}

#[test]
fn parity_code_limits() {
    use stash_rs::parity::Code;
    for (s, k, m, ok) in [(2, 1, 1, true), (2, 255, 1, true), (2, 1, 255, true), (2, 128, 128, true), (2, 255, 2, false), (2, 0, 1, false), (2, 1, 0, false), (2, usize::MAX, 1, false), (1, 255, 1, true), (1, 2, 2, false), (0, 1, 1, false), (3, 1, 1, false)] {
        assert_eq!(Code::new(s, k, m).is_ok(), ok, "{s} {k}+{m}");
    }
}

#[cfg(feature = "crypto-system")]
#[test]
fn nonce_components() {
    use stash_rs::secure::*;
    const G: u64 = u32::MAX as u64;
    const O: u64 = (1 << 56) - 1;
    assert_eq!(frame_nonce(0, 0, 0), Ok([0; 12]));
    assert_eq!(frame_nonce(G, 255, O), Ok([255; 12]));
    for (g, o) in [(G + 1, 0), (u64::MAX, 0), (0, O + 1), (0, u64::MAX)] { assert_eq!(frame_nonce(g, 0, o), Err(Error::Overflow), "{g} {o}") }
    assert_eq!(manifest_nonce(G, u64::MAX), Ok([255; 12]));
    assert_eq!((manifest_nonce(G + 1, 0), manifest_nonce(u64::MAX, 0)), (Err(Error::Overflow), Err(Error::Overflow)));
    assert!(manifest_aad(&[0; 32], G + 1, 1, "ADD_ENC").is_err());
    // a sealed value shorter than nonce and tag
    for n in 0..28 { assert!(open(&[0; 32], b"", &vec![0; n], 1 << 20).is_err()) }
}
