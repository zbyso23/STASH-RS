//! Deterministic mutation and arbitrary-input smoke fuzzing, no external crate.
use stash_rs::wire::*;

fn next(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}
fn verify(b: &[u8], h: &Header) {
    if let Ok(v) = Header::decode(b) {
        assert_eq!(&v.encode().unwrap(), &b[..64]);
    }
    if let Ok(v) = decode_prefix(b, h) {
        assert_eq!(&encode_prefix(v).unwrap(), &b[..16]);
    }
    if let Ok(v) = Root::decode(b) {
        assert_eq!(&v.encode(), b);
    }
    if let Ok(v) = AllocState::decode(b) {
        assert_eq!(&v.encode().unwrap(), b);
    }
    if let Ok(v) = IndexHeader::decode(b) {
        assert_eq!(&v.encode().unwrap(), b);
        let _ = v.file_size();
    }
    if let Ok(v) = IndexRecord::decode(b, h) {
        assert_eq!(&v.encode().unwrap(), b);
        let _ = frame_end(v.physical_offset, v.frame_quanta, u64::MAX);
    }
    if let Ok(v) = MasterTrailer::decode(b) {
        assert_eq!(&v.encode().unwrap(), b);
        let _ = v.validate(h, v.frame_quanta);
    }
    if let Ok((v, n)) = decode_path_len(b) {
        let (out, m) = encode_path_len(v).unwrap();
        assert_eq!(m, n);
        assert_eq!(&out[..m], &b[..n]);
    }
    if let Ok(v) = decode_entries(b) {
        assert_eq!(encode_entries(&v).unwrap(), b);
    }
    let _ = validate_path(b);
    // Treat inputs as an arbitrary tail from each bounded frame size.
    for size in [4096, 8192, u64::from(MAX_QUANTA) * QUANTUM] {
        if let Ok(t) = decode_tail(b, size) {
            let out = encode_tail(&t.body[..t.body.len() - 4], &t.trailer); // trailer quanta can differ from actual frame size
            if t.trailer.frame_quanta as u64 * QUANTUM == size {
                assert_eq!(out.unwrap(), &b[b.len() - t.body.len() - 100..]);
            }
            assert!(t.body.len() >= 8);
            assert!(t.body.len() as u64 <= size - 116);
        }
        if let Ok(n) = tail_len(b, size) {
            assert!(n as u64 <= size - 16);
        }
    }
}
#[test]
fn arbitrary_and_seeded_decoder_fuzz() {
    let h = Header::decode(include_bytes!(
        "vectors/baseline_variable_archive_header.bin"
    ))
    .unwrap();
    let mut state = 0x5ca1_ab1e_15_0006u64;
    let mut total = 0;
    let mut b = [0; 512];
    for _ in 0..32768 {
        let n = (next(&mut state) % 513) as usize;
        for v in &mut b[..n] {
            *v = next(&mut state) as u8;
        }
        verify(&b[..n], &h);
        total += 1;
    }
    let entry = encode_entries(&[Entry {
        path: "docs/čtení.txt",
        offset: 0,
        length: 9,
        file_ver: 7,
    }])
    .unwrap();
    let seeds: [&[u8]; 12] = [
        include_bytes!("vectors/baseline_variable_archive_header.bin"),
        include_bytes!("vectors/min_frame_prefix.bin"),
        include_bytes!("vectors/sentinel_root.bin"),
        include_bytes!("vectors/kind3_alloc_state.bin"),
        include_bytes!("vectors/sentinel_index_header.bin"),
        include_bytes!("vectors/sentinel_index_record.bin"),
        include_bytes!("vectors/sentinel_master_trailer.bin"),
        &include_bytes!("vectors/xor_k1_m1_min_parity_frame.bin")[3988..],
        &include_bytes!("vectors/enc_data_store_frame.bin")[8192 - 180..],
        &entry,
        b"\x80\x20",
        "a/é/한".as_bytes(),
    ];
    for seed in seeds {
        for i in 0..1024 {
            let mut b = seed.to_vec();
            let n = 1 + (next(&mut state) % 8) as usize;
            for _ in 0..n {
                let pos = (next(&mut state) % b.len() as u64) as usize;
                b[pos] ^= 1 << (next(&mut state) % 8);
            }
            match i % 5 {
                0 => {
                    let n = (next(&mut state) % (b.len() as u64 + 1)) as usize;
                    b.truncate(n)
                }
                1 => b.extend_from_slice(&next(&mut state).to_le_bytes()),
                _ => {}
            }
            verify(&b, &h);
            total += 1;
        }
    }
    assert_eq!(total, 45056);
    println!(
        "Deterministic arbitrary/mutation buffers: {total}; all decoder invocations completed"
    );
}
#[test]
fn max_entry_count_and_path_boundaries() {
    let e = Entry {
        path: "x",
        offset: 0,
        length: 0,
        file_ver: 0,
    };
    let entries = vec![e; MAX_PACKED_ENTRIES];
    let b = encode_entries(&entries).unwrap();
    assert_eq!(b.len(), 4 + 26 * MAX_PACKED_ENTRIES);
    assert_eq!(decode_entries(&b).unwrap(), entries);
    let oversized = vec![e; MAX_PACKED_ENTRIES + 1];
    assert!(encode_entries(&oversized).is_err());
    let mut bad = b;
    bad[..4].copy_from_slice(&65536u32.to_le_bytes());
    assert!(decode_entries(&bad).is_err());
    let good = "x".repeat(4096);
    let bad = "x".repeat(4097);
    assert!(validate_path(good.as_bytes()).is_ok());
    assert!(validate_path(bad.as_bytes()).is_err());
    for size in [0, 1, 4095, 4097, u64::MAX, 0x100001 * 4096] {
        assert!(decode_tail(&[0; 108], size).is_err());
    }
}
#[test]
fn every_crc_bound_root_and_allocator_bit() {
    let roots = [
        include_bytes!("vectors/sentinel_root.bin"),
        include_bytes!("vectors/generation_zero_root.bin"),
    ];
    for r in roots {
        for bit in 0..512 {
            let mut b = *r;
            b[bit / 8] ^= 1 << (bit % 8);
            assert!(Root::decode(&b).is_err());
        }
    }
    let allocs = [
        include_bytes!("vectors/kind0_alloc_state.bin"),
        include_bytes!("vectors/kind1_alloc_state.bin"),
        include_bytes!("vectors/kind2_alloc_state.bin"),
        include_bytes!("vectors/kind3_alloc_state.bin"),
        include_bytes!("vectors/kind4_alloc_state.bin"),
    ];
    for a in allocs {
        for bit in 0..512 {
            let mut b = *a;
            b[bit / 8] ^= 1 << (bit % 8);
            assert!(AllocState::decode(&b).is_err());
        }
    }
}
