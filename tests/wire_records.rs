use stash_rs::wire::*;
#[test]
fn records_golden() {
    for b in [
        include_bytes!("vectors/sentinel_root.bin"),
        include_bytes!("vectors/generation_zero_root.bin"),
    ] {
        assert_eq!(&Root::decode(b).unwrap().encode(), b);
    }
    for b in [
        include_bytes!("vectors/kind0_alloc_state.bin"),
        include_bytes!("vectors/kind1_alloc_state.bin"),
        include_bytes!("vectors/kind2_alloc_state.bin"),
        include_bytes!("vectors/kind3_alloc_state.bin"),
        include_bytes!("vectors/kind4_alloc_state.bin"),
    ] {
        assert_eq!(&AllocState::decode(b).unwrap().encode().unwrap(), b);
    }
    let b = include_bytes!("vectors/sentinel_index_header.bin");
    assert_eq!(&IndexHeader::decode(b).unwrap().encode().unwrap(), b);
    let b = include_bytes!("vectors/sentinel_index_record.bin");
    let h = Header::decode(include_bytes!(
        "vectors/sentinel_fixed_rs_encrypted_archive_header.bin"
    ))
    .unwrap();
    assert_eq!(&IndexRecord::decode(b, &h).unwrap().encode().unwrap(), b);
    let mut x = IndexHeader::decode(include_bytes!("vectors/sentinel_index_header.bin")).unwrap();
    x.record_count = u64::MAX;
    assert_eq!(x.file_size(), Err(Error::Overflow));
    x.record_count = 0;
    assert_eq!(x.file_size(), Ok(64));
}
#[test]
fn crc_bound_records() {
    let r = include_bytes!("vectors/sentinel_root.bin");
    let a = include_bytes!("vectors/kind3_alloc_state.bin");
    for bit in 0..512 {
        let mut b = *r;
        b[bit / 8] ^= 1 << (bit % 8);
        assert!(Root::decode(&b).is_err());
        let mut b = *a;
        b[bit / 8] ^= 1 << (bit % 8);
        assert!(AllocState::decode(&b).is_err());
    }
    for n in 0..64 {
        assert!(Root::decode(&r[..n]).is_err());
        assert!(AllocState::decode(&a[..n]).is_err());
    }
}
