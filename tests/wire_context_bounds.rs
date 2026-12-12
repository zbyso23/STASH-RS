use stash_rs::wire::*;
#[test]
fn placement_and_allocator_context() {
    let h = Header::decode(include_bytes!(
        "vectors/baseline_variable_archive_header.bin"
    ))
    .unwrap();
    let f = include_bytes!("vectors/packed_variable_frame.bin");
    let t = decode_frame_tail(f).unwrap().trailer;
    let a = Entry {
        path: "a",
        offset: 0,
        length: 3,
        file_ver: 0,
    };
    let b = Entry {
        path: "b",
        offset: 3,
        length: 10,
        file_ver: 1,
    };
    assert_eq!(validate_entry_placement(&[a, b], &t, &h), Ok(13));
    assert!(validate_entry_placement(&[], &t, &h).is_err());
    assert!(validate_entry_placement(&[b, a], &t, &h).is_err());
    assert!(validate_entry_placement(&[a, Entry { path: "a", ..b }], &t, &h).is_err());
    assert!(validate_entry_placement(&[a, Entry { offset: 4, ..b }], &t, &h).is_err());
    assert!(validate_entry_placement(
        &[
            a,
            Entry {
                length: u64::MAX,
                ..b
            }
        ],
        &t,
        &h
    )
    .is_err());
    let f = include_bytes!("vectors/data_zero_length_frame.bin");
    let mut t = decode_frame_tail(f).unwrap().trailer;
    t.logical_offset = 4096;
    assert!(t.validate(&h, 1).is_err());
    t.logical_offset = u64::MAX - 4095;
    t.logical_length = 4096;
    t.data_len = 1;
    t.codec_id = 1;
    assert!(t.validate(&h, 1).is_err());
    for k in 0..=4 {
        let a = AllocState {
            kind: k,
            blob_ordinal: 0,
            generation_id: 0,
            reserved_through: 0,
            archive_id: [0; 32],
        };
        assert!(a.reinit_skip().unwrap() >= 256 * a.max_reservation_block().unwrap());
    }
    let mut b = h.encode().unwrap();
    b[4] = 5;
    assert_eq!(Header::decode(&b[..6]), Err(Error::LegacyVersion));
}
#[test]
fn index_count_and_identity() {
    let h = Header::decode(include_bytes!(
        "vectors/baseline_variable_archive_header.bin"
    ))
    .unwrap();
    let mut x = IndexHeader {
        generation_id: h.generation_id,
        archive_id: h.archive_id,
        blob_ordinal: 0,
        hash_id: h.hash_id,
        record_count: 1,
    };
    assert!(x.validate_for_blob(&h, 0, 4160, 128).is_ok());
    assert!(x.validate_for_blob(&h, 0, 4159, 128).is_err());
    assert!(x.validate_for_blob(&h, 0, 4160, 127).is_err());
    x.record_count = u64::MAX;
    assert!(x.validate_for_blob(&h, 0, u64::MAX, 128).is_err());
    x.record_count = 1;
    x.generation_id += 1;
    assert!(x.validate_for_blob(&h, 0, 4160, 128).is_err());
}
