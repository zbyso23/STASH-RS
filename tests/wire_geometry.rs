use stash_rs::wire::*;
#[test]
fn header_identity_and_bounds() {
    let h = Header::decode(include_bytes!(
        "vectors/baseline_variable_archive_header.bin"
    ))
    .unwrap();
    let mut other = h.clone();
    other.generation_id = 123;
    assert!(h.same_archive(&other));
    other.flags = 1;
    assert!(!h.same_archive(&other));
    assert_eq!(h.max_frame_size(), 4194304);
    assert!(!h.encrypted());
    assert!(other.encrypted());
    let mut b = h.encode().unwrap();
    for v in 2u16..=5 {
        b[4..6].copy_from_slice(&v.to_le_bytes());
        assert_eq!(Header::decode(&b), Err(Error::LegacyVersion));
    }
    assert!(on_frame_grid(64));
    assert!(!on_frame_grid(63));
    assert!(!on_frame_grid(4096));
    assert!(on_frame_grid(4160));
    assert_eq!(parity_shard_len(1), Ok(3972));
    assert_eq!(parity_shard_len(MAX_QUANTA), Ok(4294967172));
    assert!(parity_shard_len(0).is_err());
    let l = layout(1, 3972, 8).unwrap();
    assert_eq!(
        (l.payload_start, l.pretrailer_len, l.padding_len),
        (16, 8, 0)
    );
}
