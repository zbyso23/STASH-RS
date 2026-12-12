use stash_rs::wire::*;
#[test]
fn trailer_golden_and_validation() {
    let b = include_bytes!("vectors/sentinel_master_trailer.bin");
    let t = MasterTrailer::decode(b).unwrap();
    assert_eq!(&t.encode().unwrap(), b);
    let frame = include_bytes!("vectors/xor_k1_m1_min_parity_frame.bin");
    let tail = decode_tail(frame, 4096).unwrap();
    assert_eq!(tail.body.len(), 8);
    assert_eq!(tail.trailer.block_type, 1);
    assert_eq!(tail.trailer.data_len, 3972);
    assert_eq!(tail_len(&frame[3996..], 4096), Ok(108));
    assert_eq!(decode_tail(&frame[3988..], 4096).unwrap(), tail);
    let mut h = Header::decode(include_bytes!("vectors/fast_xor_archive_header.bin")).unwrap();
    h.hash_id = tail.trailer.hash_id;
    h.parity_k = 1;
    h.parity_m = 1;
    assert!(tail.trailer.validate(&h, 1).is_ok());
    let mut t = tail.trailer.clone();
    t.group_id = 0;
    assert!(t.validate(&h, 1).is_err());
    t = tail.trailer.clone();
    t.data_len -= 1;
    assert!(t.validate(&h, 1).is_err());
    for i in 3988..4096 {
        for bit in 0..8 {
            let mut f = *frame;
            f[i] ^= 1 << bit;
            assert!(decode_tail(&f, 4096).is_err(), "{i}:{bit}");
        }
    }
    for n in 0..108 {
        assert!(decode_tail(&frame[4096 - n..], 4096).is_err());
    }
}
