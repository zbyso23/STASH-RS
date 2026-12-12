use stash_rs::wire::*;
fn header() -> Header {
    Header {
        mode: 0,
        hash_id: 2,
        codec_id: 0,
        parity_scheme: 0,
        parity_k: 0,
        parity_m: 0,
        blob_count: 1,
        flags: 0,
        max_frame_quanta: 1024,
        generation_id: 0,
        archive_id: [0; 32],
    }
}
const DATA: &[u8] = include_bytes!("vectors/data_variable_frame.bin");
const PACKED: &[u8] = include_bytes!("vectors/packed_variable_frame.bin");
#[test]
fn plaintext_golden_gate() {
    let h = header();
    let d = parse_plain_frame(DATA, &h).unwrap();
    assert_eq!(d.payload.len(), 5000);
    assert_eq!(d.entries[0].path, "docs/čtení.txt");
    assert_eq!(d.logical_length, 5000);
    let p = parse_plain_frame(PACKED, &h).unwrap();
    assert_eq!(p.logical_length, 13);
    assert_eq!(p.entries.len(), 3);
    assert_eq!(
        parse_plain_frame(include_bytes!("vectors/data_zero_length_frame.bin"), &h)
            .unwrap()
            .payload
            .len(),
        0
    );
}
#[test]
fn structural_gate_rejects_bad_inputs() {
    let h = header();
    for n in 0..DATA.len() {
        assert!(parse_plain_frame(&DATA[..n], &h).is_err());
    }
    let mut b = DATA.to_vec();
    b[0] ^= 1;
    assert!(parse_plain_frame(&b, &h).is_err());
    b = DATA.to_vec();
    b[5016] = 1;
    assert!(parse_plain_frame(&b, &h).is_err());
    b = DATA.to_vec();
    let n = b.len();
    b[n - 1] ^= 1;
    assert!(parse_plain_frame(&b, &h).is_err());
    b = DATA.to_vec();
    b[..16].copy_from_slice(&encode_prefix(1).unwrap());
    assert!(parse_plain_frame(&b, &h).is_err());
    let tail = decode_frame_tail(DATA).unwrap();
    let mut entries = decode_entries(&tail.body[..tail.body.len() - 4]).unwrap();
    entries[0].length -= 1;
    let replacement = encode_tail(&encode_entries(&entries).unwrap(), &tail.trailer).unwrap();
    b = DATA.to_vec();
    b[n - replacement.len()..].copy_from_slice(&replacement);
    assert!(parse_plain_frame(&b, &h).is_err());
}
#[test]
fn encryption_is_not_plaintext() {
    let mut h = header();
    h.flags = 1;
    h.blob_count = 4;
    assert!(matches!(
        parse_plain_frame(include_bytes!("vectors/enc_data_store_frame.bin"), &h),
        Err(Error::Unsupported)
    ));
}
#[test]
fn parity_padding_boundary() {
    let mut h = header();
    h.parity_scheme = 1;
    h.parity_k = 2;
    h.parity_m = 1;
    h.blob_count = 3;
    let t = decode_frame_tail(include_bytes!("vectors/data_parity_member_frame.bin"))
        .unwrap()
        .trailer;
    for pad in [111, 112, 113] {
        let mut t = t.clone();
        t.frame_quanta = 2;
        let mut e = Entry {
            path: "g/x",
            offset: 0,
            length: 0,
            file_ver: 2,
        };
        let body_len = encode_entries(&[e]).unwrap().len() + 4;
        t.data_len = (8192 - 116 - body_len - pad) as u32;
        t.logical_length = t.data_len as u64;
        e.length = t.logical_length;
        let tail = encode_tail(&encode_entries(&[e]).unwrap(), &t).unwrap();
        let mut b = vec![0; 8192];
        b[..16].copy_from_slice(&encode_prefix(2).unwrap());
        b[8192 - tail.len()..].copy_from_slice(&tail);
        assert_eq!(parse_plain_frame(&b, &h).is_ok(), pad >= 112);
    }
}
