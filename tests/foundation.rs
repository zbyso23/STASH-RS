use stash_rs::wire::*;

fn header() -> Header {
    Header::decode(include_bytes!("vectors/baseline_variable_archive_header.bin")).unwrap()
}

#[test]
fn all_path_lengths_round_trip() {
    for n in 1..=4096 {
        let (bytes, len) = encode_path_len(n).unwrap();
        assert_eq!(decode_path_len(&bytes[..len]), Ok((n, len)));
    }
}

#[test]
fn exhaustive_two_byte_leb128() {
    for a in 0u8..=255 {
        for b in 0u8..=255 {
            let expected = if (1..128).contains(&a) { Some((a as u16, 1)) }
            else if a >= 128 && (1..128).contains(&b) {
                let n = (a as u16 & 127) + 128 * b as u16;
                if n <= 4096 { Some((n, 2)) } else { None }
            } else { None };
            assert_eq!(decode_path_len(&[a,b]).ok(), expected, "{a:02x} {b:02x}");
        }
    }
}

#[test]
fn every_truncation_rejected() {
    let h = include_bytes!("vectors/baseline_variable_archive_header.bin");
    let p = include_bytes!("vectors/min_frame_prefix.bin");
    for n in 0..h.len() { assert_eq!(Header::decode(&h[..n]), Err(Error::Truncated)); }
    for n in 0..p.len() { assert_eq!(decode_prefix(&p[..n], &header()), Err(Error::Truncated)); }
}

#[test]
fn every_prefix_single_bit_corruption_rejected() {
    let original = include_bytes!("vectors/min_frame_prefix.bin");
    for bit in 0..128 {
        let mut damaged = *original;
        damaged[bit / 8] ^= 1 << (bit % 8);
        assert!(decode_prefix(&damaged, &header()).is_err(), "bit {bit}");
    }
}

#[test]
fn geometry_boundaries() {
    assert_eq!(frame_end(64, 1, 4160), Ok(4160));
    assert_eq!(frame_end(64, 1, 4159), Err(Error::Truncated));
    assert_eq!(frame_end(65, 1, u64::MAX), Err(Error::Invalid));
    let aligned = (u64::MAX - 64) / QUANTUM * QUANTUM + 64;
    assert_eq!(frame_end(aligned, 1, u64::MAX), Err(Error::Overflow));
    assert!(layout(1, u64::MAX, 0).is_err());
}

#[test]
fn deterministic_parser_smoke() {
    let mut state = 0x123456789abcdef0u64;
    let h = header();
    for len in 0..=96 {
        for _ in 0..128 {
            let mut bytes = [0u8; 96];
            for b in &mut bytes[..len] {
                state ^= state << 13; state ^= state >> 7; state ^= state << 17;
                *b = state as u8;
            }
            let _ = Header::decode(&bytes[..len]);
            let _ = decode_prefix(&bytes[..len], &h);
            let _ = decode_path_len(&bytes[..len]);
        }
    }
}
