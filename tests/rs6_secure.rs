#![cfg(feature = "crypto-system")]
use stash_rs::{crypto::derive_keys, secure::*, wire::Header};
#[test]
fn nonce_layout() {
    assert_eq!(
        frame_nonce(1, 2, 3).unwrap(),
        [1, 0, 0, 0, 2, 3, 0, 0, 0, 0, 0, 0]
    );
    assert!(frame_nonce(1 << 32, 0, 0).is_err());
    assert!(frame_nonce(0, 0, 1 << 56).is_err());
    assert_eq!(
        manifest_nonce(u32::MAX as u64, u64::MAX).unwrap(),
        [255; 12]
    );
}
#[test]
fn gcm_known() {
    let key = [0; 32];
    let nonce = [0; 12];
    let s = seal(&key, &nonce, b"", &[0; 16], 1024).unwrap();
    assert_eq!(
        stash_rs::core::hex(&s[12..]),
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    );
    assert_eq!(open(&key, b"", &s, 1024).unwrap(), [0; 16]);
    for i in 0..s.len() {
        let mut b = s.clone();
        b[i] ^= 1;
        assert!(open(&key, b"", &b, 1024).is_err());
    }
    assert!(open(&key, b"bad", &s, 1024).is_err());
}
#[test]
fn original_frames() {
    let dek = std::array::from_fn(|i| 64 + i as u8);
    let id = std::array::from_fn(|i| 32 + i as u8);
    let keys = derive_keys(&dek, &id);
    for line in include_str!("vectors/rs6-secure.tsv").lines() {
        let p: Vec<_> = line.split('\t').collect();
        let header = Header::decode(&unhex(p[0])).unwrap();
        let frame = unhex(p[1]);
        let expected = unhex(p[2]);
        let result = open_frame(&header, &keys, &frame, 1 << 20).unwrap();
        assert_eq!(result.payload, expected);
        let mut relocated = header.clone();
        relocated.generation_id = 123;
        assert_eq!(
            open_frame(&relocated, &keys, &frame, 1 << 20)
                .unwrap()
                .payload,
            expected
        );
        let mut bad = frame.clone();
        bad[16] ^= 1;
        assert!(open_frame(&header, &keys, &bad, 1 << 20).is_err());
        assert!(open_frame(&header, &derive_keys(&[0; 32], &id), &frame, 1 << 20).is_err());
        assert!(open_frame(&header, &keys, &frame, 16).is_err());
    }
}
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn manifest_vectors() {
    let dek = std::array::from_fn(|i| 64 + i as u8);
    let id = std::array::from_fn(|i| 32 + i as u8);
    let keys = derive_keys(&dek, &id);
    for line in include_str!("vectors/rs6-manifest.tsv").lines() {
        let p: Vec<_> = line.split('\t').collect();
        let seq = p[0].parse().unwrap();
        let stored = unhex(p[2]);
        assert_eq!(
            open_manifest(&keys, &id, 42, seq, p[1], &stored, 4096).unwrap(),
            unhex(p[3])
        );
        assert!(open_manifest(&keys, &id, 43, seq, p[1], &stored, 4096).is_err());
        assert!(open_manifest(&keys, &id, 42, seq + 1, p[1], &stored, 4096).is_err());
        let op = if p[1] == "DEL_ENC" {
            "ADD_ENC"
        } else {
            "DEL_ENC"
        };
        assert!(open_manifest(&keys, &id, 42, seq, op, &stored, 4096).is_err());
    }
}
#[test]
fn differential_go() {
    for line in include_str!("vectors/rs6-gcm-go.tsv").lines() {
        let p: Vec<_> = line.split('\t').collect();
        let k = unhex(p[0]).try_into().unwrap();
        let n = unhex(p[1]).try_into().unwrap();
        let a = unhex(p[2]);
        let plain = unhex(p[3]);
        let expected = unhex(p[4]);
        assert_eq!(seal(&k, &n, &a, &plain, 1 << 20).unwrap(), expected);
        assert_eq!(open(&k, &a, &expected, 1 << 20).unwrap(), plain);
    }
}
#[test]
fn parser_fuzz() {
    let key = [7; 32];
    let mut x = 1u64;
    for n in 0..2048 {
        let mut b = vec![0; n % 257];
        for v in &mut b {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *v = x as u8;
        }
        assert!(open(&key, b"aad", &b, 512).is_err());
    }
}
#[test]
fn key_check_vector() {
    let dek = std::array::from_fn(|i| 64 + i as u8);
    let id = std::array::from_fn(|i| 32 + i as u8);
    let bytes = key_check(&dek, &id).unwrap();
    assert_eq!(&bytes[..8], b"STKEYCK1");
    assert_eq!(
        stash_rs::core::hex(&bytes[8..40]),
        "a8d64eb5c96a18bc5a5a50faff1672b6215fddcbec0d519118ad2f10e733749d"
    );
    assert!(verify_key_check(&dek, &id, &bytes).is_ok());
    assert!(verify_key_check(&[0; 32], &id, &bytes).is_err());
    for i in 0..44 {
        let mut b = bytes;
        b[i] ^= 1;
        assert!(verify_key_check(&dek, &id, &b).is_err());
    }
}
