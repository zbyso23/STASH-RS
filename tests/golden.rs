use stash_rs::wire::*;
#[test] fn golden() {
assert_eq!(crc32c(&[b"123456789"]),0xe3069283);
let b=include_bytes!("vectors/sentinel_fixed_rs_encrypted_archive_header.bin");
let h=Header{mode: 1, hash_id: 2, codec_id: 3, parity_scheme: 2, parity_k: 10, parity_m: 4, blob_count: 17, flags: 1, max_frame_quanta: 74565, generation_id: 72623859790382856, archive_id:[32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]};
assert_eq!(Header::decode(b),Ok(h.clone())); assert_eq!(&h.encode().unwrap(),b);
let b=include_bytes!("vectors/baseline_variable_archive_header.bin");
let h=Header{mode: 0, hash_id: 2, codec_id: 0, parity_scheme: 0, parity_k: 0, parity_m: 0, blob_count: 1, flags: 0, max_frame_quanta: 1024, generation_id: 0, archive_id:[32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]};
assert_eq!(Header::decode(b),Ok(h.clone())); assert_eq!(&h.encode().unwrap(),b);
let b=include_bytes!("vectors/fast_xor_archive_header.bin");
let h=Header{mode: 0, hash_id: 1, codec_id: 1, parity_scheme: 1, parity_k: 4, parity_m: 1, blob_count: 5, flags: 0, max_frame_quanta: 1048576, generation_id: 18446744073709551615, archive_id:[32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]};
assert_eq!(Header::decode(b),Ok(h.clone())); assert_eq!(&h.encode().unwrap(),b);
let b=include_bytes!("vectors/sentinel_frame_prefix.bin");
assert_eq!(&encode_prefix(74565).unwrap(),b);
let mut h=h.clone(); h.mode=0; h.max_frame_quanta=MAX_QUANTA; assert_eq!(decode_prefix(b,&h),Ok(74565));
let b=include_bytes!("vectors/min_frame_prefix.bin");
assert_eq!(&encode_prefix(1).unwrap(),b);
let mut h=h.clone(); h.mode=0; h.max_frame_quanta=MAX_QUANTA; assert_eq!(decode_prefix(b,&h),Ok(1));
let b=include_bytes!("vectors/max_frame_prefix.bin");
assert_eq!(&encode_prefix(1048576).unwrap(),b);
let mut h=h.clone(); h.mode=0; h.max_frame_quanta=MAX_QUANTA; assert_eq!(decode_prefix(b,&h),Ok(1048576));
let b=include_bytes!("vectors/n1_path_len.bin");
let (v,l)=encode_path_len(1).unwrap(); assert_eq!(&v[..l],b); assert_eq!(decode_path_len(b),Ok((1,l)));
let b=include_bytes!("vectors/n127_path_len.bin");
let (v,l)=encode_path_len(127).unwrap(); assert_eq!(&v[..l],b); assert_eq!(decode_path_len(b),Ok((127,l)));
let b=include_bytes!("vectors/n128_path_len.bin");
let (v,l)=encode_path_len(128).unwrap(); assert_eq!(&v[..l],b); assert_eq!(decode_path_len(b),Ok((128,l)));
let b=include_bytes!("vectors/n255_path_len.bin");
let (v,l)=encode_path_len(255).unwrap(); assert_eq!(&v[..l],b); assert_eq!(decode_path_len(b),Ok((255,l)));
let b=include_bytes!("vectors/n4095_path_len.bin");
let (v,l)=encode_path_len(4095).unwrap(); assert_eq!(&v[..l],b); assert_eq!(decode_path_len(b),Ok((4095,l)));
let b=include_bytes!("vectors/n4096_path_len.bin");
let (v,l)=encode_path_len(4096).unwrap(); assert_eq!(&v[..l],b); assert_eq!(decode_path_len(b),Ok((4096,l)));
}
#[test] fn invalid() { assert!(decode_path_len(&[128,0]).is_err()); assert!(decode_path_len(&[128]).is_err()); assert!(layout(1,u64::MAX,0).is_err()); assert!(frame_end(u64::MAX,1,u64::MAX).is_err()); assert!(Header::decode(&[0;63]).is_err()); assert!(encode_prefix(0).is_err()); }
