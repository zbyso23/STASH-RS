use stash_rs::{blake3::blake3, core::hex, crypto::{hmac_sha256,hkdf_sha256,derive_keys}};
#[test] fn hash_vectors(){assert_eq!(hex(&blake3(b"")),"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");assert_eq!(hex(&blake3(b"abc")),"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");}
#[test] fn rfc_vectors(){assert_eq!(hex(&hmac_sha256(&[0x0b;20],b"Hi There")),"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");let out=hkdf_sha256(&[0x0b;22],&(0..13).collect::<Vec<u8>>(),&(0xf0..=0xf9).collect::<Vec<u8>>(),42).unwrap();assert_eq!(hex(&out),"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");assert!(hkdf_sha256(b"a",b"b",b"c",8161).is_err());let k=derive_keys(&[1;32],&[2;32]);assert_ne!(k.frame,k.pretrailer);assert_ne!(k.manifest,k.objectid);}
#[test] fn independent_corpus(){for line in include_str!("vectors/rs6-blake3.tsv").lines(){let (n,h)=line.split_once('\t').unwrap();let n:usize=n.parse().unwrap();let b:Vec<u8>=(0..n).map(|i|(i%251) as u8).collect();assert_eq!(hex(&blake3(&b)),h,"length {n}");}}

#[test] fn key_domains(){let k=derive_keys(&[1;32],&[2;32]);
assert_eq!(hex(&k.frame),"394531a12aec3fea73fba369193a6b32e80ab352043949e3036a9dcec2a244ff");
assert_eq!(hex(&k.pretrailer),"2d5c52085e7c97a1bc3a5f9a456e90adcb902dff7bfcf1090794309553d942ec");
assert_eq!(hex(&k.manifest),"ab7f5b6f9b0bc8c9639ce74d30ced139ec55ccedda782e6ddf38be00f89c83d7");
assert_eq!(hex(&k.objectid),"0c84ebc55453f066fd64833cbab2058b1d26a5459218f1b9f4120f1819ec600a");
}
