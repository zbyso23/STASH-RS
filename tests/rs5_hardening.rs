use stash_rs::{core, parity::Code, wire::Header};
#[test]
fn reject_inconsistent_surviving_shards() {
    let c=Code::new(2,3,2).unwrap();
    let d=vec![vec![1;33],vec![2;33],vec![3;33]];
    let mut s:Vec<_>=d.iter().cloned().chain(c.encode(&d,1000).unwrap()).map(Some).collect();
    s[4].as_mut().unwrap()[7]^=1;
    assert!(c.reconstruct(&mut s,1000).is_err());
    s[1]=None;
    assert!(c.reconstruct(&mut s,1000).is_err());
    assert!(s[1].is_none());
}
#[test]
fn parity_snapshot_multiframe() {
    let dir=std::env::temp_dir().join(format!("stash-rs5-multi-{}",std::process::id()));
    let _=std::fs::remove_dir_all(&dir);
    let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:2,parity_k:3,parity_m:2,blob_count:3,flags:0,max_frame_quanta:2,generation_id:0,archive_id:[0;32]};
    let data:Vec<u8>=(0..24000).map(|i|(i%251) as u8).collect();
    core::create_parity_snapshot(&dir,h,&[("large",&data),("empty",b"")],100000).unwrap();
    let mut out=Vec::new();
    stash_rs::baseline::extract(&dir,"large",8192,100,&mut out).unwrap();
    assert_eq!(out,data);
    std::fs::remove_dir_all(dir).unwrap();
}
