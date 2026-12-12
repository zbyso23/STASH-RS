use stash_rs::parity::Code;
use std::io::Cursor;
#[test]
fn stripe_rejects_late_conflict_before_output() {
    let c=Code::new(2,3,2).unwrap();
    let d=vec![vec![1;101],vec![2;101],vec![3;101]];
    let mut all:Vec<_>=d.iter().cloned().chain(c.encode(&d,1000).unwrap()).collect();
    all[4][100]^=1;
    let mut inputs:Vec<_>=all.into_iter().enumerate().filter(|(i,_)|*i!=1).map(|(i,b)|(i,Cursor::new(b))).collect();
    let mut emitted=0;
    assert!(c.reconstruct_stripes(&mut inputs,101,16,64,|_,_,_|{emitted+=1;Ok(())}).is_err());
    assert_eq!(emitted,0);
}
#[test]
fn disk_staging_recovers_with_one_frame_at_a_time() {
    use stash_rs::{recovery::*,wire::*,core::BlobReader};
    use std::io::Read;
    let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:2,parity_k:3,parity_m:2,blob_count:3,flags:0,max_frame_quanta:2,generation_id:7,archive_id:[9;32]};
    let data=[DataMember{path:"a",file_ver:1,offset:0,ordinal:0,payload:b"a"},DataMember{path:"b",file_ver:2,offset:0,ordinal:1,payload:b"b"},DataMember{path:"c",file_ver:3,offset:0,ordinal:2,payload:b"c"}];
    let g=build_data_group(&h,1,2,&data,&[3,4],100000).unwrap();
    let mut blobs:Vec<_>=(0..3).map(|_|h.encode().unwrap().to_vec()).collect();
    for (f,&b) in g.frames.iter().zip(&g.blobs){blobs[b as usize].extend(f);}
    let mut readers:Vec<_>=blobs.iter().enumerate().filter(|(i,_)|*i!=0).map(|(i,b)|(i as u8,BlobReader::open(Cursor::new(b),8192).unwrap())).collect();
    let d=discover(&mut readers,100,100000).unwrap();
    let mut result=recover_discovered_staged(&h,&d.groups[&1],&mut readers,&std::env::temp_dir(),128,16384).unwrap();
    assert_eq!(result.len(),1);
    assert_eq!(result[0].index,0);
    assert!(result[0].unverified_provenance);
    let mut bytes=Vec::new();result[0].frame.read_to_end(&mut bytes).unwrap();assert_eq!(bytes,g.frames[0]);
    assert!(recover_discovered_staged(&h,&d.groups[&1],&mut readers,&std::env::temp_dir(),128,16000).is_err());
}
#[test]
fn parity_append_reserves_groups_before_frames() {
    use stash_rs::{core,baseline,wire::*};
    let dir=std::env::temp_dir().join(format!("stash-rs5-final-{}",std::process::id()));
    let _=std::fs::remove_dir_all(&dir);
    let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:2,parity_k:3,parity_m:2,blob_count:3,flags:0,max_frame_quanta:2,generation_id:0,archive_id:[0;32]};
    core::create_parity_snapshot(&dir,h,&[("a",b"old")],100000).unwrap();
    let group=dir.join("generation-0000000000000000/alloc/groups.alloc");
    let old=std::fs::read(&group).unwrap();
    let data=vec![42;24000];
    assert!(core::append_parity_snapshot_observed(&dir,"a",&data,100000,100,|s| if s==core::AppendStage::FramesDurable{Err(std::io::Error::other("injected"))}else{Ok(())}).is_err());
    let mut out=Vec::new();baseline::extract(&dir,"a",8192,100,&mut out).unwrap();assert_eq!(out,b"old");
    let reserved=AllocState::decode(&std::fs::read(&group).unwrap()).unwrap().reserved_through;
    assert!(reserved>AllocState::decode(&old).unwrap().reserved_through);
    assert_eq!(core::append_parity_snapshot(&dir,"a",&data,100000,100).unwrap(),3);
    let mut out=Vec::new();baseline::extract(&dir,"a",8192,100,&mut out).unwrap();assert_eq!(out,data);
    std::fs::write(&group,&old).unwrap();
    assert!(core::append_parity_snapshot(&dir,"a",b"bad",100000,100).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
