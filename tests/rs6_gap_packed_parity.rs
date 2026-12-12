#![cfg(all(feature="crypto-system",feature="zstd-system"))]
use stash_rs::{profiles::*,wire::*,crypto::derive_keys,profile_recovery::recover_profile_group};
use std::fs;
#[test]
fn packed_parity_snapshot_recovery_and_mutation(){
 for p in [Profile::Fast,Profile::Secure]{
  for scheme in [1,2]{
   let dir=std::env::temp_dir().join(format!("rs6-gap-packed-{}-{p:?}-{scheme}",std::process::id()));let _=fs::remove_dir_all(&dir);
   let key=[33;32];let budget=1<<20;let data=vec![42;3000];let objs=[("a",data.as_slice()),("empty",&b""[..]),("z",&b"last"[..])];
   create_profile_packed_parity_snapshot(&dir,p,&key,4,&objs,budget,ProfileLayout{blob_count:3,linked_manifest:true},ProfileParity{scheme,k:2,m:1}).unwrap();
   let g=dir.join("generation-0000000000000000");let raw=fs::read(g.join("frames/blob-00.stash")).unwrap();let h=Header::decode(&raw[..64]).unwrap();let frame=&raw[64..];let t=decode_frame_tail(frame).unwrap().trailer;assert_eq!((t.block_type,t.group_id,t.group_k,t.group_m),(2,1,1,1));
   let parity=fs::read(g.join("frames/blob-01.stash")).unwrap();assert_eq!(decode_frame_tail(&parity[64..]).unwrap().trailer.block_type,1);let keys=derive_keys(&key,&h.archive_id);
   let restored=recover_profile_group(&h,Some(&keys),1,4,1,1,&[None,Some(parity[64..].to_vec())],budget).unwrap();assert_eq!(restored[0].as_deref(),Some(frame));
   for (path,bytes) in objs{assert_eq!(extract_profile(&dir,p,&key,path,budget,100).unwrap(),bytes);}
   append_profile(&dir,p,&key,"a",b"new",budget,100).unwrap();delete_profile(&dir,p,&key,"empty",budget,100).unwrap();assert_eq!(extract_profile(&dir,p,&key,"a",budget,100).unwrap(),b"new");assert_eq!(extract_profile(&dir,p,&key,"z",budget,100).unwrap(),b"last");assert!(extract_profile(&dir,p,&key,"empty",budget,100).is_err());
   fs::remove_dir_all(dir).unwrap();
  }
 }
}
#[test]
fn packed_parity_fallback_wrapped_placement_and_quota(){
 use stash_rs::resources::{ProfileIo,ResourceLimits};
 for p in [Profile::Fast,Profile::Secure]{
  let dir=std::env::temp_dir().join(format!("rs6-gap-packed-extra-{}-{p:?}",std::process::id()));let _=fs::remove_dir_all(&dir);fs::create_dir(&dir).unwrap();
  let key=[33;32];let budget=1<<20;let layout=ProfileLayout{blob_count:2,linked_manifest:false};let parity=ProfileParity{scheme:2,k:2,m:3};let limits=ResourceLimits::new(ProfileIo::ram_charge(budget).unwrap(),0);
  let io=ProfileIo::new(&limits,budget,3).unwrap();let target=dir.join("too-many");assert!(io.create_packed_parity_snapshot(&target,p,&key,4,&[("a",b"a")],layout,parity).is_err());assert!(!target.exists());assert_eq!(limits.ram.used(),0);
  let io=ProfileIo::new(&limits,budget,100).unwrap();let target=dir.join("wrapped");io.create_packed_parity_snapshot(&target,p,&key,4,&[("a",b"a")],layout,parity).unwrap();let g=target.join("generation-0000000000000000");let mut frames=vec![None;4];let mut header=None;
  for b in 0..2{let raw=fs::read(g.join(format!("frames/blob-{b:02X}.stash"))).unwrap();let h=Header::decode(&raw[..64]).unwrap();header=Some(h);let a=AllocState::decode(&fs::read(g.join(format!("alloc/blob-{b:02X}.alloc"))).unwrap()).unwrap();assert_eq!(a.reserved_through,2);for (i,f) in raw[64..].chunks_exact(16384).enumerate(){let t=decode_frame_tail(f).unwrap().trailer;assert_eq!(t.frame_ordinal,i as u64);assert_eq!(t.group_index as usize%2,b);frames[t.group_index as usize]=Some(f.to_vec());}}
  let h=header.unwrap();let keys=derive_keys(&key,&h.archive_id);let orig=frames.clone();frames[0]=None;frames[2]=None;let restored=recover_profile_group(&h,Some(&keys),1,4,1,3,&frames,budget).unwrap();assert!(restored[0]==orig[0]);assert!(restored[2].is_none(),"recovery returns DATA/PACKED frames only, not PARITY");
  let target=dir.join("fallback");let large=vec![7;20000];io.create_packed_parity_snapshot(&target,p,&key,4,&[("large",&large)],layout,parity).unwrap();let g=target.join("generation-0000000000000000");let raw=fs::read(g.join("frames/blob-00.stash")).unwrap();assert_eq!(decode_frame_tail(&raw[64..64+16384]).unwrap().trailer.block_type,0);assert_eq!(extract_profile(&target,p,&key,"large",budget,100).unwrap(),large);
  fs::remove_dir_all(dir).unwrap();
 }
}
