#![cfg(all(feature="crypto-system", feature="zstd-system"))]
use stash_rs::{profiles::*,wire::*,core::BlobReader,crypto::derive_keys,profile_recovery::*};
use std::{fs,io::{Read,Cursor}};
#[test]
fn durable_profile_parity_snapshot_and_append(){
 for profile in [Profile::Fast,Profile::Secure]{
  let dir=std::env::temp_dir().join(format!("rs6s-{}-{profile:?}",std::process::id()));let _=fs::remove_dir_all(&dir);
  let key=[43;32];let data:Vec<u8>=(0..38000).map(|i|(i%251) as u8).collect();let mut input=&data[..];let mut empty=&b""[..];
  let mut objects:[(&str,u64,&mut dyn Read);2]=[("a",data.len() as u64,&mut input),("empty",0,&mut empty)];
  create_profile_parity_snapshot(&dir,profile,&key,4,&mut objects,1<<20,ProfileLayout{blob_count:3,linked_manifest:true},ProfileParity{scheme:2,k:2,m:1}).unwrap();
  assert_eq!(extract_profile(&dir,profile,&key,"a",1<<20,100).unwrap(),data);
  assert_eq!(extract_profile(&dir,profile,&key,"empty",1<<20,100).unwrap(),b"");
  let g=dir.join("generation-0000000000000000");let gp=g.join("alloc/groups.alloc");let initial=fs::read(&gp).unwrap();
  let next=vec![42;28000];append_profile(&dir,profile,&key,"a",&next,1<<20,100).unwrap();
  assert_eq!(extract_profile(&dir,profile,&key,"a",1<<20,100).unwrap(),next);
  let mut readers=Vec::new();let mut orig=Vec::new();let mut h=None;
  for b in 0..3{let f=fs::read(g.join(format!("frames/blob-{b:02X}.stash"))).unwrap();let header=Header::decode(&f[..64]).unwrap();h=Some(header.clone());let a=AllocState::decode(&fs::read(g.join(format!("alloc/blob-{b:02X}.alloc"))).unwrap()).unwrap();let mut seen=std::collections::BTreeSet::new();for frame in f[64..].chunks_exact(16384){let t=decode_frame_tail(frame).unwrap().trailer;assert!(seen.insert(t.frame_ordinal));assert!(t.frame_ordinal<a.reserved_through);if b==0 && t.group_id==1{orig=frame.to_vec();}}if b!=0{readers.push((b,BlobReader::open(Cursor::new(f),1<<20).unwrap()));}}
  let h=h.unwrap();let keys=derive_keys(&key,&h.archive_id);let discovery=discover_profile(&mut readers,Some(&keys),100,1<<20,1<<20).unwrap();
  let group=discovery.groups.get(&1).unwrap();let mut recovered=recover_profile_discovered_staged(&h,Some(&keys),group,&mut readers,&dir,1024,1<<20).unwrap();let mut restored=Vec::new();recovered[0].frame.read_to_end(&mut restored).unwrap();assert_eq!(restored,orig);
  fs::write(&gp,initial).unwrap();assert!(append_profile(&dir,profile,&key,"a",b"rollback",1<<20,100).is_err());
  delete_profile(&dir,profile,&key,"a",1<<20,100).unwrap_err();
  fs::remove_dir_all(dir).unwrap();
 }
}
