#![cfg(all(feature="crypto-system", feature="zstd-system"))]
use stash_rs::{profiles::*,wire::*,core::AppendStage};
use std::{fs,io::{Read,Write},path::PathBuf};
const B:usize=1<<20;const KEY:[u8;32]=[43;32];
struct Temp(PathBuf);
impl Temp{fn new(s:&str)->Self{let p=std::env::temp_dir().join(format!("rs6u-{}-{s}",std::process::id()));let _=fs::remove_dir_all(&p);Self(p)}fn gen(&self)->PathBuf{self.0.join("generation-0000000000000000")}}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn append_bytes(p:&std::path::Path,b:&[u8]){let mut f=fs::OpenOptions::new().append(true).open(p).unwrap();f.write_all(b).unwrap();f.sync_all().unwrap();}
#[test]
fn root_torn_tail_ignored_then_durably_trimmed_but_complete_corruption_refused(){
 for profile in [Profile::Fast,Profile::Secure]{let t=Temp::new(&format!("tail-{profile:?}"));let d=&t.0;create_profile_snapshot(d,profile,&KEY,4,&[("a",b"old")],B).unwrap();let p=t.gen().join("manifest.jsonl");let before=fs::read(&p).unwrap();
  append_bytes(&p,b"{\"seq\":\"999");assert_eq!(extract_profile(d,profile,&KEY,"a",B,100).unwrap(),b"old");append_profile(d,profile,&KEY,"a",b"new",B,100).unwrap();let now=fs::read(&p).unwrap();assert!(now.starts_with(&before));assert!(!now[before.len()..].windows(11).any(|x|x==b"{\"seq\":\"999"));/* session2 P0: was content-sensitive `!now.windows(3).any(|x|x==b"999")`, approved change; see tests/p0_torn_tail_structural.rs */assert_eq!(extract_profile(d,profile,&KEY,"a",B,100).unwrap(),b"new");
  append_bytes(&p,b"\x00\x00\n{\"bad\":\"later\"}\n");assert_eq!(extract_profile(d,profile,&KEY,"a",B,100).unwrap(),b"new");delete_profile(d,profile,&KEY,"a",B,100).unwrap();assert!(!fs::read(&p).unwrap().contains(&0));assert!(ProfileSnapshot::open(d,profile,&KEY,B,100).unwrap().stat("a").is_none());
  append_bytes(&p,b"{\"invalid\":1}\n");let bad=fs::read(&p).unwrap();let alloc=fs::read(t.gen().join("alloc/manifest.alloc")).unwrap();assert!(ProfileSnapshot::open(d,profile,&KEY,B,100).is_err());assert!(append_profile(d,profile,&KEY,"b",b"x",B,100).is_err());assert_eq!(fs::read(&p).unwrap(),bad);assert_eq!(fs::read(t.gen().join("alloc/manifest.alloc")).unwrap(),alloc);
 }
}
#[test]
fn parity_crash_burns_group_and_nonce_reservations(){
 for profile in [Profile::Fast,Profile::Secure]{for stage in [AppendStage::VersionReserved,AppendStage::FramesDurable,AppendStage::TransactionStaged]{let t=Temp::new(&format!("crash-{profile:?}-{stage:?}"));let d=&t.0;let mut data=&b"old"[..];let mut objects:[(&str,u64,&mut dyn Read);1]=[("a",3,&mut data)];create_profile_parity_snapshot(d,profile,&KEY,4,&mut objects,B,ProfileLayout{blob_count:3,linked_manifest:true},ProfileParity{scheme:1,k:2,m:1}).unwrap();let g=t.gen();let gp=g.join("alloc/groups.alloc");let before=AllocState::decode(&fs::read(&gp).unwrap()).unwrap().reserved_through;
  let input=vec![88;25000];assert!(append_profile_transaction_observed(d,profile,&KEY,"a",input.len() as u64,&mut &input[..],B,100,1,|s|if s==stage{Err(std::io::Error::other("interrupt"))}else{Ok(())}).is_err());let burned=AllocState::decode(&fs::read(&gp).unwrap()).unwrap().reserved_through;assert!(burned>before);assert_eq!(extract_profile(d,profile,&KEY,"a",B,100).unwrap(),b"old");let bounds:Vec<_>=(0..3).map(|b|AllocState::decode(&fs::read(g.join(format!("alloc/blob-{b:02X}.alloc"))).unwrap()).unwrap().reserved_through).collect();
  let lengths:Vec<_>=(0..3).map(|b|fs::metadata(g.join(format!("frames/blob-{b:02X}.stash"))).unwrap().len() as usize).collect();append_profile(d,profile,&KEY,"a",b"after",B,100).unwrap();assert_eq!(extract_profile(d,profile,&KEY,"a",B,100).unwrap(),b"after");for b in 0..3{let f=fs::read(g.join(format!("frames/blob-{b:02X}.stash"))).unwrap();for frame in f[lengths[b]..].chunks_exact(16384){let t=decode_frame_tail(frame).unwrap().trailer;assert!(t.group_id as u64>=burned);assert!(t.frame_ordinal>=bounds[b]);}}
 }}
}
#[test]
fn group_exhaustion_preflight_does_not_change_other_allocators(){
 let t=Temp::new("group-overflow");let d=&t.0;let mut data=&b"old"[..];let mut objects:[(&str,u64,&mut dyn Read);1]=[("a",3,&mut data)];create_profile_parity_snapshot(d,Profile::Secure,&KEY,4,&mut objects,B,ProfileLayout{blob_count:3,linked_manifest:false},ProfileParity{scheme:2,k:2,m:1}).unwrap();let g=t.gen();let gp=g.join("alloc/groups.alloc");let mut a=AllocState::decode(&fs::read(&gp).unwrap()).unwrap();a.reserved_through=1u64<<32;fs::write(&gp,a.encode().unwrap()).unwrap();let paths=[d.join("alloc/filever.alloc"),g.join("alloc/manifest.alloc"),g.join("alloc/blob-00.alloc"),g.join("alloc/blob-01.alloc"),g.join("alloc/blob-02.alloc"),gp];let before:Vec<_>=paths.iter().map(|p|fs::read(p).unwrap()).collect();assert!(append_profile(d,Profile::Secure,&KEY,"a",b"x",B,100).is_err());assert_eq!(paths.iter().map(|p|fs::read(p).unwrap()).collect::<Vec<_>>(),before);delete_profile(d,Profile::Secure,&KEY,"a",B,100).unwrap();
}
