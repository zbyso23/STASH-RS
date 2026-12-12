#![cfg(all(feature="crypto-system", feature="zstd-system"))]
use stash_rs::{profiles::*, wire::AllocState, core::AppendStage};
use std::{fs, path::{Path,PathBuf}};
const KEY:[u8;32]=[43;32];
const B:usize=1<<20;
const G:&str="generation-0000000000000000";
const ALLOCS:[&str;4]=["alloc/generation.alloc","alloc/filever.alloc","generation-0000000000000000/alloc/manifest.alloc","generation-0000000000000000/alloc/blob-00.alloc"];
struct Temp(PathBuf);
impl Temp { fn new(name:&str)->Self{let p=std::env::temp_dir().join(format!("stash-rs6o-{}-{name}",std::process::id()));let _=fs::remove_dir_all(&p); Self(p)} }
impl Drop for Temp {fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn set_bound(dir:&Path,rel:&str,bound:u64){let p=dir.join(rel);let mut a=AllocState::decode(&fs::read(&p).unwrap()).unwrap();a.reserved_through=bound;fs::write(p,a.encode().unwrap()).unwrap();}
fn state(dir:&Path)->Vec<Vec<u8>>{ALLOCS.iter().map(|p|fs::read(dir.join(p)).unwrap()).chain(["manifest.jsonl","frames/blob-00.stash","index/blob-00.idx"].iter().map(|p|fs::read(dir.join(G).join(p)).unwrap())).collect()}
#[test]
fn exhausted_namespace_rejected_before_any_reservation(){
 for (i,limit) in [(1,u64::MAX),(2,u64::MAX-1),(3,(1u64<<56)-1)] {
  let t=Temp::new(&format!("exhausted-{i}"));let d=&t.0;
  create_profile_snapshot(d,Profile::Secure,&KEY,4,&[("a",b"old")],B).unwrap();
  set_bound(d,ALLOCS[i],limit);let before=state(d);
  assert!(append_profile(d,Profile::Secure,&KEY,"a",&vec![7;40000],B,100).is_err());
  assert_eq!(state(d),before,"reservation changed on exhausted allocator {i}");
 }
}
#[test]
fn all_allocators_rollback_refused_without_mutation(){
 for profile in [Profile::Fast,Profile::Secure]{for (i,limit) in [(0,0),(1,1),(2,1),(3,0)]{
  let t=Temp::new(&format!("rollback-{profile:?}-{i}"));let d=&t.0;
  create_profile_snapshot(d,profile,&KEY,4,&[("a",b"old")],B).unwrap();
  set_bound(d,ALLOCS[i],limit);let before=state(d);
  assert!(append_profile(d,profile,&KEY,"a",b"new",B,100).is_err());
  assert_eq!(state(d),before);
 }}
}
#[test]
fn unindexed_orphan_ordinals_cannot_be_reused(){
 let t=Temp::new("orphan");let d=&t.0;
 create_profile_snapshot(d,Profile::Secure,&KEY,4,&[("a",b"old")],B).unwrap();
 let old=fs::read(d.join(ALLOCS[3])).unwrap();
 let data=vec![8;40000];
 assert!(append_profile_transaction_observed(d,Profile::Secure,&KEY,"a",data.len() as u64,&mut &data[..],B,100,1,|s|if s==AppendStage::FramesDurable{Err(std::io::Error::other("interrupt"))}else{Ok(())}).is_err());
 assert_eq!(extract_profile(d,Profile::Secure,&KEY,"a",B,100).unwrap(),b"old");
 fs::write(d.join(ALLOCS[3]),old).unwrap();let before=state(d);
 assert!(append_profile(d,Profile::Secure,&KEY,"a",b"new",B,100).is_err());assert_eq!(state(d),before);
}
