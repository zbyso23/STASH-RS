#![cfg(all(feature="crypto-system",feature="zstd-system"))]
use stash_rs::{profiles::*,resources::{ProfileIo,ResourceLimits}};
use std::{io::Read,fs};
#[test]
fn creation_respects_configured_record_limit(){
 let base=std::env::temp_dir().join(format!("rs6-gap-records-{}",std::process::id()));let _=fs::remove_dir_all(&base);fs::create_dir(&base).unwrap();
 let work=1<<20;let limits=ResourceLimits::new(ProfileIo::ram_charge(work).unwrap(),0);let io=ProfileIo::new(&limits,work,1).unwrap();let key=[21;32];
 for (i,p) in [Profile::Fast,Profile::Secure].into_iter().enumerate(){
  for kind in 0..5 {let dir=base.join(format!("{i}-{kind}"));let mut a=&b"a"[..];let mut b=&b"b"[..];let mut objects:[(&str,u64,&mut dyn Read);2]=[("a",1,&mut a),("b",1,&mut b)];
   let result=match kind {0=>io.create_snapshot(&dir,p,&key,4,&mut objects,ProfileLayout::default()),1=>io.create_snapshot(&dir,p,&key,4,&mut objects[..1],ProfileLayout{blob_count:1,linked_manifest:true}),2=>io.create_packed_snapshot(&dir,p,&key,4,&[("a",b"a"),("b",b"b")]),3=>io.create_parity_snapshot(&dir,p,&key,4,&mut objects[..1],ProfileLayout{blob_count:3,linked_manifest:false},ProfileParity{scheme:2,k:2,m:1}),_=>{let mut large=std::io::repeat(7).take(20000);io.create_snapshot(&dir,p,&key,4,&mut [("a",20000,&mut large)],ProfileLayout::default())}};
   assert!(result.is_err(),"{p:?} kind {kind} exceeded limit");assert!(!dir.exists());assert_eq!(limits.ram.used(),0);assert_eq!(a,b"a");assert_eq!(b,b"b");
  }
  let dir=base.join(format!("{i}-ok"));let mut a=&b"a"[..];io.create_snapshot(&dir,p,&key,4,&mut [("a",1,&mut a)],ProfileLayout::default()).unwrap();assert!(io.open(&dir,p,&key).is_ok());
 }
 fs::remove_dir_all(base).unwrap();
}
