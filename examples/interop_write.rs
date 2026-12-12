//! Session-2 interop probe: write an archive with the Rust writer APIs.
//! usage: interop_write <scenario> <archive-dir> <data-dir> [keyhex]
//! scenario = <baseline|pbaseline|fast|secure|cHCE>-<b1|b4|linked|xor|rs|packed>[-mut][-compact]
//! cHCE: hash_id, codec_id, encrypted(0/1); baseline = legacy BASELINE writer
use stash_rs::{core,baseline,profiles::*};
use std::{fs,io::Read,path::{Path,PathBuf}};
fn walk(root:&Path,p:&Path,out:&mut Vec<(String,Vec<u8>)>){let mut es:Vec<_>=fs::read_dir(p).unwrap().map(|e|e.unwrap().path()).collect();es.sort();for e in es{if e.is_dir(){walk(root,&e,out)}else{out.push((e.strip_prefix(root).unwrap().to_string_lossy().into_owned(),fs::read(&e).unwrap()))}}}
fn main(){
 let a:Vec<String>=std::env::args().collect();let (sc,dir,data)=(a[1].as_str(),PathBuf::from(&a[2]),PathBuf::from(&a[3]));
 let mut key=[0u8;32];if let Some(k)=a.get(4){for i in 0..32{key[i]=u8::from_str_radix(&k[2*i..2*i+2],16).unwrap();}}
 let mut files=Vec::new();walk(&data,&data,&mut files);
 let small:Vec<(&str,&[u8])>=files.iter().filter(|f|f.1.len()<2000).map(|f|(f.0.as_str(),&f.1[..])).collect();
 let mut rd:Vec<&[u8]>=files.iter().map(|f|&f.1[..]).collect();
 let mut objs:Vec<(&str,u64,&mut dyn Read)>=files.iter().zip(rd.iter_mut()).map(|(f,r)|(f.0.as_str(),f.1.len() as u64,r as &mut dyn Read)).collect();
 const Q:u32=16;const BB:u64=64<<20;const BU:usize=64<<20;const MR:usize=1_000_000;
 let parts:Vec<&str>=sc.split('-').collect();let prof=parts[0];let kind=parts[1];
 let mutate=sc.contains("mut");let comp=sc.contains("compact");
 let newdata=vec![0x42u8;5000];
 let r:std::io::Result<()>=(||{
 if prof=="baseline"{
  match kind{
   "b1"=>core::create_snapshot_stream_multi(&dir,Q,1,&mut objs,BB,MR)?,
   "b4"=>core::create_snapshot_stream_multi(&dir,Q,4,&mut objs,BB,MR)?,
   "linked"=>core::create_snapshot_stream_linked(&dir,Q,2,&mut objs,BB,MR)?,
   "packed"=>core::create_packed_snapshot(&dir,Q,&small,BB,MR)?,
   _=>panic!("kind")}
  if mutate{core::append_transaction(&dir,"sub/s1.txt",newdata.len() as u64,&mut &newdata[..],BB,MR,64)?;core::delete_object(&dir,"medium.bin",BB,MR)?;}
  if comp{baseline::compact(&dir,BB,MR)?;}
 }else{
  let p=match prof{"fast"=>Profile::Fast,"secure"=>Profile::Secure,"pbaseline"=>Profile::Baseline,
   c if c.len()==4&&c.starts_with('c')=>{let d:Vec<u8>=c[1..].bytes().map(|b|b-b'0').collect();Profile::Custom(Codecs{hash_id:d[0],codec_id:d[1],encrypted:d[2]==1})},_=>panic!("profile")};
  match kind{
   "b1"=>create_profile_snapshot_stream_layout(&dir,p,&key,Q,&mut objs,BU,ProfileLayout{blob_count:1,linked_manifest:false})?,
   "b4"=>create_profile_snapshot_stream_layout(&dir,p,&key,Q,&mut objs,BU,ProfileLayout{blob_count:4,linked_manifest:false})?,
   "linked"=>create_profile_snapshot_stream_layout(&dir,p,&key,Q,&mut objs,BU,ProfileLayout{blob_count:2,linked_manifest:true})?,
   "xor"=>create_profile_parity_snapshot(&dir,p,&key,Q,&mut objs,BU,ProfileLayout{blob_count:3,linked_manifest:false},ProfileParity{scheme:1,k:2,m:1})?,
   "rs"=>create_profile_parity_snapshot(&dir,p,&key,Q,&mut objs,BU,ProfileLayout{blob_count:4,linked_manifest:false},ProfileParity{scheme:2,k:2,m:2})?,
   "packed"=>create_profile_packed_snapshot(&dir,p,&key,Q,&small,BU)?,
   _=>panic!("kind")}
  if mutate{append_profile_transaction(&dir,p,&key,"sub/s1.txt",newdata.len() as u64,&mut &newdata[..],BU,MR,64)?;delete_profile(&dir,p,&key,"medium.bin",BU,MR)?;}
  if comp{compact_profile(&dir,p,&key,BU,MR)?;}
 }
 Ok(())})();
 if let Err(e)=r{println!("WRITE-ERR {e}");std::process::exit(2)}
}
