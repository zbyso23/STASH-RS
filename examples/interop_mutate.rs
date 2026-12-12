//! Session-2 interop probe: append one object and delete one object in an existing archive.
//! usage: interop_mutate <baseline|fast|secure|auto> <dir> <add-path> <del-path> [keyhex]
use stash_rs::{core,profiles::*};
fn main(){let a:Vec<String>=std::env::args().collect();let dir=std::path::Path::new(&a[2]);
 let mut key=[0u8;32];if let Some(k)=a.get(5){for i in 0..32{key[i]=u8::from_str_radix(&k[2*i..2*i+2],16).unwrap();}}
 let data=vec![0x5au8;70000];const BB:u64=64<<20;const MR:usize=1_000_000;
 let r=if a[1]=="baseline"{core::append_transaction(dir,&a[3],data.len() as u64,&mut &data[..],BB,MR,64).and_then(|_|core::delete_object(dir,&a[4],BB,MR))}
  else{let p=match a[1].as_str(){"fast"=>Profile::Fast,"secure"=>Profile::Secure,"auto"=>Profile::detect(dir).unwrap(),_=>panic!("profile")};append_profile_transaction(dir,p,&key,&a[3],data.len() as u64,&mut &data[..],BB as usize,MR,64).and_then(|_|delete_profile(dir,p,&key,&a[4],BB as usize,MR))};
 let r=r.and_then(|_|if std::env::var("INTEROP_COMPACT").is_ok()&&a[1]!="baseline"{compact_profile(dir,Profile::detect(dir)?,&key,BB as usize,MR).map(|_|())}else{Ok(())});
 match r{Ok(())=>println!("OK"),Err(e)=>{println!("MUTATE-ERR {e}");std::process::exit(2)}}}
