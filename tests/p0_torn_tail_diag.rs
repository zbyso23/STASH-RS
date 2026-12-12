#![cfg(all(feature="crypto-system",feature="zstd-system"))]
//! P0 diagnostic: where does "999" occur after a torn tail is trimmed?
use stash_rs::profiles::*;use std::{fs,io::Write};
const KEY:[u8;32]=[43;32];const B:usize=1<<20;
fn append_bytes(p:&std::path::Path,b:&[u8]){let mut f=fs::OpenOptions::new().append(true).open(p).unwrap();f.write_all(b).unwrap();f.sync_all().unwrap();}
#[test]
#[ignore]
fn diag_locate_999(){
 let mut hits=0;
 for i in 0..400{for profile in [Profile::Fast,Profile::Secure]{
  let d=std::env::temp_dir().join(format!("p0diag-{}-{i}-{profile:?}",std::process::id()));let _=fs::remove_dir_all(&d);
  create_profile_snapshot(&d,profile,&KEY,4,&[("a",b"old")],B).unwrap();let p=d.join("generation-0000000000000000/manifest.jsonl");let before=fs::read(&p).unwrap();
  append_bytes(&p,b"{\"seq\":\"999");append_profile(&d,profile,&KEY,"a",b"new",B,100).unwrap();let now=fs::read(&p).unwrap();
  if let Some(pos)=now.windows(3).position(|x|x==b"999"){hits+=1;let ls=now[..pos].iter().rposition(|&c|c==b'\n').map_or(0,|x|x+1);let le=pos+now[pos..].iter().position(|&c|c==b'\n').unwrap_or(now.len()-pos);
   eprintln!("HIT run={i} {profile:?} before_len={} pos={pos} in_prefix={} line={}",before.len(),pos<before.len(),String::from_utf8_lossy(&now[ls..le]));}
  let _=fs::remove_dir_all(&d);}}
 eprintln!("hits={hits}/800");
}
