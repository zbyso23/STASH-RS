#![cfg(all(feature="crypto-system",feature="zstd-system"))]
//! P0 (session 2): independent structural regression for the torn-tail trim.
//! The original rs6u_crash assertion `!now.windows(3).any(|x|x==b"999")` is
//! content-sensitive: random tx_id hex and base64 AEAD envelopes contain "999"
//! in ~1% of runs (see reports/session2/p0-torn-tail-diag.log). This test checks
//! the trim structurally instead and repeats it to cover the random content.
use stash_rs::profiles::*;use std::{fs,io::Write};
const B:usize=1<<20;const KEY:[u8;32]=[43;32];
fn append_bytes(p:&std::path::Path,b:&[u8]){let mut f=fs::OpenOptions::new().append(true).open(p).unwrap();f.write_all(b).unwrap();f.sync_all().unwrap();}
fn seq(line:&[u8])->u64{let s=line.strip_prefix(b"{\"seq\":\"").expect("record starts with seq");let e=s.iter().position(|&c|c==b'"').unwrap();std::str::from_utf8(&s[..e]).unwrap().parse().unwrap()}
#[test]
fn torn_tail_is_replaced_by_exactly_the_new_complete_records(){
 const TORN:&[u8]=b"{\"seq\":\"999";
 for i in 0..64{for profile in [Profile::Fast,Profile::Secure]{
  let d=std::env::temp_dir().join(format!("p0struct-{}-{i}-{profile:?}",std::process::id()));let _=fs::remove_dir_all(&d);
  create_profile_snapshot(&d,profile,&KEY,4,&[("a",b"old")],B).unwrap();let p=d.join("generation-0000000000000000/manifest.jsonl");
  let before=fs::read(&p).unwrap();assert!(before.ends_with(b"\n"));let last=before[..before.len()-1].split(|&c|c==b'\n').map(seq).max().unwrap();
  append_bytes(&p,TORN);assert_eq!(extract_profile(&d,profile,&KEY,"a",B,100).unwrap(),b"old");
  append_profile(&d,profile,&KEY,"a",b"new",B,100).unwrap();let now=fs::read(&p).unwrap();
  assert!(now.starts_with(&before),"committed prefix preserved");
  let tail=&now[before.len()..];assert!(!tail.starts_with(TORN)||tail.get(TORN.len())==Some(&b'"'),"torn bytes not retained at the cut");
  assert!(tail.ends_with(b"\n"),"only complete records follow");
  let lines:Vec<&[u8]>=tail[..tail.len()-1].split(|&c|c==b'\n').collect();assert!(!lines.is_empty());
  for (k,l) in lines.iter().enumerate(){assert!(l.ends_with(b"}"));assert_eq!(seq(l),last+1+k as u64,"consecutive seq after trim");}
  assert!(!now.split(|&c|c==b'\n').any(|l|l==TORN),"no torn line anywhere");
  assert_eq!(fs::metadata(&p).unwrap().len() as usize,now.len());
  assert_eq!(extract_profile(&d,profile,&KEY,"a",B,100).unwrap(),b"new");let _=fs::remove_dir_all(&d);}}
}
