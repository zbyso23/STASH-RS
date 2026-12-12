//! Session-2 interop probe: dump every live object of an archive as
//! `<len>\t<sha256>\t<path>`, using the unified read API.
//! usage: interop_dump <dir> <baseline|fast|secure|auto> [keyhex]
use stash_rs::unified_vfs::{ArchiveProfile,UnifiedSnapshot};
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn main(){
 let a:Vec<String>=std::env::args().collect();let dir=std::path::Path::new(&a[1]);
 let p=match a[2].as_str(){"baseline"=>Some(ArchiveProfile::Baseline),"fast"=>Some(ArchiveProfile::Fast),"secure"=>Some(ArchiveProfile::Secure),"auto"=>None,_=>panic!("profile")};
 let mut key=[0u8;32];if let Some(k)=a.get(3){for i in 0..32{key[i]=u8::from_str_radix(&k[2*i..2*i+2],16).unwrap();}}
 let opened=match p{Some(p)=>UnifiedSnapshot::open(dir,p,&key,64<<20,1_000_000),None=>UnifiedSnapshot::open_detected(dir,&key,64<<20,1_000_000)};let mut s=match opened{Ok(s)=>s,Err(e)=>{println!("OPEN-ERR {e}");std::process::exit(2)}};
 let mut list=s.list();list.sort_by(|a,b|a.path.cmp(&b.path));let mut rc=0;
 for o in list{let mut v=Vec::new();match s.read_range(&o.path,0,o.length,&mut v){Ok(())=>println!("{}\t{}\t{}",v.len(),hex(&stash_rs::core::sha256(&v)),o.path),Err(e)=>{println!("READ-ERR {} {e}",o.path);rc=3}}}
 std::process::exit(rc)}
