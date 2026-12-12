#![cfg(all(feature="crypto-system", feature="zstd-system"))]
use stash_rs::{profiles::*, wire::Root, crypto::derive_keys, secure::ManifestChain, blake3::blake3, core::{sha256,hex}};
use std::{fs, path::PathBuf};
const B:usize=1<<20;
const KEY:[u8;32]=[61;32];
struct Temp(PathBuf);
impl Temp {fn new(n:&str)->Self{let p=std::env::temp_dir().join(format!("rs6q-{}-{n}",std::process::id()));let _=fs::remove_dir_all(&p);Self(p)} fn gen(&self)->PathBuf{self.0.join("generation-0000000000000000")}}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn line(profile:Profile, chain:&mut ManifestChain, keys:&stash_rs::crypto::Keys, seq:u64, op:&str, fields:&str)->Vec<u8>{if profile==Profile::Secure{chain.seal_record(keys,seq,&format!("{op}_ENC"),fields,B).unwrap()}else{format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",{}\n",&fields[1..]).into_bytes()}}
fn link(profile:Profile,child:&[u8],path:&str)->String{let (id,hash)=if profile==Profile::Secure{(2,sha256(child))}else{(1,blake3(child))};format!("{{\"path\":\"{path}\",\"hash_id\":{id},\"hash\":\"{}\",\"lines\":\"{}\"}}",hex(&hash),child.iter().filter(|&&c|c==10).count())}
#[test]
fn graph_read_interleaved_and_tamper(){
 for profile in [Profile::Fast,Profile::Secure]{
  let t=Temp::new(&format!("graph-{profile:?}"));create_profile_snapshot(&t.0,profile,&KEY,4,&[("a",b"one"),("b",b"two")],B).unwrap();
  let id=Root::decode(&fs::read(t.0.join("root.current")).unwrap()).unwrap().archive_id;let keys=derive_keys(&KEY,&id);
  let g=t.gen();let path="submanifests/child.jsonl";let mut cc=ManifestChain::new(&id,0,path).unwrap();
  let child=line(profile,&mut cc,&keys,5,"DEL",r#"{"path":"b","file_ver":"2"}"#);
  let p=g.join("manifest.jsonl");let mut root=fs::read(&p).unwrap();let mut rc=ManifestChain::new(&id,0,"manifest.jsonl").unwrap();if profile==Profile::Secure{for l in root.split_inclusive(|&b|b==10){rc.open_record(&keys,l,B).unwrap();}}
  root.extend(line(profile,&mut rc,&keys,3,"LINK_MANIFEST",&link(profile,&child,path)));
  root.extend(line(profile,&mut rc,&keys,4,"DEL",r#"{"path":"a","file_ver":"1"}"#));
  fs::write(&p,&root).unwrap();fs::write(g.join(path),&child).unwrap();
  assert!(ProfileSnapshot::open(&t.0,profile,&KEY,B,100).unwrap().list().is_empty());
  let mut corrupted=child.clone();corrupted[0]^=1;fs::write(g.join(path),corrupted).unwrap();assert!(ProfileSnapshot::open(&t.0,profile,&KEY,B,100).is_err());
  fs::write(g.join(path),child).unwrap();assert!(ProfileSnapshot::open(&t.0,profile,&KEY,B,4).is_err());
 }
}
#[test]
fn linked_writer_and_append() {
 for profile in [Profile::Fast,Profile::Secure] {
  let t=Temp::new(&format!("writer-{profile:?}"));let mut a=&b"one"[..];let mut b=&b"two"[..];let mut objects:[(&str,u64,&mut dyn std::io::Read);2]=[("a",3,&mut a),("b",3,&mut b)];
  create_profile_snapshot_stream_layout(&t.0,profile,&KEY,4,&mut objects,B,ProfileLayout{blob_count:1,linked_manifest:true}).unwrap();
  assert_eq!(extract_profile(&t.0,profile,&KEY,"a",B,100).unwrap(),b"one");
  let p=t.gen().join("submanifests/snapshot.jsonl");let before=fs::read(&p).unwrap();
  assert_eq!(extract_profile(&t.0,profile,&KEY,"b",B,100).unwrap(),b"two");
  append_profile(&t.0,profile,&KEY,"a",b"new",B,100).unwrap();
  delete_profile(&t.0,profile,&KEY,"b",B,100).unwrap();
  assert_eq!(extract_profile(&t.0,profile,&KEY,"a",B,100).unwrap(),b"new");
  assert!(ProfileSnapshot::open(&t.0,profile,&KEY,B,100).unwrap().stat("b").is_none());
  assert_eq!(fs::read(p).unwrap(),before);
 }
}
