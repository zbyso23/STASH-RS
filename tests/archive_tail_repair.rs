use stash_rs::{baseline::extract, core::{create_snapshot, append_snapshot, repair_manifest_tail}};
use std::{fs, io::Write, path::PathBuf};
struct Temp(PathBuf);
impl Temp { fn new(name:&str)->Self { let p=std::env::temp_dir().join(format!("stash-repair-{}-{name}",std::process::id())); let _=fs::remove_dir_all(&p); Self(p) } }
impl Drop for Temp {fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn manifest(p:&Temp)->PathBuf {p.0.join("generation-0000000000000000/manifest.jsonl")}
#[test]
fn repair_only_proven_manifest_tail_then_append(){
 for (i,suffix) in [b"{\"seq\":\"2\"".as_slice(), b"\0torn\n{bad}\n".as_slice()].iter().enumerate(){
 let p=Temp::new(&format!("good-{i}"));create_snapshot(&p.0,2,&[("a",b"old")]).unwrap();let m=manifest(&p);let old=fs::read(&m).unwrap();fs::OpenOptions::new().append(true).open(&m).unwrap().write_all(suffix).unwrap();
 assert_eq!(repair_manifest_tail(&p.0,8192,100).unwrap(),suffix.len() as u64);assert_eq!(fs::read(&m).unwrap(),old);assert_eq!(repair_manifest_tail(&p.0,8192,100).unwrap(),0);
 append_snapshot(&p.0,"a",3,&mut &b"new"[..],16384,100).unwrap();let mut out=vec![];extract(&p.0,"a",8192,100,&mut out).unwrap();assert_eq!(out,b"new"); }
}
#[test]
fn corruption_or_writer_lock_never_changes_manifest(){
 let p=Temp::new("bad");create_snapshot(&p.0,2,&[("a",b"old")]).unwrap();let m=manifest(&p);let old=fs::read(&m).unwrap();
 for suffix in [b"{bad}\n".as_slice(), b"{bad}\n\0tail".as_slice()]{let mut b=old.clone();b.extend(suffix);fs::write(&m,&b).unwrap();assert!(repair_manifest_tail(&p.0,8192,100).is_err());assert_eq!(fs::read(&m).unwrap(),b);}
 let mut b=old.clone();b.extend(b"partial");fs::write(&m,&b).unwrap();let lock=fs::OpenOptions::new().create(true).truncate(false).write(true).open(p.0.join("writer.lock")).unwrap();lock.try_lock().unwrap();assert!(repair_manifest_tail(&p.0,8192,100).is_err());assert_eq!(fs::read(&m).unwrap(),b);drop(lock);
 let blob=p.0.join("generation-0000000000000000/frames/blob-00.stash");let mut raw=fs::read(&blob).unwrap();raw[80]^=1;fs::write(blob,raw).unwrap();assert!(repair_manifest_tail(&p.0,8192,100).is_err());assert_eq!(fs::read(&m).unwrap(),b);
}
