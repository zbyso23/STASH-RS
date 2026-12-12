use stash_rs::{core,resources::{ResourceLimits,BaselineIo},recovery::export_salvage,wire::Header};
use std::{fs,io::Read};
fn temp(tag:&str)->std::path::PathBuf {std::env::temp_dir().join(format!("stash-fixghi-{}-{tag}",std::process::id()))}
#[test]
fn baseline_shared_admission(){
 let dir=temp("baseline");let _=fs::remove_dir_all(&dir);let work=32768;let charge=BaselineIo::ram_charge(work,100).unwrap();let limits=ResourceLimits::new(charge,0);let io=BaselineIo::new(&limits,work,100).unwrap();
 let mut input=&b"abc"[..];let mut objects:[(&str,u64,&mut dyn Read);1]=[("a",3,&mut input)];
 let held=limits.ram.reserve(1).unwrap();assert!(io.create_snapshot(&dir,4,1,&mut objects).is_err());assert!(!dir.exists());drop(held);
 io.create_snapshot(&dir,4,1,&mut objects).unwrap();let mut snap=io.open(&dir).unwrap();assert_eq!(limits.ram.used(),charge);assert!(io.append(&dir,"a",3,&mut &b"new"[..],1).is_err());let mut out=Vec::new();snap.read_range("a",0,3,&mut out).unwrap();assert_eq!(out,b"abc");drop(snap);assert_eq!(limits.ram.used(),0);io.append(&dir,"a",3,&mut &b"new"[..],1).unwrap();assert_eq!(limits.ram.used(),0);fs::remove_dir_all(dir).unwrap();
}
#[cfg(unix)]
#[test]
fn export_observed_not_committed(){
 let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:1,flags:0,max_frame_quanta:4,generation_id:0,archive_id:[9;32]};
 let f=core::build_data(&h,"a",1,0,0,b"abc",32768).unwrap();let frames=[(f.as_slice(),true)];let dir=temp("export");let _=fs::remove_dir_all(&dir);
 let limits=ResourceLimits::new(2<<20,2);assert!(export_salvage(&h,&frames,"a",1,10,&dir,&limits).is_err());assert!(!dir.exists());
 let limits=ResourceLimits::new(2<<20,3);let r=export_salvage(&h,&frames,"a",1,10,&dir,&limits).unwrap();assert!(!r.known_committed);assert!(r.unverified_provenance);assert_eq!(fs::read(dir.join("payload.bin")).unwrap(),b"abc");let p=fs::read_to_string(dir.join("provenance.txt")).unwrap();assert!(p.contains("known_committed=false"));assert!(p.contains("completeness=unknown"));assert!(p.contains("unverified_provenance=true"));assert!(export_salvage(&h,&frames,"a",1,10,&dir,&limits).is_err());assert_eq!(limits.scratch.used(),0);fs::remove_dir_all(dir).unwrap();
}
#[cfg(unix)]
#[test]
fn export_rejects_gaps_and_existing_symlink(){
 use std::os::unix::fs::{symlink,PermissionsExt};
 let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:1,flags:0,max_frame_quanta:4,generation_id:0,archive_id:[9;32]};
 let f=core::build_data(&h,"a",1,0,0,b"abc",32768).unwrap();let g=core::build_data(&h,"a",1,4096,1,b"xyz",32768).unwrap();let dir=temp("gaps");let target=temp("target");let _=fs::remove_dir_all(&dir);let _=fs::remove_dir_all(&target);let limits=ResourceLimits::new(2<<20,100);
 assert!(export_salvage(&h,&[(&f,false),(&g,false)],"a",1,10,&dir,&limits).is_err());assert!(!dir.exists());
 assert!(export_salvage(&h,&[(&f,false),(&f,false)],"a",1,10,&dir,&limits).is_err());assert!(!dir.exists());
 fs::create_dir(&target).unwrap();symlink(&target,&dir).unwrap();assert!(export_salvage(&h,&[(&f,false)],"a",1,10,&dir,&limits).is_err());assert_eq!(fs::read_dir(&target).unwrap().count(),0);fs::remove_file(&dir).unwrap();fs::remove_dir(&target).unwrap();
 export_salvage(&h,&[(&f,false)],"a",1,10,&dir,&limits).unwrap();assert!(dir.join("COMPLETE").is_file());assert_eq!(fs::metadata(&dir).unwrap().permissions().mode()&0o077,0);assert_eq!(fs::metadata(dir.join("payload.bin")).unwrap().permissions().mode()&0o077,0);fs::remove_dir_all(dir).unwrap();
}
