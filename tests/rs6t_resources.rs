use stash_rs::resources::{ResourcePool,ResourceLimits};
#[test]
fn shared_pool_reservations_release_and_split(){
 let pool=ResourcePool::new(100);let mut a=pool.reserve(80).unwrap();let b=a.split(30).unwrap();assert_eq!(pool.used(),80);assert!(pool.reserve(21).is_err());assert!(a.split(51).is_err());drop(a);assert_eq!(pool.used(),30);let c=pool.clone().reserve(70).unwrap();assert_eq!(pool.peak(),100);drop(b);drop(c);assert_eq!(pool.used(),0);assert!(pool.reserve(usize::MAX).is_err());
 let pool=ResourcePool::new(100);let barrier=std::sync::Arc::new(std::sync::Barrier::new(8));let mut threads=Vec::new();for _ in 0..8{let p=pool.clone();let b=barrier.clone();threads.push(std::thread::spawn(move||{let held=p.reserve(30).ok();b.wait();b.wait();held.is_some()}));}let count=threads.into_iter().map(|t|t.join().unwrap() as usize).sum::<usize>();assert_eq!(count,3);assert_eq!(pool.used(),0);assert_eq!(pool.peak(),90);
 let limits=ResourceLimits::new(100,50);assert!(limits.ram.reserve(101).is_err());assert!(limits.scratch.reserve(51).is_err());
}
#[cfg(all(feature="crypto-system", feature="zstd-system"))]
#[test]
fn limited_profile_operations_share_ram_and_preflight(){
 use stash_rs::{profiles::*,resources::ProfileIo};use std::io::Read;
 let dir=std::env::temp_dir().join(format!("rs6t-ram-{}",std::process::id()));let _=std::fs::remove_dir_all(&dir);let key=[22;32];let work=32768;let charge=ProfileIo::ram_charge(work).unwrap();
 let small=ResourceLimits::new(charge-1,0);let io=ProfileIo::new(&small,work,100).unwrap();let mut input=&b"abc"[..];let mut objects:[(&str,u64,&mut dyn Read);1]=[("a",3,&mut input)];assert!(io.create_snapshot(&dir,Profile::Secure,&key,4,&mut objects,ProfileLayout::default()).is_err());assert!(!dir.exists());assert_eq!(small.ram.used(),0);
 let limits=ResourceLimits::new(charge,0);let io=ProfileIo::new(&limits,work,100).unwrap();io.create_snapshot(&dir,Profile::Secure,&key,4,&mut objects,ProfileLayout::default()).unwrap();assert_eq!(limits.ram.used(),0);let mut snapshot=io.open(&dir,Profile::Secure,&key).unwrap();assert_eq!(limits.ram.used(),charge);assert!(io.open(&dir,Profile::Secure,&key).is_err());assert!(io.append(&dir,Profile::Secure,&key,"a",3,&mut &b"new"[..],1).is_err());let mut out=Vec::new();snapshot.read_range("a",0,3,&mut out).unwrap();assert_eq!(out,b"abc");drop(snapshot);assert_eq!(limits.ram.used(),0);io.append(&dir,Profile::Secure,&key,"a",3,&mut &b"new"[..],1).unwrap();assert_eq!(limits.ram.used(),0);assert!(io.open(&dir,Profile::Secure,&[0;32]).is_err());assert_eq!(limits.ram.used(),0);std::fs::remove_dir_all(dir).unwrap();
}
#[cfg(all(feature="crypto-system", feature="zstd-system",unix))]
#[test]
fn scratch_quota_is_held_until_returned_frame_drops(){
 use stash_rs::{profiles::*,wire::*,core::BlobReader,crypto::derive_keys,profile_recovery::*};use std::{fs,io::{Read,Cursor}};
 let dir=std::env::temp_dir().join(format!("rs6t-scratch-{}",std::process::id()));let _=fs::remove_dir_all(&dir);let key=[43;32];let mut data=std::io::repeat(42).take(20000);let mut objects:[(&str,u64,&mut dyn Read);1]=[("a",20000,&mut data)];
 create_profile_parity_snapshot(&dir,Profile::Secure,&key,4,&mut objects,1<<20,ProfileLayout{blob_count:3,linked_manifest:false},ProfileParity{scheme:2,k:2,m:1}).unwrap();let g=dir.join("generation-0000000000000000/frames");let orig=fs::read(g.join("blob-00.stash")).unwrap();let h=Header::decode(&orig[..64]).unwrap();let keys=derive_keys(&key,&h.archive_id);let mut readers:Vec<_>=(1u8..3).map(|b|(b,BlobReader::open(Cursor::new(fs::read(g.join(format!("blob-{b:02X}.stash"))).unwrap()),1<<20).unwrap())).collect();let d=discover_profile(&mut readers,Some(&keys),100,1<<20,1<<20).unwrap();let group=&d.groups[&1];let frame_size=16384;let cap=3*(frame_size-124)+frame_size;
 let low=ResourceLimits::new(1<<20,cap-1);assert!(recover_profile_discovered_staged_limited(&h,Some(&keys),group,&mut readers,&dir,1024,1<<20,&low).is_err());assert_eq!(low.scratch.used(),0);assert_eq!(low.ram.used(),0);
 let limits=ResourceLimits::new(1<<20,cap);let mut staged=recover_profile_discovered_staged_limited(&h,Some(&keys),group,&mut readers,&dir,1024,1<<20,&limits).unwrap();assert_eq!(staged.len(),1);assert_eq!(limits.scratch.used(),frame_size);assert_eq!(limits.scratch.peak(),cap);assert_eq!(limits.ram.used(),0);assert!(recover_profile_discovered_staged_limited(&h,Some(&keys),group,&mut readers,&dir,1024,1<<20,&limits).is_err());let mut bytes=Vec::new();staged[0].read_to_end(&mut bytes).unwrap();assert_eq!(bytes,&orig[64..64+frame_size]);drop(staged);assert_eq!(limits.scratch.used(),0);assert_eq!(fs::read_dir(&dir).unwrap().filter_map(|e|e.ok()).filter(|e|e.file_name().to_string_lossy().starts_with(".stash-recovery-")).count(),0);fs::remove_dir_all(dir).unwrap();
}
#[cfg(feature="zstd-system")]
#[test]
fn zstd_static_workspace_limits(){
 let data=vec![42;65536];let c=stash_zstd::compression_workspace_bytes(1).unwrap();assert!(stash_zstd::compress_bounded(&data,1,c-1).is_none());let encoded=stash_zstd::compress_bounded(&data,1,c).unwrap();let d=stash_zstd::decoder_workspace_bytes().unwrap();assert!(stash_zstd::decode_bounded(&encoded,data.len(),data.len(),d-1).is_none());assert_eq!(stash_zstd::decode_bounded(&encoded,data.len(),data.len(),d).unwrap(),data);
}
