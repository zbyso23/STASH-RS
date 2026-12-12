use stash_rs::{core::*,wire::*};
use std::io::{self,Read};
struct Generated { left: usize, max: usize }
impl Read for Generated { fn read(&mut self,b:&mut [u8])->io::Result<usize>{ assert!(b.len()<=self.max); let n=b.len().min(self.left).min(777); b[..n].fill(42); self.left-=n; Ok(n) } }
#[test]
fn streaming_snapshot() {
 let p=std::env::temp_dir().join(format!("stash-stream-{}",std::process::id())); let _=std::fs::remove_dir_all(&p);
 let mut r=Generated{left:100_003,max:8192};
 create_snapshot_stream(&p,2,&mut [("big",100_003,&mut r)], 16384,100).unwrap();
 let mut out=Vec::new(); stash_rs::baseline::extract(&p,"big",8192,100,&mut out).unwrap(); assert_eq!(out,vec![42;100_003]); std::fs::remove_dir_all(&p).unwrap();
}
#[test]
fn streaming_failure_unpublished() {
 let p=std::env::temp_dir().join(format!("stash-short-{}",std::process::id())); let _=std::fs::remove_dir_all(&p);
 let mut r=&b"short"[..]; assert!(create_snapshot_stream(&p,2,&mut [("a",100,&mut r)],16384,100).is_err()); assert!(!p.join("root.current").exists()); std::fs::remove_dir_all(&p).unwrap();
 let mut r=&b"long"[..]; assert!(create_snapshot_stream(&p,2,&mut [("a",1,&mut r)],16384,100).is_err()); assert!(!p.join("root.current").exists()); std::fs::remove_dir_all(&p).unwrap();
}
#[test]
fn packed_golden_writer() {
 let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:1,flags:0,max_frame_quanta:1024,generation_id:0,archive_id:[0;32]};
 let b=include_bytes!("vectors/packed_variable_frame.bin"); let p=verify_store(b,&h).unwrap();
 assert_eq!(build_packed(&h,p.trailer.frame_ordinal,&p.entries,p.payload,8192).unwrap(),b);
 assert!(build_packed(&h,0,&p.entries,p.payload,1).is_err());
}
#[test]
fn fixed_frame_metadata_must_fit() {
 let h=Header{mode:1,hash_id:2,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:1,flags:0,max_frame_quanta:1,generation_id:0,archive_id:[0;32]};
 let path="a".repeat(4000);
 assert!(build_data(&h,&path,1,0,0,&[7;100],4096).is_err());
}
#[test]
fn recovery_grid_budget_and_provenance() {
 let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:1,flags:0,max_frame_quanta:3,generation_id:0,archive_id:[0;32]};
 let a=build_data(&h,"a",1,0,0,b"a",12288).unwrap();
 let mut bad=build_data(&h,"bad",2,0,1,b"bad",12288).unwrap();bad[16]^=1;
 let inner=build_data(&h,"inner",3,0,2,b"inner",12288).unwrap();
 let mut payload=vec![0;4080];payload.extend(&inner);
 let outer=build_data(&h,"outer",4,0,3,&payload,12288).unwrap();assert_eq!(outer.len(),12288);
 let tail=build_data(&h,"tail",5,0,4,b"tail",12288).unwrap();
 let mut blob=h.encode().unwrap().to_vec();for f in [&a,&bad,&outer,&tail]{blob.extend(f);}
 let mut r=BlobReader::open(std::io::Cursor::new(blob.clone()),12288).unwrap();
 let report=r.scan_recovery(100,100_000).unwrap();
 assert_eq!(report.frames.len(),4);assert!(!report.frames[0].resync_candidate);assert!(report.frames[1..].iter().all(|f|f.resync_candidate));
 assert!(report.frames[1].overlap_conflict&&report.frames[2].overlap_conflict);assert!(!report.frames[3].overlap_conflict);
 assert_eq!(report.damaged,vec![(4160,8256)]);assert_eq!(report.unscanned_from,None);
 let mut r=BlobReader::open(std::io::Cursor::new(blob),12288).unwrap();let short=r.scan_recovery(100,1).unwrap();assert_eq!(short.frames.len(),1);assert!(short.unscanned_from.is_some());
}
#[test]
fn committed_manifest_torn_tail_and_packed() {
 let p=std::env::temp_dir().join(format!("stash-packed-{}",std::process::id()));let _=std::fs::remove_dir_all(&p);
 create_snapshot(&p,2,&[]).unwrap();let g=p.join("generation-0000000000000000");let bp=g.join("frames/blob-00.stash");
 let raw=std::fs::read(&bp).unwrap();let h=Header::decode(&raw).unwrap();
 let entries=[Entry{path:"a",offset:0,length:3,file_ver:1},Entry{path:"z",offset:3,length:2,file_ver:2}];
 let payload=b"abcde";let f=build_packed(&h,0,&entries,payload,8192).unwrap();let mut b=raw;b.extend(f);std::fs::write(&bp,b).unwrap();
 let hash=hex(&sha256(payload));let lines=format!("{{\"seq\":\"1\",\"op\":\"ADD\",\"path\":\"a\",\"file_ver\":\"1\",\"loc\":[[0,\"{hash}\",\"0\",\"3\"]]}}\n{{\"seq\":\"2\",\"op\":\"ADD\",\"path\":\"z\",\"file_ver\":\"2\",\"loc\":[[0,\"{hash}\",\"0\",\"2\"]]}}\n");
 let mp=g.join("manifest.jsonl");for suffix in [b"{\"seq\":\"3\"".as_slice(),b"\0torn\n{bad}\n".as_slice()]{let mut m=lines.as_bytes().to_vec();m.extend(suffix);std::fs::write(&mp,m).unwrap();let mut out=Vec::new();stash_rs::baseline::extract_committed(&p,"z",8192,100,&mut out).unwrap();assert_eq!(out,b"de");}
 let mut m=lines.into_bytes();m.extend(b"{bad}\n");std::fs::write(&mp,m).unwrap();assert!(stash_rs::baseline::extract_committed(&p,"z",8192,100,io::sink()).is_err());std::fs::remove_dir_all(&p).unwrap();
}
#[test]
fn clean_append_and_allocator_rollback() {
 let p=std::env::temp_dir().join(format!("stash-append-{}",std::process::id()));let _=std::fs::remove_dir_all(&p);
 create_snapshot(&p,2,&[("a",b"old")]).unwrap();
 let f=std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(p.join("writer.lock")).unwrap();f.try_lock().unwrap();
 assert!(append_snapshot(&p,"a",3,&mut &b"new"[..],16384,100).is_err());drop(f);
 assert_eq!(append_snapshot(&p,"a",3,&mut &b"new"[..],16384,100).unwrap(),2);
 assert_eq!(append_snapshot(&p,"b",0,&mut &b""[..],16384,100).unwrap(),3);
 let mut out=Vec::new();stash_rs::baseline::extract_committed(&p,"a",8192,100,&mut out).unwrap();assert_eq!(out,b"new");
 let ap=p.join("alloc/filever.alloc");let mut a=AllocState::decode(&std::fs::read(&ap).unwrap()).unwrap();assert_eq!(a.reserved_through,4);a.reserved_through=2;std::fs::write(&ap,a.encode().unwrap()).unwrap();
 let bp=p.join("generation-0000000000000000/frames/blob-00.stash");let before=std::fs::read(&bp).unwrap();assert!(append_snapshot(&p,"c",1,&mut &b"c"[..],16384,100).is_err());assert_eq!(std::fs::read(&bp).unwrap(),before);
 std::fs::remove_dir_all(&p).unwrap();
}
#[test]
fn append_fault_after_durable_frames_skips_version() {
 let p=std::env::temp_dir().join(format!("stash-fault-{}",std::process::id()));let _=std::fs::remove_dir_all(&p);
 create_snapshot(&p,2,&[("a",b"old")]).unwrap();
 let err=append_snapshot_observed(&p,"a",3,&mut &b"bad"[..],16384,100,|stage|if stage==AppendStage::FramesDurable{Err(io::Error::other("injected interruption"))}else{Ok(())});assert!(err.is_err());
 let mut out=Vec::new();stash_rs::baseline::extract_committed(&p,"a",8192,100,&mut out).unwrap();assert_eq!(out,b"old");
 assert_eq!(append_snapshot(&p,"a",3,&mut &b"new"[..],16384,100).unwrap(),3);
 out.clear();stash_rs::baseline::extract_committed(&p,"a",8192,100,&mut out).unwrap();assert_eq!(out,b"new");
 std::fs::remove_dir_all(&p).unwrap();
}
#[test]
fn append_damaged_tail_never_truncates() {
 use std::io::Write;
 let p=std::env::temp_dir().join(format!("stash-tail-{}",std::process::id()));let _=std::fs::remove_dir_all(&p);
 create_snapshot(&p,2,&[("a",b"old")]).unwrap();let bp=p.join("generation-0000000000000000/frames/blob-00.stash");std::fs::OpenOptions::new().append(true).open(&bp).unwrap().write_all(b"torn").unwrap();let old=std::fs::read(&bp).unwrap();assert!(append_snapshot(&p,"b",1,&mut &b"x"[..],16384,100).is_err());assert_eq!(std::fs::read(&bp).unwrap(),old);std::fs::remove_dir_all(&p).unwrap();
}
#[test]
fn crc32c_table_against_bitwise_reference() {
 fn bitwise(b:&[u8])->u32{let mut c=!0u32;for &v in b{c^=u32::from(v);for _ in 0..8{c=(c>>1)^(0x82f63b78 & 0u32.wrapping_sub(c&1));}}!c}
 assert_eq!(crc32c(&[b"123456789"]),0xe3069283);
 let mut x=0x5a17u32;let b:Vec<u8>=(0..8200).map(|_|{x^=x<<13;x^=x>>17;x^=x<<5;x as u8}).collect();
 for start in 0..8 {for n in (0..256).chain([4095,4096,4097,8192]){let data=&b[start..start+n];let want=bitwise(data);assert_eq!(crc32c(&[data]),want);for chunk in [1,3,7,8,9,64,127,4096]{let mut c=Crc32c::new();for part in data.chunks(chunk){c.update(part);}assert_eq!(c.finish(),want);}}}
}
#[test]
fn multiblob_snapshot_append_and_header_consistency(){
 let p=std::env::temp_dir().join(format!("stash-multi-{}",std::process::id()));let _=std::fs::remove_dir_all(&p);
 let data:Vec<u8>=(0..20000).map(|i|(i%251)as u8).collect();let mut r=data.as_slice();
 create_snapshot_stream_multi(&p,2,3,&mut[("multi",20000,&mut r)],16384,100).unwrap();
 let g=p.join("generation-0000000000000000");let mut total=0;
 for i in 0..3{let mut b=BlobReader::open(std::fs::File::open(g.join(format!("frames/blob-{i:02X}.stash"))).unwrap(),8192).unwrap();assert_eq!(b.header.blob_count,3);let idx=b.scan_index(100).unwrap();assert!(!idx.is_empty());total+=idx.len();}assert_eq!(total,4);
 let mut out=Vec::new();stash_rs::baseline::extract_committed(&p,"multi",8192,100,&mut out).unwrap();assert_eq!(out,data);
 assert_eq!(append_snapshot(&p,"multi",3,&mut &b"new"[..],16384,100).unwrap(),2);out.clear();stash_rs::baseline::extract_committed(&p,"multi",8192,100,&mut out).unwrap();assert_eq!(out,b"new");
 let bp=g.join("frames/blob-01.stash");let mut b=std::fs::read(&bp).unwrap();b[32]^=1;std::fs::write(&bp,b).unwrap();assert!(stash_rs::baseline::extract_committed(&p,"multi",8192,100,io::sink()).is_err());
 std::fs::remove_dir_all(p).unwrap();
}
