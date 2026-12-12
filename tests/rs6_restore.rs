#![cfg(all(feature="crypto-system",feature="zstd-system"))]
use stash_rs::{profiles::*,crypto::derive_keys,secure::ManifestChain,wire::Root};
use std::{fs,io::Write};
#[test]
fn replay_authenticated_delete() {
 for profile in [Profile::Fast,Profile::Secure] {
 let dir=std::env::temp_dir().join(format!("stash-restore-{}-{profile:?}",std::process::id())); let _=fs::remove_dir_all(&dir);
 let key=[42;32]; create_profile_snapshot(&dir,profile,&key,4,&[("a",b"abc")],1<<20).unwrap();
 let root=Root::decode(&fs::read(dir.join("root.current")).unwrap()).unwrap();
 let p=dir.join("generation-0000000000000000/manifest.jsonl");
 let line=if profile==Profile::Secure { let keys=derive_keys(&key,&root.archive_id); let mut c=ManifestChain::new(&root.archive_id,0,"manifest.jsonl").unwrap(); c.open_record(&keys,&fs::read(&p).unwrap(),1<<20).unwrap(); c.seal_record(&keys,2,"DEL_ENC",r#"{"path":"a","file_ver":"1"}"#,1<<20).unwrap() } else {b"{\"seq\":\"2\",\"op\":\"DEL\",\"path\":\"a\",\"file_ver\":\"1\"}\n".to_vec()};
 fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(&line).unwrap();
 let s=ProfileSnapshot::open(&dir,profile,&key,1<<20,100).unwrap(); assert!(s.stat("a").is_none()); fs::remove_dir_all(dir).unwrap();
 }
}
#[test]
fn append_transaction_and_delete() {
 use stash_rs::core::AppendStage;
 for profile in [Profile::Fast,Profile::Secure] {
 let dir=std::env::temp_dir().join(format!("stash-restore-write-{}-{profile:?}",std::process::id())); let _=fs::remove_dir_all(&dir);
 let key=[42;32]; let budget=1<<20; create_profile_snapshot(&dir,profile,&key,4,&[("a",b"abc")],budget).unwrap();
 let data=vec![7;40000];
 let r=append_profile_transaction_observed(&dir,profile,&key,"a",data.len() as u64,&mut &data[..],budget,100,1,|stage|if stage==AppendStage::TransactionStaged {Err(std::io::Error::other("interrupt"))}else{Ok(())}); assert!(r.is_err());
 assert_eq!(extract_profile(&dir,profile,&key,"a",budget,100).unwrap(),b"abc");
 let v=append_profile_transaction_observed(&dir,profile,&key,"a",data.len() as u64,&mut &data[..],budget,100,1,|_|Ok(())).unwrap(); assert!(v>=3);
 assert_eq!(extract_profile(&dir,profile,&key,"a",budget,100).unwrap(),data);
 delete_profile(&dir,profile,&key,"a",budget,100).unwrap(); assert!(ProfileSnapshot::open(&dir,profile,&key,budget,100).unwrap().stat("a").is_none());
 fs::remove_dir_all(dir).unwrap();
 }
}
