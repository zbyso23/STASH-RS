use stash_rs::{baseline::mark_compaction,core::*,wire::*};
use std::{fs,path::PathBuf};
struct Temp(PathBuf);
impl Temp {fn new(n:&str)->Self{let p=std::env::temp_dir().join(format!("rs7-mark-{}-{n}",std::process::id()));let _=fs::remove_dir_all(&p);Self(p)}}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
#[test]fn mark_linked_live_versions_only(){let t=Temp::new("linked");let mut a=&b"old"[..];let mut b=&b"dead"[..];create_snapshot_stream_linked(&t.0,2,2,&mut [("a",3,&mut a),("b",4,&mut b)],16384,100).unwrap();let ver=append_linked_snapshot(&t.0,"a",3,&mut &b"new"[..],16384,100,Some(1)).unwrap();delete_linked_object(&t.0,"b",16384,100).unwrap();let root=fs::read(t.0.join("root.current")).unwrap();let p=mark_compaction(&t.0,16384,100).unwrap();assert_eq!(p.objects.len(),1);assert_eq!(p.objects[0].file_ver,ver);assert_eq!(p.frames.len(),1);assert_eq!(p.reclaimable_bytes,8192);assert_eq!(fs::read(t.0.join("root.current")).unwrap(),root);}
#[test]fn mark_packed_frame_once(){let t=Temp::new("packed");create_packed_snapshot(&t.0,2,&[("a",b"one"),("b",b"two")],16384,100).unwrap();let p=mark_compaction(&t.0,16384,100).unwrap();assert_eq!(p.objects.len(),2);assert_eq!(p.frames.len(),1);assert_eq!(p.reclaimable_bytes,0);}
#[test]fn mark_keeps_parity_siblings(){let t=Temp::new("parity");let h=Header{mode:1,hash_id:2,codec_id:0,parity_scheme:2,parity_k:2,parity_m:1,blob_count:3,flags:0,max_frame_quanta:4,generation_id:0,archive_id:[0;32]};create_parity_snapshot(&t.0,h,&[("a",&vec![42;20000])],1<<20).unwrap();let p=mark_compaction(&t.0,1<<20,100).unwrap();assert_eq!(p.frames.len(),3);assert_eq!(p.reclaimable_bytes,0);assert!(p.frames.iter().any(|f|f.record.block_type==1));assert!(mark_compaction(&t.0,16384,100).is_err());}
#[test]
fn mark_dead_group_members_and_refuse_missing_parity() {
    use std::io::Write;
    let t = Temp::new("dead-sibling");
    let h = Header { mode:1, hash_id:2, codec_id:0, parity_scheme:2, parity_k:2, parity_m:1, blob_count:3, flags:0, max_frame_quanta:4, generation_id:0, archive_id:[0;32] };
    create_parity_snapshot(&t.0,h,&[("a",b"live"),("b",b"dead")],1<<20).unwrap();
    let g=t.0.join("generation-0000000000000000");
    // Fixture: a canonical DEL record in a parity archive (legacy DEL API rejects parity).
    let mut m=fs::OpenOptions::new().append(true).open(g.join("manifest.jsonl")).unwrap();
    m.write_all(b"{\"seq\":\"3\",\"op\":\"DEL\",\"path\":\"b\",\"file_ver\":\"2\"}\n").unwrap();m.sync_all().unwrap();
    let p=mark_compaction(&t.0,1<<20,100).unwrap();
    assert_eq!(p.objects.len(),1);assert_eq!(p.frames.len(),3);assert_eq!(p.reclaimable_bytes,0);
    let parity=g.join("frames/blob-02.stash");
    let original=fs::read(&parity).unwrap();fs::write(&parity,&original[..64]).unwrap();
    assert!(mark_compaction(&t.0,1<<20,100).is_err());
}
