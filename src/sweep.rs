//! Offline staged Sweep: never publishes root.current. Caller holds writer gate.
use crate::hardened::{check_policy,under_gate,Binding,Policy,Writer};
use crate::{baseline::MarkedFrame,core::BlobReader,wire::*};
use std::{fs::{self,File,OpenOptions},io::{self,Write},path::{Path,PathBuf}};
#[derive(Debug)]pub struct StagedGeneration{pub generation_id:u64,pub source_generation:u64,pub copied_frames:usize,pub copied_bytes:u64,
/// P2 repairing compaction: DATA/PACKED members rebuilt from parity and PARITY frames recomputed
pub rebuilt_frames:usize,pub recomputed_parity:usize,
/// P5b: live members rewritten into new groups (§13.7.1) and small objects repacked (§8)
pub rewritten_frames:usize,pub repacked_objects:usize}
pub(crate) fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid or unsupported Sweep")}
pub(crate) fn err(_:Error)->io::Error{bad()}
pub(crate) fn gate(dir:&Path)->io::Result<File>{let f=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join("writer.lock"))?;f.try_lock().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"writer active"))?;Ok(f)}
pub(crate) fn durable(p:&Path,b:&[u8])->io::Result<()>{let mut f=OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(b)?;f.sync_all()}
/// A temporary file left by a crash; the caller holds the writer gate.
pub(crate) fn remove_stale(p:&Path)->io::Result<()>{match fs::remove_file(p){Err(e) if e.kind()!=io::ErrorKind::NotFound=>Err(e),_=>Ok(())}}
pub(crate) fn sync(p:&Path)->io::Result<()>{File::open(p)?.sync_all()}
pub(crate) fn alloc(p:&Path,h:&Header,kind:u8,blob:u8)->io::Result<AllocState>{let a=AllocState::decode(&fs::read(p)?).map_err(err)?;if a.kind!=kind||a.blob_ordinal!=blob||a.archive_id!=h.archive_id||a.generation_id!=if kind<2{0}else{h.generation_id}{return Err(bad())}Ok(a)}
pub(crate) fn reserve(dir:&Path,h:&Header)->io::Result<(Header,PathBuf)>{let p=dir.join("alloc/generation.alloc");let mut a=alloc(&p,h,0,0)?;let id=a.reserved_through;if id<=h.generation_id||h.encrypted()&&id>u32::MAX as u64{return Err(bad())}for e in fs::read_dir(dir)?{let e=e?;if let Some(s)=e.file_name().to_str().and_then(|n|n.strip_prefix("generation-")){if s.len()!=16||u64::from_str_radix(s,16).map_err(|_|bad())?>=id{return Err(bad())}}}a.reserved_through=id.checked_add(1).ok_or_else(bad)?;let tmp=p.with_extension("sweep.tmp");remove_stale(&tmp)?;durable(&tmp,&a.encode().map_err(err)?)?;crate::failpoint::hit("alloc.replace");fs::rename(tmp,&p)?;sync(&dir.join("alloc"))?;let g=dir.join(format!("generation-{id:016X}"));fs::create_dir(&g)?;for d in ["alloc","frames","index","submanifests"]{fs::create_dir(g.join(d))?;}sync(dir)?;let mut dest=h.clone();dest.generation_id=id;Ok((dest,g))}
/// Write a destination Allocator State: created, or atomically replaced
/// (§2.1.3, the root.current protocol); `reserved_through` never decreases.
pub(crate) fn write_alloc(g:&Path,h:&Header,kind:u8,blob:u8,limit:u64)->io::Result<()>{
    let name=match kind{2=>"manifest.alloc".into(),3=>format!("blob-{blob:02X}.alloc"),4=>"groups.alloc".into(),_=>return Err(bad())};
    let p=g.join("alloc").join(name);
    let b=AllocState{kind,blob_ordinal:blob,generation_id:h.generation_id,reserved_through:limit,archive_id:h.archive_id}.encode().map_err(err)?;
    match fs::read(&p){
        Err(e) if e.kind()==io::ErrorKind::NotFound=>durable(&p,&b),
        Err(e)=>Err(e),
        Ok(old)=>{
            let a=AllocState::decode(&old).map_err(err)?;if a.kind!=kind||a.blob_ordinal!=blob||a.archive_id!=h.archive_id||a.generation_id!=h.generation_id{return Err(bad())}
            if limit<a.reserved_through{return Err(io::Error::new(io::ErrorKind::InvalidData,"allocator reservation would decrease (§2.1.3.2)"))}
            if limit==a.reserved_through{return Ok(())}
            let tmp=p.with_extension("alloc.tmp");let _=fs::remove_file(&tmp);durable(&tmp,&b)?;crate::failpoint::hit("alloc.replace");fs::rename(&tmp,&p)?;sync(&g.join("alloc"))
        }
    }
}
pub(crate) fn copy_frames(h:&Header,g:&Path,source:&mut[BlobReader<File>],frames:&[MarkedFrame],budget:u64,mut verify:impl FnMut(&Header,&[u8])->Result<MasterTrailer>)->io::Result<u64>{let mut bytes=0u64;for b in 0..h.blob_count{let mut f=OpenOptions::new().create_new(true).write(true).open(g.join(format!("frames/blob-{b:02X}.stash")))?;f.write_all(&h.encode().map_err(err)?)?;let mut records=Vec::new();let mut offset=64u64;for m in frames.iter().filter(|m|m.blob==b){let raw=source[b as usize].read_raw_at_bounded(m.record.physical_offset,budget).map_err(err)?;let t=verify(h,&raw).map_err(err)?;if (t.hash_payload,t.frame_ordinal,t.frame_quanta,t.block_type)!=(m.record.frame_hash,m.record.frame_ordinal,m.record.frame_quanta,m.record.block_type){return Err(bad())}f.write_all(&raw)?;let mut r=m.record.clone();r.physical_offset=offset;records.push(r);offset=offset.checked_add(raw.len() as u64).ok_or_else(bad)?;bytes=bytes.checked_add(raw.len() as u64).ok_or_else(bad)?;}f.sync_all()?;records.sort_by_key(|r|(r.frame_hash,r.physical_offset));let mut idx=OpenOptions::new().create_new(true).write(true).open(g.join(format!("index/blob-{b:02X}.idx")))?;idx.write_all(&IndexHeader{generation_id:h.generation_id,archive_id:h.archive_id,blob_ordinal:b,hash_id:h.hash_id,record_count:records.len() as u64}.encode().map_err(err)?)?;for r in &records{idx.write_all(&r.encode().map_err(err)?)?;}idx.sync_all()?;drop(idx);
        // Independent readback of persisted index and every raw frame.
        use std::io::Read;let mut idx=File::open(g.join(format!("index/blob-{b:02X}.idx")))?;let mut raw=[0;64];idx.read_exact(&mut raw)?;let ih=IndexHeader::decode(&raw).map_err(err)?;if ih.archive_id!=h.archive_id||ih.generation_id!=h.generation_id||ih.blob_ordinal!=b||ih.hash_id!=h.hash_id||ih.record_count!=records.len() as u64||ih.file_size().map_err(err)?!=idx.metadata()?.len(){return Err(bad())}let mut reader=BlobReader::open(File::open(g.join(format!("frames/blob-{b:02X}.stash")))?,budget).map_err(err)?;if reader.header!=*h{return Err(bad())}for r in &records{idx.read_exact(&mut raw)?;let actual=IndexRecord::decode(&raw,h).map_err(err)?;if actual.encode().map_err(err)?!=r.encode().map_err(err)?{return Err(bad())}let frame=reader.read_raw_at_bounded(r.physical_offset,budget).map_err(err)?;let t=verify(h,&frame).map_err(err)?;if (t.hash_payload,t.frame_ordinal,t.frame_quanta,t.block_type)!=(r.frame_hash,r.frame_ordinal,r.frame_quanta,r.block_type){return Err(bad())}}
    }Ok(bytes)}
pub(crate) fn finish(g:&Path)->io::Result<()>{for d in ["alloc","frames","index","submanifests"]{sync(&g.join(d))?;}sync(g)?;sync(g.parent().ok_or_else(bad)?)}
/// Emit bounded manifest records, including transactions for long extent lists.
pub(crate) fn manifest_records(path:&str,ver:u64,loc:&[String],mut emit:impl FnMut(&str,&str)->io::Result<()>)->io::Result<()>{use crate::manifest as mc;if loc.len()<=256{return emit("ADD",&mc::add_fields(path,ver,&loc.join(",")))}let mut id=[0;16];use std::io::Read;File::open("/dev/urandom")?.read_exact(&mut id)?;let tx=crate::core::hex(&id);emit("ADD_BEGIN",&mc::begin_fields(&tx,path,ver))?;for(i,b)in loc.chunks(256).enumerate(){emit("ADD_EXTENT",&mc::extent_fields(&tx,i,&b.join(",")))?;}emit("ADD_COMMIT",&mc::commit_fields(&tx,loc.len().div_ceil(256),loc.len()))}
pub(crate) fn lines(n:usize)->usize{if n<=256{1}else{n.div_ceil(256)+2}}

/// Publication boundaries for fault injection. Errors at RootReplaced or later
/// do not imply that the old root is still authoritative; reopen to determine it.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SwitchStage { DestinationDurable, RootPrepared, RootReplaced, RootDurable }
/// Only callable from a continuous exclusive writer-gate scope, after building
/// and verifying a fresh destination in that same scope. Never publishes a stale
/// externally supplied StagedGeneration.
/// Verified checkpoints of a staged destination (SPEC §10.4.2, SPEC_ADDON A8):
/// its frames were verified by the staging read-back, its blobs and indexes
/// are durable; End = blob length, the frame ending there from the index.
fn checkpoint_staged(g:&Path,h:&Header)->io::Result<()>{
    use std::io::Read;
    let mut ends=Vec::new();
    for b in 0..h.blob_count{
        let end=fs::metadata(g.join(format!("frames/blob-{b:02X}.stash")))?.len();
        let mut last:Option<(u64,[u8;32],u32)>=None;
        let mut f=std::io::BufReader::new(File::open(g.join(format!("index/blob-{b:02X}.idx")))?);let mut hd=[0u8;64];f.read_exact(&mut hd)?;
        let mut r=[0u8;64];
        loop{match f.read_exact(&mut r){Ok(())=>{let x=IndexRecord::decode(&r,h).map_err(err)?;if last.is_none_or(|l|x.physical_offset>l.0){last=Some((x.physical_offset,x.frame_hash,x.frame_quanta));}}Err(e) if e.kind()==io::ErrorKind::UnexpectedEof=>break,Err(e)=>return Err(e)}}
        ends.push(match last{Some((o,hh,q)) if o+u64::from(q)*crate::wire::QUANTUM==end=>(end,o,hh),_=>(0,0,[0;32])});
    }
    write_checkpoints(g,h,&ends)
}
/// Verified checkpoints (SPEC §10.4.2, SPEC_ADDON A8; Go `health/verified.bin`
/// in the generation directory): per blob (End, offset of the frame ending at
/// End, its frame hash). `None` when missing, damaged or of another archive.
#[cfg_attr(not(all(feature="crypto-system",feature="zstd-system")),allow(dead_code))]
pub(crate) fn read_checkpoints(g:&Path,h:&Header)->Option<Vec<(u64,u64,[u8;32])>>{
    let n=8+32+8+1+usize::from(h.blob_count)*48+4;
    let b=fs::read(g.join("health/verified.bin")).ok()?;
    if b.len()!=n||&b[..8]!=b"STVERIFY"||u32::from_le_bytes(b[n-4..].try_into().ok()?)!=crate::wire::crc32c(&[&b[..n-4]])||b[8..40]!=h.archive_id||u64::from_le_bytes(b[40..48].try_into().ok()?)!=h.generation_id||b[48]!=h.blob_count{return None;}
    Some((0..usize::from(h.blob_count)).map(|i|{let p=&b[49+i*48..49+(i+1)*48];(u64::from_le_bytes(p[..8].try_into().unwrap()),u64::from_le_bytes(p[8..16].try_into().unwrap()),p[16..48].try_into().unwrap())}).collect())
}
/// Record, after the blobs are durable, where each fully validated blob ends
/// and which frame ends there. Blobs in `skip` (SEALED) get an empty entry.
pub(crate) fn write_checkpoints(g:&Path,h:&Header,ends:&[(u64,u64,[u8;32])])->io::Result<()>{
    let mut b=b"STVERIFY".to_vec();b.extend_from_slice(&h.archive_id);b.extend_from_slice(&h.generation_id.to_le_bytes());b.push(h.blob_count);
    for (e,o,hh) in ends{b.extend_from_slice(&e.to_le_bytes());b.extend_from_slice(&o.to_le_bytes());b.extend_from_slice(hh);}
    let c=crate::wire::crc32c(&[&b]);b.extend_from_slice(&c.to_le_bytes());
    let d=g.join("health");fs::create_dir_all(&d)?;
    let tmp=d.join("verified.bin.tmp");let _=fs::remove_file(&tmp);
    {let mut f=OpenOptions::new().create_new(true).write(true).open(&tmp)?;f.write_all(&b)?;f.sync_all()?;}
    fs::rename(&tmp,d.join("verified.bin"))?;sync(&d)
}


/// The switch (§13.6, §13.6.1): the destination is complete, verified and durable;
/// its root bytes are prepared, a HARDENED anchor advances to it, then the root is
/// replaced. A crash after the advance is completed by the next writer.
pub(crate) fn publish(dir:&Path,s:&StagedGeneration,hard:Option<&mut Writer>,mut observe:impl FnMut(SwitchStage)->io::Result<()>)->io::Result<()> {
    if hard.is_none(){check_policy(dir,None,Policy::Auto)?;}
    let root=Root::decode(&fs::read(dir.join("root.current"))?).map_err(err)?;
    if root.generation_id!=s.source_generation||s.generation_id<=root.generation_id{return Err(bad())}
    let g=dir.join(format!("generation-{:016X}",s.generation_id));
    let mut f=File::open(g.join("frames/blob-00.stash"))?;let mut h=[0;64];use std::io::Read;f.read_exact(&mut h)?;let h=Header::decode(&h).map_err(err)?;
    if h.archive_id!=root.archive_id||h.generation_id!=s.generation_id{return Err(bad())}
    checkpoint_staged(&g,&h)?;
    observe(SwitchStage::DestinationDurable)?;
    let tmp=dir.join(format!("root.switch-{:016X}.tmp",s.generation_id));
    // prepared roots of attempts that crashed (the gate is held)
    for e in fs::read_dir(dir)?{let e=e?;if e.file_name().to_str().is_some_and(|n|n.starts_with("root.switch-")&&n.ends_with(".tmp")){remove_stale(&e.path())?;}}
    let next=Root{generation_id:s.generation_id,archive_id:root.archive_id};
    durable(&tmp,&next.encode())?;
    observe(SwitchStage::RootPrepared)?;
    if let Some(h)=hard{h.switch(dir,&next)?;}
    crate::failpoint::hit("root.switch");fs::rename(&tmp,dir.join("root.current"))?;
    observe(SwitchStage::RootReplaced)?;
    sync(dir)?;observe(SwitchStage::RootDurable)?;Ok(())
}

/// Online compaction result: the post-Mark delta is merged incrementally at
/// the freeze (`delta` paths); `rebuilt` only when the merge was unsupported.
#[derive(Debug)]
pub struct OnlineCompaction {pub staged:StagedGeneration,pub rebuilt:bool,
/// paths changed after the Mark and merged at the freeze (SPEC §13.4)
pub delta:usize}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum GcOutcome {Collected,Pinned,Blocked}
fn root_at(dir:&Path)->io::Result<Root>{Root::decode(&fs::read(dir.join("root.current"))?).map_err(err)}
// Fingerprint metadata and append-only blob lengths under the writer gate.
// This detects cooperative writes, not hostile in-place file replacement.
fn stamp(dir:&Path,root:&Root,budget:usize,max_records:usize)->io::Result<[u8;32]>{
    use std::io::Read;use crate::core::Sha256;
    if budget<4096{return Err(bad())}
    let g=dir.join(format!("generation-{:016X}",root.generation_id));let mut h=Sha256::new();h.update(&root.encode()).map_err(err)?;
    let mut count=0usize;let mut buf=[0u8;4096];
    for sub in ["alloc","submanifests","frames","index"]{
        let mut paths=Vec::new();for entry in fs::read_dir(g.join(sub))?{let e=entry?;count=count.checked_add(1).ok_or_else(bad)?;if count>max_records.saturating_add(1024)||count.saturating_mul(128)>budget{return Err(bad())}if !e.file_type()?.is_file(){return Err(bad())}paths.push(e.path());}paths.sort();
        for p in paths{let name=p.file_name().and_then(|n|n.to_str()).ok_or_else(bad)?;h.update(sub.as_bytes()).map_err(err)?;h.update(&(name.len() as u64).to_le_bytes()).map_err(err)?;h.update(name.as_bytes()).map_err(err)?;let mut f=File::open(p)?;h.update(&f.metadata()?.len().to_le_bytes()).map_err(err)?;if sub!="frames"{loop{let n=f.read(&mut buf)?;if n==0{break}h.update(&buf[..n]).map_err(err)?;}}}
    }
    let mut f=File::open(g.join("manifest.jsonl"))?;loop{let n=f.read(&mut buf)?;if n==0{break}h.update(&buf[..n]).map_err(err)?;}
    Ok(h.finish())
}
/// `stage` must invoke release only after source state, open blob handles,
/// destination IDs and destination allocators have been captured durably.
/// `merge` applies the post-Mark delta to the staged destination under the
/// freeze (SPEC §13.4/§13.5) and returns the number of delta paths; an
/// `Unsupported` error falls back to a full copy under the freeze.
pub(crate) fn online(dir:&Path,budget:usize,max_records:usize,mut during:impl FnMut()->io::Result<()>,binding:Option<&Binding>,mut stage:impl FnMut(&mut Option<Writer>,&mut dyn FnMut(&Path)->io::Result<()>)->io::Result<StagedGeneration>,mut merge:impl FnMut(&mut StagedGeneration)->io::Result<usize>)->io::Result<OnlineCompaction>{
    let mut lock=Some(gate(dir)?);let mut hard=under_gate(dir,binding)?;let source=root_at(dir)?;let before=stamp(dir,&source,budget,max_records)?;
    let source_path=dir.join(format!("generation-{:016X}",source.generation_id));let _source_pin=crate::leases::GenerationLease::try_shared(&source_path)?;
    let mut dest_pin=None;
    let mut staged=stage(&mut hard,&mut |g|{dest_pin=Some(crate::leases::GenerationLease::try_shared(g)?);drop(lock.take());during()})?;
    // writes since the Mark advanced the anchor: bind to the state they left
    let _freeze=gate(dir)?;hard=under_gate(dir,binding)?;let current=root_at(dir)?;if current!=source{return Err(io::Error::other("source generation changed during Sweep"))}
    let changed=stamp(dir,&current,budget,max_records)?!=before;
    let (mut rebuilt,mut delta)=(false,0);
    if changed{
        match merge(&mut staged){
            Ok(n)=>delta=n,
            Err(e) if e.kind()==io::ErrorKind::Unsupported=>{staged=stage(&mut hard,&mut |_|Ok(()))?;rebuilt=true;}
            Err(e)=>return Err(e),
        }
    }
    publish(dir,&staged,hard.as_mut(),|_|Ok(()))?;drop(dest_pin);Ok(OnlineCompaction{staged,rebuilt,delta})
}
/// Explicit collection only. Validate the authoritative generation before
/// moving an older directory out of the generation namespace and deleting it.
/// Generations held by an unexpired reader pin of the Go reference (§13.1.1,
/// `pins/<16 hex gen>-<random>.pin`: "STPIN\0\0\0", expiry u64 LE Unix ns,
/// CRC32C). A pin that does not decode never expires; an unreadable pin
/// directory stops GC (when in doubt, keep the old generation).
pub fn pinned_generations(dir:&Path)->io::Result<std::collections::BTreeSet<u64>>{
    let mut out=std::collections::BTreeSet::new();
    let ents=match fs::read_dir(dir.join("pins")){Ok(e)=>e,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(out),Err(e)=>return Err(io::Error::new(e.kind(),format!("reading reader pins: {e} (GC stopped)")))};
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_nanos() as i128).unwrap_or(0);
    for e in ents{
        let n=e?.file_name().to_string_lossy().into_owned();
        if !n.ends_with(".pin")||n.len()<17||n.as_bytes()[16]!=b'-'{continue;}
        let Ok(gen)=u64::from_str_radix(&n[..16],16) else{continue};
        let b=match fs::read(dir.join("pins").join(&n)){Ok(b)=>b,Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(io::Error::new(e.kind(),format!("reading reader pin {n}: {e} (GC stopped)")))};
        if b.len()==20&&&b[..8]==b"STPIN\0\0\0"&&u32::from_le_bytes(b[16..20].try_into().unwrap())==crate::wire::crc32c(&[&b[..16]])&&i128::from(i64::from_le_bytes(b[8..16].try_into().unwrap()))<now{continue;}
        out.insert(gen);
    }
    Ok(out)
}
/// Remove a generation above `root.current`: an aborted compaction attempt
/// (the writer gate is held, so no compaction is staging it).
/// Leftovers of an interrupted GC deletion (`retired-<16 hex>`, SPEC_ADDON
/// A7): already unlinked from the archive's state; removed under the gate.
#[cfg_attr(not(all(feature="crypto-system",feature="zstd-system")),allow(dead_code))]
pub(crate) fn collect_retired(dir:&Path,binding:Option<&Binding>)->io::Result<Vec<u64>>{
    let _gate=gate(dir)?;under_gate(dir,binding)?;let root=root_at(dir)?;let mut out=Vec::new();
    for e in fs::read_dir(dir)?{
        let e=e?;let n=e.file_name();let Some(id)=n.to_str().and_then(|n|n.strip_prefix("retired-")).filter(|x|x.len()==16).and_then(|x|u64::from_str_radix(x,16).ok()) else{continue};
        if id==root.generation_id||!e.file_type()?.is_dir(){continue;}
        crate::failpoint::hit("gc.delete");fs::remove_dir_all(e.path())?;out.push(id);
    }
    if !out.is_empty(){sync(dir)?;}
    Ok(out)
}
pub(crate) fn collect_aborted(dir:&Path,binding:Option<&Binding>,id:u64)->io::Result<GcOutcome>{
    let _gate=gate(dir)?;under_gate(dir,binding)?;let root=root_at(dir)?;if id<=root.generation_id{return Err(bad())}
    if pinned_generations(dir)?.contains(&id){return Ok(GcOutcome::Pinned)}
    let g=dir.join(format!("generation-{id:016X}"));if !fs::symlink_metadata(&g)?.file_type().is_dir(){return Err(bad())}
    let lease=match crate::leases::GenerationLease::try_exclusive(&g){Ok(v)=>v,Err(e) if e.kind()==io::ErrorKind::WouldBlock=>return Ok(GcOutcome::Pinned),Err(e)=>return Err(e)};
    let retired=dir.join(format!("retired-{id:016X}"));match fs::symlink_metadata(&retired){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
    crate::failpoint::hit("gc.retire");fs::rename(&g,&retired)?;sync(dir)?;crate::failpoint::hit("gc.delete");fs::remove_dir_all(&retired)?;sync(dir)?;let _=fs::remove_file(crate::leases::lock_path(&g)?);drop(lease);Ok(GcOutcome::Collected)
}
pub(crate) fn collect(dir:&Path,binding:Option<&Binding>,id:u64,verify:impl FnOnce(&Path,Option<&Header>)->io::Result<()>)->io::Result<GcOutcome>{
    let _gate=gate(dir)?;under_gate(dir,binding)?;let root=root_at(dir)?;if id>=root.generation_id{return Err(bad())}
    if pinned_generations(dir)?.contains(&id){return Ok(GcOutcome::Pinned)}
    let g=dir.join(format!("generation-{id:016X}"));if !fs::symlink_metadata(&g)?.file_type().is_dir(){return Err(bad())}
    let lease=match crate::leases::GenerationLease::try_exclusive(&g){Ok(v)=>v,Err(e) if e.kind()==io::ErrorKind::WouldBlock=>return Ok(GcOutcome::Pinned),Err(e)=>return Err(e)};
    // An attempt that crashed before its first blob holds nothing to compare or to
    // recover. Under HARDENED the anchor proves the current manifest complete, so
    // validating the current generation is enough (§13.8).
    let h=match first_header(&g){
        Ok(h)=>{if h.archive_id!=root.archive_id||h.generation_id!=id{return Err(bad())}Some(h)}
        Err(_) if binding.is_some()||!g.join("manifest.jsonl").exists()=>None,
        Err(e)=>return Err(e),
    };
    if verify(&g,h.as_ref().filter(|_|binding.is_none())).is_err(){return Ok(GcOutcome::Blocked)}
    // A previous Switch may have returned after rename but before fsync.
    sync(&dir.join("root.current"))?;sync(dir)?;
    let retired=dir.join(format!("retired-{id:016X}"));match fs::symlink_metadata(&retired){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(bad())}
    crate::failpoint::hit("gc.retire");fs::rename(&g,&retired)?;sync(dir)?;crate::failpoint::hit("gc.delete");fs::remove_dir_all(&retired)?;sync(dir)?;let _=fs::remove_file(crate::leases::lock_path(&g)?);drop(lease);Ok(GcOutcome::Collected)
}

/// Source of one destination frame of a repairing compaction (P2): a verified
/// frame of a source blob, or reconstructed bytes (a DATA/PACKED member rebuilt
/// from parity, byte-identical to the lost frame, or a recomputed PARITY frame).
pub(crate) enum FrameSrc { Source{blob:u8,offset:u64}, Bytes(Vec<u8>) }
pub(crate) struct PlannedFrame { pub dest_blob:u8, pub src:FrameSrc, pub record:IndexRecord }
/// `copy_frames` for a repair plan: every frame is verified again before it is
/// written, indexes are written and read back, nothing of the source changes.
pub(crate) fn copy_frames_planned(h:&Header,g:&Path,source:&mut [(u8,BlobReader<File>)],plan:&[PlannedFrame],budget:u64,mut verify:impl FnMut(&Header,&[u8])->Result<MasterTrailer>)->io::Result<u64>{
    let mut bytes=0u64;
    for b in 0..h.blob_count{
        let mut f=OpenOptions::new().create_new(true).write(true).open(g.join(format!("frames/blob-{b:02X}.stash")))?;
        f.write_all(&h.encode().map_err(err)?)?;
        let mut records=Vec::new();let mut offset=64u64;
        for p in plan.iter().filter(|p|p.dest_blob==b){
            let raw=match &p.src{
                FrameSrc::Source{blob,offset}=>{let r=&mut source.iter_mut().find(|(x,_)|x==blob).ok_or_else(bad)?.1;r.read_raw_at_bounded(*offset,budget).map_err(err)?}
                FrameSrc::Bytes(v)=>v.clone(),
            };
            let t=verify(h,&raw).map_err(err)?;
            let m=&p.record;
            if (t.hash_payload,t.frame_ordinal,t.frame_quanta,t.block_type)!=(m.frame_hash,m.frame_ordinal,m.frame_quanta,m.block_type){return Err(bad())}
            crate::failpoint::write("sweep.copy",&mut f,&raw)?;
            let mut r=m.clone();r.physical_offset=offset;records.push(r);
            offset=offset.checked_add(raw.len() as u64).ok_or_else(bad)?;bytes=bytes.checked_add(raw.len() as u64).ok_or_else(bad)?;
        }
        f.sync_all()?;
        records.sort_by_key(|r|(r.frame_hash,r.physical_offset));
        let mut idx=OpenOptions::new().create_new(true).write(true).open(g.join(format!("index/blob-{b:02X}.idx")))?;
        idx.write_all(&IndexHeader{generation_id:h.generation_id,archive_id:h.archive_id,blob_ordinal:b,hash_id:h.hash_id,record_count:records.len() as u64}.encode().map_err(err)?)?;
        for r in &records{idx.write_all(&r.encode().map_err(err)?)?;}
        idx.sync_all()?;drop(idx);
        use std::io::Read;
        let mut idx=File::open(g.join(format!("index/blob-{b:02X}.idx")))?;let mut raw=[0;64];idx.read_exact(&mut raw)?;
        let ih=IndexHeader::decode(&raw).map_err(err)?;
        if ih.archive_id!=h.archive_id||ih.generation_id!=h.generation_id||ih.blob_ordinal!=b||ih.hash_id!=h.hash_id||ih.record_count!=records.len() as u64||ih.file_size().map_err(err)?!=idx.metadata()?.len(){return Err(bad())}
        let mut reader=BlobReader::open(File::open(g.join(format!("frames/blob-{b:02X}.stash")))?,budget).map_err(err)?;
        if reader.header!=*h{return Err(bad())}
        for r in &records{idx.read_exact(&mut raw)?;let actual=IndexRecord::decode(&raw,h).map_err(err)?;if actual.encode().map_err(err)?!=r.encode().map_err(err)?{return Err(bad())}let frame=reader.read_raw_at_bounded(r.physical_offset,budget).map_err(err)?;let t=verify(h,&frame).map_err(err)?;if (t.hash_payload,t.frame_ordinal,t.frame_quanta,t.block_type)!=(r.frame_hash,r.frame_ordinal,r.frame_quanta,r.block_type){return Err(bad())}}
    }
    Ok(bytes)
}

/// Header of the first blob with a readable one (a damaged generation may have lost blob 00).
pub(crate) fn first_header(g:&Path)->io::Result<Header>{
    use std::io::Read;
    for b in 0..=254u8{let mut hb=[0;64];if File::open(g.join(format!("frames/blob-{b:02X}.stash"))).and_then(|mut f|f.read_exact(&mut hb)).is_ok(){if let Ok(h)=Header::decode(&hb){return Ok(h);}}}
    Err(io::Error::new(io::ErrorKind::NotFound,"no blob with a readable archive header"))
}
