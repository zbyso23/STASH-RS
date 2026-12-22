//! Bounded, generation-global merge of authenticated manifest files.
use super::*;
use crate::{blake3::Blake3, crypto::Keys, secure::ManifestChain};
use std::io::{Seek, SeekFrom, Take};

struct Cursor {
    reader: BufReader<Take<File>>,
    chain: Option<ManifestChain>, // root chain is owned by caller
    last: u64,
}
struct Record {
    fields: BTreeMap<String, J>,
    bytes: usize,
    charge: usize,
}
struct Graph<'a> {
    generation: &'a Path,
    header: &'a Header,
    keys: &'a Keys,
    root_chain: &'a mut ManifestChain,
    cursors: BTreeMap<usize, Cursor>,
    ready: BTreeMap<(u64, usize), Record>,
    links: BTreeSet<String>,
    #[cfg(unix)]
    files: BTreeSet<(u64,u64)>,
    ready_bytes: usize,
    used: usize,
    budget: usize,
    max: usize,
    count: usize,
    root_committed_bytes:u64,
    last: u64,
    /// lookahead error of the next line, raised after the current record (P2: Go applies
    /// every record before the damaged one)
    deferred: Option<Error>,
}
impl<'a> Graph<'a> {
    fn open(generation: &'a Path, header: &'a Header, keys: &'a Keys, root_chain: &'a mut ManifestChain, budget: usize, max: usize, limit: Option<u64>) -> Result<Self> {
        // P3: no fixed record ceiling; replay state lives in kvtab (bounded memory)
        if max==0 { return Err(Error::Overflow); }
        let mut s=Self { generation, header, keys, root_chain, cursors:BTreeMap::new(), ready:BTreeMap::new(), links:BTreeSet::new(), #[cfg(unix)] files:BTreeSet::new(), ready_bytes:0, used:0, budget, max, count:0, root_committed_bytes:0, last:0, deferred:None };
        let (file,mut size)=s.open_file("manifest.jsonl")?;
        // HARDENED snapshot: only the anchored prefix exists (§10.4.1)
        if let Some(l)=limit { if l>size { return Err(Error::Truncated); } size=l; }
        s.cursors.insert(0,Cursor { reader:BufReader::with_capacity(65536,file.take(size)), chain:None, last:0 });
        s.advance(0)?;
        Ok(s)
    }
    fn open_file(&mut self, path:&str) -> Result<(File,u64)> {
        // Reject symlinks and duplicate inode identities. The archive tree is
        // assumed quiescent; hostile concurrent renames are outside this API.
        let mut target=self.generation.to_path_buf();
        for part in path.split('/') {
            target.push(part);
            let m=std::fs::symlink_metadata(&target).map_err(|_|Error::Invalid)?;
            if m.file_type().is_symlink(){return Err(Error::Invalid);}
        }
        let f=File::open(target).map_err(|_|Error::Truncated)?;
        let meta=f.metadata().map_err(|_|Error::Invalid)?;
        if !meta.is_file(){return Err(Error::Invalid);}
        #[cfg(unix)] { use std::os::unix::fs::MetadataExt; if !self.files.insert((meta.dev(),meta.ino())){return Err(Error::Invalid);} }
        Ok((f,meta.len()))
    }
    fn check_budget(&self) -> Result<()> {
        // Conservative charges for retained replay metadata, parsed lookahead,
        // and reader buffers. Not a complete allocator/RSS measurement.
        let total=self.used.checked_add(self.ready_bytes)
            .and_then(|v|v.checked_add(self.cursors.len().checked_mul(4096)?)).ok_or(Error::Overflow)?;
        if total>self.budget{return Err(Error::Overflow);} Ok(())
    }
    fn advance(&mut self, source:usize)->Result<()> {
        let c=self.cursors.get_mut(&source).ok_or(Error::Invalid)?;
        let mut raw=Vec::new();
        let n=c.reader.by_ref().take((self.budget.min(1048577)+1) as u64).read_until(b'\n',&mut raw).map_err(|_|Error::Truncated)?;
        if n==0||(source==0&&raw.contains(&0)){self.cursors.remove(&source);return Ok(());}
        if n>self.budget||n>1048577{return Err(Error::Overflow);}
        if source==0&&raw.last()!=Some(&b'\n'){self.cursors.remove(&source);return Ok(());}
        if raw.last()!=Some(&b'\n')||raw.contains(&0){return Err(Error::Invalid);}
        let m=if self.header.encrypted(){
            let chain=if source==0{&mut *self.root_chain}else{c.chain.as_mut().ok_or(Error::Invalid)?};
            let (seq,op,plain)=chain.open_record(self.keys,&raw,self.budget)?;
            let plain=crate::crypto::SecretBytes::new(plain);let mut m=fields(&plain)?;pop(&mut m,"prev")?;
            m.insert("seq".into(),J::S(seq.to_string()));
            m.insert("op".into(),J::S(op.strip_suffix("_ENC").ok_or(Error::Invalid)?.into()));m
        }else{fields(&raw[..n-1])?};
        let seq=match m.get("seq"){Some(J::S(v))=>decimal(J::S(v.clone()))?,_=>return Err(Error::Invalid)};
        if seq<=c.last{return Err(Error::Invalid);}c.last=seq;
        if source==0{self.root_committed_bytes=self.root_committed_bytes.checked_add(n as u64).ok_or(Error::Overflow)?;}
        let charge=n.checked_mul(4).and_then(|v|v.checked_add(128)).ok_or(Error::Overflow)?;
        self.ready_bytes=self.ready_bytes.checked_add(charge).ok_or(Error::Overflow)?;
        self.ready.insert((seq,source),Record{fields:m,bytes:n,charge});self.check_budget()
    }
    fn add_link(&mut self,mut m:BTreeMap<String,J>,parent:u64)->Result<()> {
        if self.links.len()>=65535||self.cursors.len()>=MAX_GRAPH_CURSORS{return Err(Error::Overflow);}
        pop(&mut m,"seq")?;pop(&mut m,"op")?;
        if let Some(ts)=m.remove("ts"){decimal(ts)?;}
        let path=string(pop(&mut m,"path")?)?;validate_path(path.as_bytes())?;
        if !path.starts_with("submanifests/")||!self.links.insert(path.clone()){return Err(Error::Invalid);}
        if number(pop(&mut m,"hash_id")?)?!=u32::from(self.header.hash_id){return Err(Error::Invalid);}
        let hash=string(pop(&mut m,"hash")?)?;let expected=decimal(pop(&mut m,"lines")?)?;
        if !m.is_empty()||expected>self.max.saturating_sub(self.count) as u64{return Err(Error::Invalid);}
        self.used=self.used.checked_add(path.len().checked_mul(2).and_then(|v|v.checked_add(128)).ok_or(Error::Overflow)?).ok_or(Error::Overflow)?;
        self.check_budget()?;
        let (mut f,size)=self.open_file(&path)?;
        if size>expected.checked_mul(1048577).ok_or(Error::Overflow)?{return Err(Error::Overflow);}
        let (digest,lines)=hash_manifest_file(&mut f,size,self.header.hash_id,expected)?;
        if lines!=expected||hex(&digest)!=hash{return Err(Error::Invalid);}
        f.seek(SeekFrom::Start(0)).map_err(|_|Error::Invalid)?;
        let source=self.links.len();
        let chain=if self.header.encrypted(){Some(ManifestChain::new(&self.header.archive_id,self.header.generation_id,&path)?)}else{None};
        self.cursors.insert(source,Cursor{reader:BufReader::with_capacity(4096,f.take(size)),chain,last:parent});
        self.advance(source)
    }
    fn next(&mut self)->Result<Option<(usize,usize,BTreeMap<String,J>)>> {
        if let Some(e)=self.deferred.take(){return Err(e);}
        while let Some(((seq,source),r))=self.ready.pop_first(){
            self.ready_bytes-=r.charge;
            if seq<=self.last{return Err(Error::Invalid);}self.last=seq;
            self.count=self.count.checked_add(1).ok_or(Error::Overflow)?;if self.count>self.max{return Err(Error::Overflow);}
            let path_bytes=match r.fields.get("path"){Some(J::S(s))=>s.len(),_=>0};
            let locations=match r.fields.get("loc"){Some(J::A(a))=>a.len(),_=>0};
            // P3: per-record state is charged to kvtab, not to this budget
            let _=(path_bytes,locations);
            let lookahead=self.advance(source);
            if matches!(r.fields.get("op"),Some(J::S(op)) if op=="LINK_MANIFEST") {
                lookahead?;
                if source!=0{return Err(Error::Invalid);}self.add_link(r.fields,seq)?;
            }else{if let Err(e)=lookahead{self.deferred=Some(e);}return Ok(Some((source,r.bytes,r.fields)));}
        }
        Ok(None)
    }
}

pub(crate) fn replay_profile_graph(generation:&Path,header:&Header,chain:&mut ManifestChain,keys:&Keys,budget:usize,max:usize)->Result<ProfileReplay>{
    replay_profile_graph_impl(generation,header,chain,keys,budget,max,false,None,|_,_,_,_,_,_,_|Ok(()))
}
/// Replay of `manifest.jsonl[0..limit]` (§10.4.1); the whole file without a limit.
pub(crate) fn replay_profile_prefix(generation:&Path,header:&Header,chain:&mut ManifestChain,keys:&Keys,budget:usize,max:usize,limit:Option<u64>)->Result<ProfileReplay>{
    replay_profile_graph_impl(generation,header,chain,keys,budget,max,false,limit,|_,_,_,_,_,_,_|Ok(()))
}
pub(crate) fn replay_profile_history(generation:&Path,header:&Header,chain:&mut ManifestChain,keys:&Keys,budget:usize,max:usize,verify:impl FnMut(&str,u64,u8,[u8;32],u64,u64,bool)->Result<()>)->Result<ProfileReplay>{
    replay_profile_graph_impl(generation,header,chain,keys,budget,max,true,None,verify)
}
fn replay_profile_graph_impl(generation:&Path,header:&Header,chain:&mut ManifestChain,keys:&Keys,budget:usize,max:usize,all_extents:bool,limit:Option<u64>,mut verify:impl FnMut(&str,u64,u8,[u8;32],u64,u64,bool)->Result<()>)->Result<ProfileReplay>{
    let mut source=Graph::open(generation,header,keys,chain,budget,max,limit)?;
    let mut st=DiskStore::new(budget)?;
    let replay=replay_fields_with(&mut st,max,||source.next(),|path,v|{for l in &v.loc {if l.blob>=header.blob_count{return Err(Error::Invalid);}verify(path,v.ver,l.blob,l.hash,l.offset,l.len,v.loc.len()==1)?;}Ok(())},all_extents)?;
    Ok(ProfileReplay{applied_max:st.applied,objects:st.objects,metadata_used:source.used,root_committed_bytes:source.root_committed_bytes,last_seq:source.last,max_ver:replay.max_ver,records:source.count,extent_records:replay.extent_records,open:replay.open,open_linked:replay.open_linked})
}

/// Hash the exact stored bytes, including LF, without loading the complete file.
pub(crate) fn hash_manifest_file(reader:&mut impl Read,size:u64,hash_id:u8,max_lines:u64)->Result<([u8;32],u64)> {
    if !matches!(hash_id,1|2){return Err(Error::Invalid);}
    let mut sha=Sha256::new();let mut b3=Blake3::new();let mut left=size;let mut lines=0u64;let mut last=None;let mut buf=[0u8;4096];
    while left!=0 {
        let n=left.min(buf.len() as u64) as usize;
        reader.read_exact(&mut buf[..n]).map_err(|_|Error::Truncated)?;
        if hash_id==1{b3.update(&buf[..n])?;}else{sha.update(&buf[..n])?;}
        lines=lines.checked_add(buf[..n].iter().filter(|&&b|b==10).count() as u64).ok_or(Error::Overflow)?;
        if lines>max_lines{return Err(Error::Invalid);}last=Some(buf[n-1]);left-=n as u64;
    }
    if last.is_some_and(|b|b!=10){return Err(Error::Invalid);}
    Ok((if hash_id==1{b3.finish()}else{sha.finish()},lines))
}

/// Raw recovery labels (§11.2.2): the versions surviving manifest records
/// commit, with their lengths, and the live state when the whole graph
/// loads. Loading stops at the first damaged record; `records` counts the
/// records applied before it.
pub(crate) struct ManifestLabels {
    pub records: usize,
    /// `path NUL file_ver(BE)` → committed length (kvtab, P3)
    pub committed: crate::kvtab::Table,
    /// live state when the whole graph loaded
    pub live: Option<ObjectMap>,
    pub error: Option<Error>,
}
pub(crate) fn label_key(path:&str,ver:u64)->Vec<u8>{let mut k=path.as_bytes().to_vec();k.push(0);k.extend_from_slice(&ver.to_be_bytes());k}
pub(crate) fn manifest_labels(generation: &Path, header: &Header, keys: &Keys, budget: usize, max: usize) -> ManifestLabels {
    let mut records = 0usize;
    let mut from_source = false;
    let fail=|e:Error,committed|ManifestLabels { records: 0, committed, live: None, error: Some(e) };
    let mut committed = match table(budget) { Ok(t) => t, Err(_) => return fail(Error::Overflow, crate::kvtab::Table::memory()) };
    let mut chain = match ManifestChain::new(&header.archive_id, header.generation_id, "manifest.jsonl") {
        Ok(c) => c,
        Err(e) => return fail(e, committed),
    };
    let mut st = match DiskStore::new(budget) { Ok(s) => s, Err(e) => return fail(e, committed) };
    let r = (|| {
        let mut source = Graph::open(generation, header, keys, &mut chain, budget, max, None)?;
        replay_fields_with(
            &mut st,
            max,
            || {
                from_source = true;
                let n = source.next()?;
                from_source = false;
                if n.is_some() {
                    records += 1;
                }
                Ok(n)
            },
            |p, v| committed.put(&label_key(p, v.ver), &v.loc.iter().map(|l| l.len).sum::<u64>().to_le_bytes()).map_err(io),
            false,
        )
    })();
    match r {
        Ok(_) => ManifestLabels { records, committed, live: Some(st.objects), error: None },
        Err(e) => {
            // the record that failed to apply is not counted
            let records = if from_source { records } else { records.saturating_sub(1) };
            ManifestLabels { records, committed, live: None, error: Some(e) }
        }
    }
}

// ---- P3: bounded-memory replay state (SPEC §16.1)

pub(crate) type Location=(u8,[u8;32],u64,u64);
fn io(_:std::io::Error)->Error{Error::Overflow}
fn table(budget:usize)->std::io::Result<crate::kvtab::Table>{
    crate::kvtab::Table::new(crate::kvtab::Config{mem_limit:(budget/16).clamp(1<<20,64<<20),scratch:Some(std::env::temp_dir())})
}
const LOCS_PER_CHUNK:usize=4096;
fn enc_loc(out:&mut Vec<u8>,l:&Location){out.push(l.0);out.extend_from_slice(&l.1);out.extend_from_slice(&l.2.to_le_bytes());out.extend_from_slice(&l.3.to_le_bytes());}
fn dec_locs(b:&[u8],out:&mut Vec<Location>)->std::io::Result<()>{
    if b.len()%49!=0{return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: bad value"));}
    for c in b.chunks_exact(49){out.push((c[0],c[1..33].try_into().unwrap(),u64::from_le_bytes(c[33..41].try_into().unwrap()),u64::from_le_bytes(c[41..49].try_into().unwrap())));}
    Ok(())
}
/// Live objects of a generation (path → file_ver and extent locations) in a
/// kvtab: memory-bounded, iterated in bytewise path order. Long location lists
/// are stored in chunks (`path NUL chunk`; canonical paths contain no NUL).
pub(crate) struct ObjectMap{t:crate::kvtab::Table,len:usize}
impl ObjectMap{
    pub(crate) fn new(budget:usize)->std::io::Result<Self>{Ok(Self{t:table(budget)?,len:0})}
    fn key(path:&str,chunk:u32)->Vec<u8>{let mut k=path.as_bytes().to_vec();k.push(0);k.extend_from_slice(&chunk.to_be_bytes());k}
    pub(crate) fn len(&self)->usize{self.len}
    pub(crate) fn is_empty(&self)->bool{self.len==0}
    pub(crate) fn get(&self,path:&str)->std::io::Result<Option<(u64,Vec<Location>)>>{
        let Some(v0)=self.t.get(&Self::key(path,0))? else{return Ok(None)};
        if v0.len()<12{return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: bad value"));}
        let ver=u64::from_le_bytes(v0[..8].try_into().unwrap());let n=u32::from_le_bytes(v0[8..12].try_into().unwrap());
        let mut locs=Vec::new();dec_locs(&v0[12..],&mut locs)?;
        for c in 1..n{let v=self.t.get(&Self::key(path,c))?.ok_or_else(||std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: missing chunk"))?;dec_locs(&v,&mut locs)?;}
        Ok(Some((ver,locs)))
    }
    pub(crate) fn version(&self,path:&str)->std::io::Result<Option<u64>>{
        Ok(self.t.get(&Self::key(path,0))?.map(|v|u64::from_le_bytes(v[..8].try_into().unwrap())))
    }
    fn chunks(&self,path:&str)->std::io::Result<u32>{Ok(self.t.get(&Self::key(path,0))?.map_or(0,|v|u32::from_le_bytes(v[8..12].try_into().unwrap())))}
    pub(crate) fn remove(&mut self,path:&str)->std::io::Result<bool>{
        let n=self.chunks(path)?;if n==0{return Ok(false);}
        for c in 0..n{self.t.delete(&Self::key(path,c))?;}self.len-=1;Ok(true)
    }
    pub(crate) fn insert(&mut self,path:&str,ver:u64,locs:&[Location])->std::io::Result<()>{
        let had=self.remove(path)?;
        let parts:Vec<&[Location]>=if locs.is_empty(){vec![&[]]}else{locs.chunks(LOCS_PER_CHUNK).collect()};
        for (c,part) in parts.iter().enumerate(){
            let mut v=Vec::with_capacity(12+part.len()*49);
            if c==0{v.extend_from_slice(&ver.to_le_bytes());v.extend_from_slice(&(parts.len() as u32).to_le_bytes());}
            for l in *part{enc_loc(&mut v,l);}
            self.t.put(&Self::key(path,c as u32),&v)?;
        }
        let _=had;self.len+=1;Ok(())
    }
    /// Every object in path order, streamed: (path, file_ver, locations).
    pub(crate) fn iter(&self)->std::io::Result<ObjectIter<'_>>{Ok(ObjectIter{it:self.t.iter(&[])?,pending:None})}
    /// Objects with paths >= `start`, in path order.
    pub(crate) fn iter_from(&self,start:&str)->std::io::Result<ObjectIter<'_>>{Ok(ObjectIter{it:self.t.iter(start.as_bytes())?,pending:None})}
    /// Same live state (path, version and locations of every object).
    pub(crate) fn same_as(&self,o:&ObjectMap)->std::io::Result<bool>{
        if self.len!=o.len{return Ok(false);}
        let mut a=self.iter()?;let mut b=o.iter()?;
        loop{match(a.next(),b.next()){(None,None)=>return Ok(true),(Some(x),Some(y))=>{if x?!=y?{return Ok(false);}}_=>return Ok(false)}}
    }
}
pub(crate) struct ObjectIter<'a>{it:crate::kvtab::Iter<'a>,pending:Option<(Vec<u8>,Vec<u8>)>}
impl Iterator for ObjectIter<'_>{
    type Item=std::io::Result<(String,u64,Vec<Location>)>;
    fn next(&mut self)->Option<Self::Item>{
        let first=match self.pending.take(){Some(x)=>x,None=>match self.it.next()?{Ok(x)=>x,Err(e)=>return Some(Err(e))}};
        let (k,v)=first;let Some(z)=k.iter().position(|b|*b==0) else{return Some(Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: bad key")))};
        let path=match String::from_utf8(k[..z].to_vec()){Ok(p)=>p,Err(_)=>return Some(Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: bad key")))};
        if v.len()<12{return Some(Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: bad value")));}
        let ver=u64::from_le_bytes(v[..8].try_into().unwrap());let n=u32::from_le_bytes(v[8..12].try_into().unwrap());
        let mut locs=Vec::new();if let Err(e)=dec_locs(&v[12..],&mut locs){return Some(Err(e));}
        for _ in 1..n{match self.it.next(){Some(Ok((k2,v2)))=>{if !k2.starts_with(&k[..z+1]){return Some(Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: missing chunk")));}if let Err(e)=dec_locs(&v2,&mut locs){return Some(Err(e));}}Some(Err(e))=>return Some(Err(e)),None=>return Some(Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"object map: missing chunk")))}}
        Some(Ok((path,ver,locs)))
    }
}
/// path → highest applied file_ver (kvtab).
pub(crate) struct PathVer{t:crate::kvtab::Table}
impl PathVer{
    pub(crate) fn new(budget:usize)->std::io::Result<Self>{Ok(Self{t:table(budget)?})}
    pub(crate) fn get(&self,path:&str)->std::io::Result<Option<u64>>{Ok(self.t.get(path.as_bytes())?.map(|v|u64::from_le_bytes(v[..8].try_into().unwrap())))}
    pub(crate) fn insert(&mut self,path:String,ver:u64)->std::io::Result<()>{self.t.put(path.as_bytes(),&ver.to_le_bytes())}
}
/// kvtab-backed `ReplayStore` of the profile engine.
pub(crate) struct DiskStore{pub objects:ObjectMap,pub applied:PathVer,versions:crate::kvtab::Table,txs:crate::kvtab::Table,max_ver:Option<u64>}
impl DiskStore{fn new(budget:usize)->Result<Self>{Ok(Self{objects:ObjectMap::new(budget).map_err(io)?,applied:PathVer::new(budget).map_err(io)?,versions:table(budget).map_err(io)?,txs:table(budget).map_err(io)?,max_ver:None})}}
impl ReplayStore for DiskStore{
    fn live_ver(&self,path:&str)->Result<Option<u64>>{self.objects.version(path).map_err(io)}
    fn live_insert(&mut self,path:String,v:Version)->Result<()>{let locs:Vec<Location>=v.loc.iter().map(|l|(l.blob,l.hash,l.offset,l.len)).collect();self.objects.insert(&path,v.ver,&locs).map_err(io)}
    fn live_remove(&mut self,path:&str)->Result<()>{self.objects.remove(path).map_err(io)?;Ok(())}
    fn applied(&self,path:&str)->Result<Option<u64>>{self.applied.get(path).map_err(io)}
    fn set_applied(&mut self,path:&str,ver:u64)->Result<()>{self.applied.insert(path.to_string(),ver).map_err(io)}
    fn version_insert(&mut self,ver:u64)->Result<bool>{let k=ver.to_be_bytes();if self.max_ver.is_some_and(|m|ver<=m)&&self.versions.contains(&k).map_err(io)?{return Ok(false);}self.versions.put(&k,&[]).map_err(io)?;self.max_ver=Some(self.max_ver.map_or(ver,|m|m.max(ver)));Ok(true)}
    fn max_version(&self)->Option<u64>{self.max_ver}
    fn tx_insert(&mut self,id:&str)->Result<bool>{if self.txs.contains(id.as_bytes()).map_err(io)?{return Ok(false);}self.txs.put(id.as_bytes(),&[]).map_err(io)?;Ok(true)}
}
