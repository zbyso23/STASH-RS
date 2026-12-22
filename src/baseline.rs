//! Bounded ADD/DEL manifest reader for the plaintext BASELINE subset.
use crate::{core::*, wire::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
};
#[derive(Debug)]
pub(crate) enum J {
    S(String),
    N(u32),
    A(Vec<J>),
    O(BTreeMap<String, J>),
}
struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self
            .b
            .get(self.i)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.i += 1
        }
    }
    fn eat(&mut self, b: u8) -> bool {
        self.ws();
        if self.b.get(self.i) == Some(&b) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn take(&mut self, b: u8) -> Result<()> {
        if self.eat(b) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    fn unicode(&mut self) -> Result<u16> {
        let end = self.i.checked_add(4).ok_or(Error::Overflow)?;
        let s = std::str::from_utf8(self.b.get(self.i..end).ok_or(Error::Truncated)?)
            .map_err(|_| Error::Invalid)?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid);
        }
        self.i = end;
        u16::from_str_radix(s, 16).map_err(|_| Error::Invalid)
    }
    fn string(&mut self) -> Result<String> {
        self.take(b'"')?;
        let mut out = Vec::new();
        loop {
            let b = *self.b.get(self.i).ok_or(Error::Truncated)?;
            self.i += 1;
            match b {
                b'"' => return String::from_utf8(out).map_err(|_| Error::Invalid),
                0..=31 => return Err(Error::Invalid),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or(Error::Truncated)?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(10),
                        b'r' => out.push(13),
                        b't' => out.push(9),
                        b'u' => {
                            let a = self.unicode()?;
                            let u = if (0xd800..=0xdbff).contains(&a) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err(Error::Invalid);
                                }
                                self.i += 2;
                                let b = self.unicode()?;
                                if !(0xdc00..=0xdfff).contains(&b) {
                                    return Err(Error::Invalid);
                                }
                                0x10000 + ((u32::from(a) - 0xd800) << 10) + u32::from(b) - 0xdc00
                            } else {
                                u32::from(a)
                            };
                            let c = char::from_u32(u).ok_or(Error::Invalid)?;
                            out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => return Err(Error::Invalid),
                    }
                }
                _ => {
                    // the plain run up to the next quote, escape or control character
                    let from = self.i - 1;
                    while self.b.get(self.i).is_some_and(|b| !matches!(b, b'"' | b'\\' | 0..=31)) {
                        self.i += 1;
                    }
                    out.extend_from_slice(&self.b[from..self.i]);
                }
            }
        }
    }
    fn value(&mut self, d: u8) -> Result<J> {
        if d > 3 {
            return Err(Error::Invalid);
        }
        self.ws();
        match self.b.get(self.i) {
            Some(b'"') => Ok(J::S(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                if !self.eat(b']') {
                    loop {
                        a.push(self.value(d + 1)?);
                        if self.eat(b']') {
                            break;
                        }
                        self.take(b',')?;
                    }
                }
                Ok(J::A(a))
            }
            Some(b'{') => {
                self.i += 1;
                let mut a = BTreeMap::new();
                if !self.eat(b'}') {
                    loop {
                        let k = self.string()?;
                        self.take(b':')?;
                        if a.insert(k, self.value(d + 1)?).is_some() {
                            return Err(Error::Invalid);
                        }
                        if self.eat(b'}') {
                            break;
                        }
                        self.take(b',')?;
                    }
                }
                Ok(J::O(a))
            }
            Some(b'0'..=b'9') => {
                let start = self.i;
                while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1
                }
                let s = &self.b[start..self.i];
                if s.len() > 1 && s[0] == b'0' {
                    return Err(Error::Invalid);
                }
                Ok(J::N(
                    std::str::from_utf8(s)
                        .map_err(|_| Error::Invalid)?
                        .parse()
                        .map_err(|_| Error::Invalid)?,
                ))
            }
            _ => Err(Error::Invalid),
        }
    }
}
fn string(v: J) -> Result<String> {
    if let J::S(s) = v {
        Ok(s)
    } else {
        Err(Error::Invalid)
    }
}
fn decimal(v: J) -> Result<u64> {
    let s = string(v)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(Error::Invalid);
    }
    s.parse().map_err(|_| Error::Invalid)
}
fn pop(m: &mut BTreeMap<String, J>, k: &str) -> Result<J> {
    m.remove(k).ok_or(Error::Invalid)
}
#[derive(Debug,PartialEq,Eq)]
struct Loc {
    blob:u8,
    hash: [u8; 32],
    offset: u64,
    len: u64,
}
#[derive(Debug,PartialEq,Eq)]
pub(crate) struct Version {
    ver: u64,
    loc: Vec<Loc>,
}
fn parse_loc(v: J) -> Result<Vec<Loc>> {
    let J::A(a) = v else {
        return Err(Error::Invalid);
    };
    if a.is_empty() {
        return Err(Error::Invalid);
    }
    let mut out = Vec::new();
    for v in a {
        let J::A(a) = v else {
            return Err(Error::Invalid);
        };
        let [blob, hash, off, len]: [J; 4] = a.try_into().map_err(|_| Error::Invalid)?;
        let J::N(blob)=blob else{return Err(Error::Invalid);};
        let hash = string(hash)?;
        if hash.len() != 64 {
            return Err(Error::Invalid);
        }
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(Error::Invalid),
        };
        let mut bytes = [0; 32];
        for (b, h) in bytes.iter_mut().zip(hash.as_bytes().chunks_exact(2)) {
            *b = nibble(h[0])? << 4 | nibble(h[1])?;
        }
        out.push(Loc {
            blob: u8::try_from(blob).map_err(|_|Error::Invalid)?,
            hash: bytes,
            offset: decimal(off)?,
            len: decimal(len)?,
        });
    }
    Ok(out)
}
fn validate_locations(out: &mut [Loc]) -> Result<()> {
    if out.is_empty(){return Err(Error::Invalid);}
    out.sort_unstable_by_key(|l| l.offset);
    let mut end = 0u64;
    for l in out.iter() {
        if l.offset != end || l.offset % 4096 != 0 || (l.len == 0 && out.len() != 1) {
            return Err(Error::Invalid);
        }
        end = end.checked_add(l.len).ok_or(Error::Overflow)?;
    }
    Ok(())
}
struct Pending { path:String, ver:u64, source:usize, batches:BTreeMap<u32,Vec<Loc>>, duplicate:bool }
fn number(v:J)->Result<u32>{if let J::N(n)=v{Ok(n)}else{Err(Error::Invalid)}}
fn tx_id(v:J)->Result<String>{let s=string(v)?;if s.len()!=32||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Invalid);}Ok(s)}
struct Replay { applied_max:BTreeMap<String,u64>, live:BTreeMap<String,Version>, last_seq:u64, max_ver:Option<u64>, committed_bytes:u64, manifest_records:usize, extent_records:usize, open:Vec<String>, open_linked:bool }
fn replay(mut reader: impl BufRead, max:usize, allow_torn:bool, check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay> {
    replay_lines(max, |line| {
        let n=reader.by_ref().take(1048578).read_until(b'\n',line).map_err(|_|Error::Truncated)?;
        if n==0{return Ok(None);}if n>1048577{return Err(Error::Overflow);}
        if allow_torn&&(line.contains(&0)||line.last()!=Some(&b'\n')){return Ok(None);}
        if line.last()!=Some(&b'\n'){return Err(Error::Truncated);}Ok(Some(0))
    },check)
}
fn replay_lines(max:usize,next_line:impl FnMut(&mut Vec<u8>)->Result<Option<usize>>,check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay> {replay_lines_history(max,next_line,check,false)}
fn replay_lines_history(max:usize,mut next_line:impl FnMut(&mut Vec<u8>)->Result<Option<usize>>,check:impl FnMut(&str,&Version)->Result<()>,all_extents:bool) -> Result<Replay> {
    let mut line=Vec::new();
    replay_fields_history(max, || {
        line.clear();
        let Some(source)=next_line(&mut line)? else{return Ok(None)};
        let n=line.len(); line.pop();
        let mut p=Parser{b:&line,i:0};
        let J::O(m)=p.value(0)? else{return Err(Error::Invalid)};
        p.ws(); if p.i!=line.len(){return Err(Error::Invalid)};
        Ok(Some((source,n,m)))
    },check,all_extents)
}
fn replay_fields_history(max:usize,next:impl FnMut()->Result<Option<(usize,usize,BTreeMap<String,J>)>>,check:impl FnMut(&str,&Version)->Result<()>,all_extents:bool) -> Result<Replay> {
    let mut st=MemStore::default();
    let m=replay_fields_with(&mut st,max,next,check,all_extents)?;
    Ok(Replay{applied_max:st.applied_max,live:st.live,last_seq:m.last_seq,max_ver:m.max_ver,committed_bytes:m.committed_bytes,manifest_records:m.manifest_records,extent_records:m.extent_records,open:m.open,open_linked:m.open_linked})
}
/// P3: the state a manifest replay keeps per path and per version. `MemStore`
/// holds it in memory (legacy BASELINE paths); the profile engine uses a
/// bounded-memory kvtab store (profile_json::DiskStore).
pub(crate) trait ReplayStore {
    fn live_ver(&self,path:&str)->Result<Option<u64>>;
    fn live_insert(&mut self,path:String,v:Version)->Result<()>;
    fn live_remove(&mut self,path:&str)->Result<()>;
    fn applied(&self,path:&str)->Result<Option<u64>>;
    fn set_applied(&mut self,path:&str,ver:u64)->Result<()>;
    /// false when `ver` was already used
    fn version_insert(&mut self,ver:u64)->Result<bool>;
    fn max_version(&self)->Option<u64>;
    /// false when the transaction id was already used
    fn tx_insert(&mut self,id:&str)->Result<bool>;
}
#[derive(Default)]
pub(crate) struct MemStore{live:BTreeMap<String,Version>,applied_max:BTreeMap<String,u64>,versions:BTreeSet<u64>,seen_tx:BTreeSet<String>}
impl ReplayStore for MemStore{
    fn live_ver(&self,path:&str)->Result<Option<u64>>{Ok(self.live.get(path).map(|v|v.ver))}
    fn live_insert(&mut self,path:String,v:Version)->Result<()>{self.live.insert(path,v);Ok(())}
    fn live_remove(&mut self,path:&str)->Result<()>{self.live.remove(path);Ok(())}
    fn applied(&self,path:&str)->Result<Option<u64>>{Ok(self.applied_max.get(path).copied())}
    fn set_applied(&mut self,path:&str,ver:u64)->Result<()>{self.applied_max.insert(path.to_string(),ver);Ok(())}
    fn version_insert(&mut self,ver:u64)->Result<bool>{Ok(self.versions.insert(ver))}
    fn max_version(&self)->Option<u64>{self.versions.last().copied()}
    fn tx_insert(&mut self,id:&str)->Result<bool>{Ok(self.seen_tx.insert(id.to_string()))}
}
pub(crate) struct ReplayMeta{pub last_seq:u64,pub max_ver:Option<u64>,pub committed_bytes:u64,pub manifest_records:usize,pub extent_records:usize,pub open:Vec<String>,pub open_linked:bool}
pub(crate) fn replay_fields_with<S:ReplayStore>(st:&mut S,max:usize,mut next:impl FnMut()->Result<Option<(usize,usize,BTreeMap<String,J>)>>,mut check:impl FnMut(&str,&Version)->Result<()>,all_extents:bool) -> Result<ReplayMeta> {
    let mut seq = 0;
    let mut total = 0usize;
    let mut committed_bytes = 0u64;
    let mut pending=BTreeMap::<String,Pending>::new();
    let mut records=0usize;
    while let Some((source,n,mut m))=next()? {
        let next = decimal(pop(&mut m, "seq")?)?;
        if next <= seq {
            return Err(Error::Invalid);
        }
        seq = next;
        let op = string(pop(&mut m, "op")?)?;
        records=records.checked_add(1).ok_or(Error::Overflow)?;
        if records>max{return Err(Error::Overflow);}
        if let Some(ts)=m.remove("ts"){decimal(ts)?;}
        match op.as_str(){
          "ADD"|"DEL"|"ADD_BEGIN"=>{
            let path=string(pop(&mut m,"path")?)?;validate_path(path.as_bytes())?;
            let ver=decimal(pop(&mut m,"file_ver")?)?;
            if op=="DEL" {
                if st.live_ver(&path)?!=Some(ver){return Err(Error::Invalid);}
                st.live_remove(&path)?;
            }else{
                if !st.version_insert(ver)?||st.applied(&path)?.is_some_and(|v|v>=ver)||pending.values().any(|t|t.path==path){return Err(Error::Invalid);}
                if op=="ADD_BEGIN"{
                    let id=tx_id(pop(&mut m,"tx_id")?)?;
                    if pending.len()>=1024{return Err(Error::Overflow);}
                    if !st.tx_insert(&id)?{return Err(Error::Invalid);}
                    pending.insert(id,Pending{path,ver,source,batches:BTreeMap::new(),duplicate:false});
                }else{
                    let mut loc=parse_loc(pop(&mut m,"loc")?)?;validate_locations(&mut loc)?;
                    total=total.checked_add(loc.len()).ok_or(Error::Overflow)?;if total>max{return Err(Error::Overflow);}
                    st.set_applied(&path,ver)?;let v=Version{ver,loc};check(&path,&v)?;st.live_insert(path,v)?;
                }
            }
          }
          "ADD_EXTENT"|"ADD_COMMIT"|"ADD_ABORT"=>{
            let id=tx_id(pop(&mut m,"tx_id")?)?;
            if op=="ADD_EXTENT"{
                let batch=number(pop(&mut m,"extent_sequence")?)?;let mut loc=parse_loc(pop(&mut m,"loc")?)?;
                total=total.checked_add(loc.len()).ok_or(Error::Overflow)?;if total>max{return Err(Error::Overflow);}
                let t=pending.get_mut(&id).ok_or(Error::Invalid)?;if t.source!=source{return Err(Error::Invalid);}
                // Repair must validate every durable extent reference, even if
                // the transaction is later aborted, incomplete or duplicated.
                if all_extents{let v=Version{ver:t.ver,loc};check(&t.path,&v)?;loc=v.loc;}
                if t.batches.contains_key(&batch){t.duplicate=true;}else{t.batches.insert(batch,loc);}
            }else{
                let t=pending.remove(&id).ok_or(Error::Invalid)?;if t.source!=source{return Err(Error::Invalid);}
                if op=="ADD_COMMIT"{
                    let batches=number(pop(&mut m,"extent_record_count")?)?;
                    let count=number(pop(&mut m,"extent_count")?)?;
                    let actual=t.batches.values().try_fold(0usize,|n,v|n.checked_add(v.len()).ok_or(Error::Overflow))?;
                    if !t.duplicate && t.batches.len()==batches as usize && actual==count as usize && t.batches.keys().copied().eq(0..batches){
                        let mut loc:Vec<_>=t.batches.into_values().flatten().collect();validate_locations(&mut loc)?;
                        if st.applied(&t.path)?.is_some_and(|v|v>=t.ver){return Err(Error::Invalid);}
                        st.set_applied(&t.path,t.ver)?;let v=Version{ver:t.ver,loc};check(&t.path,&v)?;st.live_insert(t.path,v)?;
                    }
                }
            }
          }
          _=>return Err(Error::Unsupported),
        }
        if !m.is_empty() {
            return Err(Error::Invalid);
        }
        committed_bytes = committed_bytes.checked_add(n as u64).ok_or(Error::Overflow)?;
    }
    let open_linked=pending.values().any(|t|t.source!=0);
    Ok(ReplayMeta{last_seq:seq,max_ver:st.max_version(),committed_bytes,manifest_records:records,extent_records:total,open:pending.into_keys().collect(),open_linked})
}
/// Extract committed ADD/DEL object, rebuilding the physical index from a strict
/// uninterrupted scan. Caller must discard output on error (it may be partial).
/// STANDARD, VARIABLE, SHA-256/STORE, no parity/encryption; all blobs required.
pub fn extract(
    dir: &Path,
    path: &str,
    budget: u64,
    max_records: usize,
    out: impl Write,
) -> Result<()> { extract_impl(dir,path,budget,max_records,out,false,None) }
/// STANDARD committed manifest reader: ignore a final non-LF line or the first
/// NUL-bearing line and everything following it (§10.4.2). No blob repair.
pub fn extract_committed(dir:&Path,path:&str,budget:u64,max_records:usize,out:impl Write)->Result<()> {
    extract_impl(dir,path,budget,max_records,out,true,None)
}
fn open_blobs(dir:&Path,budget:u64)->Result<(Root,std::path::PathBuf,Vec<BlobReader<File>>)>{
    match std::fs::symlink_metadata(dir.join("policy.hardened")) {
        Ok(_) => return Err(Error::Unsupported),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Invalid),
    }
    let mut root_file=File::open(dir.join("root.current")).map_err(|_|Error::Truncated)?;
    let mut rb=[0;64]; root_file.read_exact(&mut rb).map_err(|_|Error::Truncated)?;
    if root_file.read(&mut [0;1]).map_err(|_|Error::Truncated)?!=0{return Err(Error::Invalid);}
    let root=Root::decode(&rb)?;
    open_blobs_generation(dir,root,budget)
}
fn open_blobs_generation(dir:&Path,root:Root,budget:u64)->Result<(Root,std::path::PathBuf,Vec<BlobReader<File>>)> {
    let g=dir.join(format!("generation-{:016X}",root.generation_id));
    let blob=BlobReader::open(File::open(g.join("frames/blob-00.stash")).map_err(|_|Error::Truncated)?,budget)?;
    let h=&blob.header;
    if h.archive_id!=root.archive_id || h.generation_id!=root.generation_id{return Err(Error::Invalid);}
    if h.hash_id!=2||h.codec_id!=0||h.encrypted(){return Err(Error::Unsupported);}
    let h=h.clone();let mut blobs=vec![blob];
    for i in 1..h.blob_count{let b=BlobReader::open(File::open(g.join(format!("frames/blob-{i:02X}.stash"))).map_err(|_|Error::Truncated)?,budget)?;if b.header!=h{return Err(Error::Invalid);}blobs.push(b);}
    Ok((root,g,blobs))
}
fn scan_blobs(blobs:&mut [BlobReader<File>],max_records:usize)->Result<Vec<Vec<IndexRecord>>>{
    let mut remaining=max_records;let mut indices=Vec::new();
    for b in blobs{let idx=b.scan_index(remaining)?;remaining-=idx.len();indices.push(idx);}Ok(indices)
}

fn resolve_extent(blob:&mut BlobReader<File>,index:&[IndexRecord],path:&str,v:&Version,l:&Loc)->Result<(u64,u64,u64)> {
    let lo=index.partition_point(|r|r.frame_hash<l.hash);
    let hi=index.partition_point(|r|r.frame_hash<=l.hash);
    let mut found=None;
    for r in &index[lo..hi] {
        let b=blob.read_at(r.physical_offset)?;
        let p=parse_plain_frame(&b,&blob.header)?;
        let matching=match p.trailer.block_type {
            0=>{let e=p.entries[0];(e.path==path&&e.file_ver==v.ver&&e.offset==l.offset&&e.length==l.len).then_some((0,l.len))},
            2 if v.loc.len()==1&&l.offset==0=>p.entries.iter().find(|e|e.path==path&&e.file_ver==v.ver&&e.length==l.len).map(|e|(e.offset,e.length)),
            _=>None,
        };
        if let Some((inner,len))=matching{if found.is_some(){return Err(Error::Invalid);}found=Some((r.physical_offset,inner,len));}
    }
    found.ok_or(Error::Invalid)
}
fn extract_impl(dir:&Path,path:&str,budget:u64,max_records:usize,mut out:impl Write,allow_torn:bool,range:Option<(u64,u64)>)->Result<()> {
    validate_path(path.as_bytes())?;
    let _gate=crate::leases::snapshot_gate(dir).map_err(|_|Error::Invalid)?;
    let (_,g,mut blobs)=open_blobs(dir,budget)?;
    let _lease=crate::leases::GenerationLease::try_shared(&g).map_err(|_|Error::Invalid)?;
    let count=blobs.len();
    let state=replay_graph(&g,max_records,allow_torn,|_,v|if v.loc.iter().all(|l|usize::from(l.blob)<count){Ok(())}else{Err(Error::Invalid)})?;
    let v=state.live.get(path).ok_or(Error::Invalid)?;
    let last=v.loc.last().ok_or(Error::Invalid)?;
    let length=last.offset.checked_add(last.len).ok_or(Error::Overflow)?;
    let (begin,end)=range.unwrap_or((0,length));if begin>end||end>length{return Err(Error::Invalid);}
    let indices=scan_blobs(&mut blobs,max_records)?;
    for l in &v.loc{
        let i=usize::from(l.blob);let blob=blobs.get_mut(i).ok_or(Error::Invalid)?;
        let (off,inner,len)=resolve_extent(blob,&indices[i],path,v,l)?;
        let b=blob.read_at(off)?; let p=parse_plain_frame(&b,&blob.header)?;
        let start=usize::try_from(inner).map_err(|_|Error::Overflow)?;
        let end=usize::try_from(inner.checked_add(len).ok_or(Error::Overflow)?).map_err(|_|Error::Overflow)?;
        let payload=p.payload.get(start..end).ok_or(Error::Invalid)?;
        let lo=begin.max(l.offset);let hi=range.map_or(length,|r|r.1).min(l.offset.checked_add(l.len).ok_or(Error::Overflow)?);
        if lo<hi {let a=usize::try_from(lo-l.offset).map_err(|_|Error::Overflow)?;let b=usize::try_from(hi-l.offset).map_err(|_|Error::Overflow)?;out.write_all(payload.get(a..b).ok_or(Error::Invalid)?).map_err(|_|Error::Invalid)?;}
    }
    Ok(())
}
/// Strict validation for the clean append writer. All historical ADDs must
/// resolve; no unsupported transactions or torn tails are silently accepted.
pub(crate) struct AppendInspection {pub max_group:u32,pub header:Header,pub generation:std::path::PathBuf,pub last_seq:u64,pub max_ver:Option<u64>,pub next_ordinals:Vec<u64>,pub records:usize,pub manifest_records:usize,pub extent_records:usize,pub open:Vec<String>,pub live:BTreeMap<String,u64>}
pub(crate) fn inspect_append_mode(dir:&Path,budget:u64,max_records:usize,parity:bool)->Result<AppendInspection>{inspect_append_graph_mode(dir,budget,max_records,parity,false)}
pub(crate) fn inspect_append_graph_mode(dir:&Path,budget:u64,max_records:usize,parity:bool,linked:bool)->Result<AppendInspection>{
    let (_,g,mut blobs)=open_blobs(dir,budget)?;
    if (blobs[0].header.parity_scheme!=0)!=parity || (!parity && blobs[0].header.mode!=0){return Err(Error::Unsupported);}
    let indices=scan_blobs(&mut blobs,max_records)?;
    let check=|path:&str,v:&Version|{for l in &v.loc{let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())};
    let state=if linked{replay_graph(&g,max_records,false,check)?}else{replay(BufReader::new(File::open(g.join("manifest.jsonl")).map_err(|_|Error::Truncated)?),max_records,false,check)?};
    if state.open_linked{return Err(Error::Unsupported);}
    let mut max_group=0;let mut max_ver=state.max_ver;let mut next_ordinals=Vec::new();let mut records=0;
    for (blob,index) in blobs.iter_mut().zip(&indices){let mut next=0;records+=index.len();for r in index{
        next=next.max(r.frame_ordinal.checked_add(1).ok_or(Error::Overflow)?);
        let b=blob.read_at(r.physical_offset)?;let p=parse_plain_frame(&b,&blob.header)?;
        max_group=max_group.max(p.trailer.group_id);
        for e in p.entries{max_ver=Some(max_ver.map_or(e.file_ver,|v|v.max(e.file_ver)));}
    }next_ordinals.push(next);}
    Ok(AppendInspection{max_group,header:blobs[0].header.clone(),generation:g,last_seq:state.last_seq,max_ver,next_ordinals,records,manifest_records:state.manifest_records,extent_records:state.extent_records,open:state.open,live:state.live.into_iter().map(|(p,v)|(p,v.ver)).collect()})
}

/// Verify every committed ADD against intact blobs before returning the safe manifest boundary.
pub(crate) fn inspect_manifest_tail(dir:&Path,budget:u64,max_records:usize)->Result<(std::path::PathBuf,u64)> {
    let (_,g,mut blobs)=open_blobs(dir,budget)?;
    if blobs[0].header.parity_scheme!=0 || blobs[0].header.mode!=0{return Err(Error::Unsupported);}
    let indices=scan_blobs(&mut blobs,max_records)?;
    let path=g.join("manifest.jsonl");
    let state=replay(BufReader::new(File::open(&path).map_err(|_|Error::Truncated)?),max_records,true,|path,v| {
        for l in &v.loc {let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}
        Ok(())
    })?;
    Ok((path,state.committed_bytes))
}

/// Logical inventory of the current committed single-file manifest, verified against blobs.
#[derive(Debug,PartialEq,Eq)]
pub struct ObjectInfo {pub path:String,pub file_ver:u64,pub length:u64}
pub fn list_objects(dir:&Path,budget:u64,max_records:usize)->Result<Vec<ObjectInfo>>{
 let _gate=crate::leases::snapshot_gate(dir).map_err(|_|Error::Invalid)?;
 let (_,g,mut blobs)=open_blobs(dir,budget)?;let _lease=crate::leases::GenerationLease::try_shared(&g).map_err(|_|Error::Invalid)?;let indices=scan_blobs(&mut blobs,max_records)?;
 let state=replay_graph(&g,max_records,true,|path,v|{for l in &v.loc{let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())})?;
 state.live.into_iter().map(|(path,v)|{let last=v.loc.last().ok_or(Error::Invalid)?;Ok(ObjectInfo{path,file_ver:v.ver,length:last.offset.checked_add(last.len).ok_or(Error::Overflow)?})}).collect()
}

/// Verified byte range; caller discards any output if validation fails.
pub fn extract_range(dir:&Path,path:&str,offset:u64,length:u64,budget:u64,max_records:usize,out:impl Write)->Result<()> {
    extract_impl(dir,path,budget,max_records,out,false,Some((offset,offset.checked_add(length).ok_or(Error::Overflow)?)))
}
#[derive(Debug,PartialEq,Eq)]
pub struct ChildInfo {pub name:String,pub is_dir:bool}
/// List immediate children of a virtual directory. Flat object names may coexist
/// with a directory of the same name; both are returned as distinct entries.
pub fn list_children(dir:&Path,prefix:&str,budget:u64,max_records:usize)->Result<Vec<ChildInfo>> {
    let objects=list_objects(dir,budget,max_records)?;
    children_from(objects.iter().map(|o|o.path.as_str()),prefix)
}
pub(crate) fn children_from<'a>(paths:impl Iterator<Item=&'a str>,prefix:&str)->Result<Vec<ChildInfo>> {
    if !prefix.is_empty(){validate_path(prefix.as_bytes())?;}
    let prefix=if prefix.is_empty(){String::new()}else{format!("{prefix}/")};
    let mut children=BTreeSet::new();
    for path in paths {if let Some(rest)=path.strip_prefix(&prefix){
        let (name,is_dir)=match rest.split_once('/') {Some((name,_))=>(name,true),None=>(rest,false)};
        children.insert((name.to_owned(),is_dir));
    }}
    Ok(children.into_iter().map(|(name,is_dir)|ChildInfo{name,is_dir}).collect())
}

// Merge one lookahead record per active manifest. Limits bound cursor count,
// lookahead bytes, and path metadata, separately from the replay/index budgets.
const MAX_GRAPH_CURSORS:usize=128;
const MAX_GRAPH_LOOKAHEAD:usize=16*1024*1024;
const MAX_GRAPH_PATH_BYTES:usize=16*1024*1024;
struct GraphCursor {reader:BufReader<std::io::Take<File>>,last:u64,allow_torn:bool}
struct GraphSource {
    generation:std::path::PathBuf,
    cursors:BTreeMap<usize,GraphCursor>,
    ready:BTreeMap<(u64,usize),Vec<u8>>,
    ready_bytes:usize,
    links:BTreeSet<String>,
    path_bytes:usize,
    #[cfg(unix)] files:BTreeSet<(u64,u64)>,
    last_seq:u64,
    root_bytes:u64,
    records:usize,
    max_records:usize,
}
fn manifest_fields(line:&[u8])->Result<BTreeMap<String,J>> {
    let body=line.strip_suffix(b"\n").ok_or(Error::Truncated)?;
    let mut p=Parser{b:body,i:0};let J::O(m)=p.value(0)? else{return Err(Error::Invalid)};
    p.ws();if p.i!=body.len(){return Err(Error::Invalid);}Ok(m)
}
impl GraphSource {
    fn open(g:&Path,max_records:usize,allow_torn:bool)->Result<Self>{
        if max_records==0||max_records>1_000_000{return Err(Error::Overflow);}
        let file=File::open(g.join("manifest.jsonl")).map_err(|_|Error::Truncated)?;
        let metadata=file.metadata().map_err(|_|Error::Invalid)?;if !metadata.is_file(){return Err(Error::Invalid);}
        let mut this=Self{generation:g.to_path_buf(),cursors:BTreeMap::new(),ready:BTreeMap::new(),ready_bytes:0,links:BTreeSet::new(),path_bytes:0,
            #[cfg(unix)] files:BTreeSet::new(),last_seq:0,root_bytes:0,records:0,max_records};
        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;this.files.insert((metadata.dev(),metadata.ino()));}
        this.cursors.insert(0,GraphCursor{reader:BufReader::new(file.take(metadata.len())),last:0,allow_torn});
        this.advance(0)?;Ok(this)
    }
    fn advance(&mut self,source:usize)->Result<()> {
        let c=self.cursors.get_mut(&source).ok_or(Error::Invalid)?;
        let mut line=Vec::new();let n=c.reader.by_ref().take(1048578).read_until(b'\n',&mut line).map_err(|_|Error::Truncated)?;
        if n>1048577{return Err(Error::Overflow);}
        if n==0||(c.allow_torn&&(line.contains(&0)||line.last()!=Some(&b'\n'))){self.cursors.remove(&source);return Ok(());}
        if line.last()!=Some(&b'\n')||line.contains(&0){return Err(Error::Invalid);}
        let mut fields=manifest_fields(&line)?;let seq=decimal(pop(&mut fields,"seq")?)?;
        if seq<=c.last{return Err(Error::Invalid);}c.last=seq;
        self.ready_bytes=self.ready_bytes.checked_add(n).ok_or(Error::Overflow)?;
        if self.ready_bytes>MAX_GRAPH_LOOKAHEAD{return Err(Error::Overflow);}
        if source==0{self.root_bytes=self.root_bytes.checked_add(n as u64).ok_or(Error::Overflow)?;}
        self.ready.insert((seq,source),line);Ok(())
    }
    fn link(&mut self,mut m:BTreeMap<String,J>,parent:u64)->Result<()> {
        if self.links.len()>=65535||self.cursors.len()>=MAX_GRAPH_CURSORS{return Err(Error::Overflow);}
        if let Some(ts)=m.remove("ts"){decimal(ts)?;}
        let path=string(pop(&mut m,"path")?)?;validate_path(path.as_bytes())?;
        if !path.starts_with("submanifests/")||!self.links.insert(path.clone()){return Err(Error::Invalid);}
        self.path_bytes=self.path_bytes.checked_add(path.len()).ok_or(Error::Overflow)?;
        if self.path_bytes>MAX_GRAPH_PATH_BYTES{return Err(Error::Overflow);}
        if number(pop(&mut m,"hash_id")?)?!=2{return Err(Error::Invalid);}
        let hash=string(pop(&mut m,"hash")?)?;let expected=decimal(pop(&mut m,"lines")?)?;if !m.is_empty(){return Err(Error::Invalid);}
        if expected>self.max_records.saturating_sub(self.records) as u64{return Err(Error::Overflow);}
        // Trusted archive tree: reject symlinks on every target component. A
        // concurrent hostile filesystem rename is outside this safe-std API.
        let mut target=self.generation.clone();for part in path.split('/'){
            target.push(part);let meta=std::fs::symlink_metadata(&target).map_err(|_|Error::Invalid)?;
            if meta.file_type().is_symlink(){return Err(Error::Invalid);}
        }
        if !target.is_file(){return Err(Error::Invalid);}
        let mut file=File::open(target).map_err(|_|Error::Truncated)?;
        let meta=file.metadata().map_err(|_|Error::Invalid)?;if !meta.is_file(){return Err(Error::Invalid);}
        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;if !self.files.insert((meta.dev(),meta.ino())){return Err(Error::Invalid);}}
        let size=meta.len();
        if size>expected.checked_mul(1048577).ok_or(Error::Overflow)?{return Err(Error::Overflow);}
        let mut sha=Sha256::new();let mut count=0u64;let mut remaining=size;let mut buffer=[0u8;16384];let mut last=None;
        while remaining!=0{
            let n=usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_|Error::Overflow)?;
            file.read_exact(&mut buffer[..n]).map_err(|_|Error::Truncated)?;sha.update(&buffer[..n])?;
            count=count.checked_add(buffer[..n].iter().filter(|&&b|b==b'\n').count() as u64).ok_or(Error::Overflow)?;
            if count>expected{return Err(Error::Invalid);}last=Some(buffer[n-1]);remaining-=n as u64;
        }
        if count!=expected||hex(&sha.finish())!=hash||last.is_some_and(|b|b!=b'\n'){return Err(Error::Invalid);}
        use std::io::{Seek,SeekFrom};file.seek(SeekFrom::Start(0)).map_err(|_|Error::Invalid)?;
        let source=self.links.len();
        self.cursors.insert(source,GraphCursor{reader:BufReader::new(file.take(size)),last:parent,allow_torn:false});
        self.advance(source)
    }
    fn next(&mut self,line:&mut Vec<u8>)->Result<Option<usize>> {
        while let Some(((seq,source),raw))=self.ready.pop_first(){
            self.ready_bytes-=raw.len();
            if seq<=self.last_seq{return Err(Error::Invalid);}self.last_seq=seq;
            self.records=self.records.checked_add(1).ok_or(Error::Overflow)?;if self.records>self.max_records{return Err(Error::Overflow);}
            let mut fields=manifest_fields(&raw)?;pop(&mut fields,"seq")?;
            let op=string(pop(&mut fields,"op")?)?;
            self.advance(source)?;
            if op=="LINK_MANIFEST"{
                if source!=0{return Err(Error::Invalid);}self.link(fields,seq)?;
            }else{*line=raw;return Ok(Some(source));}
        }Ok(None)
    }
}
fn replay_graph(g:&Path,max:usize,allow_torn:bool,check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay>{replay_graph_history(g,max,allow_torn,check,false)}
fn replay_graph_history(g:&Path,max:usize,allow_torn:bool,check:impl FnMut(&str,&Version)->Result<()>,all_extents:bool) -> Result<Replay>{
    let mut source=GraphSource::open(g,max,allow_torn)?;
    let mut state=replay_lines_history(max,|line|source.next(line),check,all_extents)?;
    state.committed_bytes=source.root_bytes;state.last_seq=source.last_seq;state.manifest_records=source.records;Ok(state)
}

/// Read-only snapshot. Shared writer gate during open; generation lease held
/// until drop. All future destructive GC must honor the same lease protocol.
pub struct VfsSnapshot {
    _lease:crate::leases::GenerationLease,
    generation_id:u64,
    manifest_length:u64,
    live:BTreeMap<String,Version>,
    blobs:Vec<BlobReader<File>>,
    indices:Vec<Vec<IndexRecord>>,
}
impl VfsSnapshot {
    pub fn open(dir:&Path,budget:u64,max_records:usize)->Result<Self>{
        let _gate=crate::leases::snapshot_gate(dir).map_err(|_|Error::Invalid)?;
        let (root,g,blobs)=open_blobs(dir,budget)?;
        Self::from_blobs(root,g,blobs,max_records)
    }
    /// Anchored read-only snapshot. Unanchored tails are rejected, not exposed.
    pub fn open_anchored(dir:&Path,provider:&dyn crate::hardened::GenerationAnchor,id:&[u8;32],budget:u64,max_records:usize)->std::io::Result<Self>{
        let _gate=crate::leases::snapshot_gate(dir)?;
        if crate::hardened::verify_under_gate(dir,provider,id)?!=crate::hardened::LocalState::Exact{return Err(crate::sweep::bad())}
        let root=Root::decode(&std::fs::read(dir.join("root.current"))?).map_err(crate::sweep::err)?;
        let (root,g,blobs)=open_blobs_generation(dir,root,budget).map_err(crate::sweep::err)?;
        Self::from_blobs(root,g,blobs,max_records).map_err(crate::sweep::err)
    }
    fn from_blobs(root:Root,g:std::path::PathBuf,mut blobs:Vec<BlobReader<File>>,max_records:usize)->Result<Self>{
        let lease=crate::leases::GenerationLease::try_shared(&g).map_err(|_|Error::Invalid)?;
        let indices=scan_blobs(&mut blobs,max_records)?;
        let state=replay_graph(&g,max_records,true,|path,v|{
            for l in &v.loc {let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())
        })?;
        Ok(Self{_lease:lease,generation_id:root.generation_id,manifest_length:state.committed_bytes,live:state.live,blobs,indices})
    }
    pub fn generation_id(&self)->u64{self.generation_id}
    pub fn manifest_length(&self)->u64{self.manifest_length}
    /// Number of extents (`loc` entries) of the live version.
    pub fn extents(&self,path:&str)->Option<usize>{self.live.get(path).map(|v|v.loc.len())}
    pub fn stat(&self,path:&str)->Option<ObjectInfo>{
        let v=self.live.get(path)?;let last=v.loc.last()?;
        Some(ObjectInfo{path:path.to_owned(),file_ver:v.ver,length:last.offset.checked_add(last.len)?})
    }
    pub fn list(&self)->Vec<ObjectInfo>{self.live.keys().filter_map(|path|self.stat(path)).collect()}
    pub fn children(&self,prefix:&str)->Result<Vec<ChildInfo>>{children_from(self.live.keys().map(String::as_str),prefix)}
    pub fn read_range(&mut self,path:&str,offset:u64,length:u64,mut out:impl Write)->Result<()> {
        validate_path(path.as_bytes())?;
        let v=self.live.get(path).ok_or(Error::Invalid)?;let last=v.loc.last().ok_or(Error::Invalid)?;
        let size=last.offset.checked_add(last.len).ok_or(Error::Overflow)?;
        let end=offset.checked_add(length).ok_or(Error::Overflow)?;if end>size{return Err(Error::Invalid);}
        for l in &v.loc {
            let lo=offset.max(l.offset);let hi=end.min(l.offset.checked_add(l.len).ok_or(Error::Overflow)?);
            if lo>=hi{continue;}
            let i=usize::from(l.blob);let blob=self.blobs.get_mut(i).ok_or(Error::Invalid)?;
            let (off,inner,_)=resolve_extent(blob,self.indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;
            let frame=blob.read_at(off)?;let parsed=parse_plain_frame(&frame,&blob.header)?;
            let a=usize::try_from(inner.checked_add(lo-l.offset).ok_or(Error::Overflow)?).map_err(|_|Error::Overflow)?;
            let b=usize::try_from(inner.checked_add(hi-l.offset).ok_or(Error::Overflow)?).map_err(|_|Error::Overflow)?;
            out.write_all(parsed.payload.get(a..b).ok_or(Error::Invalid)?).map_err(|_|Error::Invalid)?;
        }Ok(())
    }
}

/// P8: canonical manifest record codec (every build).
pub mod manifest_codec;
// Shared strict JSON parser for the encrypted envelope and fresh profile reader.
#[cfg(feature="crypto-system")]
pub(crate) mod profile_json {
    use super::*;
    pub(crate) fn envelope(line:&[u8])->Result<(u64,String,String)> {
        let mut m=fields(line)?;let seq=decimal(pop(&mut m,"seq")?)?;let op=string(pop(&mut m,"op")?)?;let enc=string(pop(&mut m,"enc")?)?;
        if !m.is_empty()||seq==0{return Err(Error::Invalid)} Ok((seq,op,enc))
    }
    fn fields(line:&[u8])->Result<BTreeMap<String,J>> {let mut p=Parser{b:line,i:0};let J::O(m)=p.value(0)? else{return Err(Error::Invalid)};p.ws();if p.i!=line.len(){return Err(Error::Invalid)} Ok(m)}
    pub(crate) fn check_prev(line:&[u8],expected:&str,op:&str)->Result<()> {
        let mut m=fields(line)?;if string(pop(&mut m,"prev")?)?!=expected{return Err(Error::Invalid)};
        if let Some(ts)=m.remove("ts"){decimal(ts)?;}
        match op {
          "ADD_ENC"|"DEL_ENC"|"ADD_BEGIN_ENC"=>{let path=string(pop(&mut m,"path")?)?;validate_path(path.as_bytes())?;decimal(pop(&mut m,"file_ver")?)?;if op=="ADD_ENC"{validate_locations(&mut parse_loc(pop(&mut m,"loc")?)?)?;}if op=="ADD_BEGIN_ENC"{tx_id(pop(&mut m,"tx_id")?)?;}},
          "ADD_EXTENT_ENC"|"ADD_COMMIT_ENC"|"ADD_ABORT_ENC"=>{tx_id(pop(&mut m,"tx_id")?)?;if op=="ADD_EXTENT_ENC"{number(pop(&mut m,"extent_sequence")?)?;parse_loc(pop(&mut m,"loc")?)?;}if op=="ADD_COMMIT_ENC"{number(pop(&mut m,"extent_record_count")?)?;number(pop(&mut m,"extent_count")?)?;}},
          "LINK_MANIFEST_ENC"=>{let path=string(pop(&mut m,"path")?)?;validate_path(path.as_bytes())?;if !path.starts_with("submanifests/") || !matches!(number(pop(&mut m,"hash_id")?)?,1|2){return Err(Error::Invalid)};/* S2.2: §10.6 hash_id equals the archive hash_id; the graph enforces equality */let hash=string(pop(&mut m,"hash")?)?;if hash.len()!=64||!hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Invalid)};decimal(pop(&mut m,"lines")?)?;},
          _=>return Err(Error::Unsupported)
        } if !m.is_empty(){return Err(Error::Invalid)} Ok(())
    }
    #[cfg(feature="zstd-system")]
    pub(crate) struct ProfileReplay {
        /// P3: kvtab-backed (bounded memory, spills to scratch)
        pub applied_max:graph::PathVer,
        pub objects: graph::ObjectMap,
        pub metadata_used: usize,
        pub root_committed_bytes:u64,
        pub last_seq:u64,
        pub max_ver:Option<u64>,
        pub records:usize,
        pub extent_records:usize,
        pub open:Vec<String>,
        pub open_linked:bool,
    }
    #[cfg(feature="zstd-system")]
    mod graph;
    #[cfg(feature="zstd-system")]
    pub(crate) use graph::{replay_profile_graph,replay_profile_prefix,replay_profile_history,hash_manifest_file,manifest_labels,label_key,ObjectMap};
}

/// Conservative explicit BASELINE repair. Verify every historical reference,
/// including aborted transactions and linked manifests. Refuse resync candidates,
/// incomplete parity groups and unresolved index records rather than guessing.
pub fn repair_blob_tail(dir:&Path,ordinal:u8,budget:u64,max_records:usize,resync_budget:u64)->std::io::Result<u64>{
    use std::fs::OpenOptions;
    let bad=|_|std::io::Error::new(std::io::ErrorKind::InvalidData,"unsafe or unsupported blob repair");
    let lock=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
    lock.try_lock().map_err(|_|std::io::Error::new(std::io::ErrorKind::WouldBlock,"writer active"))?;
    let (_,g,mut blobs)=open_blobs(dir,budget).map_err(bad)?;
    let _lease=crate::leases::GenerationLease::try_exclusive(&g)?;
    if ordinal as usize>=blobs.len()||!(1..=1_000_000).contains(&max_records){return Err(bad(Error::Invalid));}
    let mut indices=Vec::new();let mut end=64;let mut remaining=max_records;
    for (i,b) in blobs.iter_mut().enumerate(){
      let idx=if i==ordinal as usize{let r=b.scan_recovery(remaining,resync_budget).map_err(bad)?;if r.unscanned_from.is_some()||r.frames.iter().any(|f|f.resync_candidate||f.overlap_conflict){return Err(bad(Error::Invalid));}let v:Vec<_>=r.frames.into_iter().map(|f|f.record).collect();for rec in &v{end=rec.physical_offset+u64::from(rec.frame_quanta)*4096;}v}else{b.scan_index(remaining).map_err(bad)?};
      remaining-=idx.len();let mut idx=idx;idx.sort_unstable_by_key(|r|(r.frame_hash,r.physical_offset));indices.push(idx);
    }
    // A conservative subset of R11: never truncate if ANY physical group in
    // the intact prefixes is incomplete, duplicated or inconsistent. Check
    // group identity even for the invalid payload at the first fault.
    if blobs[0].header.parity_scheme!=0 {
        let mut groups=BTreeMap::<u32,(u8,u8,u32,BTreeSet<u8>)>::new();
        for (i,b) in blobs.iter_mut().enumerate(){for r in &indices[i]{let bytes=b.read_at(r.physical_offset).map_err(bad)?;let t=verify_store(&bytes,&b.header).map_err(bad)?.trailer;
            if t.group_id==0{continue;}
            let state=groups.entry(t.group_id).or_insert((t.group_k,t.group_m,t.frame_quanta,BTreeSet::new()));
            if (state.0,state.1,state.2)!=(t.group_k,t.group_m,t.frame_quanta)||!state.3.insert(t.group_index){return Err(bad(Error::Invalid));}
        }}
        if groups.values().any(|(k,m,_,seen)|seen.len()!=usize::from(*k)+usize::from(*m)){return Err(bad(Error::Invalid));}
        let b=&mut blobs[ordinal as usize];
        if let Ok(raw)=b.read_raw_at_bounded(end,budget){if let Ok(t)=decode_frame_tail(&raw){if t.trailer.group_id!=0{return Err(bad(Error::Invalid));}}}
    }
    replay_graph_history(&g,max_records,false,|path,v|{for l in &v.loc{let i=l.blob as usize;resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())},true).map_err(bad)?;
    // Existing index is an additional conservative guard, including stale references.
    let mut index=File::open(g.join(format!("index/blob-{ordinal:02X}.idx")))?;let mut hb=[0;64];index.read_exact(&mut hb)?;let ih=IndexHeader::decode(&hb).map_err(bad)?;
    if ih.archive_id!=blobs[ordinal as usize].header.archive_id||ih.generation_id!=blobs[ordinal as usize].header.generation_id||ih.blob_ordinal!=ordinal||ih.hash_id!=2||ih.record_count>max_records as u64||ih.file_size().map_err(bad)?!=index.metadata()?.len(){return Err(bad(Error::Invalid));}
    for _ in 0..ih.record_count{let mut b=[0;64];index.read_exact(&mut b)?;let r=IndexRecord::decode(&b,&blobs[ordinal as usize].header).map_err(bad)?;if !indices[ordinal as usize].binary_search_by_key(&(r.frame_hash,r.physical_offset),|x|(x.frame_hash,x.physical_offset)).ok().is_some_and(|i|indices[ordinal as usize][i]==r){return Err(bad(Error::Invalid));}}
    let f=OpenOptions::new().write(true).open(g.join(format!("frames/blob-{ordinal:02X}.stash")))?;let removed=f.metadata()?.len().checked_sub(end).ok_or_else(||bad(Error::Invalid))?;if removed!=0{f.set_len(end)?;f.sync_all()?;}Ok(removed)
}

/// One physical frame selected by a global Mark, identified by its source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkedFrame {
    pub blob: u8,
    pub record: IndexRecord,
}
/// A read-only inventory, not authorization to delete or switch generations.
/// A later Sweep must revalidate under a writer gate or capture the post-Mark delta.
#[derive(Debug)]
pub struct CompactionMark {
    pub generation_id: u64,
    pub last_seq: u64,
    pub objects: Vec<ObjectInfo>,
    pub frames: Vec<MarkedFrame>,
    pub reclaimable_bytes: u64,
}
/// Global Mark for BASELINE STANDARD, including linked manifest history,
/// shared PACKED frames and complete live parity groups. No archive mutation
/// other than cooperative lock registration. A damaged source fails closed.
/// Budget bounds individual frame reads and conservative parity workspace;
/// max_records bounds manifest and physical inventories, not process RSS.
pub fn mark_compaction(dir: &Path, budget: u64, max_records: usize) -> Result<CompactionMark> {
    let _gate = crate::leases::snapshot_gate(dir).map_err(|_| Error::Invalid)?;
    mark_under_gate(dir,budget,max_records)
}
fn mark_under_gate(dir:&Path,budget:u64,max_records:usize)->Result<CompactionMark>{
    let (root, g, mut blobs) = open_blobs(dir, budget)?;
    let _lease = crate::leases::GenerationLease::try_shared(&g).map_err(|_| Error::Invalid)?;
    let indices = scan_blobs(&mut blobs, max_records)?;
    let resolve = |blobs: &mut Vec<BlobReader<File>>, path: &str, v: &Version, l: &Loc| {
        let i = usize::from(l.blob);
        resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?, indices.get(i).ok_or(Error::Invalid)?, path, v, l)
    };
    let state = replay_graph(&g, max_records, true, |path, v| {
        for l in &v.loc { resolve(&mut blobs, path, v, l)?; }
        Ok(())
    })?;
    let mut selected = BTreeSet::new();
    let mut objects = Vec::new();
    for (path, v) in &state.live {
        for l in &v.loc {
            let (off, _, _) = resolve(&mut blobs, path, v, l)?;
            selected.insert((l.blob, off));
        }
        let last = v.loc.last().ok_or(Error::Invalid)?;
        objects.push(ObjectInfo { path: path.clone(), file_ver: v.ver, length: last.offset.checked_add(last.len).ok_or(Error::Overflow)? });
    }
    let header = blobs[0].header.clone();
    let mut groups = BTreeMap::<u32, Vec<(u8, u64, MasterTrailer)>>::new();
    let mut live_groups = BTreeSet::new();
    for (i, blob) in blobs.iter_mut().enumerate() {
        for r in &indices[i] {
            let bytes = blob.read_at(r.physical_offset)?;
            let t = verify_store(&bytes, &header)?.trailer;
            if t.group_id != 0 {
                if selected.contains(&(i as u8, r.physical_offset)) { live_groups.insert(t.group_id); }
                groups.entry(t.group_id).or_default().push((i as u8, r.physical_offset, t));
            }
        }
    }
    for id in live_groups {
        let members = groups.get(&id).ok_or(Error::Invalid)?;
        let t = &members[0].2;
        let (k, m, q) = (usize::from(t.group_k), usize::from(t.group_m), t.frame_quanta);
        let n = k.checked_add(m).ok_or(Error::Overflow)?;
        if members.len() != n || members.iter().map(|x| x.0).collect::<BTreeSet<_>>().len() < 2 { return Err(Error::Invalid); }
        // Bound both the input frame buffers and recovery's conservative workspace.
        let size = u64::from(q).checked_mul(QUANTUM).ok_or(Error::Overflow)?;
        let workspace = size.checked_mul((2*n+k) as u64).ok_or(Error::Overflow)?;
        if workspace > budget { return Err(Error::Overflow); }
        let mut frames = vec![None; n];
        for (blob, off, tr) in members {
            let slot = frames.get_mut(usize::from(tr.group_index)).ok_or(Error::Invalid)?;
            if slot.is_some() || (tr.group_k, tr.group_m, tr.frame_quanta) != (t.group_k, t.group_m, q) { return Err(Error::Invalid); }
            *slot = Some(blobs[usize::from(*blob)].read_at(*off)?);
            selected.insert((*blob, *off));
        }
        crate::parity::recover_group(&header, id, q, k, m, &frames, usize::try_from(budget).map_err(|_| Error::Overflow)?)?;
    }
    let mut frames = Vec::new();
    let mut reclaimable_bytes = 0u64;
    for (i, records) in indices.into_iter().enumerate() {
        for record in records {
            if selected.contains(&(i as u8, record.physical_offset)) {
                frames.push(MarkedFrame { blob: i as u8, record });
            } else {
                reclaimable_bytes = reclaimable_bytes.checked_add(u64::from(record.frame_quanta)*QUANTUM).ok_or(Error::Overflow)?;
            }
        }
    }
    frames.sort_unstable_by_key(|f| (f.blob, f.record.physical_offset));
    Ok(CompactionMark { generation_id: root.generation_id, last_seq: state.last_seq, objects, frames, reclaimable_bytes })
}
/// Build a durable but inactive generation under an exclusive writer gate.
/// No switch, deletion, or concurrent delta merge is performed.
pub fn stage_compaction(dir:&Path,budget:u64,max_records:usize)->std::io::Result<crate::sweep::StagedGeneration>{
    use crate::sweep as s;
    let _gate=s::gate(dir)?;stage_under_gate(dir,budget,max_records)
}
fn stage_under_gate(dir:&Path,budget:u64,max_records:usize)->std::io::Result<crate::sweep::StagedGeneration>{stage_with_release(dir,budget,max_records,&mut |_|Ok(()))}
fn stage_with_release(dir:&Path,budget:u64,max_records:usize,release:&mut dyn FnMut(&Path)->std::io::Result<()>)->std::io::Result<crate::sweep::StagedGeneration>{
    use crate::sweep as s;
    let plan=mark_under_gate(dir,budget,max_records).map_err(s::err)?;
    let (_,source,mut blobs)=open_blobs(dir,budget).map_err(s::err)?;let h=blobs[0].header.clone();
    let state=replay_graph(&source,max_records,true,|_,_|Ok(())).map_err(s::err)?;
    let lines=state.live.values().try_fold(0usize,|a,v|a.checked_add(s::lines(v.loc.len())).ok_or_else(s::bad))?;if lines>max_records{return Err(s::bad())}
    let (dest,g)=s::reserve(dir,&h)?;
    if h.parity_scheme!=0{let a=s::alloc(&source.join("alloc/groups.alloc"),&h,4,0)?;s::write_alloc(&g,&dest,4,0,a.reserved_through)?;}
    s::sync(&g.join("alloc"))?;s::sync(&g)?;release(&g)?;
    let bytes=s::copy_frames(&dest,&g,&mut blobs,&plan.frames,budget,|h,b|Ok(verify_store(b,h)?.trailer))?;
    let mut m=std::fs::OpenOptions::new().create_new(true).write(true).open(g.join("manifest.jsonl"))?;let mut seq=1u64;
    for (p,v) in &state.live{let loc:Vec<_>=v.loc.iter().map(|l|format!("[{},\"{}\",\"{}\",\"{}\"]",l.blob,hex(&l.hash),l.offset,l.len)).collect();s::manifest_records(p,v.ver,&loc,|op,fields|{writeln!(m,"{{\"seq\":\"{seq}\",\"op\":\"{op}\",{}",&fields[1..])?;seq+=1;Ok(())})?;}m.sync_all()?;s::finish(&g)?;
    let mut check=Vec::new();for b in 0..dest.blob_count{let reader=BlobReader::open(File::open(g.join(format!("frames/blob-{b:02X}.stash")))?,budget).map_err(s::err)?;if reader.header!=dest{return Err(s::bad())}check.push(reader);}
    let indices=scan_blobs(&mut check,max_records).map_err(s::err)?;
    let replay=replay_graph(&g,max_records,false,|path,v|{for l in &v.loc{let i=l.blob as usize;resolve_extent(check.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())}).map_err(s::err)?;
    if replay.live!=state.live{return Err(s::bad())}
    Ok(s::StagedGeneration{generation_id:dest.generation_id,source_generation:h.generation_id,copied_frames:plan.frames.len(),copied_bytes:bytes,rebuilt_frames:0,recomputed_parity:0,rewritten_frames:0,repacked_objects:0,versions:state.live.len() as u64})
}

/// Offline STANDARD compaction. Holds writer gate from Mark through durable Switch.
pub fn compact(dir:&Path,budget:u64,max_records:usize)->std::io::Result<crate::sweep::StagedGeneration>{compact_observed(dir,budget,max_records,|_|Ok(()))}
pub fn compact_observed(dir:&Path,budget:u64,max_records:usize,observe:impl FnMut(crate::sweep::SwitchStage)->std::io::Result<()>)->std::io::Result<crate::sweep::StagedGeneration>{
    let _gate=crate::sweep::gate(dir)?;
    let staged=stage_under_gate(dir,budget,max_records)?;
    crate::sweep::publish(dir,&staged,None,observe)?;Ok(staged)
}

/// Concurrent opaque copy; if the source changes, rebuild under Freeze.
pub fn compact_online(dir:&Path,budget:u64,max_records:usize,during:impl FnMut()->std::io::Result<()>)->std::io::Result<crate::sweep::OnlineCompaction>{
    crate::sweep::online(dir,usize::try_from(budget).map_err(|_|crate::sweep::bad())?,max_records,during,None,|_,release|stage_with_release(dir,budget,max_records,release),|_|Err(std::io::Error::new(std::io::ErrorKind::Unsupported,"legacy BASELINE compaction has no delta merge")))
}
/// Collect one older generation after full active Mark validation.
pub fn collect_generation(dir:&Path,id:u64,budget:u64,max_records:usize)->std::io::Result<crate::sweep::GcOutcome>{
    use crate::sweep as s;
    s::collect(dir,None,id,|old,_|{
        mark_under_gate(dir,budget,max_records).map_err(s::err)?;
        let (_,g,_)=open_blobs(dir,budget).map_err(s::err)?;
        let current=replay_graph(&g,max_records,false,|_,_|Ok(())).map_err(s::err)?;
        let prior=replay_graph(old,max_records,true,|_,_|Ok(())).map_err(s::err)?;
        for (path,v) in prior.live{
            // A missing path is safe only when the verified current history
            // proves that version (or a newer committed version) was applied.
            if current.applied_max.get(&path).is_none_or(|n|*n<v.ver){return Err(s::bad())}
            if let Some(now)=current.live.get(&path){if now.ver==v.ver&&*now!=v{return Err(s::bad())}}
        }Ok(())
    })
}
