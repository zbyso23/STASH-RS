//! Bounded ADD/DEL manifest reader for the plaintext BASELINE subset.
use crate::{core::*, wire::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
};
#[derive(Debug)]
enum J {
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
                _ => out.push(b),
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
#[derive(Debug)]
struct Loc {
    blob:u8,
    hash: [u8; 32],
    offset: u64,
    len: u64,
}
#[derive(Debug)]
struct Version {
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
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid)?;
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
struct Replay { live:BTreeMap<String,Version>, last_seq:u64, max_ver:Option<u64>, committed_bytes:u64, manifest_records:usize, extent_records:usize, open:Vec<String> }
fn replay(mut reader: impl BufRead, max:usize, allow_torn:bool, check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay> {
    replay_lines(max, |line| {
        let n=reader.by_ref().take(1048578).read_until(b'\n',line).map_err(|_|Error::Truncated)?;
        if n==0{return Ok(None);}if n>1048577{return Err(Error::Overflow);}
        if allow_torn&&(line.contains(&0)||line.last()!=Some(&b'\n')){return Ok(None);}
        if line.last()!=Some(&b'\n'){return Err(Error::Truncated);}Ok(Some(0))
    },check)
}
fn replay_lines(max:usize,mut next_line:impl FnMut(&mut Vec<u8>)->Result<Option<usize>>,check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay> {
    let mut line=Vec::new();
    replay_fields(max, || {
        line.clear();
        let Some(source)=next_line(&mut line)? else{return Ok(None)};
        let n=line.len(); line.pop();
        let mut p=Parser{b:&line,i:0};
        let J::O(m)=p.value(0)? else{return Err(Error::Invalid)};
        p.ws(); if p.i!=line.len(){return Err(Error::Invalid)};
        Ok(Some((source,n,m)))
    },check)
}
fn replay_fields(max:usize,mut next:impl FnMut()->Result<Option<(usize,usize,BTreeMap<String,J>)>>,mut check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay> {
    let mut live = BTreeMap::new();
    let mut versions = BTreeSet::new();
    let mut applied_max = BTreeMap::<String, u64>::new();
    let mut seq = 0;
    let mut total = 0usize;
    let mut committed_bytes = 0u64;
    let mut pending=BTreeMap::<String,Pending>::new();
    let mut seen_tx=BTreeSet::new();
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
                if live.get(&path).map(|v:&Version|v.ver)!=Some(ver){return Err(Error::Invalid);}
                live.remove(&path);
            }else{
                if !versions.insert(ver)||applied_max.get(&path).is_some_and(|v|*v>=ver)||pending.values().any(|t|t.path==path){return Err(Error::Invalid);}
                if op=="ADD_BEGIN"{
                    let id=tx_id(pop(&mut m,"tx_id")?)?;
                    if pending.len()>=1024{return Err(Error::Overflow);}
                    if !seen_tx.insert(id.clone()){return Err(Error::Invalid);}
                    pending.insert(id,Pending{path,ver,source,batches:BTreeMap::new(),duplicate:false});
                }else{
                    let mut loc=parse_loc(pop(&mut m,"loc")?)?;validate_locations(&mut loc)?;
                    total=total.checked_add(loc.len()).ok_or(Error::Overflow)?;if total>max{return Err(Error::Overflow);}
                    applied_max.insert(path.clone(),ver);let v=Version{ver,loc};check(&path,&v)?;live.insert(path,v);
                }
            }
          }
          "ADD_EXTENT"|"ADD_COMMIT"|"ADD_ABORT"=>{
            let id=tx_id(pop(&mut m,"tx_id")?)?;
            if op=="ADD_EXTENT"{
                let batch=number(pop(&mut m,"extent_sequence")?)?;let loc=parse_loc(pop(&mut m,"loc")?)?;
                total=total.checked_add(loc.len()).ok_or(Error::Overflow)?;if total>max{return Err(Error::Overflow);}
                let t=pending.get_mut(&id).ok_or(Error::Invalid)?;if t.source!=source{return Err(Error::Invalid);}
                if t.batches.contains_key(&batch){t.duplicate=true;}else{t.batches.insert(batch,loc);}
            }else{
                let t=pending.remove(&id).ok_or(Error::Invalid)?;if t.source!=source{return Err(Error::Invalid);}
                if op=="ADD_COMMIT"{
                    let batches=number(pop(&mut m,"extent_record_count")?)?;
                    let count=number(pop(&mut m,"extent_count")?)?;
                    let actual=t.batches.values().try_fold(0usize,|n,v|n.checked_add(v.len()).ok_or(Error::Overflow))?;
                    if !t.duplicate && t.batches.len()==batches as usize && actual==count as usize && t.batches.keys().copied().eq(0..batches){
                        let mut loc:Vec<_>=t.batches.into_values().flatten().collect();validate_locations(&mut loc)?;
                        if applied_max.get(&t.path).is_some_and(|v|*v>=t.ver){return Err(Error::Invalid);}
                        applied_max.insert(t.path.clone(),t.ver);let v=Version{ver:t.ver,loc};check(&t.path,&v)?;live.insert(t.path,v);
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
    Ok(Replay{live,last_seq:seq,max_ver:versions.last().copied(),committed_bytes,manifest_records:records,extent_records:total,open:pending.into_keys().collect()})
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
    let (_,g,mut blobs)=open_blobs(dir,budget)?;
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
pub(crate) fn inspect_append(dir:&Path,budget:u64,max_records:usize)->Result<AppendInspection>{
    inspect_append_mode(dir,budget,max_records,false)
}
pub(crate) fn inspect_append_mode(dir:&Path,budget:u64,max_records:usize,parity:bool)->Result<AppendInspection>{
    let (root,g,mut blobs)=open_blobs(dir,budget)?;
    if root.generation_id!=0 || (blobs[0].header.parity_scheme!=0)!=parity || (!parity && blobs[0].header.mode!=0){return Err(Error::Unsupported);}
    let indices=scan_blobs(&mut blobs,max_records)?;
    let state=replay(BufReader::new(File::open(g.join("manifest.jsonl")).map_err(|_|Error::Truncated)?),max_records,false,|path,v|{for l in &v.loc{let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())})?;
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
 let (_,g,mut blobs)=open_blobs(dir,budget)?;let indices=scan_blobs(&mut blobs,max_records)?;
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
fn replay_graph(g:&Path,max:usize,allow_torn:bool,check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay>{
    let mut source=GraphSource::open(g,max,allow_torn)?;
    let mut state=replay_lines(max,|line|source.next(line),check)?;
    state.committed_bytes=source.root_bytes;state.last_seq=source.last_seq;Ok(state)
}

/// Experimental read-only logical snapshot, for a quiescent open on a BASELINE
/// generation with no concurrent compaction/GC. Immutable frames remain valid
/// across cooperating append/DEL operations. No cross-process reader lease yet.
pub struct VfsSnapshot {
    generation_id:u64,
    manifest_length:u64,
    live:BTreeMap<String,Version>,
    blobs:Vec<BlobReader<File>>,
    indices:Vec<Vec<IndexRecord>>,
}
impl VfsSnapshot {
    pub fn open(dir:&Path,budget:u64,max_records:usize)->Result<Self>{
        let (root,g,mut blobs)=open_blobs(dir,budget)?;
        let indices=scan_blobs(&mut blobs,max_records)?;
        let state=replay_graph(&g,max_records,true,|path,v|{
            for l in &v.loc {let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())
        })?;
        Ok(Self{generation_id:root.generation_id,manifest_length:state.committed_bytes,live:state.live,blobs,indices})
    }
    pub fn generation_id(&self)->u64{self.generation_id}
    pub fn manifest_length(&self)->u64{self.manifest_length}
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
          _=>return Err(Error::Unsupported)
        } if !m.is_empty(){return Err(Error::Invalid)} Ok(())
    }
    #[cfg(feature="zstd-system")]
    pub(crate) struct ProfileReplay {
        pub objects: BTreeMap<String,(u64,Vec<(u8,[u8;32],u64,u64)>)>,
        pub metadata_used: usize,
        pub last_seq:u64,
        pub max_ver:Option<u64>,
        pub records:usize,
        pub extent_records:usize,
        pub open:Vec<String>,
    }
    #[cfg(feature="zstd-system")]
    pub(crate) fn replay_profile(mut reader:impl BufRead,secure:bool,chain:&mut crate::secure::ManifestChain,keys:&crate::crypto::Keys,budget:usize,max:usize)->Result<ProfileReplay>{
        let mut line=Vec::new();
        let mut used=0usize;
        let replay=replay_fields(max,||{
            line.clear();
            let n=reader.by_ref().take((budget.min(1048577)+1) as u64).read_until(b'\n',&mut line).map_err(|_|Error::Truncated)?;
            if n==0{return Ok(None)}
            if n>budget||n>1048577||line.last()!=Some(&b'\n'){return Err(Error::Invalid)}
            let m=if secure {
                let (seq,op,plain)=chain.open_record(keys,&line,budget)?;
                let mut m=fields(&plain)?;
                pop(&mut m,"prev")?;
                m.insert("seq".into(),J::S(seq.to_string()));
                m.insert("op".into(),J::S(op.strip_suffix("_ENC").ok_or(Error::Invalid)?.into()));
                m
            }else{fields(&line[..n-1])?};
            // Charge retained history as well as live records. Conservative logical
            // accounting, not an allocator/RSS measurement.
            let path_bytes=match m.get("path"){Some(J::S(s))=>s.len(),_=>0};
            let locations=match m.get("loc"){Some(J::A(a))=>a.len(),_=>0};
            used=used.checked_add(128).and_then(|v|v.checked_add(path_bytes.checked_mul(3)?)).and_then(|v|v.checked_add(locations.checked_mul(64)?)).ok_or(Error::Overflow)?;
            if used>budget{return Err(Error::Overflow)}
            Ok(Some((0,n,m)))
        },|_,v|if v.loc.iter().any(|l|l.blob!=0){Err(Error::Invalid)}else{Ok(())})?;
        Ok(ProfileReplay{objects:replay.live.into_iter().map(|(p,v)|(p,(v.ver,v.loc.into_iter().map(|l|(l.blob,l.hash,l.offset,l.len)).collect()))).collect(),metadata_used:used,last_seq:replay.last_seq,max_ver:replay.max_ver,records:replay.manifest_records,extent_records:replay.extent_records,open:replay.open})
    }
}
