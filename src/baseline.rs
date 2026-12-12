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
struct Pending { path:String, ver:u64, batches:BTreeMap<u32,Vec<Loc>>, duplicate:bool }
fn number(v:J)->Result<u32>{if let J::N(n)=v{Ok(n)}else{Err(Error::Invalid)}}
fn tx_id(v:J)->Result<String>{let s=string(v)?;if s.len()!=32||!s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Invalid);}Ok(s)}
struct Replay { live:BTreeMap<String,Version>, last_seq:u64, max_ver:Option<u64>, committed_bytes:u64, open:Vec<String> }
fn replay(mut reader: impl BufRead, max: usize, allow_torn:bool, mut check:impl FnMut(&str,&Version)->Result<()>) -> Result<Replay> {
    let mut live = BTreeMap::new();
    let mut versions = BTreeSet::new();
    let mut applied_max = BTreeMap::<String, u64>::new();
    let mut seq = 0;
    let mut total = 0usize;
    let mut committed_bytes = 0u64;
    let mut line = Vec::new();
    let mut pending=BTreeMap::<String,Pending>::new();
    let mut seen_tx=BTreeSet::new();
    let mut records=0usize;
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(1048578)
            .read_until(b'\n', &mut line)
            .map_err(|_| Error::Truncated)?;
        if n == 0 {
            break;
        }
        if n > 1048577 {
            return Err(Error::Overflow);
        }
        if allow_torn && (line.contains(&0) || line.last() != Some(&b'\n')) {break;}
        if line.last() != Some(&b'\n') { return Err(Error::Truncated); }
        line.pop();
        let mut p = Parser { b: &line, i: 0 };
        let J::O(mut m) = p.value(0)? else {
            return Err(Error::Invalid);
        };
        p.ws();
        if p.i != line.len() {
            return Err(Error::Invalid);
        }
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
                    pending.insert(id,Pending{path,ver,batches:BTreeMap::new(),duplicate:false});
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
                let t=pending.get_mut(&id).ok_or(Error::Invalid)?;
                if t.batches.contains_key(&batch){t.duplicate=true;}else{t.batches.insert(batch,loc);}
            }else{
                let t=pending.remove(&id).ok_or(Error::Invalid)?;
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
    Ok(Replay{live,last_seq:seq,max_ver:versions.last().copied(),committed_bytes,open:pending.into_keys().collect()})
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
) -> Result<()> { extract_impl(dir,path,budget,max_records,out,false) }
/// STANDARD committed manifest reader: ignore a final non-LF line or the first
/// NUL-bearing line and everything following it (§10.4.2). No blob repair.
pub fn extract_committed(dir:&Path,path:&str,budget:u64,max_records:usize,out:impl Write)->Result<()> {
    extract_impl(dir,path,budget,max_records,out,true)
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
    if h.mode!=0||h.hash_id!=2||h.codec_id!=0||h.parity_scheme!=0||h.encrypted(){return Err(Error::Unsupported);}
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
fn extract_impl(dir:&Path,path:&str,budget:u64,max_records:usize,mut out:impl Write,allow_torn:bool)->Result<()> {
    validate_path(path.as_bytes())?;
    let (_,g,mut blobs)=open_blobs(dir,budget)?;
    let count=blobs.len();
    let state=replay(BufReader::new(File::open(g.join("manifest.jsonl")).map_err(|_|Error::Truncated)?),max_records,allow_torn,|_,v|if v.loc.iter().all(|l|usize::from(l.blob)<count){Ok(())}else{Err(Error::Invalid)})?;
    let v=state.live.get(path).ok_or(Error::Invalid)?;
    let indices=scan_blobs(&mut blobs,max_records)?;
    for l in &v.loc{
        let i=usize::from(l.blob);let blob=blobs.get_mut(i).ok_or(Error::Invalid)?;
        let (off,inner,len)=resolve_extent(blob,&indices[i],path,v,l)?;
        let b=blob.read_at(off)?; let p=parse_plain_frame(&b,&blob.header)?;
        let start=usize::try_from(inner).map_err(|_|Error::Overflow)?;
        let end=usize::try_from(inner.checked_add(len).ok_or(Error::Overflow)?).map_err(|_|Error::Overflow)?;
        out.write_all(p.payload.get(start..end).ok_or(Error::Invalid)?).map_err(|_|Error::Invalid)?;
    }
    Ok(())
}
/// Strict validation for the clean append writer. All historical ADDs must
/// resolve; no unsupported transactions or torn tails are silently accepted.
pub(crate) struct AppendInspection {pub header:Header,pub generation:std::path::PathBuf,pub last_seq:u64,pub max_ver:Option<u64>,pub next_ordinals:Vec<u64>,pub records:usize,pub open:Vec<String>,pub live:BTreeMap<String,u64>}
pub(crate) fn inspect_append(dir:&Path,budget:u64,max_records:usize)->Result<AppendInspection>{
    let (root,g,mut blobs)=open_blobs(dir,budget)?;
    if root.generation_id!=0{return Err(Error::Unsupported);}
    let indices=scan_blobs(&mut blobs,max_records)?;
    let state=replay(BufReader::new(File::open(g.join("manifest.jsonl")).map_err(|_|Error::Truncated)?),max_records,false,|path,v|{for l in &v.loc{let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())})?;
    let mut max_ver=state.max_ver;let mut next_ordinals=Vec::new();let mut records=0;
    for (blob,index) in blobs.iter_mut().zip(&indices){let mut next=0;records+=index.len();for r in index{
        next=next.max(r.frame_ordinal.checked_add(1).ok_or(Error::Overflow)?);
        let b=blob.read_at(r.physical_offset)?;let p=parse_plain_frame(&b,&blob.header)?;
        for e in p.entries{max_ver=Some(max_ver.map_or(e.file_ver,|v|v.max(e.file_ver)));}
    }next_ordinals.push(next);}
    Ok(AppendInspection{header:blobs[0].header.clone(),generation:g,last_seq:state.last_seq,max_ver,next_ordinals,records,open:state.open,live:state.live.into_iter().map(|(p,v)|(p,v.ver)).collect()})
}

/// Verify every committed ADD against intact blobs before returning the safe manifest boundary.
pub(crate) fn inspect_manifest_tail(dir:&Path,budget:u64,max_records:usize)->Result<(std::path::PathBuf,u64)> {
    let (_,g,mut blobs)=open_blobs(dir,budget)?;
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
 let state=replay(BufReader::new(File::open(g.join("manifest.jsonl")).map_err(|_|Error::Truncated)?),max_records,true,|path,v|{for l in &v.loc{let i=usize::from(l.blob);resolve_extent(blobs.get_mut(i).ok_or(Error::Invalid)?,indices.get(i).ok_or(Error::Invalid)?,path,v,l)?;}Ok(())})?;
 state.live.into_iter().map(|(path,v)|{let last=v.loc.last().ok_or(Error::Invalid)?;Ok(ObjectInfo{path,file_ver:v.ver,length:last.offset.checked_add(last.len).ok_or(Error::Overflow)?})}).collect()
}
