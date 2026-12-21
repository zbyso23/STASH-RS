//! HARDENED policy: the local marker and freshness checks against the
//! Generation Anchor (`crate::anchor`). Not yet a HARDENED archive writer.
pub use crate::anchor::*;
use crate::{core::{sha256,Sha256},wire::{crc32c,Root,Header},sweep};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},io::{self,Read,Write},path::{Path,PathBuf}};
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"anchor mismatch or invalid state")}

/// Local marker of a HARDENED archive (that of the Go reference): an opener
/// without an anchor fails instead of silently downgrading to STANDARD. It lies
/// on the archive's storage, so it guards against mistakes, not adversaries.
pub const POLICY_NAME: &str = "policy.hardened";

/// The marker's bytes: `STPOLICY`, archive_id, CRC32C.
pub fn encode_policy(archive_id: &[u8; 32]) -> [u8; 44] {
    let mut b = [0u8; 44];
    b[..8].copy_from_slice(b"STPOLICY");
    b[8..40].copy_from_slice(archive_id);
    let crc = crc32c(&[&b[..40]]);
    b[40..].copy_from_slice(&crc.to_le_bytes());
    b
}
/// Whether the marker exists. Anything under its name counts, damaged content
/// and dangling links included: the opener then needs the anchor, which decides.
pub fn is_hardened(dir: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(dir.join(POLICY_NAME)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
/// Write the marker by atomic durable replacement.
pub fn write_policy(dir: &Path, archive_id: &[u8; 32]) -> io::Result<()> {
    let mut r = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut r)?;
    let tmp = dir.join(format!("{POLICY_NAME}.tmp-{}", crate::core::hex(&r)));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let done = f.write_all(&encode_policy(archive_id)).and_then(|()| f.sync_all()).and_then(|()| fs::rename(&tmp, dir.join(POLICY_NAME)));
    if done.is_err() { let _ = fs::remove_file(&tmp); }
    done?;
    sweep::sync(dir)
}
fn generation(dir:&Path,root:&Root)->PathBuf{dir.join(format!("generation-{:016X}",root.generation_id))}
fn header(g:&Path,root:&Root)->io::Result<Header>{let mut b=[0;64];File::open(g.join("frames/blob-00.stash"))?.read_exact(&mut b)?;let h=Header::decode(&b).map_err(sweep::err)?;if h.archive_id!=root.archive_id||h.generation_id!=root.generation_id{return Err(bad())}Ok(h)}
fn reservations(dir:&Path,g:&Path,h:&Header)->io::Result<BTreeMap<(u8,u8),u64>>{let mut r=BTreeMap::new();if h.encrypted(){for (k,b,p) in [(0,0,dir.join("alloc/generation.alloc")),(2,0,g.join("alloc/manifest.alloc"))]{r.insert((k,b),sweep::alloc(&p,h,k,b)?.reserved_through);}if h.parity_scheme!=0{r.insert((4,0),sweep::alloc(&g.join("alloc/groups.alloc"),h,4,0)?.reserved_through);}for b in 0..h.blob_count{r.insert((3,b),sweep::alloc(&g.join(format!("alloc/blob-{b:02X}.alloc")),h,3,b)?.reserved_through);}}Ok(r)}
fn prefix(p:&Path,n:u64)->io::Result<[u8;32]>{let mut f=File::open(p)?.take(n);let mut h=Sha256::new();let mut b=[0;8192];let mut last=0;loop{let k=f.read(&mut b)?;if k==0{break}last=b[k-1];h.update(&b[..k]).map_err(sweep::err)?;}if f.limit()!=0||n!=0&&last!=b'\n'{return Err(bad())}Ok(h.finish())}
/// Capture a candidate only. Caller must hold writer gate and perform full verification/durability before trusting it.
pub fn capture(dir:&Path,root:&Root)->io::Result<Anchor>{let g=generation(dir,root);let h=header(&g,root)?;let p=g.join("manifest.jsonl");let n=fs::metadata(&p)?.len();Ok(Anchor{archive_id:root.archive_id,generation_id:root.generation_id,root_digest:sha256(&root.encode()),manifest_length:n,manifest_digest:prefix(&p,n)?,reservations:reservations(dir,&g,&h)?})}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]pub enum LocalState{Exact,UnanchoredTail}
/// Freshness check only, not a full archive open. Never reads unanchored records.
pub fn verify_local(dir:&Path,provider:&dyn GenerationAnchor,id:&[u8;32])->io::Result<LocalState>{let _gate=crate::leases::snapshot_gate(dir)?;verify_under_gate(dir,provider,id)}
pub(crate) fn verify_under_gate(dir:&Path,provider:&dyn GenerationAnchor,id:&[u8;32])->io::Result<LocalState>{let a=provider.load(id)?;if a.archive_id!=*id{return Err(bad())}let mut raw=Vec::new();File::open(dir.join("root.current"))?.take(65).read_to_end(&mut raw)?;let root=Root::decode(&raw).map_err(sweep::err)?;if root.archive_id!=*id||root.generation_id!=a.generation_id||sha256(&raw)!=a.root_digest{return Err(bad())}let g=generation(dir,&root);let h=header(&g,&root)?;let p=g.join("manifest.jsonl");if prefix(&p,a.manifest_length)?!=a.manifest_digest{return Err(bad())}let r=reservations(dir,&g,&h)?;if r.keys().ne(a.reservations.keys())||a.reservations.iter().any(|(k,v)|r[k]<*v){return Err(bad())}Ok(if fs::metadata(p)?.len()==a.manifest_length{LocalState::Exact}else{LocalState::UnanchoredTail})}
