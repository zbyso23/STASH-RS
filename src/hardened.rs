//! HARDENED policy: the local marker and freshness checks against the
//! Generation Anchor (`crate::anchor`). Reading only; no HARDENED writer yet.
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

/// The security policy an opener expects, from configuration the archive's
/// storage cannot change (§15A.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// Follow the local marker when no anchor is configured. This does not
    /// protect against an adversary who controls the storage and deletes it.
    #[default]
    Auto,
    Standard,
    /// An anchor is required, whatever the storage says.
    Hardened,
}

/// Why a HARDENED open or operation was refused (inside an `io::Error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// a security incident; nothing falls back
    Rollback(String),
    /// no anchor for a HARDENED archive, or one for a STANDARD archive
    AnchorRequired(String),
    Unavailable(String),
    /// creation crashed before the anchor existed
    Incomplete,
    /// HARDENED archives cannot be written yet
    ReadOnly,
}
impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rollback(m) => write!(f, "rollback or tampering detected against the generation anchor: {m}"),
            Self::AnchorRequired(m) => write!(f, "generation anchor policy mismatch: {m}"),
            Self::Unavailable(m) => f.write_str(m),
            Self::Incomplete => f.write_str("incomplete archive: its creation was interrupted before the generation anchor existed"),
            Self::ReadOnly => f.write_str("HARDENED archives are read-only in stash-rs for now"),
        }
    }
}
impl std::error::Error for PolicyError {}
impl From<PolicyError> for io::Error {
    fn from(e: PolicyError) -> Self {
        let kind = match e {
            PolicyError::Rollback(_) | PolicyError::Incomplete => io::ErrorKind::InvalidData,
            PolicyError::AnchorRequired(_) => io::ErrorKind::PermissionDenied,
            PolicyError::Unavailable(_) => io::ErrorKind::ConnectionRefused,
            PolicyError::ReadOnly => io::ErrorKind::Unsupported,
        };
        io::Error::new(kind, e)
    }
}
pub(crate) fn rollback(m: impl Into<String>) -> io::Error {
    PolicyError::Rollback(m.into()).into()
}

/// `root.current`: its bytes and content, `None` when missing or not a root.
fn local_root(dir: &Path) -> io::Result<Option<(Vec<u8>, Root)>> {
    let mut b = Vec::new();
    match File::open(dir.join("root.current")) {
        Ok(f) => f.take(65).read_to_end(&mut b)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Root::decode(&b).ok().map(|r| (b, r)))
}
/// The archive_id from the root, else from the newest generation.
fn archive_id(dir: &Path) -> io::Result<[u8; 32]> {
    if let Some((_, r)) = local_root(dir)? {
        return Ok(r.archive_id);
    }
    let mut newest = None;
    for e in fs::read_dir(dir)? {
        let name = e?.file_name();
        let id = name.to_str().and_then(|n| n.strip_prefix("generation-")).filter(|h| h.len() == 16).and_then(|h| u64::from_str_radix(h, 16).ok());
        newest = newest.max(id);
    }
    let id = newest.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no archive found"))?;
    Ok(any_header(&dir.join(format!("generation-{id:016X}")))?.archive_id)
}
/// Every blob carries the same header (§2.2).
fn any_header(g: &Path) -> io::Result<Header> {
    for b in 0..=254u8 {
        let mut hb = [0u8; 64];
        if File::open(g.join(format!("frames/blob-{b:02X}.stash"))).and_then(|mut f| f.read_exact(&mut hb)).is_ok() {
            if let Ok(h) = Header::decode(&hb) {
                return Ok(h);
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no blob with a readable archive header"))
}

/// "Never silently downgrade" and "no anti-rollback without an anchor"
/// (§15A.2). A configured anchor is trusted configuration: it makes the opener
/// expect HARDENED whatever the storage says.
pub fn check_policy(dir: &Path, anchor: Option<&dyn GenerationAnchor>, policy: Policy) -> io::Result<()> {
    let required = |m: &str| -> io::Result<()> { Err(PolicyError::AnchorRequired(m.into()).into()) };
    match (policy, anchor) {
        (Policy::Standard, Some(_)) => return required("an anchor was given with policy STANDARD"),
        (Policy::Hardened, None) => return required("policy HARDENED needs the archive's generation anchor (SPEC §15A.2)"),
        _ => {}
    }
    match (is_hardened(dir)?, anchor) {
        (true, None) => required("the archive is HARDENED; open it with its generation anchor (leaving HARDENED is an explicit operator action)"),
        (false, Some(a)) => {
            let id = archive_id(dir).map_err(|e| rollback(format!("a generation anchor is configured but the policy marker is missing and the archive cannot be identified: {e}")))?;
            match a.load(&id) {
                Err(AnchorError::NotFound) => required("the archive is STANDARD; enroll it first"),
                Err(e) => Err(PolicyError::Unavailable(e.to_string()).into()),
                Ok(_) => Err(rollback(format!("the anchor holds state for this archive but the policy marker {POLICY_NAME} is missing: removed by tampering, an interrupted enrollment, or HARDENED was left (then open without the anchor)"))),
            }
        }
        _ => Ok(()),
    }
}

/// The state the anchor names, checked against the local storage.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub root: Root,
    pub manifest_length: u64,
    pub anchored: Anchor,
    /// false: `root.current` is missing, damaged or older. The anchored generation
    /// counts only after complete verification (§2.1.2.1, §13.6.1).
    pub root_current: bool,
}
/// The generation the anchor names, without checking the local storage: raw
/// recovery labels what it scans with it (§11.8).
pub fn anchored_generation(dir: &Path, anchor: &dyn GenerationAnchor) -> io::Result<u64> {
    Ok(anchor.load(&archive_id(dir)?)?.generation_id)
}
/// Steps 1-7 of the authoritative open (§11.8) except that verification.
pub fn resolve(dir: &Path, anchor: &dyn GenerationAnchor) -> io::Result<Resolved> {
    let id = archive_id(dir)?;
    let local = local_root(dir)?;
    let a = match anchor.load(&id) {
        Ok(a) if a.archive_id == id => a,
        Ok(_) => return Err(rollback("the anchor names another archive")),
        Err(AnchorError::NotFound) if local.is_none() => return Err(PolicyError::Incomplete.into()),
        Err(AnchorError::NotFound) => return Err(rollback("no anchor for a HARDENED archive (deleted, or the wrong provider)")),
        Err(e) => return Err(PolicyError::Unavailable(e.to_string()).into()),
    };
    let root = Root { generation_id: a.generation_id, archive_id: id };
    if sha256(&root.encode()) != a.root_digest {
        return Err(rollback("the anchored root_digest is not that of the anchored generation"));
    }
    let root_current = match &local {
        Some((_, l)) if l.generation_id > a.generation_id => {
            return Err(rollback(format!("root.current names generation {}, the anchor {}; local storage may not advance trust (SPEC §13.6.1)", l.generation_id, a.generation_id)));
        }
        Some((b, l)) if l.generation_id == a.generation_id => {
            if sha256(b) != a.root_digest {
                return Err(rollback("root.current digest differs from the anchored root_digest"));
            }
            true
        }
        _ => false,
    };
    let man = generation(dir, &root).join("manifest.jsonl");
    let size = fs::metadata(&man).map_err(|e| rollback(format!("manifest of the anchored generation {}: {e}", a.generation_id)))?.len();
    if size < a.manifest_length {
        return Err(rollback(format!("manifest is {size} bytes, the anchor covers {}", a.manifest_length)));
    }
    if prefix(&man, a.manifest_length).map_err(|e| rollback(format!("manifest: {e}")))? != a.manifest_digest {
        return Err(rollback("manifest prefix digest differs from the anchor"));
    }
    Ok(Resolved { root, manifest_length: a.manifest_length, anchored: a, root_current })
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
