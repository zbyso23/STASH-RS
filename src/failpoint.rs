//! P7 crash lab: named failpoints at the durability boundaries of SPEC §17.6.
//!
//! Inactive unless the environment asks for them; then
//!
//! * `STASH_RS_FAILPOINT=name:N` aborts the process (SIGABRT, no unwinding,
//!   no flush) at the N-th hit of `name`; `name:N:torn` at a write boundary
//!   writes only the first half of the bytes, then aborts (a torn write);
//! * `STASH_RS_FAILPOINT_LOG=file` appends the name of every hit (to
//!   enumerate the boundaries an operation crosses);
//! * `STASH_RS_NONCE_LOG=file` appends every AEAD nonce with a fingerprint of
//!   its key before the ciphertext exists (SPEC §17.6: verify against every
//!   nonce ever produced, torn writes included).
use std::{
    fs::OpenOptions,
    io::{self, Write},
    sync::{atomic::{AtomicU64, Ordering}, OnceLock},
};

struct Spec {
    name: String,
    at: u64,
    torn: bool,
}
fn spec() -> &'static Option<Spec> {
    static S: OnceLock<Option<Spec>> = OnceLock::new();
    S.get_or_init(|| {
        let v = std::env::var("STASH_RS_FAILPOINT").ok()?;
        let mut it = v.split(':');
        let name = it.next()?.to_string();
        let at = it.next()?.parse().ok()?;
        Some(Spec { name, at, torn: it.next() == Some("torn") })
    })
}
fn log_path() -> &'static Option<String> {
    static S: OnceLock<Option<String>> = OnceLock::new();
    S.get_or_init(|| std::env::var("STASH_RS_FAILPOINT_LOG").ok())
}
static HITS: AtomicU64 = AtomicU64::new(0);

/// Whether this hit of `name` is the armed one (logs every hit).
fn fires(name: &str) -> Option<bool> {
    if let Some(p) = log_path() {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
            // one write: several threads append
            let _ = f.write_all(format!("{name}\n").as_bytes());
        }
    }
    let s = spec().as_ref()?;
    if s.name != name {
        return None;
    }
    (HITS.fetch_add(1, Ordering::SeqCst) + 1 == s.at).then_some(s.torn)
}

/// A crash point before a durability step (fsync, rename, removal).
pub(crate) fn hit(name: &str) {
    if fires(name).is_some() {
        std::process::abort();
    }
}

/// `w.write_all(b)`, or at the armed hit a crash after part of it (`:torn`)
/// or before it.
#[cfg_attr(not(all(feature = "crypto-system", feature = "zstd-system")), allow(dead_code))]
pub(crate) fn write(name: &str, w: &mut impl Write, b: &[u8]) -> io::Result<()> {
    match fires(name) {
        Some(true) => {
            let _ = w.write_all(&b[..b.len() / 2]);
            let _ = w.flush();
            std::process::abort()
        }
        Some(false) => std::process::abort(),
        None => w.write_all(b),
    }
}

/// Record an AEAD nonce under a key (fingerprint) before sealing.
pub(crate) fn nonce(key: &[u8], nonce: &[u8]) {
    static S: OnceLock<Option<String>> = OnceLock::new();
    if let Some(p) = S.get_or_init(|| std::env::var("STASH_RS_NONCE_LOG").ok()) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
            let mut h = crate::core::Sha256::new();
            let _ = h.update(key);
            let fp = h.finish();
            let _ = f.write_all(format!("{} {}\n", hex(&fp[..8]), hex(nonce)).as_bytes());
        }
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
