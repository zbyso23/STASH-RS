//! Shared read-only API. Open only while no writer or compaction is active.
use crate::{
    baseline::{self, ChildInfo, ObjectInfo, VfsSnapshot},
    profiles::{Profile, ProfileSnapshot},
};
use std::{
    io::{self, Write},
    path::Path,
};
#[derive(Clone, Copy, Debug)]
pub enum ArchiveProfile {
    Baseline,
    Fast,
    Secure,
}
pub enum UnifiedSnapshot {
    Baseline(VfsSnapshot),
    Advanced(ProfileSnapshot),
}
fn invalid(_: crate::wire::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid STASH data")
}
impl UnifiedSnapshot {
    pub fn open(
        dir: &Path,
        p: ArchiveProfile,
        dek: &[u8; 32],
        budget: usize,
        max_records: usize,
    ) -> io::Result<Self> {
        match p {
            ArchiveProfile::Baseline => Ok(Self::Baseline(
                VfsSnapshot::open(dir, budget as u64, max_records).map_err(invalid)?,
            )),
            ArchiveProfile::Fast | ArchiveProfile::Secure => {
                Ok(Self::Advanced(ProfileSnapshot::open(
                    dir,
                    if matches!(p, ArchiveProfile::Fast) {
                        Profile::Fast
                    } else {
                        Profile::Secure
                    },
                    dek,
                    budget,
                    max_records,
                )?))
            }
        }
    }
    /// Open with the profile read from the archive header (no key needed for
    /// the decision; `dek` is used only when the header says ENCRYPTED).
    /// BASELINE uses the original BASELINE reader; every other wire-legal
    /// combination uses the profile engine.
    pub fn open_detected(dir: &Path, dek: &[u8; 32], budget: usize, max_records: usize) -> io::Result<Self> {
        // P3: every profile, BASELINE included, through the profile engine
        // (bounded memory); the legacy BASELINE reader stays for `open`.
        Ok(Self::Advanced(ProfileSnapshot::open(dir, Profile::detect(dir)?, dek, budget, max_records)?))
    }
    /// Number of extents of the live version (Go `stash stat` "extents").
    pub fn extents(&self, path: &str) -> Option<usize> {
        match self {
            Self::Baseline(s) => s.extents(path),
            Self::Advanced(s) => s.extents(path),
        }
    }
    /// Number of live objects.
    pub fn len(&self) -> usize {
        match self {
            Self::Baseline(s) => s.list().len(),
            Self::Advanced(s) => s.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Live objects under `prefix` in path order, streamed (P3). `f` returns
    /// false to stop.
    pub fn walk(&self, prefix: &str, f: impl FnMut(ObjectInfo) -> io::Result<bool>) -> io::Result<()> {
        self.walk_from(prefix, prefix, f)
    }
    /// Like `walk`, starting at the first path >= `start`.
    pub fn walk_from(&self, start: &str, prefix: &str, mut f: impl FnMut(ObjectInfo) -> io::Result<bool>) -> io::Result<()> {
        match self {
            Self::Baseline(s) => {
                for o in s.list().into_iter().filter(|o| o.path.starts_with(prefix) && o.path.as_str() >= start) {
                    if !f(o)? {
                        break;
                    }
                }
                Ok(())
            }
            Self::Advanced(s) => s.walk_from(start, prefix, f),
        }
    }
    pub fn stat(&self, path: &str) -> Option<ObjectInfo> {
        match self {
            Self::Baseline(s) => s.stat(path),
            Self::Advanced(s) => s.stat(path),
        }
    }
    pub fn list(&self) -> Vec<ObjectInfo> {
        match self {
            Self::Baseline(s) => s.list(),
            Self::Advanced(s) => s.list(),
        }
    }
    pub fn children(&self, prefix: &str) -> io::Result<Vec<ChildInfo>> {
        let objects = self.list();
        baseline::children_from(objects.iter().map(|o| o.path.as_str()), prefix).map_err(invalid)
    }
    /// Every manifest location (blob, frame hash) of the live state; `None`
    /// when the snapshot cannot tell (legacy BASELINE).
    pub(crate) fn live_locations(&self, budget: usize) -> io::Result<Option<crate::kvtab::Table>> {
        match self {
            Self::Baseline(_) => Ok(None),
            Self::Advanced(s) => s.live_locations(budget).map(Some),
        }
    }
    /// What reads of this snapshot took from parity so far.
    pub fn repairs(&self) -> crate::parity_read::RepairStats {
        match self {
            Self::Baseline(_) => Default::default(),
            Self::Advanced(s) => s.repairs(),
        }
    }
    pub(crate) fn repaired_group(&self, gid: u32) -> io::Result<bool> {
        match self {
            Self::Baseline(_) => Ok(false),
            Self::Advanced(s) => s.repaired_group(gid),
        }
    }
    pub fn read_range(
        &mut self,
        path: &str,
        offset: u64,
        length: u64,
        out: impl Write,
    ) -> io::Result<()> {
        match self {
            Self::Baseline(s) => s.read_range(path, offset, length, out).map_err(invalid),
            Self::Advanced(s) => s.read_range(path, offset, length, out),
        }
    }
    /// `read_range` that also requires the frame of an empty object, whose
    /// content is known without it.
    pub(crate) fn read_verified(&mut self, path: &str, length: u64, out: impl Write) -> io::Result<()> {
        match self {
            Self::Baseline(s) => s.read_range(path, 0, length, out).map_err(invalid),
            Self::Advanced(s) => s.read_verified(path, 0, length, out),
        }
    }
}
