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
}
