//! P6: read-only FUSE mount of one pinned generation (SPEC §18.2).
//!
//! * Permanently read-only: every mutation returns `EROFS`; the archive is
//!   never modified (no blob, manifest, index, generation or root change).
//! * One validated generation is pinned for the lifetime of the mount
//!   (SPEC §13.1.1): the snapshot holds the reader pin until unmount.
//! * Only the public library API is used (`Archive`, `UnifiedSnapshot`).
//! * Tree, attributes and UNRECOVERABLE paths follow SPEC_ADDON A6.
//!
//! Directory listings are computed on demand from the sorted live state
//! (`walk_from` skips whole subtrees), so nothing per object is held in
//! memory except the inodes the kernel currently references and the
//! listing of an open directory.
use crate::{archive::Archive, unified_vfs::UnifiedSnapshot};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, KernelConfig, MountOption, OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyStatfs, ReplyWrite, ReplyXattr, Request, SessionACL,
};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    io,
    path::Path,
    sync::Mutex,
    time::{Duration, SystemTime},
};

/// The snapshot never changes: the kernel may cache everything.
const TTL: Duration = Duration::from_secs(3600);
/// Extended attributes of a file (SPEC_ADDON A6).
const XATTRS: [&str; 2] = ["user.stash.version", "user.stash.extents"];
const ROOT: u64 = 1;

/// Mount options.
#[derive(Debug, Clone, Default)]
pub struct MountOptions {
    /// let other users access the mount (`user_allow_other` in /etc/fuse.conf for non-root)
    pub allow_other: bool,
}

/// What a mount found at start (shadowed paths, UNRECOVERABLE paths).
#[derive(Debug, Clone, Default)]
pub struct MountSummary {
    pub generation: u64,
    pub files: u64,
    pub bytes: u64,
    /// objects hidden by a directory of the same name (first 1000)
    pub shadowed: Vec<String>,
    pub shadowed_count: u64,
    pub unrecoverable: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Node {
    dir: bool,
    path: String,
}

struct Inodes {
    by_node: HashMap<Node, u64>,
    by_ino: HashMap<u64, (Node, u64)>, // node, kernel lookup count
    next: u64,
}

struct Fs {
    snap: Mutex<UnifiedSnapshot>,
    /// standing UNRECOVERABLE markers of the mounted generation: path -> (file_ver, pruned_into)
    pruned: BTreeMap<String, (u64, u64)>,
    inodes: Mutex<Inodes>,
    dirs: Mutex<HashMap<u64, Vec<(String, bool)>>>,
    next_fh: Mutex<u64>,
    at: SystemTime,
    uid: u32,
    gid: u32,
    files: u64,
    bytes: u64,
    /// told when the session ends (unmounted from outside)
    done: Option<std::sync::mpsc::Sender<()>>,
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}
/// The smallest string above every path with prefix `p + "/"`.
fn after_subtree(p: &str) -> String {
    format!("{p}0") // '0' = '/' + 1
}

impl Fs {
    fn ino(&self, n: &Node) -> u64 {
        if !n.dir || !n.path.is_empty() {
            let mut t = self.inodes.lock().unwrap();
            if let Some(i) = t.by_node.get(n) {
                return *i;
            }
            let i = t.next;
            t.next += 1;
            t.by_node.insert(n.clone(), i);
            t.by_ino.insert(i, (n.clone(), 0));
            return i;
        }
        ROOT
    }
    fn node(&self, ino: u64) -> Option<Node> {
        if ino == ROOT {
            return Some(Node { dir: true, path: String::new() });
        }
        self.inodes.lock().unwrap().by_ino.get(&ino).map(|x| x.0.clone())
    }
    fn looked_up(&self, ino: u64) {
        if let Some(x) = self.inodes.lock().unwrap().by_ino.get_mut(&ino) {
            x.1 += 1;
        }
    }
    /// A directory exists when a live object or a standing UNRECOVERABLE path lies below it.
    fn is_dir(&self, p: &str) -> io::Result<bool> {
        if p.is_empty() {
            return Ok(true);
        }
        let prefix = format!("{p}/");
        let mut found = false;
        self.snap.lock().unwrap().walk(&prefix, |_| {
            found = true;
            Ok(false)
        })?;
        Ok(found || self.pruned.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix)))
    }
    fn attr(&self, ino: u64, dir: bool, size: u64) -> FileAttr {
        FileAttr {
            ino: INodeNo(ino),
            size,
            blocks: size.div_ceil(512),
            atime: self.at,
            mtime: self.at,
            ctime: self.at,
            crtime: self.at,
            kind: if dir { FileType::Directory } else { FileType::RegularFile },
            perm: if dir { 0o555 } else { 0o444 },
            nlink: if dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 1 << 16,
            flags: 0,
        }
    }
    /// Attributes of a node; `Err(EIO)` for an UNRECOVERABLE path (SPEC §13.9:
    /// distinct from "not found"), `Err(ENOENT)` when absent.
    fn stat(&self, n: &Node) -> Result<FileAttr, Errno> {
        let io = |_| Errno::EIO;
        if n.dir {
            return if self.is_dir(&n.path).map_err(io)? { Ok(self.attr(self.ino(n), true, 0)) } else { Err(Errno::ENOENT) };
        }
        if self.is_dir(&n.path).map_err(io)? {
            return Err(Errno::ENOENT); // a directory of the same name wins
        }
        match self.snap.lock().unwrap().stat(&n.path) {
            Some(o) => Ok(self.attr(self.ino(n), false, o.length)),
            None if self.pruned.contains_key(&n.path) => Err(Errno::EIO),
            None => Err(Errno::ENOENT),
        }
    }
    /// Immediate children of a directory in name order; a name that is both
    /// an object and a directory is a directory (SPEC_ADDON A6).
    fn children(&self, dir: &str) -> io::Result<Vec<(String, bool)>> {
        let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
        let mut out: Vec<(String, bool)> = Vec::new();
        let push = |out: &mut Vec<(String, bool)>, name: &str, is_dir: bool| match out.last_mut() {
            Some(last) if last.0 == name => last.1 |= is_dir,
            _ => out.push((name.to_string(), is_dir)),
        };
        // live objects: one walk per subdirectory, skipping its subtree
        let mut start = prefix.clone();
        let mut last: Option<String> = None;
        loop {
            let mut next: Option<String> = None;
            // strictly after the previous object: progress is guaranteed even
            // if `start` sorts below the object's own key (keys are `path\0chunk`)
            self.snap.lock().unwrap().walk_from(&start, &prefix, |o| {
                if last.as_ref().is_some_and(|l| o.path.as_str() <= l.as_str()) {
                    return Ok(true);
                }
                next = Some(o.path);
                Ok(false)
            })?;
            let Some(p) = next else { break };
            last = Some(p.clone());
            let rest = &p[prefix.len()..];
            match rest.find('/') {
                Some(i) => {
                    let name = &rest[..i];
                    push(&mut out, name, true);
                    start = after_subtree(&format!("{prefix}{name}"));
                }
                None => {
                    push(&mut out, rest, false);
                    start = format!("{p}\u{1}");
                }
            }
        }
        // standing UNRECOVERABLE paths: listed, so that they are not taken for deletions
        for (k, _) in self.pruned.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            let rest = &k[prefix.len()..];
            let (name, is_dir) = match rest.find('/') {
                Some(i) => (&rest[..i], true),
                None => (rest, false),
            };
            match out.binary_search_by(|x| x.0.as_str().cmp(name)) {
                Ok(i) => out[i].1 |= is_dir,
                Err(i) => out.insert(i, (name.to_string(), is_dir)),
            }
        }
        Ok(out)
    }
}

impl Filesystem for Fs {
    fn init(&mut self, _req: &Request, _config: &mut KernelConfig) -> io::Result<()> {
        Ok(())
    }
    fn destroy(&mut self) {
        if let Some(d) = self.done.take() {
            let _ = d.send(());
        }
    }
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let (Some(pn), Some(name)) = (self.node(parent.0), name.to_str()) else { return reply.error(Errno::ENOENT) };
        if !pn.dir || name.contains('/') {
            return reply.error(Errno::ENOENT);
        }
        let p = join(&pn.path, name);
        let n = match self.is_dir(&p) {
            Err(_) => return reply.error(Errno::EIO),
            Ok(true) => Node { dir: true, path: p },
            Ok(false) => Node { dir: false, path: p },
        };
        match self.stat(&n) {
            Ok(a) => {
                self.looked_up(a.ino.0);
                reply.entry(&TTL, &a, Generation(0))
            }
            Err(e) => reply.error(e),
        }
    }
    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        let mut t = self.inodes.lock().unwrap();
        let drop_it = match t.by_ino.get_mut(&ino.0) {
            Some(x) => {
                x.1 = x.1.saturating_sub(nlookup);
                x.1 == 0
            }
            None => false,
        };
        if drop_it {
            if let Some((n, _)) = t.by_ino.remove(&ino.0) {
                t.by_node.remove(&n);
            }
        }
    }
    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        match self.stat(&n) {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }
    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, _kill_suid_gid: bool, reply: ReplyOpen) {
        let acc = flags.0 & libc_accmode();
        if acc != 0 || flags.0 & o_trunc() != 0 {
            return reply.error(Errno::EROFS);
        }
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        if n.dir {
            return reply.error(Errno::EISDIR);
        }
        match self.stat(&n) {
            Ok(_) => reply.opened(FileHandle(0), FopenFlags::FOPEN_KEEP_CACHE),
            Err(e) => reply.error(e),
        }
    }
    fn read(&self, _req: &Request, ino: INodeNo, _fh: FileHandle, offset: u64, size: u32, _flags: OpenFlags, _lock: Option<fuser::LockOwner>, reply: ReplyData) {
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        let mut s = self.snap.lock().unwrap();
        let Some(o) = s.stat(&n.path) else { return reply.error(if self.pruned.contains_key(&n.path) { Errno::EIO } else { Errno::ENOENT }) };
        if offset >= o.length {
            return reply.data(&[]);
        }
        let len = u64::from(size).min(o.length - offset);
        let mut buf = Vec::with_capacity(len as usize);
        // every byte is verified (or rebuilt from parity) by the library; damage is EIO, never zeros
        match s.read_range(&n.path, offset, len, &mut buf) {
            Ok(()) if buf.len() as u64 == len => reply.data(&buf),
            _ => reply.error(Errno::EIO),
        }
    }
    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        if !n.dir {
            return reply.error(Errno::ENOTDIR);
        }
        match self.children(&n.path) {
            Ok(kids) => {
                let mut f = self.next_fh.lock().unwrap();
                *f += 1;
                self.dirs.lock().unwrap().insert(*f, kids);
                reply.opened(FileHandle(*f), FopenFlags::empty())
            }
            Err(_) => reply.error(Errno::EIO),
        }
    }
    fn readdir(&self, _req: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        let dirs = self.dirs.lock().unwrap();
        let Some(kids) = dirs.get(&fh.0) else { return reply.error(Errno::EBADF) };
        let parent = match n.path.rfind('/') {
            Some(i) => self.ino(&Node { dir: true, path: n.path[..i].to_string() }),
            None => ROOT,
        };
        let mut entries = vec![(ino.0, FileType::Directory, ".".to_string()), (parent, FileType::Directory, "..".to_string())];
        for (name, d) in kids.iter() {
            let node = Node { dir: *d, path: join(&n.path, name) };
            entries.push((self.ino(&node), if *d { FileType::Directory } else { FileType::RegularFile }, name.clone()));
        }
        for (i, (ino, kind, name)) in entries.iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(*ino), (i + 1) as u64, *kind, name) {
                break;
            }
        }
        reply.ok()
    }
    fn releasedir(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _flags: OpenFlags, reply: ReplyEmpty) {
        self.dirs.lock().unwrap().remove(&fh.0);
        reply.ok()
    }
    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        // SPEC_ADDON A6: 4096-byte blocks, nothing free, one inode per file
        reply.statfs(self.bytes.div_ceil(4096), 0, 0, self.files, 0, 4096, 255, 4096)
    }
    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        if n.dir {
            return reply.error(Errno::ENODATA);
        }
        let s = self.snap.lock().unwrap();
        let Some(o) = s.stat(&n.path) else { return reply.error(Errno::ENOENT) };
        let v = match name.to_str() {
            Some(x) if x == XATTRS[0] => o.file_ver.to_string(),
            Some(x) if x == XATTRS[1] => s.extents(&n.path).unwrap_or(0).to_string(),
            _ => return reply.error(Errno::ENODATA),
        };
        xattr_reply(reply, size, v.as_bytes())
    }
    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let Some(n) = self.node(ino.0) else { return reply.error(Errno::ENOENT) };
        let mut b = Vec::new();
        if !n.dir {
            for x in XATTRS {
                b.extend_from_slice(x.as_bytes());
                b.push(0);
            }
        }
        xattr_reply(reply, size, &b)
    }
    // ---- every mutation: EROFS (SPEC §18.2)
    fn setattr(&self, _req: &Request, _ino: INodeNo, _mode: Option<u32>, _uid: Option<u32>, _gid: Option<u32>, _size: Option<u64>, _atime: Option<fuser::TimeOrNow>, _mtime: Option<fuser::TimeOrNow>, _ctime: Option<SystemTime>, _fh: Option<FileHandle>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>, _bkuptime: Option<SystemTime>, _flags: Option<fuser::BsdFileFlags>, _kill_suid_gid: bool, reply: ReplyAttr) {
        reply.error(Errno::EROFS)
    }
    fn mknod(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, _mode: u32, _umask: u32, _rdev: u32, _owner: fuser::Owner, reply: ReplyEntry) {
        reply.error(Errno::EROFS)
    }
    fn mkdir(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, _mode: u32, _umask: u32, _owner: fuser::Owner, reply: ReplyEntry) {
        reply.error(Errno::EROFS)
    }
    fn unlink(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS)
    }
    fn rmdir(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS)
    }
    fn symlink(&self, _req: &Request, _parent: INodeNo, _link: &OsStr, _target: &Path, _owner: fuser::Owner, reply: ReplyEntry) {
        reply.error(Errno::EROFS)
    }
    fn rename(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, _newparent: INodeNo, _newname: &OsStr, _flags: fuser::RenameFlags, _owner: Option<fuser::Owner>, reply: ReplyEmpty) {
        reply.error(Errno::EROFS)
    }
    fn link(&self, _req: &Request, _ino: INodeNo, _newparent: INodeNo, _newname: &OsStr, reply: ReplyEntry) {
        reply.error(Errno::EROFS)
    }
    fn write(&self, _req: &Request, _ino: INodeNo, _fh: FileHandle, _offset: u64, _data: &[u8], _wf: fuser::WriteFlags, _flags: OpenFlags, _lock: Option<fuser::LockOwner>, reply: ReplyWrite) {
        reply.error(Errno::EROFS)
    }
    fn create(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, _mode: u32, _umask: u32, _flags: i32, _kill: bool, _owner: fuser::Owner, reply: ReplyCreate) {
        reply.error(Errno::EROFS)
    }
    fn setxattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, _value: &[u8], _flags: i32, _position: u32, reply: ReplyEmpty) {
        reply.error(Errno::EROFS)
    }
    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EROFS)
    }
    fn fallocate(&self, _req: &Request, _ino: INodeNo, _fh: FileHandle, _offset: u64, _length: u64, _mode: i32, reply: ReplyEmpty) {
        reply.error(Errno::EROFS)
    }
    fn copy_file_range(&self, _req: &Request, _ino_in: INodeNo, _fh_in: FileHandle, _off_in: u64, _ino_out: INodeNo, _fh_out: FileHandle, _off_out: u64, _len: u64, _flags: fuser::CopyFileRangeFlags, reply: ReplyWrite) {
        reply.error(Errno::EROFS)
    }
}

fn xattr_reply(reply: ReplyXattr, size: u32, v: &[u8]) {
    if size == 0 {
        reply.size(v.len() as u32)
    } else if (size as usize) < v.len() {
        reply.error(Errno::ERANGE)
    } else {
        reply.data(v)
    }
}
// Linux open(2) flag values (asm-generic): O_ACCMODE = 3, O_TRUNC = 0o1000
const fn libc_accmode() -> i32 {
    3
}
const fn o_trunc() -> i32 {
    0o1000
}

/// A prepared mount: the pinned snapshot and what it holds.
pub struct Mount {
    fs: Fs,
    pub summary: MountSummary,
}

impl Mount {
    /// Open and pin the current generation of `archive` (SPEC §18.2): the
    /// snapshot's reader pin stays registered until the mount ends.
    pub fn prepare(archive: &Archive, dir: &Path) -> io::Result<Self> {
        let snap = archive.snapshot()?;
        let generation = crate::archive::info(dir)?.generation;
        let mut pruned = BTreeMap::new();
        archive.unrecoverable(|u| {
            pruned.insert(u.path, (u.file_ver, u.pruned_into));
            true
        })?;
        // one streaming walk: totals for statfs, shadowed objects (A6)
        let mut sum = MountSummary { generation, unrecoverable: pruned.len() as u64, ..Default::default() };
        let mut stack: Vec<(String, u64)> = Vec::new();
        snap.walk("", |o| {
            while stack.last().is_some_and(|(f, _)| o.path.as_str() >= after_subtree(f).as_str()) {
                stack.pop();
            }
            let mut shadow = vec![];
            stack.retain(|(f, size)| {
                if o.path.starts_with(&format!("{f}/")) {
                    shadow.push((f.clone(), *size));
                    false
                } else {
                    true
                }
            });
            for (f, size) in shadow {
                if sum.shadowed.len() < 1000 {
                    sum.shadowed.push(f);
                }
                sum.shadowed_count += 1;
                sum.files -= 1;
                sum.bytes -= size;
            }
            sum.files += 1;
            sum.bytes += o.length;
            stack.push((o.path, o.length));
            Ok(true)
        })?;
        let md = std::fs::metadata(dir)?;
        let (uid, gid) = {
            use std::os::unix::fs::MetadataExt;
            (md.uid(), md.gid())
        };
        let fs = Fs {
            snap: Mutex::new(snap),
            pruned,
            inodes: Mutex::new(Inodes { by_node: HashMap::new(), by_ino: HashMap::new(), next: ROOT + 1 }),
            dirs: Mutex::new(HashMap::new()),
            next_fh: Mutex::new(0),
            at: SystemTime::now(),
            uid,
            gid,
            files: sum.files,
            bytes: sum.bytes,
            done: None,
        };
        Ok(Self { fs, summary: sum })
    }

    fn config(o: &MountOptions) -> Config {
        let mut c = Config::default();
        c.mount_options = vec![MountOption::RO, MountOption::FSName("stash".into()), MountOption::Subtype("stash".into()), MountOption::DefaultPermissions, MountOption::NoExec, MountOption::NoSuid, MountOption::NoDev];
        if o.allow_other {
            c.acl = SessionACL::All;
        }
        c
    }

    /// Serve until the file system is unmounted from outside (`umount`,
    /// `fusermount3 -u`) or the process gets SIGINT/SIGTERM, which unmount it.
    pub fn run(mut self, mountpoint: &Path, o: &MountOptions) -> io::Result<()> {
        use std::sync::{atomic::{AtomicBool, Ordering}, Arc};
        let stop = Arc::new(AtomicBool::new(false));
        for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
            signal_hook::flag::register(sig, Arc::clone(&stop))?;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.fs.done = Some(tx);
        let session = fuser::spawn_mount(self.fs, mountpoint, &Self::config(o))?;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) if stop.load(Ordering::Relaxed) => break,
                Err(_) => {}
            }
        }
        session.umount_and_join()
    }

    /// Serve in a background thread; dropping the session unmounts.
    pub fn spawn(self, mountpoint: &Path, o: &MountOptions) -> io::Result<fuser::BackgroundSession> {
        fuser::spawn_mount(self.fs, mountpoint, &Self::config(o))
    }
}
