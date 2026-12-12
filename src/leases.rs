//! Cooperative locks: writer gate protects snapshot opening, generation lease
//! protects an already-open snapshot from future destructive GC.
use std::{fs::{File,OpenOptions},io,path::Path};
pub(crate) fn snapshot_gate(dir:&Path)->io::Result<File>{
 let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
 f.try_lock_shared().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer active"))?;Ok(f)
}
pub struct GenerationLease { _file:File }
impl GenerationLease {
 fn open(g:&Path,exclusive:bool)->io::Result<Self>{let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(g.join("readers.lock"))?;if exclusive{f.try_lock()}else{f.try_lock_shared()}.map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH generation in use"))?;Ok(Self{_file:f})}
 pub fn try_shared(g:&Path)->io::Result<Self>{Self::open(g,false)}
 /// GC must also hold writer.lock exclusively, and keep this guard until deletion ends.
 pub fn try_exclusive(g:&Path)->io::Result<Self>{Self::open(g,true)}
}
