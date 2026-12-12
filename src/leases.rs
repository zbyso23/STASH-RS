//! Cooperative locks: writer gate protects snapshot opening, generation lease
//! protects an already-open snapshot from future destructive GC.
use std::{fs::{File,OpenOptions},io,path::Path};
pub(crate) fn snapshot_gate(dir:&Path)->io::Result<File>{
 let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("writer.lock"))?;
 f.try_lock_shared().map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH writer active"))?;Ok(f)
}
/// A shared lease also holds a reader pin of the Go reference (`pins/`,
/// §13.1.1), so a Go `stash gc` keeps the generation too.
pub struct GenerationLease { _file:File, _pin:Option<ReaderPin> }
impl GenerationLease {
 fn open(g:&Path,exclusive:bool)->io::Result<Self>{
  let pin=if exclusive{None}else{ReaderPin::create(g).ok()};
  // SPEC §18.2: a reader never modifies a generation; the lock lives with the
  // reader pins (§13.1.1), `pins/<GEN>.readers.lock`
  let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path(g)?)?;if exclusive{f.try_lock()}else{f.try_lock_shared()}.map_err(|_|io::Error::new(io::ErrorKind::WouldBlock,"STASH generation in use"))?;Ok(Self{_file:f,_pin:pin})}
 pub fn try_shared(g:&Path)->io::Result<Self>{Self::open(g,false)}
 /// GC must also hold writer.lock exclusively, and keep this guard until deletion ends.
 pub fn try_exclusive(g:&Path)->io::Result<Self>{Self::open(g,true)}
}

/// Go-compatible reader pin: `pins/<16 hex gen>-<16 hex random>.pin` holding
/// "STPIN\0\0\0", the expiry (u64 LE Unix ns) and a CRC32C; renewed every
/// third of its 10-minute lifetime, removed on drop.
pub(crate) struct ReaderPin { path:std::path::PathBuf, stop:Option<std::sync::mpsc::Sender<()>>, thread:Option<std::thread::JoinHandle<()>> }
const PIN_TTL:std::time::Duration=std::time::Duration::from_secs(600);
fn pin_bytes()->Vec<u8>{
 let exp=std::time::SystemTime::now()+PIN_TTL;
 let ns=exp.duration_since(std::time::UNIX_EPOCH).map(|d|d.as_nanos() as u64).unwrap_or(0);
 let mut b=b"STPIN\0\0\0".to_vec();b.extend_from_slice(&ns.to_le_bytes());
 let c=crate::wire::crc32c(&[&b]);b.extend_from_slice(&c.to_le_bytes());b
}
fn write_pin(path:&Path)->io::Result<()>{
 use std::io::Write;
 let tmp=path.with_extension("pin.tmp");
 { let mut f=File::create(&tmp)?;f.write_all(&pin_bytes())?;f.sync_all()?; }
 std::fs::rename(&tmp,path)
}
impl ReaderPin {
 pub(crate) fn create(g:&Path)->io::Result<Self>{
  let name=g.file_name().and_then(|n|n.to_str()).and_then(|n|n.strip_prefix("generation-")).ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"not a generation directory"))?.to_string();
  let dir=g.parent().ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"no archive directory"))?.join("pins");
  std::fs::create_dir_all(&dir)?;
  let mut r=[0u8;8];std::io::Read::read_exact(&mut File::open("/dev/urandom")?,&mut r)?;
  let path=dir.join(format!("{name}-{}.pin",r.iter().map(|b|format!("{b:02x}")).collect::<String>()));
  write_pin(&path)?;
  let (tx,rx)=std::sync::mpsc::channel::<()>();let p=path.clone();
  let thread=std::thread::spawn(move||{while let Err(std::sync::mpsc::RecvTimeoutError::Timeout)=rx.recv_timeout(PIN_TTL/3){let _=write_pin(&p);}});
  Ok(Self{path,stop:Some(tx),thread:Some(thread)})
 }
}
impl Drop for ReaderPin {
 fn drop(&mut self){drop(self.stop.take());if let Some(t)=self.thread.take(){let _=t.join();}let _=std::fs::remove_file(&self.path);}
}

/// The lease lock file of generation directory `g`.
pub(crate) fn lock_path(g:&Path)->io::Result<std::path::PathBuf>{
 let name=g.file_name().and_then(|n|n.to_str()).and_then(|n|n.strip_prefix("generation-")).ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"not a generation directory"))?;
 let dir=g.parent().ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"no archive directory"))?.join("pins");
 std::fs::create_dir_all(&dir)?;
 Ok(dir.join(format!("{name}.readers.lock")))
}
