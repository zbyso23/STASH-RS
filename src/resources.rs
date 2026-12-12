//! Shared admission control for cooperating operations. Reservations are logical
//! workspace charges, not measurements of process RSS, OS cache or caller buffers.
//! No global allocator hook and no unsafe code. Scratch charges count file bytes.
use crate::wire::{Error,Result};
use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
struct Pool {limit:usize,used:AtomicUsize,peak:AtomicUsize}
#[derive(Clone)]
pub struct ResourcePool(Arc<Pool>);
impl ResourcePool {
    pub fn new(limit:usize)->Self{Self(Arc::new(Pool{limit,used:AtomicUsize::new(0),peak:AtomicUsize::new(0)}))}
    pub fn limit(&self)->usize{self.0.limit}
    pub fn used(&self)->usize{self.0.used.load(Ordering::Acquire)}
    pub fn peak(&self)->usize{self.0.peak.load(Ordering::Acquire)}
    pub fn reserve(&self,bytes:usize)->Result<Reservation>{
        let mut old=self.0.used.load(Ordering::Acquire);
        loop {let new=old.checked_add(bytes).filter(|v|*v<=self.0.limit).ok_or(Error::Overflow)?;
            match self.0.used.compare_exchange_weak(old,new,Ordering::AcqRel,Ordering::Acquire){Ok(_)=>{self.0.peak.fetch_max(new,Ordering::AcqRel);break;},Err(actual)=>old=actual}
        }
        Ok(Reservation{pool:self.clone(),bytes})
    }
}
/// Non-cloneable lease; splitting transfers ownership of part of the charge.
pub struct Reservation {pool:ResourcePool,bytes:usize}
impl Reservation {
    pub fn bytes(&self)->usize{self.bytes}
    pub fn split(&mut self,bytes:usize)->Result<Self>{self.bytes=self.bytes.checked_sub(bytes).ok_or(Error::Overflow)?;Ok(Self{pool:self.pool.clone(),bytes})}
}
impl Drop for Reservation {fn drop(&mut self){self.pool.0.used.fetch_sub(self.bytes,Ordering::AcqRel);}}
#[derive(Clone)]
pub struct ResourceLimits {pub ram:ResourcePool,pub scratch:ResourcePool}
impl ResourceLimits {pub fn new(ram_bytes:usize,scratch_bytes:usize)->Self{Self{ram:ResourcePool::new(ram_bytes),scratch:ResourcePool::new(scratch_bytes)}}}

#[cfg(all(feature="crypto-system",feature="zstd-system"))]
mod profile {
    use super::*;
    use crate::{baseline::ObjectInfo,profiles::{self,Profile,ProfileLayout,ProfileParity,ProfileSnapshot}};
    use std::{io::{self,Read,Write},path::Path};
    fn ioerr(_:Error)->io::Error{io::Error::other("STASH shared resource quota exceeded")}
    /// Archive I/O admission control. `workspace` is the existing per-operation
    /// cap; the shared pool reserves a conservative aggregate charge separately.
    /// Kept separate from legacy per-buffer APIs to preserve their contract.
    pub struct ProfileIo {limits:ResourceLimits,workspace:usize,max_records:usize,charge:usize}
    impl ProfileIo {
        pub fn ram_charge(workspace:usize)->Result<usize>{
            // Live snapshot/replay/index duplicates, frame/input/output/AEAD buffers,
            // parity workspace, and conservative JSON tree amplification for one line.
            // Exact native libzstd contexts have separate measured-size static buffers.
            let compression=stash_zstd::compression_workspace_bytes(1).ok_or(Error::Overflow)?;
            let decoding=stash_zstd::decoder_workspace_bytes().ok_or(Error::Overflow)?;
            let compressed=stash_zstd::compression_output_bound(workspace.min(64*1024*1024)).ok_or(Error::Overflow)?;
            workspace.checked_mul(12).and_then(|v|v.checked_add(workspace.min(1048577).checked_mul(64)?))
                .and_then(|v|v.checked_add(compression)).and_then(|v|v.checked_add(decoding)).and_then(|v|v.checked_add(compressed)).and_then(|v|v.checked_add(1024*1024)).ok_or(Error::Overflow)
        }
        pub fn new(limits:&ResourceLimits,workspace:usize,max_records:usize)->Result<Self>{
            if workspace==0||max_records==0||max_records>1_000_000{return Err(Error::Overflow);}
            Ok(Self{limits:limits.clone(),workspace,max_records,charge:Self::ram_charge(workspace)?})
        }
        fn reserve(&self)->io::Result<Reservation>{self.limits.ram.reserve(self.charge).map_err(ioerr)}
        pub fn open(&self,dir:&Path,p:Profile,dek:&[u8;32])->io::Result<LimitedProfileSnapshot>{
            let lease=self.reserve()?;let inner=ProfileSnapshot::open(dir,p,dek,self.workspace,self.max_records)?;Ok(LimitedProfileSnapshot{inner,_lease:lease})
        }
        pub fn create_snapshot(&self,dir:&Path,p:Profile,dek:&[u8;32],quanta:u32,objects:&mut[(&str,u64,&mut dyn Read)],layout:ProfileLayout)->io::Result<()> {
            let _lease=self.reserve()?;profiles::create_profile_snapshot_impl(dir,p,dek,quanta,objects,self.workspace,false,layout,None,self.max_records)
        }
        pub fn create_parity_snapshot(&self,dir:&Path,p:Profile,dek:&[u8;32],quanta:u32,objects:&mut[(&str,u64,&mut dyn Read)],layout:ProfileLayout,parity:ProfileParity)->io::Result<()> {
            let _lease=self.reserve()?;profiles::create_profile_snapshot_impl(dir,p,dek,quanta,objects,self.workspace,false,layout,Some(parity),self.max_records)
        }
        pub fn create_packed_snapshot(&self,dir:&Path,p:Profile,dek:&[u8;32],quanta:u32,objects:&[(&str,&[u8])])->io::Result<()> {
            let _lease=self.reserve()?;profiles::create_profile_packed_snapshot_limited(dir,p,dek,quanta,objects,self.workspace,self.max_records,ProfileLayout::default(),None)
        }
        pub fn create_packed_parity_snapshot(&self,dir:&Path,p:Profile,dek:&[u8;32],quanta:u32,objects:&[(&str,&[u8])],layout:ProfileLayout,parity:ProfileParity)->io::Result<()> {
            let _lease=self.reserve()?;profiles::create_profile_packed_snapshot_limited(dir,p,dek,quanta,objects,self.workspace,self.max_records,layout,Some(parity))
        }
        pub fn append(&self,dir:&Path,p:Profile,dek:&[u8;32],path:&str,len:u64,reader:&mut dyn Read,batch_size:usize)->io::Result<u64>{
            let _lease=self.reserve()?;profiles::append_profile_transaction(dir,p,dek,path,len,reader,self.workspace,self.max_records,batch_size)
        }
        pub fn delete(&self,dir:&Path,p:Profile,dek:&[u8;32],path:&str)->io::Result<()> {
            let _lease=self.reserve()?;profiles::delete_profile(dir,p,dek,path,self.workspace,self.max_records)
        }
    }
    /// Charge remains live for snapshot lifetime, including subsequent reads.
    /// Caller-owned list/output buffers are outside the pool.
    pub struct LimitedProfileSnapshot {inner:ProfileSnapshot,_lease:Reservation}
    impl LimitedProfileSnapshot {
        pub fn stat(&self,path:&str)->Option<ObjectInfo>{self.inner.stat(path)}
        pub fn list(&self)->Vec<ObjectInfo>{self.inner.list()}
        pub fn read_range(&mut self,path:&str,offset:u64,length:u64,out:impl Write)->io::Result<()>{self.inner.read_range(path,offset,length,out)}
    }
}
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub use profile::{ProfileIo,LimitedProfileSnapshot};

/// Cooperative admission for BASELINE operations, including scalar-only builds.
/// Charges are conservative estimates, not an allocator-enforced RSS ceiling.
pub struct BaselineIo {limits:ResourceLimits,workspace:u64,max_records:usize,charge:usize}
impl BaselineIo {
    pub fn ram_charge(workspace:u64,max_records:usize)->Result<usize>{
        let w=usize::try_from(workspace).map_err(|_|Error::Overflow)?;
        w.checked_mul(12).and_then(|n|n.checked_add(w.min(1048577).checked_mul(64)?)).and_then(|n|n.checked_add(max_records.checked_mul(1024)?)).and_then(|n|n.checked_add(1048576)).ok_or(Error::Overflow)
    }
    pub fn new(limits:&ResourceLimits,workspace:u64,max_records:usize)->Result<Self>{
        if workspace==0||max_records==0||max_records>1_000_000{return Err(Error::Overflow);}
        Ok(Self{limits:limits.clone(),workspace,max_records,charge:Self::ram_charge(workspace,max_records)?})
    }
    fn reserve(&self)->std::io::Result<Reservation>{self.limits.ram.reserve(self.charge).map_err(|_|std::io::Error::other("STASH shared resource quota exceeded"))}
    pub fn open(&self,dir:&std::path::Path)->std::io::Result<LimitedBaselineSnapshot>{
        let lease=self.reserve()?;let inner=crate::baseline::VfsSnapshot::open(dir,self.workspace,self.max_records).map_err(|e|std::io::Error::other(format!("{e:?}")))?;
        Ok(LimitedBaselineSnapshot{inner,_lease:lease})
    }
    pub fn create_snapshot(&self,dir:&std::path::Path,quanta:u32,blobs:u8,objects:&mut[(&str,u64,&mut dyn std::io::Read)])->std::io::Result<()>{
        let _lease=self.reserve()?;crate::core::create_snapshot_stream_multi(dir,quanta,blobs,objects,self.workspace,self.max_records)
    }
    pub fn append(&self,dir:&std::path::Path,path:&str,len:u64,input:&mut dyn std::io::Read,batch:usize)->std::io::Result<u64>{
        let _lease=self.reserve()?;crate::core::append_transaction(dir,path,len,input,self.workspace,self.max_records,batch)
    }
    pub fn delete(&self,dir:&std::path::Path,path:&str)->std::io::Result<()>{let _lease=self.reserve()?;crate::core::delete_object(dir,path,self.workspace,self.max_records)}
    pub fn append_parity(&self,dir:&std::path::Path,path:&str,data:&[u8])->std::io::Result<u64>{let _lease=self.reserve()?;crate::core::append_parity_snapshot(dir,path,data,usize::try_from(self.workspace).map_err(|_|std::io::Error::other("workspace overflow"))?,self.max_records)}
}
pub struct LimitedBaselineSnapshot {inner:crate::baseline::VfsSnapshot,_lease:Reservation}
impl LimitedBaselineSnapshot {
    pub fn stat(&self,path:&str)->Option<crate::baseline::ObjectInfo>{self.inner.stat(path)}
    pub fn list(&self)->Vec<crate::baseline::ObjectInfo>{self.inner.list()}
    pub fn read_range(&mut self,path:&str,offset:u64,length:u64,out:impl std::io::Write)->Result<()>{self.inner.read_range(path,offset,length,out)}
}
