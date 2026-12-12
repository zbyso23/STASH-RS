//! Fail-closed arithmetic for media-derived values (SPEC §16.1).
use crate::wire::{Error, Result};
pub fn add(a:u64,b:u64)->Result<u64>{a.checked_add(b).ok_or(Error::Overflow)}
pub fn sub(a:u64,b:u64)->Result<u64>{a.checked_sub(b).ok_or(Error::Overflow)}
pub fn mul(a:u64,b:u64)->Result<u64>{a.checked_mul(b).ok_or(Error::Overflow)}
pub fn sum(values:&[u64])->Result<u64>{values.iter().copied().try_fold(0,add)}
pub fn range_end(off:u64,len:u64,limit:u64)->Result<u64>{let end=add(off,len)?;if end>limit{Err(Error::Overflow)}else{Ok(end)}}
/// Rust slices and allocations are bounded by isize::MAX, matching Go's signed int on this target.
pub fn to_slice_len(value:u64)->Result<usize>{isize::try_from(value).map(|v|v as usize).map_err(|_|Error::Overflow)}
