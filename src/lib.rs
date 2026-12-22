#![forbid(unsafe_code)]
pub mod checked;
pub mod wire;

mod tail;

mod records;

mod canonpath;
mod entries;
mod unicode15_tables;
pub mod core;
pub mod baseline;
/// Canonical manifest record codec (SPEC §10.1.1, §10.1.2).
pub use baseline::manifest_codec as manifest;

pub mod parity;
pub mod recovery;

pub mod blake3;
pub mod crypto;

#[cfg(feature="zstd-system")]
pub mod fast;
#[cfg(feature="crypto-system")]
pub mod secure;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod profiles;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod unified_vfs;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod profile_recovery;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
mod profile_packed;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod archive;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod rescue;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod parity_read;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
pub mod health;

pub mod resources;

pub mod kvtab;

pub mod leases;

mod go_stream_safe_tables;

pub mod sweep;
mod failpoint;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
mod par;
#[cfg(all(feature="crypto-system",feature="zstd-system"))]
mod regroup;
#[cfg(all(feature="crypto-system",feature="zstd-system",feature="fuse"))]
pub mod mount;

pub mod hardened;
pub mod anchor;
/// Compiles the Rust examples of the README.
#[cfg(all(doctest,feature="crypto-system",feature="zstd-system"))]
#[doc=include_str!("../README.md")]
mod readme {}
