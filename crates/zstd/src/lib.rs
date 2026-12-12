//! Narrow libzstd 1.x boundary. Single-frame input is checked before output
//! allocation. Static, caller-bounded contexts cannot grow native workspaces.
#![deny(unsafe_op_in_unsafe_fn)]
use std::ffi::c_void;
#[repr(C)]
#[derive(Default)]
struct Header { content:u64,window:u64,block:u32,kind:u32,header:u32,dict:u32,checksum:u32,reserved1:u32,reserved2:u32 }
#[link(name="zstd")]
unsafe extern "C" {
    fn ZSTD_getFrameHeader(h:*mut Header,p:*const u8,n:usize)->usize;
    fn ZSTD_findFrameCompressedSize(p:*const u8,n:usize)->usize;
    fn ZSTD_isError(n:usize)->u32;
    fn ZSTD_compressBound(n:usize)->usize;
    fn ZSTD_estimateCCtxSize(level:i32)->usize;
    fn ZSTD_estimateDCtxSize()->usize;
    fn ZSTD_initStaticCCtx(p:*mut c_void,size:usize)->*mut c_void;
    fn ZSTD_initStaticDCtx(p:*mut c_void,size:usize)->*mut c_void;
    fn ZSTD_compressCCtx(ctx:*mut c_void,dst:*mut u8,cap:usize,src:*const u8,n:usize,level:i32)->usize;
    fn ZSTD_decompressDCtx(ctx:*mut c_void,dst:*mut u8,cap:usize,src:*const u8,n:usize)->usize;
}
fn buffer(n:usize)->Option<Vec<u8>>{let mut b=Vec::new();b.try_reserve_exact(n).ok()?;b.resize(n,0);Some(b)}
fn rounded(n:usize)->Option<usize>{if n==0||unsafe{ZSTD_isError(n)}!=0{return None;}n.checked_add(7).map(|v|v&!7)}
pub fn compression_workspace_bytes(level:i32)->Option<usize>{rounded(unsafe{ZSTD_estimateCCtxSize(level)})}
pub fn decoder_workspace_bytes()->Option<usize>{rounded(unsafe{ZSTD_estimateDCtxSize()})}
pub fn compression_output_bound(n:usize)->Option<usize>{let c=unsafe{ZSTD_compressBound(n)};if c==0||unsafe{ZSTD_isError(c)}!=0{None}else{Some(c)}}
// libzstd requires 8-byte alignment; u64 allocation on the supported 64-bit target.
// Static contexts use the caller workspace and never malloc/resize it. No C free.
fn workspace(bytes:usize,limit:usize)->Option<Vec<u64>>{if bytes>limit||std::mem::align_of::<u64>()<8{return None;}let n=bytes/8;let mut w=Vec::new();w.try_reserve_exact(n).ok()?;w.resize(n,0);Some(w)}
pub fn compress_bounded(data:&[u8],level:i32,workspace_limit:usize)->Option<Vec<u8>>{
    let size=compression_workspace_bytes(level)?;let mut w=workspace(size,workspace_limit)?;
    let cap=compression_output_bound(data.len())?;let mut out=buffer(cap)?;
    // SAFETY: aligned, initialized workspace and output outlive calls; lengths match allocations.
    let n=unsafe{let ctx=ZSTD_initStaticCCtx(w.as_mut_ptr().cast(),size);if ctx.is_null(){return None;}ZSTD_compressCCtx(ctx,out.as_mut_ptr(),cap,data.as_ptr(),data.len(),level)};
    if unsafe{ZSTD_isError(n)}!=0||n>cap{return None;}out.truncate(n);Some(out)
}
pub fn compress(data:&[u8],level:i32)->Option<Vec<u8>>{compress_bounded(data,level,compression_workspace_bytes(level)?)}
pub fn decode_bounded(data:&[u8],expected:usize,max_window:usize,workspace_limit:usize)->Option<Vec<u8>>{
    if expected>max_window||!data.starts_with(&[0x28,0xb5,0x2f,0xfd]){return None;}
    // SAFETY: frame header is a C-layout structure matching installed libzstd 1.x.
    unsafe{let mut h=Header::default();if ZSTD_getFrameHeader(&mut h,data.as_ptr(),data.len())!=0||h.kind!=0||h.dict!=0||h.content!=expected as u64||h.window>max_window as u64{return None;}if ZSTD_findFrameCompressedSize(data.as_ptr(),data.len())!=data.len(){return None;}}
    let size=decoder_workspace_bytes()?;let mut w=workspace(size,workspace_limit)?;let mut out=buffer(expected)?;
    // One-shot decoding uses the destination as history; no separately allocated dynamic window.
    let n=unsafe{let ctx=ZSTD_initStaticDCtx(w.as_mut_ptr().cast(),size);if ctx.is_null(){return None;}ZSTD_decompressDCtx(ctx,out.as_mut_ptr(),expected,data.as_ptr(),data.len())};
    if unsafe{ZSTD_isError(n)}!=0||n!=expected{return None;}Some(out)
}
pub fn decode(data:&[u8],expected:usize,max_window:usize)->Option<Vec<u8>>{decode_bounded(data,expected,max_window,decoder_workspace_bytes()?)}
