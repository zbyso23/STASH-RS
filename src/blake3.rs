//! Unkeyed BLAKE3, 32-byte output. With `hw-accel` (default) the vendored `blake3`
//! crate with its SIMD code; without it the portable scalar implementation below,
//! which is always compiled and compared with the crate by the tests.
//!
//! `update` and `finish` of both have the same signatures.
#[cfg(not(feature = "hw-accel"))]
pub use self::{blake3_scalar as blake3, Blake3Scalar as Blake3};

#[cfg(feature = "hw-accel")]
pub fn blake3(data: &[u8]) -> [u8; 32] {
    *::blake3::hash(data).as_bytes()
}
#[cfg(feature = "hw-accel")]
#[derive(Default)]
pub struct Blake3(::blake3::Hasher);
#[cfg(feature = "hw-accel")]
impl Blake3 {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&mut self, bytes: &[u8]) -> crate::wire::Result<()> {
        self.0.update(bytes);
        Ok(())
    }
    pub fn finish(self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

const IV:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const PERM:[usize;16]=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
fn g(v:&mut [u32;16],a:usize,b:usize,c:usize,d:usize,x:u32,y:u32){v[a]=v[a].wrapping_add(v[b]).wrapping_add(x);v[d]=(v[d]^v[a]).rotate_right(16);v[c]=v[c].wrapping_add(v[d]);v[b]=(v[b]^v[c]).rotate_right(12);v[a]=v[a].wrapping_add(v[b]).wrapping_add(y);v[d]=(v[d]^v[a]).rotate_right(8);v[c]=v[c].wrapping_add(v[d]);v[b]=(v[b]^v[c]).rotate_right(7);}
#[derive(Clone,Copy)] struct Output{cv:[u32;8],words:[u32;16],counter:u64,len:u32,flags:u32}
impl Output{fn compress(self,root:bool)->[u32;8]{let mut v=[0;16];v[..8].copy_from_slice(&self.cv);v[8..12].copy_from_slice(&IV[..4]);let c=if root{0}else{self.counter};v[12]=c as u32;v[13]=(c>>32) as u32;v[14]=self.len;v[15]=self.flags|if root{8}else{0};let mut m=self.words;for _ in 0..7{for (i,(a,b,c,d)) in [(0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),(0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)].into_iter().enumerate(){g(&mut v,a,b,c,d,m[i*2],m[i*2+1]);}m=PERM.map(|i|m[i]);}std::array::from_fn(|i|v[i]^v[i+8])}}
fn chunk(data:&[u8],counter:u64)->Output{let n=data.len().div_ceil(64).max(1);let mut cv=IV;for i in 0..n{let b=&data[i*64..data.len().min(i*64+64)];let mut buf=[0;64];buf[..b.len()].copy_from_slice(b);let o=Output{cv,words:std::array::from_fn(|j|u32::from_le_bytes(buf[j*4..j*4+4].try_into().unwrap())),counter,len:b.len() as u32,flags:if i==0{1}else{0}|if i+1==n{2}else{0}};if i+1==n{return o;}cv=o.compress(false);}unreachable!()}
fn tree(data:&[u8],counter:u64)->Output{let n=data.len().div_ceil(1024);if n<=1{return chunk(data,counter);}let left=1usize << (usize::BITS-1-(n-1).leading_zeros());let split=left*1024;let a=tree(&data[..split],counter).compress(false);let b=tree(&data[split..],counter+left as u64).compress(false);let mut words=[0;16];words[..8].copy_from_slice(&a);words[8..].copy_from_slice(&b);Output{cv:IV,words,counter:0,len:64,flags:4}}
/// The portable implementation.
pub fn blake3_scalar(data:&[u8])->[u8;32]{let words=tree(data,0).compress(true);let mut out=[0;32];for (b,w) in out.chunks_exact_mut(4).zip(words){b.copy_from_slice(&w.to_le_bytes());}out}

/// Incremental portable BLAKE3. Keeps only the final chunk and a bounded
/// binary-tree stack; a full last chunk is not finalized until more input arrives.
pub struct Blake3Scalar {
    buffer: [u8; 1024],
    used: usize,
    chunks: u64,
    stack: [[u32; 8]; 64],
    depth: usize,
}
impl Default for Blake3Scalar { fn default() -> Self { Self::new() } }
impl Blake3Scalar {
    pub fn new() -> Self {
        Self { buffer: [0; 1024], used: 0, chunks: 0, stack: [[0;8];64], depth: 0 }
    }
    fn parent(left: [u32;8], right: [u32;8]) -> Output {
        let mut words = [0;16];
        words[..8].copy_from_slice(&left);
        words[8..].copy_from_slice(&right);
        Output { cv: IV, words, counter: 0, len: 64, flags: 4 }
    }
    fn push_chunk(&mut self) -> crate::wire::Result<()> {
        use crate::wire::Error;
        let mut cv = chunk(&self.buffer, self.chunks).compress(false);
        self.chunks = self.chunks.checked_add(1).ok_or(Error::Overflow)?;
        for _ in 0..self.chunks.trailing_zeros() {
            self.depth = self.depth.checked_sub(1).ok_or(Error::Invalid)?;
            cv = Self::parent(self.stack[self.depth], cv).compress(false);
        }
        *self.stack.get_mut(self.depth).ok_or(Error::Overflow)? = cv;
        self.depth += 1;
        self.used = 0;
        Ok(())
    }
    pub fn update(&mut self, mut bytes: &[u8]) -> crate::wire::Result<()> {
        while !bytes.is_empty() {
            if self.used == self.buffer.len() { self.push_chunk()?; }
            let n = bytes.len().min(self.buffer.len() - self.used);
            self.buffer[self.used..self.used+n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
        }
        Ok(())
    }
    pub fn finish(self) -> [u8;32] {
        let mut out = chunk(&self.buffer[..self.used], self.chunks);
        for left in self.stack[..self.depth].iter().rev() {
            out = Self::parent(*left, out.compress(false));
        }
        let mut result = [0;32];
        for (b,w) in result.chunks_exact_mut(4).zip(out.compress(true)) {
            b.copy_from_slice(&w.to_le_bytes());
        }
        result
    }
}
