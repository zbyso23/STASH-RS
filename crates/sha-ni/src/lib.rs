#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(target_arch="x86_64")]
pub fn available()->bool { std::is_x86_feature_detected!("sha") && std::is_x86_feature_detected!("ssse3") && std::is_x86_feature_detected!("sse4.1") }
#[cfg(not(target_arch="x86_64"))]
pub fn available()->bool { false }
/// Returns false without touching state if unsupported or input is not whole blocks.
pub fn compress(state:&mut [u32;8], blocks:&[u8])->bool {
 if blocks.len()%64!=0 || !available(){return false;}
 #[cfg(target_arch="x86_64")] { // SAFETY: checked CPU features, complete blocks, fixed state array.
 unsafe { sha_ni(state,blocks) }; true }
 #[cfg(not(target_arch="x86_64"))] { let _=state; false }
}
#[cfg(target_arch="x86_64")]
const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,ssse3,sse4.1")]
unsafe fn sha_ni(state: &mut [u32;8], blocks: &[u8]) {
    use std::arch::x86_64::*;
    // All unaligned loads/stores are within complete arrays or 64-byte chunks.
    unsafe {
        let abcd = _mm_loadu_si128(state.as_ptr().cast());
        let efgh = _mm_loadu_si128(state.as_ptr().add(4).cast());
        let t = _mm_shuffle_epi32::<0xb1>(abcd);
        let r = _mm_shuffle_epi32::<0x1b>(efgh);
        let mut s0 = _mm_alignr_epi8::<8>(t,r); // low-to-high: F E B A
        let mut s1 = _mm_blend_epi16::<0xf0>(r,t); // H G D C
        let swap = _mm_setr_epi8(3,2,1,0,7,6,5,4,11,10,9,8,15,14,13,12);
        for block in blocks.chunks_exact(64) {
            let p = block.as_ptr();
            let save0 = s0; let save1 = s1;
            let mut m0 = _mm_shuffle_epi8(_mm_loadu_si128(p.cast()),swap);
            let mut m1 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(16).cast()),swap);
            let mut m2 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(32).cast()),swap);
            let mut m3 = _mm_shuffle_epi8(_mm_loadu_si128(p.add(48).cast()),swap);
            macro_rules! rounds4 { ($m:ident,$i:literal) => {{
                let wk = _mm_add_epi32($m, _mm_loadu_si128(K.as_ptr().add($i).cast()));
                s1 = _mm_sha256rnds2_epu32(s1,s0,wk);
                s0 = _mm_sha256rnds2_epu32(s0,s1,_mm_shuffle_epi32::<0x0e>(wk));
            }}; }
            macro_rules! schedule { ($a:ident,$b:ident,$c:ident,$d:ident) => {{
                $a = _mm_sha256msg1_epu32($a,$b);
                $a = _mm_add_epi32($a,_mm_alignr_epi8::<4>($d,$c));
                $a = _mm_sha256msg2_epu32($a,$d);
            }}; }
            rounds4!(m0,0);
            rounds4!(m1,4);
            rounds4!(m2,8);
            rounds4!(m3,12);
            schedule!(m0,m1,m2,m3);
            rounds4!(m0,16);
            schedule!(m1,m2,m3,m0);
            rounds4!(m1,20);
            schedule!(m2,m3,m0,m1);
            rounds4!(m2,24);
            schedule!(m3,m0,m1,m2);
            rounds4!(m3,28);
            schedule!(m0,m1,m2,m3);
            rounds4!(m0,32);
            schedule!(m1,m2,m3,m0);
            rounds4!(m1,36);
            schedule!(m2,m3,m0,m1);
            rounds4!(m2,40);
            schedule!(m3,m0,m1,m2);
            rounds4!(m3,44);
            schedule!(m0,m1,m2,m3);
            rounds4!(m0,48);
            schedule!(m1,m2,m3,m0);
            rounds4!(m1,52);
            schedule!(m2,m3,m0,m1);
            rounds4!(m2,56);
            schedule!(m3,m0,m1,m2);
            rounds4!(m3,60);
            s0 = _mm_add_epi32(s0,save0); s1 = _mm_add_epi32(s1,save1);
        }
        let t = _mm_shuffle_epi32::<0x1b>(s0);
        let r = _mm_shuffle_epi32::<0xb1>(s1);
        _mm_storeu_si128(state.as_mut_ptr().cast(), _mm_blend_epi16::<0xf0>(t,r));
        _mm_storeu_si128(state.as_mut_ptr().add(4).cast(), _mm_alignr_epi8::<8>(r,t));
    }
}
