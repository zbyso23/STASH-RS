//! Narrow OpenSSL EVP AES-256-GCM adapter. No plaintext leaves failed authentication.
#![deny(unsafe_op_in_unsafe_fn)]
use std::ffi::{c_int, c_void};
#[link(name = "crypto")]
extern "C" {
    fn EVP_CIPHER_CTX_new() -> *mut c_void;
    fn EVP_CIPHER_CTX_free(ctx: *mut c_void);
    fn EVP_aes_256_gcm() -> *const c_void;
    fn EVP_CipherInit_ex(
        ctx: *mut c_void,
        cipher: *const c_void,
        engine: *mut c_void,
        key: *const u8,
        iv: *const u8,
        enc: c_int,
    ) -> c_int;
    fn EVP_CipherUpdate(
        ctx: *mut c_void,
        out: *mut u8,
        len: *mut c_int,
        input: *const u8,
        n: c_int,
    ) -> c_int;
    fn EVP_CipherFinal_ex(ctx: *mut c_void, out: *mut u8, len: *mut c_int) -> c_int;
    fn EVP_CIPHER_CTX_ctrl(ctx: *mut c_void, kind: c_int, arg: c_int, ptr: *mut c_void) -> c_int;
    fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);
}
struct Context(*mut c_void);
impl Drop for Context {
    fn drop(&mut self) {
        unsafe { EVP_CIPHER_CTX_free(self.0) }
    }
}
struct Buffer(Vec<u8>);
impl Drop for Buffer {
    fn drop(&mut self) {
        unsafe { OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}
pub fn crypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    input: &[u8],
    tag: &mut [u8; 16],
    encrypt: bool,
) -> Option<Vec<u8>> {
    let n = c_int::try_from(input.len()).ok()?;
    let a = c_int::try_from(aad.len()).ok()?;
    let mut v = Vec::new();
    let cap = input.len().checked_add(16)?;
    v.try_reserve_exact(cap).ok()?;
    v.resize(cap, 0);
    let mut out = Buffer(v);
    // SAFETY: context owned by RAII; all buffers live throughout EVP calls. GCM
    // writes at most input length plus one block, reserved above. Fixed nonce/tag sizes.
    unsafe {
        let p = EVP_CIPHER_CTX_new();
        if p.is_null() {
            return None;
        }
        let ctx = Context(p);
        let cipher = EVP_aes_256_gcm();
        if cipher.is_null() {
            return None;
        }
        if EVP_CipherInit_ex(
            ctx.0,
            cipher,
            std::ptr::null_mut(),
            key.as_ptr(),
            nonce.as_ptr(),
            encrypt as c_int,
        ) != 1
        {
            return None;
        }
        let mut l = 0;
        if a != 0 && EVP_CipherUpdate(ctx.0, std::ptr::null_mut(), &mut l, aad.as_ptr(), a) != 1 {
            return None;
        }
        l = 0;
        if n != 0 && EVP_CipherUpdate(ctx.0, out.0.as_mut_ptr(), &mut l, input.as_ptr(), n) != 1 {
            return None;
        }
        if l != n {
            return None;
        }
        if !encrypt && EVP_CIPHER_CTX_ctrl(ctx.0, 0x11, 16, tag.as_mut_ptr().cast()) != 1 {
            return None;
        }
        let mut final_len = 0;
        if EVP_CipherFinal_ex(ctx.0, out.0.as_mut_ptr().add(l as usize), &mut final_len) != 1
            || final_len != 0
        {
            return None;
        }
        if encrypt && EVP_CIPHER_CTX_ctrl(ctx.0, 0x10, 16, tag.as_mut_ptr().cast()) != 1 {
            return None;
        }
        out.0.truncate(input.len());
        Some(std::mem::take(&mut out.0))
    }
}
#[link(name = "crypto")]
extern "C" {
    fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
}
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && unsafe { CRYPTO_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) == 0 }
}
/// Erase this particular live buffer; does not promise erasure of prior copies.
pub fn cleanse(bytes: &mut [u8]) {
    unsafe { OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len()) }
}
