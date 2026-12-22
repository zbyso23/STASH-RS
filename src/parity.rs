//! SPEC 7: systematic Vandermonde GF(256), XOR and canonical frame recovery.
use crate::{core::verify_store, wire::*};
const fn raw_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = (a << 1) ^ if a & 128 != 0 { 0x1d } else { 0 };
        b >>= 1;
    }
    r
}
const fn tables() -> [[u8; 256]; 256] {
    let mut t = [[0; 256]; 256];
    let mut a = 0;
    while a < 256 {
        let mut b = 0;
        while b < 256 {
            t[a][b] = raw_mul(a as u8, b as u8);
            b += 1;
        }
        a += 1;
    }
    t
}
static MUL: [[u8; 256]; 256] = tables();
fn mul(a: u8, b: u8) -> u8 {
    MUL[a as usize][b as usize]
}
fn pow(a: u8, n: usize) -> u8 {
    (0..n).fold(1, |r, _| mul(r, a))
}
fn invert(m: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    let n = m.len();
    let mut a = vec![vec![0; 2 * n]; n];
    for i in 0..n {
        a[i][..n].copy_from_slice(&m[i]);
        a[i][n + i] = 1;
    }
    for c in 0..n {
        let p = (c..n).find(|&r| a[r][c] != 0).ok_or(Error::Invalid)?;
        a.swap(c, p);
        let inv = pow(a[c][c], 254);
        for x in &mut a[c] {
            *x = mul(*x, inv);
        }
        for r in 0..n {
            if r == c {
                continue;
            }
            let f = a[r][c];
            if f != 0 {
                for j in 0..2 * n {
                    a[r][j] ^= mul(f, a[c][j]);
                }
            }
        }
    }
    Ok(a.into_iter().map(|r| r[n..].to_vec()).collect())
}
fn product(a: &[u8], b: &[Vec<u8>]) -> Vec<u8> {
    (0..b[0].len())
        .map(|j| a.iter().zip(b).fold(0, |s, (&x, y)| s ^ mul(x, y[j])))
        .collect()
}
fn combine(row: &[u8], src: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    for (&c, s) in row.iter().zip(src) {
        if c == 0 {
            continue;
        }
        let table = &MUL[c as usize];
        for (d, &v) in out.iter_mut().zip(*s) {
            *d ^= table[v as usize];
        }
    }
    out
}
#[derive(Debug)]
pub struct Code {
    k: usize,
    m: usize,
    matrix: Vec<Vec<u8>>,
}
impl Code {
    pub fn new(scheme: u8, k: usize, m: usize) -> Result<Self> {
        let n = k.checked_add(m).ok_or(Error::Overflow)?;
        if k == 0 || m == 0 || n > 256 || !(scheme == 1 && m == 1 || scheme == 2) {
            return Err(Error::Invalid);
        }
        let matrix = if scheme == 1 {
            let mut a = vec![vec![0; k]; n];
            for i in 0..k {
                a[i][i] = 1;
            }
            a[k].fill(1);
            a
        } else {
            let v: Vec<Vec<u8>> = (0..n)
                .map(|r| (0..k).map(|c| pow(r as u8, c)).collect())
                .collect();
            let inv = invert(&v[..k])?;
            v.iter().map(|r| product(r, &inv)).collect()
        };
        Ok(Self { k, m, matrix })
    }
    pub fn matrix(&self) -> &[Vec<u8>] {
        &self.matrix
    }
    /// Add the contribution of data shard `i` to parity shard `j`.
    #[cfg(all(feature = "crypto-system", feature = "zstd-system"))]
    pub(crate) fn accumulate(&self, j: usize, i: usize, shard: &[u8], sum: &mut [u8]) {
        let table = &MUL[self.matrix[self.k + j][i] as usize];
        for (d, &v) in sum.iter_mut().zip(shard) {
            *d ^= table[v as usize];
        }
    }
    pub fn encode(&self, data: &[Vec<u8>], budget: usize) -> Result<Vec<Vec<u8>>> {
        if data.len() != self.k {
            return Err(Error::Invalid);
        }
        let len = data[0].len();
        if data.iter().any(|x| x.len() != len) {
            return Err(Error::Invalid);
        }
        check_budget(len, self.m, budget)?;
        let src: Vec<_> = data.iter().map(Vec::as_slice).collect();
        Ok(self.matrix[self.k..]
            .iter()
            .map(|r| combine(r, &src, len))
            .collect())
    }
    /// Budget limits new shard payload bytes, not matrix or caller-owned buffers.
    pub fn reconstruct(&self, shards: &mut [Option<Vec<u8>>], budget: usize) -> Result<()> {
        let n = self.k + self.m;
        if shards.len() != n {
            return Err(Error::Invalid);
        }
        let have: Vec<_> = shards
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|_| i))
            .collect();
        if have.len() < self.k {
            return Err(Error::Invalid);
        }
        let len = shards[have[0]].as_ref().unwrap().len();
        if shards.iter().flatten().any(|s| s.len() != len) {
            return Err(Error::Invalid);
        }
        check_budget(len, n - have.len(), budget)?;
        let use_rows = &have[..self.k];
        let inv = invert(
            &use_rows
                .iter()
                .map(|&i| self.matrix[i].clone())
                .collect::<Vec<_>>(),
        )?;
        let src: Vec<_> = use_rows
            .iter()
            .map(|&i| shards[i].as_ref().unwrap().as_slice())
            .collect();
        // A valid individual hash does not establish membership in a codeword.
        // Check all redundant survivors before mutating any missing shard.
        for &i in &have[self.k..] {
            let row = product(&self.matrix[i], &inv);
            let actual = shards[i].as_ref().unwrap();
            for j in 0..len {
                let expected = row.iter().zip(&src).fold(0, |v, (&c, b)| v ^ mul(c, b[j]));
                if actual[j] != expected { return Err(Error::Invalid); }
            }
        }
        let recovered: Vec<_> = shards
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_none())
            .map(|(i, _)| (i, combine(&product(&self.matrix[i], &inv), &src, len)))
            .collect();
        for (i, s) in recovered {
            shards[i] = Some(s);
        }
        Ok(())
    }
}
fn check_budget(len: usize, count: usize, budget: usize) -> Result<()> {
    if len.checked_mul(count).ok_or(Error::Overflow)? > budget {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}
/// Only verified unencrypted SHA-256 STORE members are accepted.
pub fn canonical_shard(frame: &[u8], h: &Header, budget: usize) -> Result<Vec<u8>> {
    verify_store(frame, h)?;
    canonical_shard_wire(frame, h, budget)
}
/// Byte-level conversion, not a semantic or payload integrity check.
pub fn canonical_shard_wire(frame: &[u8], h: &Header, budget: usize) -> Result<Vec<u8>> {
    let q = decode_prefix(frame, h)?;
    if frame.len() as u64 != u64::from(q) * QUANTUM {
        return Err(Error::Invalid);
    }
    let tail = decode_frame_tail(frame)?;
    let t = &tail.trailer;
    if t.block_type == 1 || t.group_id == 0 || t.frame_quanta != q {
        return Err(Error::Invalid);
    }
    let l = layout(q, t.data_len as u64, tail.body.len() as u64)?;
    if l.padding_len < 112 {
        return Err(Error::Invalid);
    }
    let payload = &frame[16..l.payload_end as usize];
    let len = usize::try_from(parity_shard_len(q)?).map_err(|_| Error::Overflow)?;
    check_budget(len, 1, budget)?;
    let end = l.pretrailer_start as usize;
    let image = payload
        .len()
        .checked_add(frame.len() - end)
        .ok_or(Error::Overflow)?;
    if image.checked_add(4).ok_or(Error::Overflow)? > len {
        return Err(Error::Invalid);
    }
    let mut out = vec![0; len];
    out[..4].copy_from_slice(&(u32::try_from(image).map_err(|_| Error::Overflow)?).to_le_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    out[4 + payload.len()..4 + image].copy_from_slice(&frame[end..]);
    Ok(out)
}
pub fn restore_frame(shard: &[u8], h: &Header, q: u32, budget: usize) -> Result<Vec<u8>> {
    let f = restore_frame_wire(shard, h, q, budget)?;
    verify_store(&f, h)?;
    Ok(f)
}
/// Reconstruct bytes only. Do not trust the result until normal validation.
pub fn restore_frame_wire(shard: &[u8], h: &Header, q: u32, budget: usize) -> Result<Vec<u8>> {
    h.validate()?;
    h.check_quanta(q)?;
    let size = usize::try_from(u64::from(q) * QUANTUM).map_err(|_| Error::Overflow)?;
    check_budget(size, 1, budget)?;
    if shard.len() as u64 != parity_shard_len(q)? {
        return Err(Error::Invalid);
    }
    let n = u32::from_le_bytes(shard[..4].try_into().unwrap()) as usize;
    let end = n.checked_add(4).ok_or(Error::Overflow)?;
    if n < 108 || end > shard.len() || shard[end..].iter().any(|&b| b != 0) {
        return Err(Error::Invalid);
    }
    let image = &shard[4..end];
    let t = MasterTrailer::decode(&image[n - 96..])?;
    let ptl = u32::from_le_bytes(image[n - 100..n - 96].try_into().unwrap()) as usize;
    let tail = ptl.checked_add(100).ok_or(Error::Overflow)?;
    if tail > n
        || n - tail != t.data_len as usize
        || t.block_type == 1
        || t.group_id == 0
        || t.frame_quanta != q
    {
        return Err(Error::Invalid);
    }
    let l = layout(q, t.data_len as u64, ptl as u64)?;
    if l.padding_len < 112 {
        return Err(Error::Invalid);
    }
    let mut frame = vec![0; size];
    frame[..16].copy_from_slice(&encode_prefix(q)?);
    frame[16..16 + n - tail].copy_from_slice(&image[..n - tail]);
    frame[size - tail..].copy_from_slice(&image[n - tail..]);
    decode_frame_tail(&frame)?;
    Ok(frame)
}
/// Recover missing or integrity-invalid DATA/PACKED frames. Does not mutate blobs.
/// Conflicting group metadata is an error, not an erasure. Missing parity is not emitted.
/// Budget bounds newly allocated shard and output frame payloads (not metadata).
pub fn recover_group(
    h: &Header,
    id: u32,
    q: u32,
    k: usize,
    m: usize,
    frames: &[Option<Vec<u8>>],
    budget: usize,
) -> Result<Vec<Option<Vec<u8>>>> {
    h.validate()?;
    h.check_quanta(q)?;
    let c = Code::new(h.parity_scheme, k, m)?;
    let n = k + m;
    if id == 0 || k > h.parity_k as usize || m != h.parity_m as usize || frames.len() != n {
        return Err(Error::Invalid);
    }
    let size = usize::try_from(u64::from(q) * QUANTUM).map_err(|_| Error::Overflow)?;
    let len = usize::try_from(parity_shard_len(q)?).map_err(|_| Error::Overflow)?;
    let needed = len
        .checked_mul(n)
        .and_then(|v| size.checked_mul(k).and_then(|w| v.checked_add(w)))
        .ok_or(Error::Overflow)?;
    if needed > budget {
        return Err(Error::Invalid);
    }
    let mut shards = Vec::with_capacity(n);
    for (i, f) in frames.iter().enumerate() {
        let s = if let Some(f) = f {
            match verify_store(f, h) {
                Ok(p) => {
                    let t = &p.trailer;
                    if t.group_id != id
                        || t.frame_quanta != q
                        || t.group_index as usize != i
                        || t.group_k as usize != k
                        || t.group_m as usize != m
                    {
                        return Err(Error::Invalid);
                    }
                    Some(if i < k {
                        canonical_shard(f, h, len)?
                    } else {
                        p.payload.to_vec()
                    })
                }
                Err(Error::Unsupported) => return Err(Error::Unsupported),
                Err(_) => None,
            }
        } else {
            None
        };
        shards.push(s);
    }
    let missing: Vec<_> = shards.iter().map(Option::is_none).collect();
    c.reconstruct(&mut shards, len * n)?;
    let mut result = vec![None; n];
    for i in 0..k {
        if missing[i] {
            let f = restore_frame(shards[i].as_ref().unwrap(), h, q, size)?;
            let p = verify_store(&f, h)?;
            let t = p.trailer;
            if t.group_id != id
                || t.group_index as usize != i
                || t.group_k as usize != k
                || t.group_m as usize != m
            {
                return Err(Error::Invalid);
            }
            result[i] = Some(f);
        }
    }
    Ok(result)
}

impl Code {
    /// Reconstruct absent canonical shards in bounded stripes. Inputs must be
    /// independently verified, stable, and positioned at their start. Output
    /// is staging only: callers must validate whole reconstructed frames before
    /// publication. An I/O error can leave partial staging output.
    pub fn reconstruct_stripes<R: std::io::Read + std::io::Seek>(
        &self,
        inputs: &mut [(usize, R)],
        len: u64,
        stripe: usize,
        budget: usize,
        mut emit: impl FnMut(usize, u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        use std::io::SeekFrom;
        let n = self.k + self.m;
        if inputs.len() < self.k || inputs.len() > n || stripe == 0 {
            return Err(Error::Invalid);
        }
        check_budget(stripe, self.k + 1, budget)?;
        let mut present = [false; 256];
        for (i, r) in inputs.iter_mut() {
            if *i >= n || present[*i] {
                return Err(Error::Invalid);
            }
            present[*i] = true;
            if r.seek(SeekFrom::End(0)).map_err(|_| Error::Truncated)? != len {
                return Err(Error::Invalid);
            }
            r.seek(SeekFrom::Start(0)).map_err(|_| Error::Truncated)?;
        }
        let inv = invert(
            &inputs[..self.k]
                .iter()
                .map(|(i, _)| self.matrix[*i].clone())
                .collect::<Vec<_>>(),
        )?;
        let rows: Vec<_> = (0..n)
            .filter(|&i| !present[i])
            .map(|i| (i, product(&self.matrix[i], &inv)))
            .collect();
        let mut buf = vec![vec![0; stripe]; self.k];
        let mut out = vec![0; stripe];
        // First pass checks all redundant survivors before emitting any bytes.
        // Inputs must remain stable for both passes.
        let redundant: Vec<_> = inputs[self.k..].iter()
            .map(|(i, _)| product(&self.matrix[*i], &inv)).collect();
        if !redundant.is_empty() {
            let mut off = 0;
            while off < len {
                let take = (len - off).min(stripe as u64) as usize;
                for ((_, r), b) in inputs.iter_mut().zip(&mut buf) {
                    r.read_exact(&mut b[..take]).map_err(|_| Error::Truncated)?;
                }
                for ((_, r), row) in inputs[self.k..].iter_mut().zip(&redundant) {
                    r.read_exact(&mut out[..take]).map_err(|_| Error::Truncated)?;
                    for j in 0..take {
                        let expected = row.iter().zip(&buf).fold(0, |v, (&c,b)| v ^ mul(c,b[j]));
                        if out[j] != expected { return Err(Error::Invalid); }
                    }
                }
                off += take as u64;
            }
            for (_, r) in inputs.iter_mut() { r.seek(SeekFrom::Start(0)).map_err(|_| Error::Truncated)?; }
        }
        let mut off = 0;
        while off < len {
            let take = (len - off).min(stripe as u64) as usize;
            for ((_, r), b) in inputs.iter_mut().zip(&mut buf) {
                r.read_exact(&mut b[..take]).map_err(|_| Error::Truncated)?;
            }
            for (i, row) in &rows {
                out[..take].fill(0);
                for (&c, b) in row.iter().zip(&buf) {
                    if c != 0 {
                        for (d, &v) in out[..take].iter_mut().zip(&b[..take]) {
                            *d ^= mul(c, v);
                        }
                    }
                }
                emit(*i, off, &out[..take])?;
            }
            off += take as u64;
        }
        Ok(())
    }
}
