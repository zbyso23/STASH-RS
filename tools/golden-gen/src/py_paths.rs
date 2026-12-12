//! Port of tools/gen_path_cases.py: the independent strict canonical-path
//! corpus (tests/vectors/paths_spec.tsv) and the per-scalar validity bitmap
//! (tests/vectors/scalars_spec.bin). Unicode data: unicode-normalization
//! 0.1.22 (Unicode 15.0.0) restricted to the Unicode 15.0 assigned repertoire
//! of the original STASH fixture. Python's Mersenne Twister is reproduced so
//! the random part of the corpus is identical.
use crate::Out;
use std::collections::BTreeSet;
use unicode_normalization::{char::canonical_combining_class, UnicodeNormalization};

/// CPython `random.Random(int)`: MT19937 seeded through `init_by_array`.
pub struct PyRandom {
    mt: [u32; 624],
    i: usize,
}
impl PyRandom {
    pub fn new(seed: u64) -> Self {
        let mut key = Vec::new();
        let mut s = seed;
        loop {
            key.push(s as u32);
            s >>= 32;
            if s == 0 {
                break;
            }
        }
        let mut mt = [0u32; 624];
        mt[0] = 19_650_218;
        for i in 1..624 {
            mt[i] = 1_812_433_253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..624.max(key.len()) {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_664_525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..623 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_566_083_941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        Self { mt, i: 624 }
    }
    fn next_u32(&mut self) -> u32 {
        if self.i >= 624 {
            for k in 0..624 {
                let y = (self.mt[k] & 0x8000_0000) | (self.mt[(k + 1) % 624] & 0x7fff_ffff);
                self.mt[k] = self.mt[(k + 397) % 624] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_b0df } else { 0 };
            }
            self.i = 0;
        }
        let mut y = self.mt[self.i];
        self.i += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }
    fn getrandbits(&mut self, k: u32) -> u32 {
        assert!((1..=32).contains(&k));
        self.next_u32() >> (32 - k)
    }
    /// `_randbelow_with_getrandbits`
    pub fn below(&mut self, n: usize) -> usize {
        let k = usize::BITS - n.leading_zeros();
        loop {
            let r = self.getrandbits(k) as usize;
            if r < n {
                return r;
            }
        }
    }
    pub fn choice<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
    /// `randrange(start, stop)`
    pub fn randrange(&mut self, start: usize, stop: usize) -> usize {
        start + self.below(stop - start)
    }
}

pub struct Assigned(Vec<(u32, u32)>);
impl Assigned {
    pub fn from_json(canonpath: &[u8]) -> Self {
        let j: serde_json::Value = serde_json::from_slice(canonpath).unwrap();
        Self(j["assigned15"].as_array().unwrap().iter().map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32)).collect())
    }
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.0
    }
    pub fn contains(&self, cp: u32) -> bool {
        let i = self.0.partition_point(|&(_, end)| end < cp);
        i < self.0.len() && self.0[i].0 <= cp
    }
    pub fn chars(&self) -> impl Iterator<Item = char> + '_ {
        self.0.iter().flat_map(|&(lo, hi)| (lo..=hi).filter_map(char::from_u32))
    }
}

/// The Python `valid(b)`.
pub fn valid(a: &Assigned, b: &[u8]) -> bool {
    if !(1..=4096).contains(&b.len()) {
        return false;
    }
    let Ok(s) = std::str::from_utf8(b) else { return false };
    if s.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        return false;
    }
    if s.chars().any(|c| (c as u32) < 32 || (127..=159).contains(&(c as u32)) || c == '\\' || !a.contains(c as u32)) {
        return false;
    }
    s.nfc().collect::<String>() == s
}

pub fn generate(canonpath: &[u8], out: &mut Out) {
    let a = Assigned::from_json(canonpath);
    let golden: serde_json::Value = serde_json::from_slice(canonpath).unwrap();
    let mut cases: BTreeSet<Vec<u8>> = BTreeSet::new();
    for c in golden["paths"].as_array().unwrap() {
        let b = crate::prim::unhex(c["path_hex"].as_str().unwrap());
        assert_eq!(valid(&a, &b), c["valid"].as_bool().unwrap(), "fixture path {}", c["path_hex"]);
        cases.insert(b);
    }
    for ch in a.chars() {
        let s = ch.to_string();
        let d: String = s.nfd().collect();
        if d != s {
            cases.insert(s.into_bytes());
            cases.insert(d.clone().into_bytes());
            cases.insert(d.nfc().collect::<String>().into_bytes());
        }
    }
    let mut r = PyRandom::new(0x15_0006);
    let starters: Vec<char> = "aeiouxyABZ\u{e9}\u{c5}\u{1fa}\u{1100}\u{1161}\u{11a8}\u{ac00}\u{1f00}".chars().collect();
    let marks: Vec<char> = a.chars().filter(|&c| canonical_combining_class(c) != 0).collect();
    let mut pool = marks.clone();
    pool.extend_from_slice(&starters);
    for _ in 0..4096 {
        let mut s = String::new();
        s.push(*r.choice(&starters));
        let n = r.randrange(1, 12);
        for _ in 0..n {
            s.push(*r.choice(&pool));
        }
        cases.insert(s.nfc().collect::<String>().into_bytes());
        cases.insert(s.into_bytes());
    }
    for n in [29, 30, 31, 32, 100] {
        let mut s = String::from("x");
        s.extend(std::iter::repeat_n('\u{301}', n));
        cases.insert(s.into_bytes());
    }
    for b in [vec![b'a'; 4096], vec![b'a'; 4097], b"abc\x00".to_vec(), b"\xff".to_vec(), b"\xed\xa0\x80".to_vec(), b"\xc0\xaf".to_vec()] {
        cases.insert(b);
    }
    let mut tsv = String::new();
    for b in &cases {
        tsv.push_str(&format!("{}\t{}\n", u8::from(valid(&a, b)), crate::prim::hex(b)));
    }
    out.put("tests/vectors/paths_spec.tsv", tsv.into_bytes());
    let mut bitmap = vec![0u8; 0x110000 / 8];
    for cp in 0..0x110000u32 {
        if let Some(c) = char::from_u32(cp) {
            if valid(&a, c.to_string().as_bytes()) {
                bitmap[cp as usize / 8] |= 1 << (cp % 8);
            }
        }
    }
    out.put("tests/vectors/scalars_spec.bin", bitmap);
}
