//! Strict Unicode 15.0 canonical paths, independent of host locale.
use crate::unicode15_tables::{ASSIGNED, CCC, COMPOSE, NFD, NFD_DATA};
use crate::wire::{Error, Result};

fn assigned(cp: u32) -> bool {
    let i = ASSIGNED.partition_point(|&(_, end)| end < cp);
    ASSIGNED.get(i).is_some_and(|&(start, _)| cp >= start)
}
fn ccc(cp: u32) -> u8 {
    CCC.binary_search_by_key(&cp, |&(c, _)| c)
        .map_or(0, |i| CCC[i].1)
}
// UAX #15 algorithmic Hangul decomposition/composition.
const SBASE: u32 = 0xac00;
const LBASE: u32 = 0x1100;
const VBASE: u32 = 0x1161;
const TBASE: u32 = 0x11a7;
const LCOUNT: u32 = 19;
const VCOUNT: u32 = 21;
const TCOUNT: u32 = 28;
const NCOUNT: u32 = VCOUNT * TCOUNT;
const SCOUNT: u32 = LCOUNT * NCOUNT;
fn decompose(cp: u32, out: &mut Vec<u32>) {
    if (SBASE..SBASE + SCOUNT).contains(&cp) {
        let s = cp - SBASE;
        out.push(LBASE + s / NCOUNT);
        out.push(VBASE + (s % NCOUNT) / TCOUNT);
        if s % TCOUNT != 0 {
            out.push(TBASE + s % TCOUNT);
        }
    } else if let Ok(i) = NFD.binary_search_by_key(&cp, |&(c, _, _)| c) {
        let (_, start, len) = NFD[i];
        let start = usize::from(start);
        out.extend_from_slice(&NFD_DATA[start..start + usize::from(len)]);
    } else {
        out.push(cp);
    }
}
fn compose(a: u32, b: u32) -> Option<u32> {
    if (LBASE..LBASE + LCOUNT).contains(&a) && (VBASE..VBASE + VCOUNT).contains(&b) {
        return Some(SBASE + ((a - LBASE) * VCOUNT + b - VBASE) * TCOUNT);
    }
    if (SBASE..SBASE + SCOUNT).contains(&a)
        && (a - SBASE) % TCOUNT == 0
        && (TBASE + 1..TBASE + TCOUNT).contains(&b)
    {
        return Some(a + b - TBASE);
    }
    COMPOSE
        .binary_search_by_key(&(a, b), |&(x, y, _)| (x, y))
        .ok()
        .map(|i| COMPOSE[i].2)
}
fn is_nfc(s: &str) -> bool {
    // Input already bounded to 4096 bytes. At most four codepoints per input
    // scalar after decomposition; sorting runs bounds work even for long marks.
    let mut decomposed = Vec::with_capacity(s.len());
    for ch in s.chars() {
        decompose(ch as u32, &mut decomposed);
    }
    let mut start = 0;
    for i in 0..decomposed.len() {
        if ccc(decomposed[i]) == 0 {
            decomposed[start..i].sort_by_key(|&cp| ccc(cp));
            start = i + 1;
        }
    }
    decomposed[start..].sort_by_key(|&cp| ccc(cp));
    let mut normalized = Vec::with_capacity(decomposed.len());
    let mut starter: Option<usize> = None;
    let mut last_cc = 0;
    for cp in decomposed {
        let cc = ccc(cp);
        if let Some(i) = starter {
            if last_cc == 0 || last_cc < cc {
                if let Some(composed) = compose(normalized[i], cp) {
                    normalized[i] = composed;
                    continue;
                }
            }
        }
        if cc == 0 {
            starter = Some(normalized.len());
        }
        normalized.push(cp);
        last_cc = cc;
    }
    s.chars().map(|c| c as u32).eq(normalized)
}
/// Validate exact stored bytes; never normalize, repair or rewrite media paths.
pub fn validate_path(bytes: &[u8]) -> Result<&str> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(Error::Invalid);
    }
    let path = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    if path
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(Error::Invalid);
    }
    for c in path.chars() {
        let cp = c as u32;
        if cp < 32 || (127..=159).contains(&cp) || c == '\\' || !assigned(cp) {
            return Err(Error::Invalid);
        }
    }
    if !path.is_ascii() && !is_nfc(path) {
        return Err(Error::Invalid);
    }
    Ok(path)
}

/// Opt-in interoperability policy for the observed Go x/text v0.32.0 NFC
/// checker. The normative strict-NFC media validator remains unchanged.
/// Never inserts CGJ, normalizes, or rewrites stored paths.
pub fn validate_go_compatible_path(bytes:&[u8])->Result<&str>{
    let path=validate_path(bytes)?;
    let mut count=0u32;
    for c in path.chars(){
        let cp=c as u32;
        let (lead,trail)=crate::go_stream_safe_tables::GO_NONSTARTERS.binary_search_by_key(&cp,|x|x.0).ok().map_or((0,0),|i|{let x=crate::go_stream_safe_tables::GO_NONSTARTERS[i];(x.1,x.2)});
        count=count.checked_add(u32::from(lead)).ok_or(Error::Overflow)?;
        if count>30{return Err(Error::Invalid);}
        if lead==0{count=u32::from(trail);}
    }
    Ok(path)
}
