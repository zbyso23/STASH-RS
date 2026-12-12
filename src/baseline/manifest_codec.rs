//! Canonical manifest record codec (SPEC §10.1.1, §10.1.2, §15.8.1).
//!
//! P8 (2026-12-05): one place builds the canonical field object of every
//! normative operation. The profile-engine writers call the `*_fields`
//! builders, `Record::fields` calls the same builders, and the §17.1 golden
//! vectors (tools/golden-gen, an independent implementation) check them byte
//! for byte. Canonical writer form: keys in the order listed in §10.1.2, no
//! insignificant whitespace, strings escape only `"`, `\` and U+0000..U+001F
//! (`\u00xx`, lowercase hex). An envelope plaintext is the field object
//! followed by `prev` (§15.8.1).
use super::{decimal, number, parse_loc, pop, string, tx_id, validate_locations, Parser, J};
use crate::core::{hex, json_string};
use crate::wire::{validate_path, Error, Result};
use std::collections::BTreeMap;

/// `[blob_ordinal, frame_hash, logical_offset, logical_length]` (§10.1.2).
pub type Loc = (u8, [u8; 32], u64, u64);
/// `[blob_ordinal, frame_hash, group_index]` of a `PARITY_GROUP` member.
pub type GroupMember = (u8, [u8; 32], u8);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Add { path: String, file_ver: u64, loc: Vec<Loc> },
    Del { path: String, file_ver: u64 },
    AddBegin { tx_id: [u8; 16], path: String, file_ver: u64 },
    AddExtent { tx_id: [u8; 16], extent_sequence: u32, loc: Vec<Loc> },
    AddCommit { tx_id: [u8; 16], extent_record_count: u32, extent_count: u32 },
    AddAbort { tx_id: [u8; 16] },
    LinkManifest { path: String, hash_id: u8, hash: [u8; 32], lines: u64 },
    ParityGroup { group_id: u32, members: Vec<GroupMember> },
}

/// One canonical `loc` element.
pub fn loc_element(blob: u8, hash: &[u8; 32], offset: u64, length: u64) -> String {
    format!("[{blob},\"{}\",\"{offset}\",\"{length}\"]", hex(hash))
}
/// `loc` array body from canonical elements.
fn loc_array(loc: &[Loc]) -> String {
    loc.iter().map(|(b, h, o, l)| loc_element(*b, h, *o, *l)).collect::<Vec<_>>().join(",")
}
/// `ADD` fields; `loc` is the comma-joined list of `loc_element`s.
pub fn add_fields(path: &str, file_ver: u64, loc: &str) -> String {
    format!("{{\"path\":{},\"file_ver\":\"{file_ver}\",\"loc\":[{loc}]}}", json_string(path))
}
pub fn del_fields(path: &str, file_ver: u64) -> String {
    format!("{{\"path\":{},\"file_ver\":\"{file_ver}\"}}", json_string(path))
}
/// `ADD_BEGIN` fields: `tx_id`, `path`, `file_ver` (§10.1.2 order).
pub fn begin_fields(tx: &str, path: &str, file_ver: u64) -> String {
    format!("{{\"tx_id\":\"{tx}\",\"path\":{},\"file_ver\":\"{file_ver}\"}}", json_string(path))
}
pub fn extent_fields(tx: &str, extent_sequence: usize, loc: &str) -> String {
    format!("{{\"tx_id\":\"{tx}\",\"extent_sequence\":{extent_sequence},\"loc\":[{loc}]}}")
}
pub fn commit_fields(tx: &str, extent_record_count: usize, extent_count: usize) -> String {
    format!("{{\"tx_id\":\"{tx}\",\"extent_record_count\":{extent_record_count},\"extent_count\":{extent_count}}}")
}
pub fn abort_fields(tx: &str) -> String {
    format!("{{\"tx_id\":\"{tx}\"}}")
}
pub fn link_fields(path: &str, hash_id: u8, hash: &[u8; 32], lines: u64) -> String {
    format!("{{\"path\":{},\"hash_id\":{hash_id},\"hash\":\"{}\",\"lines\":\"{lines}\"}}", json_string(path), hex(hash))
}
pub fn parity_group_fields(group_id: u32, members: &[GroupMember]) -> String {
    let m: Vec<String> = members.iter().map(|(b, h, i)| format!("[{b},\"{}\",{i}]", hex(h))).collect();
    format!("{{\"group_id\":{group_id},\"members\":[{}]}}", m.join(","))
}
/// Plaintext stored line (with LF) from a canonical field object.
pub fn plain_line(seq: u64, op: &str, fields: &str) -> Result<Vec<u8>> {
    let body = fields.strip_prefix('{').ok_or(Error::Invalid)?;
    let line = if body == "}" { format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\"}}\n") } else { format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",{body}\n") };
    if line.len() > 1_048_577 {
        return Err(Error::Overflow);
    }
    Ok(line.into_bytes())
}

impl Record {
    /// Plaintext operation name (an envelope appends `_ENC`).
    pub fn op(&self) -> &'static str {
        match self {
            Record::Add { .. } => "ADD",
            Record::Del { .. } => "DEL",
            Record::AddBegin { .. } => "ADD_BEGIN",
            Record::AddExtent { .. } => "ADD_EXTENT",
            Record::AddCommit { .. } => "ADD_COMMIT",
            Record::AddAbort { .. } => "ADD_ABORT",
            Record::LinkManifest { .. } => "LINK_MANIFEST",
            Record::ParityGroup { .. } => "PARITY_GROUP",
        }
    }
    /// Canonical field object without `seq`/`op` (and without `prev`).
    pub fn fields(&self) -> String {
        match self {
            Record::Add { path, file_ver, loc } => add_fields(path, *file_ver, &loc_array(loc)),
            Record::Del { path, file_ver } => del_fields(path, *file_ver),
            Record::AddBegin { tx_id, path, file_ver } => begin_fields(&hex(tx_id), path, *file_ver),
            Record::AddExtent { tx_id, extent_sequence, loc } => extent_fields(&hex(tx_id), *extent_sequence as usize, &loc_array(loc)),
            Record::AddCommit { tx_id, extent_record_count, extent_count } => commit_fields(&hex(tx_id), *extent_record_count as usize, *extent_count as usize),
            Record::AddAbort { tx_id } => abort_fields(&hex(tx_id)),
            Record::LinkManifest { path, hash_id, hash, lines } => link_fields(path, *hash_id, hash, *lines),
            Record::ParityGroup { group_id, members } => parity_group_fields(*group_id, members),
        }
    }
    /// Canonical plaintext stored line, LF-terminated.
    pub fn plain_line(&self, seq: u64) -> Result<Vec<u8>> {
        plain_line(seq, self.op(), &self.fields())
    }
    /// Strict decode of a plaintext stored line (with LF): `(seq, record, ts)`.
    /// Rejects every `*_ENC` op, unknown ops and unknown keys (§10.1.1).
    pub fn decode_plain_line(line: &[u8]) -> Result<(u64, Record, Option<u64>)> {
        let raw = line.strip_suffix(b"\n").ok_or(Error::Truncated)?;
        if raw.len() > 1_048_576 || raw.contains(&b'\n') || raw.contains(&0) {
            return Err(Error::Invalid);
        }
        let mut m = object(raw)?;
        let seq = decimal(pop(&mut m, "seq")?)?;
        let op = string(pop(&mut m, "op")?)?;
        if seq == 0 || op.ends_with("_ENC") {
            return Err(Error::Invalid);
        }
        let ts = m.remove("ts").map(decimal).transpose()?;
        Ok((seq, from_fields(&op, m)?, ts))
    }
    /// Strict decode of a decrypted envelope plaintext (§15.8.1): `op` is the
    /// envelope op with `_ENC`; returns the record, `prev` and `ts`.
    pub fn decode_envelope_plaintext(op: &str, plain: &[u8]) -> Result<(Record, [u8; 32], Option<u64>)> {
        let base = op.strip_suffix("_ENC").ok_or(Error::Invalid)?;
        if base == "PARITY_GROUP" {
            return Err(Error::Invalid);
        }
        let mut m = object(plain)?;
        let prev = hash32(string(pop(&mut m, "prev")?)?)?;
        let ts = m.remove("ts").map(decimal).transpose()?;
        Ok((from_fields(base, m)?, prev, ts))
    }
}

fn object(raw: &[u8]) -> Result<BTreeMap<String, J>> {
    let mut p = Parser { b: raw, i: 0 };
    let J::O(m) = p.value(0)? else { return Err(Error::Invalid) };
    p.ws();
    if p.i != raw.len() {
        return Err(Error::Invalid);
    }
    Ok(m)
}
fn hash32(s: String) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(Error::Invalid);
    }
    let mut out = [0; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid)?;
    }
    Ok(out)
}
fn tx16(v: J) -> Result<[u8; 16]> {
    let s = tx_id(v)?;
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid)?;
    }
    Ok(out)
}
fn path(v: J) -> Result<String> {
    let p = string(v)?;
    validate_path(p.as_bytes())?;
    Ok(p)
}
fn small<T: TryFrom<u32>>(v: J) -> Result<T> {
    T::try_from(number(v)?).map_err(|_| Error::Invalid)
}
fn locs(v: J) -> Result<Vec<Loc>> {
    Ok(parse_loc(v)?.into_iter().map(|l| (l.blob, l.hash, l.offset, l.len)).collect())
}
fn from_fields(op: &str, mut m: BTreeMap<String, J>) -> Result<Record> {
    let r = match op {
        "ADD" => {
            let path = path(pop(&mut m, "path")?)?;
            let file_ver = decimal(pop(&mut m, "file_ver")?)?;
            let v = pop(&mut m, "loc")?;
            let mut check = parse_loc(clone(&v))?;
            validate_locations(&mut check)?;
            Record::Add { path, file_ver, loc: locs(v)? }
        }
        "DEL" => Record::Del { path: path(pop(&mut m, "path")?)?, file_ver: decimal(pop(&mut m, "file_ver")?)? },
        "ADD_BEGIN" => Record::AddBegin { tx_id: tx16(pop(&mut m, "tx_id")?)?, path: path(pop(&mut m, "path")?)?, file_ver: decimal(pop(&mut m, "file_ver")?)? },
        "ADD_EXTENT" => Record::AddExtent { tx_id: tx16(pop(&mut m, "tx_id")?)?, extent_sequence: number(pop(&mut m, "extent_sequence")?)?, loc: locs(pop(&mut m, "loc")?)? },
        "ADD_COMMIT" => Record::AddCommit {
            tx_id: tx16(pop(&mut m, "tx_id")?)?,
            extent_record_count: number(pop(&mut m, "extent_record_count")?)?,
            extent_count: number(pop(&mut m, "extent_count")?)?,
        },
        "ADD_ABORT" => Record::AddAbort { tx_id: tx16(pop(&mut m, "tx_id")?)? },
        "LINK_MANIFEST" => {
            let path = path(pop(&mut m, "path")?)?;
            let hash_id: u8 = small(pop(&mut m, "hash_id")?)?;
            if !path.starts_with("submanifests/") || !matches!(hash_id, 1 | 2) {
                return Err(Error::Invalid);
            }
            Record::LinkManifest { path, hash_id, hash: hash32(string(pop(&mut m, "hash")?)?)?, lines: decimal(pop(&mut m, "lines")?)? }
        }
        "PARITY_GROUP" => {
            let group_id = number(pop(&mut m, "group_id")?)?;
            let J::A(a) = pop(&mut m, "members")? else { return Err(Error::Invalid) };
            if a.is_empty() || group_id == 0 {
                return Err(Error::Invalid);
            }
            let mut members = Vec::with_capacity(a.len());
            for v in a {
                let J::A(e) = v else { return Err(Error::Invalid) };
                let [b, h, i]: [J; 3] = e.try_into().map_err(|_| Error::Invalid)?;
                members.push((small(b)?, hash32(string(h)?)?, small(i)?));
            }
            Record::ParityGroup { group_id, members }
        }
        _ => return Err(Error::Unsupported),
    };
    if !m.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(r)
}
fn clone(v: &J) -> J {
    match v {
        J::S(s) => J::S(s.clone()),
        J::N(n) => J::N(*n),
        J::A(a) => J::A(a.iter().map(clone).collect()),
        J::O(o) => J::O(o.iter().map(|(k, v)| (k.clone(), clone(v))).collect()),
    }
}
