//! Cross-check: the independent encoders of this crate rebuild every Go
//! fixture byte for byte (two independent implementations agree before the
//! new §17.1 vectors are trusted).
use crate::{prim::*, wire::*};
use serde_json::Value;

pub struct Checks {
    pub passed: usize,
    pub failed: Vec<String>,
}
impl Checks {
    fn eq(&mut self, what: &str, got: &[u8], want: &[u8]) {
        if got == want {
            self.passed += 1;
        } else {
            self.failed.push(format!("{what}: got {} want {}", hex(&got[..got.len().min(48)]), hex(&want[..want.len().min(48)])));
        }
    }
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not u64: {v}"))
}
fn header(h: &Value) -> Header {
    Header {
        mode: u(&h["mode"]) as u8,
        hash_id: u(&h["hash_id"]) as u8,
        codec_id: u(&h["codec_id"]) as u8,
        parity_scheme: u(&h["parity_scheme"]) as u8,
        parity_k: u(&h["parity_k"]) as u8,
        parity_m: u(&h["parity_m"]) as u8,
        blob_count: u(&h["blob_count"]) as u8,
        flags: u(&h["flags"]) as u8,
        max_frame_quanta: u(&h["max_frame_quanta"]) as u32,
        generation_id: u(&h["generation_id"]),
        archive_id: arr(h["archive_id"].as_str().unwrap()),
    }
}
fn trailer(t: &Value, hash_id: u8) -> Trailer {
    Trailer {
        hash_id: t.get("hash_id").map_or(hash_id, |v| u(v) as u8),
        codec_id: u(&t["codec_id"]) as u8,
        block_type: u(&t["block_type"]) as u8,
        group_id: u(&t["group_id"]) as u32,
        group_index: u(&t["group_index"]) as u8,
        group_k: u(&t["group_k"]) as u8,
        group_m: u(&t["group_m"]) as u8,
        data_len: u(&t["data_len"]) as u32,
        frame_quanta: u(&t["frame_quanta"]) as u32,
        object_id: arr(t["object_id"].as_str().unwrap()),
        logical_offset: u(&t["logical_offset"]),
        logical_length: u(&t["logical_length"]),
        frame_ordinal: u(&t["frame_ordinal"]),
        hash_payload: arr(t["hash_payload"].as_str().unwrap()),
    }
}
fn entries_of(v: &Value) -> Vec<Entry> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| Entry { path: e["path"].as_str().unwrap().into(), offset: u(&e["offset"]), length: u(&e["length"]), file_ver: u(&e["file_ver"]) })
        .collect()
}

pub fn run(original: &[u8], frame_json: &[u8], seal_json: &[u8], rs_cases: &str, rs_matrix_txt: &str) -> Checks {
    let mut c = Checks { passed: 0, failed: Vec::new() };
    let o: Value = serde_json::from_slice(original).unwrap();
    for case in o["cases"].as_array().unwrap() {
        let (kind, name, f) = (case["kind"].as_str().unwrap(), case["name"].as_str().unwrap(), &case["fields"]);
        let want = unhex(case["hex"].as_str().unwrap());
        let id = |k: &str| -> [u8; 32] { arr(f[k].as_str().unwrap()) };
        let got = match kind {
            "archive_header" => header(f).encode(),
            "root" => root(u(&f["generation_id"]), &id("archive_id")),
            "frame_prefix" => prefix(u(&f["frame_quanta"]) as u32),
            "master_trailer" => trailer(f, 0).encode(),
            "alloc_state" => alloc_state(u(&f["kind"]) as u8, u(&f["blob_ordinal"]) as u8, u(&f["generation_id"]), u(&f["reserved_through"]), &id("archive_id")),
            "index_header" => index_header(u(&f["generation_id"]), &id("archive_id"), u(&f["blob_ordinal"]) as u8, u(&f["hash_id"]) as u8, u(&f["record_count"])),
            "index_record" => index_record(&id("frame_hash"), u(&f["physical_offset"]), u(&f["frame_quanta"]) as u32, u(&f["block_type"]) as u8, u(&f["frame_ordinal"])),
            "path_len" => leb128(u(&f["value"])),
            "min_parity_frame" => {
                let h = header(&f["header"]);
                let t = trailer(&f["trailer"], h.hash_id);
                let payload = &want[16..16 + t.data_len as usize];
                let fr = frame(&FrameSpec { header: &h, keys: None, blob: 0, q: t.frame_quanta, trailer: t.clone(), payload, entries: &[] });
                let crc = u32::from_le_bytes(fr[fr.len() - 104..fr.len() - 100].try_into().unwrap());
                c.eq("min_parity_frame outer_crc32c", &crc.to_le_bytes(), &(u(&f["outer_crc32c"]) as u32).to_le_bytes());
                c.eq("min_parity_frame hash_payload", &fr[fr.len() - 32..], &t.hash_payload);
                fr
            }
            other => panic!("unknown kind {other}"),
        };
        c.eq(&format!("original {kind} {name}"), &got, &want);
    }

    let fj: Value = serde_json::from_slice(frame_json).unwrap();
    for f in fj["frames"].as_array().unwrap() {
        let h = header(&f["header"]);
        let t = trailer(&f["trailer"], h.hash_id);
        let payload = unhex(f["payload"].as_str().unwrap());
        let es = entries_of(&f["entries"]);
        let got = frame(&FrameSpec { header: &h, keys: None, blob: 0, q: u(&f["frame_quanta"]) as u32, trailer: t, payload: &payload, entries: &es });
        c.eq(&format!("frame {}", f["name"]), &got, &unhex(f["hex"].as_str().unwrap()));
    }
    for oid in fj["object_ids"].as_array().unwrap() {
        let (p, v) = (oid["path"].as_str().unwrap(), u(&oid["file_ver"]));
        c.eq(&format!("object_id sha256 {p}"), &object_id(2, p, v), &unhex(oid["sha256"].as_str().unwrap()));
        let key: [u8; 32] = arr(oid["hmac_key"].as_str().unwrap());
        c.eq(&format!("object_id hmac {p}"), &object_id_keyed(&key, p, v), &unhex(oid["hmac"].as_str().unwrap()));
    }

    let sj: Value = serde_json::from_slice(seal_json).unwrap();
    let dek: [u8; 32] = arr(sj["dek"].as_str().unwrap());
    let aid: [u8; 32] = arr(sj["archive_id"].as_str().unwrap());
    let k = keys(&dek, &aid);
    for (name, key) in [("frame", k.frame), ("pretrailer", k.pretrailer), ("manifest", k.manifest), ("object_id", k.object_id), ("key_check", k.key_check)] {
        c.eq(&format!("hkdf {name}"), &key, &unhex(sj["keys"][name].as_str().unwrap()));
    }
    for oid in sj["object_ids"].as_array().unwrap() {
        let (p, v) = (oid["path"].as_str().unwrap(), u(&oid["file_ver"]));
        c.eq(&format!("keyed object_id {p}"), &object_id_keyed(&k.object_id, p, v), &unhex(oid["object_id"].as_str().unwrap()));
    }
    for n in sj["frame_nonces"].as_array().unwrap() {
        c.eq("frame nonce", &frame_nonce(u(&n["gen"]), u(&n["blob"]) as u8, u(&n["ordinal"])), &unhex(n["nonce"].as_str().unwrap()));
    }
    for n in sj["manifest_nonces"].as_array().unwrap() {
        c.eq("manifest nonce", &manifest_nonce(u(&n["gen"]), u(&n["seq"])), &unhex(n["nonce"].as_str().unwrap()));
    }
    for f in sj["frames"].as_array().unwrap() {
        let h = header(&f["header"]);
        let es = entries_of(&f["entries"]);
        let g = f["group"].as_array().unwrap();
        let bt = u(&f["block_type"]) as u8;
        let logical = unhex(f["logical"].as_str().unwrap());
        let t = Trailer {
            hash_id: h.hash_id,
            codec_id: u(&f["codec_id"]) as u8,
            block_type: bt,
            group_id: u(&g[0]) as u32,
            group_index: u(&g[1]) as u8,
            group_k: u(&g[2]) as u8,
            group_m: u(&g[3]) as u8,
            object_id: arr(f["object_id"].as_str().unwrap()),
            logical_offset: if bt == 0 { es[0].offset } else { 0 },
            logical_length: if bt == 0 { logical.len() as u64 } else { 0 },
            frame_ordinal: u(&f["frame_ordinal"]),
            ..Default::default()
        };
        if bt == 0 {
            c.eq(&format!("seal object_id {}", f["name"]), &object_id_keyed(&k.object_id, &es[0].path, es[0].file_ver), &t.object_id);
        }
        let payload = unhex(f["payload_plain"].as_str().unwrap());
        let got = frame(&FrameSpec { header: &h, keys: Some(&k), blob: u(&f["blob"]) as u8, q: u(&f["frame_quanta"]) as u32, trailer: t, payload: &payload, entries: &es });
        c.eq(&format!("seal frame {}", f["name"]), &got, &unhex(f["hex"].as_str().unwrap()));
    }
    let m = &sj["manifest"];
    let gen = u(&m["generation_id"]);
    let mut prev = sha256(&[&aid[..], b"manifest.jsonl"].concat());
    c.eq("manifest chain_start", &prev, &unhex(m["chain_start"].as_str().unwrap()));
    for l in m["lines"].as_array().unwrap() {
        let (seq, op, plain) = (u(&l["seq"]), format!("{}_ENC", l["op"].as_str().unwrap()), l["plain"].as_str().unwrap());
        assert!(plain.ends_with(&format!(",\"prev\":\"{}\"}}", hex(&prev))), "fixture prev");
        let stored = seal(&k.manifest, &manifest_nonce(gen, seq), &manifest_aad(&aid, gen, seq, &op), plain.as_bytes());
        let line = format!("{{\"seq\":\"{seq}\",\"op\":\"{op}\",\"enc\":\"{}\"}}", b64(&stored));
        c.eq(&format!("manifest envelope seq {seq}"), line.as_bytes(), l["line"].as_str().unwrap().as_bytes());
        prev = sha256(line.as_bytes());
    }
    c.eq("manifest last_prev", &prev, &unhex(m["last_prev"].as_str().unwrap()));

    for line in rs_matrix_txt.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        let (k, m) = (p[0].parse::<usize>().unwrap(), p[1].parse::<usize>().unwrap());
        let e = rs_matrix(k, m);
        for j in 0..m {
            c.eq(&format!("rs matrix k={k} m={m} row {j}"), &e[k + j], &unhex(p[2 + j]));
        }
    }
    for line in rs_cases.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        let (scheme, k, m) = (p[0].parse::<u8>().unwrap(), p[1].parse::<usize>().unwrap(), p[2].parse::<usize>().unwrap());
        let data: Vec<Vec<u8>> = p[3..3 + k].iter().map(|s| unhex(s)).collect();
        for (j, sh) in parity(scheme, &data, m).iter().enumerate() {
            c.eq(&format!("parity scheme={scheme} k={k} m={m} shard {j}"), sh, &unhex(p[3 + k + j]));
        }
    }
    c
}
