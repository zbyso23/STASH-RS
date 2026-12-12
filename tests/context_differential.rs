use stash_rs::wire::*;

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn outcome<T>(r: Result<T>, f: impl FnOnce(T) -> String) -> String {
    r.map(f).unwrap_or_else(|_| "ERR".into())
}
fn numbers(s: &str) -> Vec<u64> {
    s.split(',').map(|x| x.parse().unwrap()).collect()
}
fn verdict(ok: bool) -> &'static str {
    if ok {
        "OK"
    } else {
        "ERR"
    }
}

#[test]
fn go_geometry_trailer_tail_context() {
    let mut count = 0;
    for (i, line) in include_str!("vectors/go_context.tsv").lines().enumerate() {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 3);
        let actual = match f[0] {
            "path" => continue,
            "parity" => outcome(parity_shard_len(f[1].parse().unwrap()), |n| n.to_string()),
            "layout" => {
                let n = numbers(f[1]);
                outcome(layout(n[0] as u32, n[1], n[2]), |l| {
                    format!(
                        "{},{},{},{},{},{},{}",
                        l.frame_size,
                        l.payload_start,
                        l.payload_end,
                        l.padding_len,
                        l.pretrailer_start,
                        l.pretrailer_len,
                        l.trailer_start
                    )
                })
            }
            "end" => {
                let n = numbers(f[1]);
                outcome(frame_end(n[0], n[1] as u32, n[2]), |v| v.to_string())
            }
            "slot" => {
                let n = numbers(f[1]);
                let h = Header {
                    mode: 1,
                    hash_id: 1,
                    codec_id: 0,
                    parity_scheme: 0,
                    parity_k: 0,
                    parity_m: 0,
                    blob_count: 1,
                    flags: 0,
                    max_frame_quanta: n[0] as u32,
                    generation_id: 0,
                    archive_id: [0; 32],
                };
                outcome(fixed_slot(n[1], &h), |v| v.to_string())
            }
            "trailer_context" => {
                let a: Vec<_> = f[1].split(',').collect();
                let h = Header::decode(&unhex(a[0])).unwrap();
                let q = a[1].parse().unwrap();
                let b = unhex(a[2]);
                verdict(
                    MasterTrailer::decode(&b)
                        .and_then(|v| v.validate(&h, q))
                        .is_ok(),
                )
                .into()
            }
            "tail" => {
                let (size, b) = f[1].split_once(',').unwrap();
                let b = unhex(b);
                outcome(decode_tail(&b, size.parse().unwrap()), |v| {
                    format!("{},{}", hex(v.body), hex(&v.trailer.encode().unwrap()))
                })
            }
            _ => panic!("unknown case"),
        };
        assert_eq!(actual, f[2], "Go context line {} {}", i + 1, f[0]);
        count += 1;
    }
    assert_eq!(count, 30557);
    println!("Go contextual wire comparisons: {count}");
}

fn entry_raw(b: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 0];
    // Independent canonical unsigned LEB128, including malformed path lengths.
    let mut n = b.len();
    loop {
        let low = (n & 127) as u8;
        n >>= 7;
        out.push(if n > 0 { low | 128 } else { low });
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(b);
    for v in [123u64, 456, 789] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}
fn stream_safe_case(b: &[u8]) -> bool {
    b.first() == Some(&b'x')
        && matches!(b.len(), 63 | 65 | 201)
        && b[1..].chunks_exact(2).all(|p| p == [0xcc, 0x81])
}
#[test]
fn go_and_independent_unicode_path_entries() {
    let go = include_str!("vectors/go_context.tsv")
        .lines()
        .filter(|l| l.starts_with("path\t"));
    let spec = include_str!("vectors/paths_spec.tsv").lines();
    let (mut count, mut divergences) = (0, 0);
    for (s, g) in spec.zip(go) {
        let (expected, h) = s.split_once('\t').unwrap();
        let g: Vec<_> = g.split('\t').collect();
        assert_eq!(h, g[1]);
        let b = unhex(h);
        let spec_ok = expected == "1";
        let p = validate_path(&b);
        assert_eq!(p.is_ok(), spec_ok, "strict NFC path {h}");
        let raw = entry_raw(&b);
        let decoded = decode_entries(&raw);
        assert_eq!(decoded.is_ok(), spec_ok, "entry path {h}");
        if spec_ok {
            let es = decoded.unwrap();
            assert_eq!(
                es,
                [Entry {
                    path: p.unwrap(),
                    offset: 123,
                    length: 456,
                    file_ver: 789
                }]
            );
            assert_eq!(encode_entries(&es).unwrap(), raw);
        }
        if verdict(spec_ok) != g[2] {
            assert!(
                spec_ok && g[2] == "ERR" && stream_safe_case(&b),
                "unexpected Go difference {h}"
            );
            divergences += 1;
        }
        count += 1;
    }
    assert_eq!(count, 33590);
    assert_eq!(divergences, 3);
    println!("Path/entry cases: {count}; documented strict NFC vs stream-safe Go differences: {divergences}");
}
#[test]
fn unicode_every_scalar_go_and_spec() {
    let go = include_bytes!("vectors/go_scalars.bin");
    let spec = include_bytes!("vectors/scalars_spec.bin");
    assert_eq!(go, spec);
    let mut count = 0;
    for cp in 0..=0x10ffffu32 {
        if let Some(ch) = char::from_u32(cp) {
            let mut buf = [0; 4];
            let b = ch.encode_utf8(&mut buf).as_bytes();
            let expected = spec[cp as usize / 8] & (1 << (cp % 8)) != 0;
            assert_eq!(validate_path(b).is_ok(), expected, "U+{cp:04X}");
            count += 1;
        }
    }
    assert_eq!(count, 1112064);
    println!("Unicode scalar comparisons: {count}");
}
