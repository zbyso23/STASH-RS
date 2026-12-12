use stash_rs::wire::*;
#[test]
fn go_record_corpus() {
    let input = include_str!("vectors/go_records.tsv");
    let h = Header {
        mode: 0,
        hash_id: 1,
        codec_id: 0,
        parity_scheme: 0,
        parity_k: 0,
        parity_m: 0,
        blob_count: 2,
        flags: 0,
        max_frame_quanta: 16,
        generation_id: 0,
        archive_id: [0; 32],
    };
    let mut n = 0;
    for line in input.lines() {
        let f: Vec<_> = line.split('\t').collect();
        let b: Vec<_> = (0..f[1].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&f[1][i..i + 2], 16).unwrap())
            .collect();
        let actual = match f[0] {
            "root" => Root::decode(&b).map(|v| v.encode().to_vec()),
            "alloc" => AllocState::decode(&b)
                .and_then(|v| v.encode())
                .map(|v| v.to_vec()),
            "index_header" => IndexHeader::decode(&b)
                .and_then(|v| v.encode())
                .map(|v| v.to_vec()),
            "index_record" => IndexRecord::decode(&b, &h)
                .and_then(|v| v.encode())
                .map(|v| v.to_vec()),
            "trailer" => MasterTrailer::decode(&b)
                .and_then(|v| v.encode())
                .map(|v| v.to_vec()),
            _ => panic!("unknown op"),
        }
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>())
        .unwrap_or_else(|_| "ERR".into());
        assert_eq!(actual, f[2], "{} case {n}", f[0]);
        n += 1;
    }
    assert_eq!(n, 120832);
    println!("Go record comparisons: {n}");
}
