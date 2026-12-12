use stash_rs::{blake3::Blake3, core::hex};
#[test]
fn streaming_independent_corpus() {
    for line in include_str!("vectors/rs6-blake3.tsv").lines() {
        let (n, expected) = line.split_once('\t').unwrap();
        let n: usize = n.parse().unwrap();
        let bytes: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        for step in [63, 1024, 1025, 8191] {
            let mut h = Blake3::new();
            h.update(&[]).unwrap();
            for b in bytes.chunks(step) { h.update(b).unwrap(); }
            assert_eq!(hex(&h.finish()), expected, "length {n}, step {step}");
        }
    }
}
