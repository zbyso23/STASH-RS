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

/// The implementation in use and the portable one agree at every length around
/// block, chunk and tree boundaries, at once and in pieces.
#[test]
fn accelerated_and_portable_agree() {
    use stash_rs::blake3::{blake3, blake3_scalar, Blake3Scalar};
    let data: Vec<u8> = (0..1_100_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let mut lengths: Vec<usize> = (0..=2_100).collect();
    for chunks in [3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 127, 128, 129, 1024] {
        lengths.extend([chunks * 1024 - 1, chunks * 1024, chunks * 1024 + 1]);
    }
    for n in lengths {
        let d = &data[..n];
        let want = blake3_scalar(d);
        assert_eq!(blake3(d), want, "{n} bytes");
        if n % 97 == 0 || n > 2_100 {
            for step in [1_000, 1_024, 65_536] {
                let (mut a, mut b) = (Blake3::new(), Blake3Scalar::new());
                for p in d.chunks(step) { a.update(p).unwrap(); b.update(p).unwrap(); }
                assert_eq!((a.finish(), b.finish()), (want, want), "{n} bytes by {step}");
            }
        }
    }
}
