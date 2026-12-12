#[cfg(all(feature = "crypto-system", feature = "zstd-system"))]
fn main() {
    use stash_rs::{
        blake3::blake3,
        core::sha256,
        crypto::hmac_sha256,
        secure::{open, seal},
    };
    use std::{hint::black_box, time::Instant};
    fn measure(mut f: impl FnMut(), n: u32) -> f64 {
        for _ in 0..n {
            f()
        }
        let mut times = [0f64; 5];
        for t in &mut times {
            let now = Instant::now();
            for _ in 0..n {
                f()
            }
            *t = now.elapsed().as_nanos() as f64 / n as f64;
        }
        times.sort_by(f64::total_cmp);
        times[2]
    }
    println!("operation,size,ns_per_op");
    for size in [4096, 65536] {
        let data: Vec<u8> = (0..size).map(|i| ((i * 17 + i / 97) % 256) as u8).collect();
        let n = if size == 4096 { 1000 } else { 200 };
        let key = [7; 32];
        let aad = b"benchmark";
        let mut seq = 0u64;
        let stored = seal(&key, &[255; 12], aad, &data, 1 << 20).unwrap();
        for (name, value) in [
            (
                "sha256",
                measure(
                    || {
                        black_box(sha256(black_box(&data)));
                    },
                    n,
                ),
            ),
            (
                "blake3",
                measure(
                    || {
                        black_box(blake3(black_box(&data)));
                    },
                    n,
                ),
            ),
            (
                "hmac",
                measure(
                    || {
                        black_box(hmac_sha256(&key, black_box(&data)));
                    },
                    n,
                ),
            ),
            (
                "gcm_seal",
                measure(
                    || {
                        seq += 1;
                        let mut nonce = [0; 12];
                        nonce[..8].copy_from_slice(&seq.to_le_bytes());
                        black_box(seal(&key, &nonce, aad, black_box(&data), 1 << 20).unwrap());
                    },
                    n,
                ),
            ),
            (
                "gcm_open",
                measure(
                    || {
                        black_box(open(&key, aad, black_box(&stored), 1 << 20).unwrap());
                    },
                    n,
                ),
            ),
            (
                "zstd_encode",
                measure(
                    || {
                        black_box(stash_zstd::compress(black_box(&data), 1).unwrap());
                    },
                    n,
                ),
            ),
        ] {
            println!("{name},{size},{value:.2}");
        }
        let compressed = stash_zstd::compress(&data, 1).unwrap();
        println!(
            "zstd_decode,{size},{:.2}",
            measure(
                || {
                    black_box(stash_zstd::decode(black_box(&compressed), size, size).unwrap());
                },
                n
            )
        );
    }
}
#[cfg(not(all(feature = "crypto-system", feature = "zstd-system")))]
fn main() {
    eprintln!("requires crypto-system,zstd-system");
}
