use stash_rs::{parity::*, wire::Header};
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn num(s: &str) -> usize {
    s.parse().unwrap()
}
#[test]
fn golden_codes() {
    for line in include_str!("vectors/rs5/cases.txt").lines() {
        let p: Vec<_> = line.split_whitespace().collect();
        let (s, k, m) = (num(p[0]), num(p[1]), num(p[2]));
        let all: Vec<_> = p[3..].iter().map(|s| hex(s)).collect();
        let c = Code::new(s as u8, k, m).unwrap();
        assert_eq!(c.encode(&all[..k], usize::MAX).unwrap(), all[k..]);
        for i in 0..k + m {
            let mut a: Vec<_> = all.iter().cloned().map(Some).collect();
            a[i] = None;
            c.reconstruct(&mut a, usize::MAX).unwrap();
            assert_eq!(a[i].as_ref().unwrap(), &all[i]);
        }
        if k + m <= 14 {
            for mask in 1usize..1usize << (k + m) {
                if mask.count_ones() as usize > m {
                    continue;
                }
                let mut a: Vec<_> = all
                    .iter()
                    .enumerate()
                    .map(|(i, b)| {
                        if mask >> i & 1 == 1 {
                            None
                        } else {
                            Some(b.clone())
                        }
                    })
                    .collect();
                c.reconstruct(&mut a, usize::MAX).unwrap();
                assert_eq!(a.into_iter().map(Option::unwrap).collect::<Vec<_>>(), all);
            }
        }
    }
}
#[test]
fn golden_matrix() {
    for l in include_str!("vectors/rs5/matrix.txt").lines() {
        let p: Vec<_> = l.split_whitespace().collect();
        let k = num(p[0]);
        let m = num(p[1]);
        let c = Code::new(2, k, m).unwrap();
        assert_eq!(
            c.matrix()[k..],
            p[2..].iter().map(|s| hex(s)).collect::<Vec<_>>()
        );
    }
}
#[test]
fn limits() {
    assert!(Code::new(2, usize::MAX, 1).is_err());
    assert!(Code::new(1, 2, 2).is_err());
    let c = Code::new(2, 2, 2).unwrap();
    assert!(c.encode(&[vec![1], vec![2, 3]], 100).is_err());
    assert!(c.encode(&[vec![1], vec![2]], 1).is_err());
    let mut a = vec![Some(vec![1]), None, None, None];
    assert!(c.reconstruct(&mut a, 100).is_err());
    assert!(a[1].is_none());
}
#[test]
fn golden_groups() {
    for l in include_str!("vectors/rs5/groups.txt").lines() {
        let p: Vec<_> = l.split_whitespace().collect();
        let v: Vec<_> = p[..10].iter().map(|s| num(s)).collect();
        let (k, m) = (v[8], v[9]);
        let h = Header {
            mode: v[0] as u8,
            hash_id: 2,
            codec_id: 0,
            parity_scheme: v[1] as u8,
            parity_k: v[2] as u8,
            parity_m: v[3] as u8,
            blob_count: v[4] as u8,
            flags: 0,
            max_frame_quanta: v[5] as u32,
            generation_id: 0,
            archive_id: hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
                .try_into()
                .unwrap(),
        };
        let frames: Vec<_> = p[10..10 + k + m].iter().map(|s| hex(s)).collect();
        for i in 0..k {
            let shard = canonical_shard_wire(&frames[i], &h, 1 << 20).unwrap();
            assert_eq!(shard, hex(p[10 + k + m + i]));
            assert_eq!(
                restore_frame_wire(&shard, &h, v[7] as u32, 1 << 20).unwrap(),
                frames[i]
            );
            if v[6] == 1 && i == 1 {
                assert!(canonical_shard(&frames[i], &h, 1 << 20).is_err());
                assert!(restore_frame(&shard, &h, v[7] as u32, 1 << 20).is_err());
            } else {
                assert_eq!(
                    restore_frame(&shard, &h, v[7] as u32, 1 << 20).unwrap(),
                    frames[i]
                );
            }
        }
        let mut damaged: Vec<_> = frames.iter().cloned().map(Some).collect();
        damaged[0] = None;
        let restored = recover_group(&h, v[6] as u32, v[7] as u32, k, m, &damaged, 1 << 20);
        if v[6] == 1 {
            assert!(restored.is_err());
        } else {
            assert_eq!(restored.unwrap()[0].as_ref().unwrap(), &frames[0]);
            // Corrupt stored payload rather than removing the frame.
            let mut damaged: Vec<_> = frames.iter().cloned().map(Some).collect();
            damaged[0].as_mut().unwrap()[16] ^= 1;
            assert_eq!(
                recover_group(&h, v[6] as u32, v[7] as u32, k, m, &damaged, 1 << 20).unwrap()[0]
                    .as_ref()
                    .unwrap(),
                &frames[0]
            );
            assert!(recover_group(&h, v[6] as u32, v[7] as u32, k, m, &damaged, 1).is_err());
            damaged.swap(0, 1.min(k + m - 1));
            assert!(recover_group(&h, v[6] as u32, v[7] as u32, k, m, &damaged, 1 << 20).is_err());
        }
    }
}
