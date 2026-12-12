use stash_rs::{parity::*, recovery::*, wire::*};
use std::io::Cursor;
fn header(mode: u8) -> Header {
    Header {
        mode,
        hash_id: 2,
        codec_id: 0,
        parity_scheme: 2,
        parity_k: 3,
        parity_m: 2,
        blob_count: 3,
        flags: 0,
        max_frame_quanta: 2,
        generation_id: 7,
        archive_id: [9; 32],
    }
}
fn members() -> Vec<DataMember<'static>> {
    vec![
        DataMember {
            path: "a",
            file_ver: 1,
            offset: 0,
            ordinal: 0,
            payload: b"abc",
        },
        DataMember {
            path: "b",
            file_ver: 2,
            offset: 0,
            ordinal: 1,
            payload: b"def",
        },
        DataMember {
            path: "a",
            file_ver: 3,
            offset: 0,
            ordinal: 2,
            payload: b"new",
        },
    ]
}
#[test]
fn group_writer_and_blob_loss() {
    for mode in [0, 1] {
        let h = header(mode);
        let g = build_data_group(&h, 9, 2, &members(), &[3, 4], 100000).unwrap();
        assert_eq!(g.frames.len(), 5);
        assert!(g.blob_loss_tolerant);
        let mut blobs: Vec<_> = (0..3).map(|_| h.encode().unwrap().to_vec()).collect();
        for (f, &b) in g.frames.iter().zip(&g.blobs) {
            blobs[b as usize].extend(f);
        }
        for lost in 0..3 {
            let mut readers: Vec<_> = blobs
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != lost)
                .map(|(i, b)| {
                    (
                        i as u8,
                        stash_rs::core::BlobReader::open(Cursor::new(b), 8192).unwrap(),
                    )
                })
                .collect();
            let inv = discover(&mut readers, 100, 1000000).unwrap();
            assert_eq!(inv.groups.len(), 1);
            let recovered = recover_discovered(&h, &inv.groups[&9], &mut readers, 100000).unwrap();
            for (i, f) in recovered.iter().enumerate() {
                if g.blobs[i] as usize == lost && i < 3 {
                    assert_eq!(f.as_ref().unwrap(), &g.frames[i]);
                }
            }
        }
    }
}
#[test]
fn conflicting_members_rejected() {
    let h = header(0);
    let g = build_data_group(&h, 9, 1, &members(), &[3, 4], 100000).unwrap();
    let mut b = h.encode().unwrap().to_vec();
    b.extend(&g.frames[0]);
    b.extend(&g.frames[0]);
    let mut r = vec![(
        0,
        stash_rs::core::BlobReader::open(Cursor::new(b), 8192).unwrap(),
    )];
    let inv = discover(&mut r, 100, 100000).unwrap();
    assert!(inv.groups[&9].conflict);
    assert!(recover_discovered(&h, &inv.groups[&9], &mut r, 100000).is_err());
}
#[test]
fn versions_not_live_state() {
    let h = header(0);
    let g = build_data_group(&h, 9, 1, &members(), &[3, 4], 100000).unwrap();
    let versions =
        inventory_versions(&h, g.frames.iter().map(|f| (f.as_slice(), false)), 100).unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(versions[0].file_ver, 1);
    assert_eq!(versions[1].file_ver, 3);
    assert!(versions.iter().all(|v| v.contiguous && !v.known_committed));
}
#[test]
fn stripe_reconstruction() {
    let c = Code::new(2, 3, 2).unwrap();
    let data = vec![vec![1; 101], (0..101).collect(), vec![23; 101]];
    let mut all = data.clone();
    all.extend(c.encode(&data, 1000).unwrap());
    let mut inputs = vec![
        (0, Cursor::new(all[0].clone())),
        (3, Cursor::new(all[3].clone())),
        (4, Cursor::new(all[4].clone())),
    ];
    let mut output = vec![Vec::<u8>::new(); 5];
    c.reconstruct_stripes(&mut inputs, 101, 7, 28, |i, off, b| {
        assert_eq!(off, output[i].len() as u64);
        output[i].extend(b);
        Ok(())
    })
    .unwrap();
    assert_eq!(output[1], all[1]);
    assert_eq!(output[2], all[2]);
    assert!(c
        .reconstruct_stripes(&mut inputs, 101, 7, 27, |_, _, _| Ok(()))
        .is_err());
}
#[test]
fn salvage_observed_bytes() {
    let h = header(0);
    let g = build_data_group(&h, 9, 1, &members(), &[3, 4], 100000).unwrap();
    let mut out = Vec::new();
    let v = salvage_version(
        &h,
        g.frames.iter().map(|f| (f.as_slice(), true)),
        "a",
        3,
        10,
        &mut out,
    )
    .unwrap();
    assert_eq!(out, b"new");
    assert!(v.unverified_provenance && !v.known_committed);
    let mut out = Vec::new();
    assert!(salvage_version(
        &h,
        [(&g.frames[0][..], false), (&g.frames[0][..], false)],
        "a",
        1,
        10,
        &mut out
    )
    .is_err());
    assert!(out.is_empty());
}
#[test]
fn damaged_member_and_budget() {
    let h = header(0);
    let g = build_data_group(&h, 9, 1, &members(), &[3, 4], 100000).unwrap();
    let mut blobs: Vec<_> = (0..3).map(|_| h.encode().unwrap().to_vec()).collect();
    for (i, (f, &b)) in g.frames.iter().zip(&g.blobs).enumerate() {
        let mut f = f.clone();
        if i == 0 {
            f[16] ^= 1;
        }
        blobs[b as usize].extend(f);
    }
    let mut r: Vec<_> = blobs
        .iter()
        .enumerate()
        .map(|(i, b)| {
            (
                i as u8,
                stash_rs::core::BlobReader::open(Cursor::new(b), 8192).unwrap(),
            )
        })
        .collect();
    let inv = discover(&mut r, 100, 100000).unwrap();
    assert!(inv.groups[&9].members[0].is_none());
    assert_eq!(
        recover_discovered(&h, &inv.groups[&9], &mut r, 100000).unwrap()[0]
            .as_ref()
            .unwrap(),
        &g.frames[0]
    );
    let inv = discover(&mut r, 100, 0).unwrap();
    assert!(inv.groups[&9].conflict);
}
#[test]
fn durable_parity_snapshot() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("stash-rs5-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let h = header(0);
    let objects = [
        ("a", &b"abc"[..]),
        ("b", &b"def"[..]),
        ("c", &b"ghi"[..]),
        ("d", &b""[..]),
    ];
    stash_rs::core::create_parity_snapshot(&dir, h, &objects, 100000).unwrap();
    let g = dir.join("generation-0000000000000000");
    let a = AllocState::decode(&fs::read(g.join("alloc/groups.alloc")).unwrap()).unwrap();
    assert_eq!(a.reserved_through, 3);
    let mut out = Vec::new();
    stash_rs::baseline::extract(&dir, "b", 8192, 100, &mut out).unwrap();
    assert_eq!(out, b"def");
    assert!(stash_rs::core::delete_object(&dir, "b", 8192, 100).is_err());
    fs::remove_file(g.join("manifest.jsonl")).unwrap();
    fs::remove_file(g.join("frames/blob-00.stash")).unwrap();
    let mut readers: Vec<_> = (1..3)
        .map(|i| {
            (
                i,
                stash_rs::core::BlobReader::open(
                    fs::File::open(g.join(format!("frames/blob-{i:02X}.stash"))).unwrap(),
                    8192,
                )
                .unwrap(),
            )
        })
        .collect();
    let inv = discover(&mut readers, 100, 100000).unwrap();
    assert_eq!(inv.groups.len(), 2);
    let h = readers[0].1.header.clone();
    let restored = recover_discovered(&h, &inv.groups[&1], &mut readers, 100000).unwrap();
    assert!(restored[0].is_some());
    fs::remove_dir_all(dir).unwrap();
}
