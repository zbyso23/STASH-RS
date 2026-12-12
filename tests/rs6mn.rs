#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
use stash_rs::profile_recovery::verify_member;
use stash_rs::profiles::{create_profile_snapshot, Profile, ProfileSnapshot};
use stash_rs::unified_vfs::{ArchiveProfile, UnifiedSnapshot};
use stash_rs::{crypto::derive_keys, wire::Header};
#[test]
fn ranges_and_inventory() {
    for profile in [Profile::Fast, Profile::Secure] {
        let dir = std::env::temp_dir().join(format!("stash-mn-{}-{profile:?}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data: Vec<u8> = (0..180000).map(|i| (i % 251) as u8).collect();
        let key = [33; 32];
        create_profile_snapshot(
            &dir,
            profile,
            &key,
            4,
            &[("dir/a", &data), ("empty", b"")],
            1 << 20,
        )
        .unwrap();
        let mut snap = ProfileSnapshot::open(&dir, profile, &key, 32768, 100).unwrap();
        assert_eq!(snap.stat("dir/a").unwrap().length, 180000);
        assert_eq!(snap.list().len(), 2);
        let mut out = Vec::new();
        snap.read_range("dir/a", 12000, 50000, &mut out).unwrap();
        assert_eq!(out, &data[12000..62000]);
        assert!(snap.read_range("dir/a", 180000, 1, &mut out).is_err());
        let mut out = Vec::new();
        snap.read_range("empty", 0, 0, &mut out).unwrap();
        assert!(out.is_empty());
        let p = if profile == Profile::Fast {
            ArchiveProfile::Fast
        } else {
            ArchiveProfile::Secure
        };
        let mut unified = UnifiedSnapshot::open(&dir, p, &key, 32768, 100).unwrap();
        let mut out = Vec::new();
        unified.read_range("dir/a", 0, 180000, &mut out).unwrap();
        assert_eq!(out, data);
        assert_eq!(unified.children("").unwrap().len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
#[test]
fn baseline_unified() {
    let dir = std::env::temp_dir().join(format!("stash-mn-base-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    stash_rs::core::create_snapshot(&dir, 4, &[("a", b"hello")]).unwrap();
    let mut s =
        UnifiedSnapshot::open(&dir, ArchiveProfile::Baseline, &[0; 32], 32768, 100).unwrap();
    let mut out = Vec::new();
    s.read_range("a", 1, 3, &mut out).unwrap();
    assert_eq!(out, b"ell");
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn profile_member_gate() {
    for profile in [Profile::Fast, Profile::Secure] {
        let dir =
            std::env::temp_dir().join(format!("stash-mn-gate-{}-{profile:?}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = [33; 32];
        create_profile_snapshot(&dir, profile, &key, 4, &[("a", b"hello")], 1 << 20).unwrap();
        let b =
            std::fs::read(dir.join("generation-0000000000000000/frames/blob-00.stash")).unwrap();
        let h = Header::decode(&b[..64]).unwrap();
        let keys = derive_keys(&key, &h.archive_id);
        assert!(verify_member(&h, Some(&keys), &b[64..], 32768).is_ok());
        let mut bad = b[64..].to_vec();
        bad[16] ^= 1;
        assert!(verify_member(&h, Some(&keys), &bad, 32768).is_err());
        if profile == Profile::Secure {
            assert!(verify_member(&h, None, &b[64..], 32768).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
#[test]
fn stream_create_and_reject_wrong_length() {
    use stash_rs::profiles::create_profile_snapshot_stream;
    for profile in [Profile::Fast, Profile::Secure] {
        let dir = std::env::temp_dir().join(format!(
            "stash-mn-stream-{}-{profile:?}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut input = std::io::repeat(17).take(180000);
        let mut objects: [(&str, u64, &mut dyn std::io::Read); 1] = [("a", 180000, &mut input)];
        create_profile_snapshot_stream(&dir, profile, &[3; 32], 4, &mut objects, 32768).unwrap();
        let mut s = ProfileSnapshot::open(&dir, profile, &[3; 32], 32768, 100).unwrap();
        let mut out = Vec::new();
        s.read_range("a", 0, 180000, &mut out).unwrap();
        assert_eq!(out, vec![17; 180000]);
        std::fs::remove_dir_all(&dir).unwrap();
        let mut input = &b"short"[..];
        let mut objects: [(&str, u64, &mut dyn std::io::Read); 1] = [("a", 6, &mut input)];
        assert!(
            create_profile_snapshot_stream(&dir, profile, &[3; 32], 4, &mut objects, 32768)
                .is_err()
        );
        assert!(!dir.join("root.current").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
use std::io::Read;
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
#[test]
fn secure_group_recovery() {
    use stash_rs::{
        parity::canonical_shard_wire, profile_recovery::recover_profile_group, wire::*,
    };
    let dek = std::array::from_fn(|i| 64 + i as u8);
    let id = std::array::from_fn(|i| 32 + i as u8);
    let keys = derive_keys(&dek, &id);
    let mut found = false;
    for line in include_str!("vectors/rs6-secure.tsv").lines() {
        let p: Vec<_> = line.split('\t').collect();
        let h = Header::decode(&unhex(p[0])).unwrap();
        let f = unhex(p[1]);
        let t = decode_frame_tail(&f).unwrap().trailer;
        if t.group_id == 0 {
            continue;
        }
        found = true;
        // The original golden member is slot 1 of a 2+2 group. Construct a
        // second independently authenticated member with a distinct nonce for this test.
        let k = t.group_k as usize;
        let m = t.group_m as usize;
        assert_eq!(k, 2);
        assert_eq!(t.group_index, 1);
        let data = b"other member";
        let meta = encode_entries(&[Entry {
            path: "other",
            offset: 0,
            length: data.len() as u64,
            file_ver: 999,
        }])
        .unwrap();
        let mut other = t.clone();
        other.group_index = 0;
        other.frame_ordinal = 777;
        other.codec_id = 0;
        other.logical_offset = 0;
        other.logical_length = data.len() as u64;
        other.data_len = (data.len() + 28) as u32;
        other.object_id = stash_rs::secure::object_id(&keys, "other", 999).unwrap();
        let aad = stash_rs::secure::frame_aad(&h, &other).unwrap();
        let nonce = stash_rs::secure::frame_nonce(h.generation_id, 0, 777).unwrap();
        let payload = stash_rs::secure::seal(&keys.frame, &nonce, &aad, data, 1 << 20).unwrap();
        let metadata =
            stash_rs::secure::seal(&keys.pretrailer, &nonce, &aad, &meta, 1 << 20).unwrap();
        other.hash_payload = stash_rs::core::sha256(&payload);
        let tail = encode_tail(&metadata, &other).unwrap();
        let mut a = vec![0; f.len()];
        let end = a.len();
        a[..16].copy_from_slice(&encode_prefix(t.frame_quanta).unwrap());
        a[16..16 + payload.len()].copy_from_slice(&payload);
        a[end - tail.len()..].copy_from_slice(&tail);
        let shards = [
            canonical_shard_wire(&a, &h, 1 << 20).unwrap(),
            canonical_shard_wire(&f, &h, 1 << 20).unwrap(),
        ];
        let coded = stash_rs::parity::Code::new(h.parity_scheme, k, m)
            .unwrap()
            .encode(&shards, 1 << 20)
            .unwrap();
        let mut frames = vec![None; k + m];
        frames[0] = Some(a);
        for (i, payload) in coded.iter().enumerate() {
            let mut pt = t.clone();
            pt.block_type = 1;
            pt.group_index = (k + i) as u8;
            pt.codec_id = 0;
            pt.data_len = payload.len() as u32;
            pt.object_id = [0; 16];
            pt.logical_offset = 0;
            pt.logical_length = 0;
            pt.hash_payload = stash_rs::core::sha256(payload);
            let tail = encode_tail(&[0; 4], &pt).unwrap();
            let mut b = vec![0; f.len()];
            let end = b.len();
            b[..16].copy_from_slice(&encode_prefix(t.frame_quanta).unwrap());
            b[16..16 + payload.len()].copy_from_slice(payload);
            b[end - tail.len()..].copy_from_slice(&tail);
            frames[k + i] = Some(b);
        }
        let r = recover_profile_group(
            &h,
            Some(&keys),
            t.group_id,
            t.frame_quanta,
            k,
            m,
            &frames,
            1 << 20,
        )
        .unwrap();
        assert_eq!(r[1].as_ref().unwrap(), &f);
        assert!(recover_profile_group(
            &h,
            Some(&derive_keys(&[0; 32], &id)),
            t.group_id,
            t.frame_quanta,
            k,
            m,
            &frames,
            1 << 20
        )
        .is_err());
    }
    assert!(found);
}
#[test]
fn fast_group_recovery_and_limits() {
    use stash_rs::{
        blake3::blake3,
        parity::{canonical_shard_wire, Code},
        profile_recovery::recover_profile_group,
        wire::*,
    };
    let mut h = Header {
        mode: 1,
        hash_id: 1,
        codec_id: 1,
        parity_scheme: 0,
        parity_k: 0,
        parity_m: 0,
        blob_count: 2,
        flags: 0,
        max_frame_quanta: 3,
        generation_id: 0,
        archive_id: [9; 32],
    };
    let f = stash_rs::fast::build_fast_data(&h, "a", 1, 0, 0, &vec![7; 4096], 1 << 20).unwrap();
    h.parity_scheme = 1;
    h.parity_k = 1;
    h.parity_m = 1;
    let mut t = decode_frame_tail(&f).unwrap().trailer;
    t.group_id = 1;
    t.group_k = 1;
    t.group_m = 1;
    assert_ne!(t.codec_id, 0);
    let body = encode_entries(&[Entry {
        path: "a",
        offset: 0,
        length: 4096,
        file_ver: 1,
    }])
    .unwrap();
    let tail = encode_tail(&body, &t).unwrap();
    let mut f = f;
    let end = f.len();
    f[end - tail.len()..].copy_from_slice(&tail);
    verify_member(&h, None, &f, 1 << 20).unwrap();
    let shard = canonical_shard_wire(&f, &h, 1 << 20).unwrap();
    let payload = Code::new(1, 1, 1)
        .unwrap()
        .encode(&[shard], 1 << 20)
        .unwrap()
        .remove(0);
    let mut pt = t.clone();
    pt.block_type = 1;
    pt.group_index = 1;
    pt.codec_id = 0;
    pt.data_len = payload.len() as u32;
    pt.object_id = [0; 16];
    pt.logical_length = 0;
    pt.logical_offset = 0;
    pt.frame_ordinal = 1;
    pt.hash_payload = blake3(&payload);
    let tail = encode_tail(&[0; 4], &pt).unwrap();
    let mut pf = vec![0; f.len()];
    let end = pf.len();
    pf[..16].copy_from_slice(&encode_prefix(t.frame_quanta).unwrap());
    pf[16..16 + payload.len()].copy_from_slice(&payload);
    pf[end - tail.len()..].copy_from_slice(&tail);
    let frames = [None, Some(pf.clone())];
    let r = recover_profile_group(&h, None, 1, 3, 1, 1, &frames, 1 << 20).unwrap();
    assert_eq!(r[0].as_ref().unwrap(), &f);
    assert!(recover_profile_group(&h, None, 1, 3, 1, 1, &frames, 32768).is_err());
    pf[16] ^= 1;
    assert!(recover_profile_group(&h, None, 1, 3, 1, 1, &[None, Some(pf)], 1 << 20).is_err());
    assert!(recover_profile_group(&h, None, 2, 3, 1, 1, &frames, 1 << 20).is_err());
}
#[test]
fn writer_rejects_unreadable_metadata_budget() {
    let dir = std::env::temp_dir().join(format!("stash-mn-metadata-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let names: Vec<_> = (0..45).map(|i| format!("file-{i}")).collect();
    let objects: Vec<(&str, &[u8])> = names
        .iter()
        .map(|p| (p.as_str(), b"a".as_slice()))
        .collect();
    let result = create_profile_snapshot(&dir, Profile::Fast, &[0; 32], 2, &objects, 8192);
    assert!(result.is_err());
    assert!(
        !dir.exists(),
        "resource rejection must precede directory creation"
    );
}
#[test]
fn packed_snapshot_and_range() {
    use stash_rs::profiles::create_profile_packed_snapshot;
    use stash_rs::wire::{decode_frame_tail, AllocState};
    for profile in [Profile::Fast, Profile::Secure] {
        let dir = std::env::temp_dir().join(format!(
            "stash-mn-packed-{}-{profile:?}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data = vec![42; 5000];
        let objs = [
            ("a", data.as_slice()),
            ("b", b"".as_slice()),
            ("c", b"world".as_slice()),
        ];
        let key = [12; 32];
        create_profile_packed_snapshot(&dir, profile, &key, 4, &objs, 32768).unwrap();
        let g = dir.join("generation-0000000000000000");
        let f = std::fs::read(g.join("frames/blob-00.stash")).unwrap();
        let t = decode_frame_tail(&f[64..]).unwrap().trailer;
        assert_eq!(t.block_type, 2);
        assert_eq!(t.frame_quanta as usize * 4096, f.len() - 64);
        assert_eq!(
            AllocState::decode(&std::fs::read(g.join("alloc/blob-00.alloc")).unwrap())
                .unwrap()
                .reserved_through,
            1
        );
        let mut s = ProfileSnapshot::open(&dir, profile, &key, 32768, 100).unwrap();
        for (p, d) in objs {
            let mut out = Vec::new();
            s.read_range(p, 0, d.len() as u64, &mut out).unwrap();
            assert_eq!(out, d);
        }
        let mut out = Vec::new();
        s.read_range("c", 1, 3, &mut out).unwrap();
        assert_eq!(out, b"orl");
        let h = Header::decode(&f[..64]).unwrap();
        let keys = derive_keys(&key, &h.archive_id);
        verify_member(&h, Some(&keys), &f[64..], 32768).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(create_profile_packed_snapshot(
            &dir,
            profile,
            &key,
            4,
            &[("z", b"a"), ("a", b"b")],
            32768
        )
        .is_err());
        assert!(!dir.exists());
    }
}
#[cfg(unix)]
#[test]
fn disk_profile_discovery_and_staging() {
    use stash_rs::{
        core::BlobReader,
        profile_recovery::{
            build_profile_group, discover_profile, recover_profile_discovered_staged,
        },
        recovery::DataMember,
        wire::*,
    };
    use std::{
        fs::File,
        io::{Seek, SeekFrom, Write},
    };
    for encrypted in [false, true] {
        let h = Header {
            mode: 1,
            hash_id: if encrypted { 2 } else { 1 },
            codec_id: if encrypted { 0 } else { 1 },
            parity_scheme: 2,
            parity_k: 3,
            parity_m: 2,
            blob_count: 3,
            flags: u8::from(encrypted),
            max_frame_quanta: 3,
            generation_id: 0,
            archive_id: [81; 32],
        };
        let keys = derive_keys(&[33; 32], &h.archive_id);
        let data = vec![42; 4096];
        let members = [
            DataMember {
                path: "a",
                file_ver: 1,
                offset: 0,
                ordinal: 0,
                payload: &data,
            },
            DataMember {
                path: "b",
                file_ver: 2,
                offset: 0,
                ordinal: 1,
                payload: b"other",
            },
            DataMember {
                path: "c",
                file_ver: 3,
                offset: 0,
                ordinal: 2,
                payload: b"last",
            },
        ];
        let group = build_profile_group(&h, Some(&keys), 1, 3, &members, &[3, 4], 1 << 20).unwrap();
        assert!(group.blob_loss_tolerant);
        let dir =
            std::env::temp_dir().join(format!("stash-mn-disk-{}-{encrypted}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut files: Vec<_> = (0..3)
            .map(|i| File::create(dir.join(format!("blob-{i}"))).unwrap())
            .collect();
        for f in &mut files {
            f.write_all(&h.encode().unwrap()).unwrap();
        }
        for (b, f) in group.blobs.iter().zip(&group.frames) {
            files[*b as usize].write_all(f).unwrap();
        }
        for f in &mut files {
            f.sync_all().unwrap();
        }
        drop(files);
        // Lose an entire physical blob (one DATA and one PARITY shard).
        std::fs::remove_file(dir.join("blob-0")).unwrap();
        let mut readers: Vec<_> = (1u8..3)
            .map(|b| {
                (
                    b,
                    BlobReader::open(File::open(dir.join(format!("blob-{b}"))).unwrap(), 65536)
                        .unwrap(),
                )
            })
            .collect();
        let report = discover_profile(&mut readers, Some(&keys), 100, 1 << 20, 65536).unwrap();
        let g = report.groups.get(&1).unwrap();
        assert!(!g.conflict);
        assert!(g.members[0].is_none());
        let mut staged =
            recover_profile_discovered_staged(&h, Some(&keys), g, &mut readers, &dir, 512, 1 << 20)
                .unwrap();
        assert_eq!(staged.len(), 1);
        assert!(staged[0].unverified_provenance);
        let mut recovered = Vec::new();
        staged[0].frame.seek(SeekFrom::Start(0)).unwrap();
        staged[0].frame.read_to_end(&mut recovered).unwrap();
        assert_eq!(recovered, group.frames[0]);
        drop(staged);
        assert!(!dir.join("blob-0").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn packed_oversize_falls_back_to_data() {
    for profile in [Profile::Fast, Profile::Secure] {
        let dir = std::env::temp_dir().join(format!(
            "stash-mn-fallback-{}-{profile:?}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data = vec![42; 18000];
        stash_rs::profiles::create_profile_packed_snapshot(
            &dir,
            profile,
            &[5; 32],
            4,
            &[("a", &data)],
            32768,
        )
        .unwrap();
        let b =
            std::fs::read(dir.join("generation-0000000000000000/frames/blob-00.stash")).unwrap();
        let h = Header::decode(&b[..64]).unwrap();
        let q = stash_rs::wire::decode_prefix(&b[64..], &h).unwrap();
        assert_eq!(
            stash_rs::wire::decode_frame_tail(&b[64..64 + q as usize * 4096])
                .unwrap()
                .trailer
                .block_type,
            0
        );
        let mut s = ProfileSnapshot::open(&dir, profile, &[5; 32], 32768, 100).unwrap();
        let mut out = Vec::new();
        s.read_range("a", 0, 18000, &mut out).unwrap();
        assert_eq!(out, data);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
