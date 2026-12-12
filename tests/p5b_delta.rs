#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P5b: online compaction merges the post-Mark delta (SPEC §13.2.1, §13.4,
//! §13.5; SPEC_ADDON A5 rule 8) instead of copying again: new paths,
//! rewritten paths and deleted paths written during the Sweep are in the
//! destination; post-Mark parity groups are regrouped; the destination
//! verifies and a later writer and compaction work on it.
use stash_rs::{archive::*, profiles::{Profile, ProfileParity}};
use std::{fs, io::Cursor};

fn data(i: usize, n: usize) -> Vec<u8> {
    let mut x = (i as u64 + 7).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

fn scenario(name: &str, profile: Profile, key: Option<[u8; 32]>, parity: Option<ProfileParity>) {
    let d = std::env::temp_dir().join(format!("p5b-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    let mut codecs = profile.codecs();
    codecs.encrypted = key.is_some();
    let o = CreateOptions { codecs, blobs: 3, max_frame_size: 16 << 10, parity, ..Default::default() };
    let (a, _) = Archive::create(&d, o, key, Limits::default()).unwrap();
    let mut want = std::collections::BTreeMap::new();
    let mut w = a.writer().unwrap();
    for i in 0..10 {
        let b = data(i, 2000 + i * 7000);
        w.put(&format!("m/{i}"), b.len() as u64, &mut Cursor::new(&b)).unwrap();
        want.insert(format!("m/{i}"), b);
    }
    w.close().unwrap();
    let mut during = || -> std::io::Result<()> {
        let mut w = a.writer()?;
        for i in 0..3 { // new paths
            let b = data(100 + i, 30000 + i);
            w.put(&format!("n/{i}"), b.len() as u64, &mut Cursor::new(&b))?;
            want.insert(format!("n/{i}"), b);
        }
        let b = data(200, 41000); // rewritten path
        w.put("m/3", b.len() as u64, &mut Cursor::new(&b))?;
        want.insert("m/3".into(), b);
        w.delete("m/5")?; // deleted path
        want.remove("m/5");
        let b = data(300, 5000); // written and deleted again: no net effect
        w.put("tmp", b.len() as u64, &mut Cursor::new(&b))?;
        w.delete("tmp")?;
        w.close()
    };
    let (st, delta, removed) = a.compact_online(false, &mut during).unwrap();
    assert_eq!(delta, 5, "{name}: 3 new + 1 rewritten + 1 deleted");
    assert_eq!(removed, vec![st.source_generation]);
    assert_eq!(info(&d).unwrap().generation, st.generation_id);
    let check = |a: &Archive, want: &std::collections::BTreeMap<String, Vec<u8>>| {
        let mut s = a.snapshot().unwrap();
        assert_eq!(s.len(), want.len(), "{name}");
        for (p, b) in want {
            let mut out = vec![];
            s.read_range(p, 0, b.len() as u64, &mut out).unwrap();
            assert_eq!(&out, b, "{name} {p}");
        }
        assert!(s.stat("m/5").is_none() && s.stat("tmp").is_none());
        assert!(a.verify().unwrap().ok(), "{name}");
    };
    check(&a, &want);
    if let Some(k) = std::env::var_os("P5B_KEEP") { // for a check by another implementation
        let t = std::path::Path::new(&k).join(name);
        let _ = fs::remove_dir_all(&t);
        assert!(std::process::Command::new("cp").arg("-a").arg(&d).arg(&t).status().unwrap().success());
    }
    // the merged destination is an ordinary generation: write and compact again
    let mut w = a.writer().unwrap();
    w.put("after", 3, &mut Cursor::new(b"yes")).unwrap();
    w.close().unwrap();
    want.insert("after".into(), b"yes".to_vec());
    a.compact(false).unwrap();
    check(&a, &want);
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn delta_merge_profiles() {
    let xor = Some(ProfileParity { scheme: 1, k: 2, m: 1 });
    let rs = Some(ProfileParity { scheme: 2, k: 2, m: 1 });
    scenario("fast-xor", Profile::Fast, None, xor);
    scenario("baseline-rs", Profile::Baseline, None, rs);
    scenario("secure-xor", Profile::Secure, Some([9; 32]), xor);
    scenario("fast-none", Profile::Fast, None, None);
    scenario("secure-none", Profile::Secure, Some([3; 32]), None);
}
