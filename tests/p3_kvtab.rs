//! P3: kvtab (bounded-memory sorted table) against a BTreeMap model.
use stash_rs::kvtab::{clean_scratch, Config, Table};
use std::{collections::BTreeMap, fs, path::PathBuf};

fn dir(s: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("p3kv-{}-{s}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn check(t: &Table, m: &BTreeMap<Vec<u8>, Vec<u8>>, rng: &mut Rng) {
    let all: Vec<_> = t.iter(&[]).unwrap().map(|r| r.unwrap()).collect();
    let want: Vec<_> = m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(all, want);
    for _ in 0..50 {
        let k = format!("k{:06}", rng.next() % 4000).into_bytes();
        assert_eq!(t.get(&k).unwrap(), m.get(&k).cloned());
        let from: Vec<_> = t.iter(&k).unwrap().take(5).map(|r| r.unwrap()).collect();
        let want: Vec<_> = m.range(k.clone()..).take(5).map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(from, want);
    }
}

#[test]
fn model_random_operations_with_flushes_and_merges() {
    let d = dir("model");
    let mut t = Table::new(Config { mem_limit: 8 << 10, scratch: Some(d.clone()) }).unwrap();
    let mut m = BTreeMap::new();
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for round in 0..40 {
        for _ in 0..500 {
            let k = format!("k{:06}", rng.next() % 4000).into_bytes();
            if rng.next() % 4 == 0 {
                t.delete(&k).unwrap();
                m.remove(&k);
            } else {
                let n = (rng.next() % 300) as usize;
                let v: Vec<u8> = (0..n).map(|i| (i as u64 ^ rng.0) as u8).collect();
                t.put(&k, &v).unwrap();
                m.insert(k, v);
            }
        }
        if round % 5 == 0 {
            check(&t, &m, &mut rng);
        }
    }
    check(&t, &m, &mut rng);
    assert!(t.runs() >= 1, "spilled to scratch");
    assert!(t.mem_bytes() <= 8 << 10, "delta bounded");
    let files = fs::read_dir(&d).unwrap().count();
    assert_eq!(files, t.runs());
    drop(t);
    assert_eq!(fs::read_dir(&d).unwrap().count(), 0, "runs removed with the table");
}

#[test]
fn prefix_scan_large_values_and_memory_only_mode() {
    for scratch in [None, Some(dir("prefix"))] {
        let mut t = Table::new(Config { mem_limit: 64 << 10, scratch }).unwrap();
        let big = vec![7u8; 200 << 10];
        for i in 0..300u32 {
            t.put(format!("a/{i:04}").as_bytes(), &i.to_le_bytes()).unwrap();
            t.put(format!("b/{i:04}").as_bytes(), &big[..(i as usize * 600)]).unwrap();
        }
        let a: Vec<_> = t.scan_prefix(b"a/").unwrap().map(|r| r.unwrap().0).collect();
        assert_eq!(a.len(), 300);
        assert!(a.iter().all(|k| k.starts_with(b"a/")));
        assert_eq!(t.get(b"b/0299").unwrap().unwrap().len(), 299 * 600);
        assert_eq!(t.count().unwrap(), 600);
        assert!(t.put(&vec![0u8; (8 << 10) + 1], b"x").is_err());
        assert!(t.put(b"x", &vec![0u8; (256 << 10) + 1]).is_err());
    }
}

#[test]
fn tampered_scratch_is_an_error_never_state() {
    let d = dir("tamper");
    let mut t = Table::new(Config { mem_limit: 4 << 10, scratch: Some(d.clone()) }).unwrap();
    for i in 0..2000u32 {
        t.put(format!("key{i:05}").as_bytes(), format!("value{i}").as_bytes()).unwrap();
    }
    t.flush().unwrap();
    assert!(t.runs() > 0);
    for e in fs::read_dir(&d).unwrap() {
        let p = e.unwrap().path();
        let mut b = fs::read(&p).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        fs::write(&p, b).unwrap();
    }
    let mut saw_err = false;
    match t.iter(&[]) {
        Err(_) => saw_err = true,
        Ok(it) => {
            for r in it {
                if r.is_err() {
                    saw_err = true;
                    break;
                }
            }
        }
    }
    assert!(saw_err, "a changed block must fail");
    drop(t);
    // leftovers of an interrupted session
    fs::write(d.join("kv-stale-1.sst"), b"x").unwrap();
    assert_eq!(clean_scratch(&d).unwrap(), 1);
}
