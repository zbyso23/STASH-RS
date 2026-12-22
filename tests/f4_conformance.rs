#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! Phase 4: SPEC §17.4 (values at the end of their range), §17.5 and §17.10 at
//! archive level, and the behaviour settled against the Go reference: lost empty
//! objects, `verify` counts, inconsistent groups, GC without a history, PARITY
//! ordinals beyond the reservation.
use stash_rs::{archive::*, core::{build_data, sha256, BlobReader}, profiles::*, rescue::*, wire::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

const KEY: [u8; 32] = [11; 32];
const PROFILES: [Profile; 3] = [Profile::Baseline, Profile::Fast, Profile::Secure];
const XOR: ProfileParity = ProfileParity { scheme: 1, k: 1, m: 1 };
const MAX: usize = 16 << 10;

struct Temp(PathBuf);
impl Temp {
    fn new(s: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!("f4-{}-{}-{s}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn key(p: Profile) -> Option<[u8; 32]> {
    p.codecs().encrypted.then_some(KEY)
}
fn create(d: &Path, p: Profile, blobs: u8, parity: Option<ProfileParity>) -> Archive {
    Archive::create(d, CreateOptions { codecs: p.codecs(), blobs, max_frame_size: MAX as u64, parity, fixed: false }, key(p), Limits::default()).unwrap().0
}
fn open(d: &Path, p: Profile) -> std::io::Result<Archive> {
    Archive::open(d, key(p), Limits::default())
}
fn put(a: &Archive, path: &str, v: &[u8]) {
    a.put(path, v.len() as u64, &mut &v[..]).unwrap();
}
fn read(a: &Archive, path: &str) -> std::io::Result<Vec<u8>> {
    let mut s = a.snapshot()?;
    let n = s.stat(path).ok_or(std::io::ErrorKind::NotFound)?.length;
    let mut b = vec![];
    s.read_range(path, 0, n, &mut b)?;
    Ok(b)
}
/// Incompressible bytes.
fn data(n: usize, seed: u32) -> Vec<u8> {
    let mut x = 0x9E37_79B9u32 ^ seed.wrapping_mul(0x0101_4567);
    (0..n).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; (x >> 24) as u8 }).collect()
}
fn gen_dir(d: &Path, g: u64) -> PathBuf {
    d.join(format!("generation-{g:016X}"))
}
fn current(d: &Path) -> PathBuf {
    gen_dir(d, Root::decode(&fs::read(d.join("root.current")).unwrap()).unwrap().generation_id)
}
fn blob(g: &Path, b: u8) -> PathBuf {
    g.join(format!("frames/blob-{b:02X}.stash"))
}
/// (offset, trailer) of every frame of an undamaged blob.
fn frames(p: &Path) -> Vec<(usize, MasterTrailer)> {
    let b = fs::read(p).unwrap();
    let (mut at, mut v) = (64, vec![]);
    while at < b.len() {
        let end = at + u32::from_le_bytes(b[at + 4..at + 8].try_into().unwrap()) as usize * 4096;
        v.push((at, MasterTrailer::decode(&b[end - 96..end]).unwrap()));
        at = end;
    }
    v
}
fn edit(p: &Path, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let old = fs::read(p).unwrap();
    let mut b = old.clone();
    f(&mut b);
    fs::write(p, b).unwrap();
    old
}
fn set_alloc(p: &Path, v: u64) -> u64 {
    let mut a = AllocState::decode(&fs::read(p).unwrap()).unwrap();
    let old = std::mem::replace(&mut a.reserved_through, v);
    fs::write(p, a.encode().unwrap()).unwrap();
    old
}
fn scan(d: &Path, p: Profile, no_manifest: bool) -> Recovery {
    recover(d, &RecoverOptions { key: key(p), no_manifest, ..Default::default() }, Limits::default()).unwrap()
}
fn extract(r: &Recovery, v: &Version) -> Vec<u8> {
    let mut b = vec![];
    r.extract(v, &mut b).unwrap();
    b
}

// ---- §17.4

/// An allocator at the end of its number space stops the writer cleanly; the
/// archive stays readable (§2.1.3, §15.6).
#[test]
fn exhausted_identifiers_fail_closed() {
    for p in PROFILES {
        let enc = p == Profile::Secure;
        let cases = [
            ("alloc/filever.alloc", u64::MAX, true),
            ("alloc/manifest.alloc", u64::MAX, false),
            ("alloc/blob-00.alloc", if enc { 1 << 56 } else { u64::MAX }, false),
            ("alloc/groups.alloc", 1 << 32, false),
        ];
        for (file, max, archive_wide) in cases {
            for beyond in [false, true] {
                if beyond && max == u64::MAX { continue }
                let t = Temp::new("exhaust");
                let d = t.0.join("a");
                let a = create(&d, p, 2, Some(XOR));
                put(&a, "x", b"one");
                let f = if archive_wide { d.join(file) } else { current(&d).join(file) };
                set_alloc(&f, max + u64::from(beyond));
                let before = fs::read(&f).unwrap();
                let man = fs::read(current(&d).join("manifest.jsonl")).unwrap();
                let v = data(3 * MAX, 1);
                assert!(a.put("y", v.len() as u64, &mut &v[..]).is_err(), "{p:?} {file} at {max}+{beyond}");
                assert_eq!(fs::read(&f).unwrap(), before, "{file} wrapped");
                assert!(fs::read(current(&d).join("manifest.jsonl")).unwrap().starts_with(&man));
                let a = open(&d, p).unwrap();
                assert!(read(&a, "x").unwrap() == b"one" && read(&a, "y").is_err());
            }
        }
        // generation_id: 32 bits when encrypted, 64 otherwise
        let t = Temp::new("generations");
        let d = t.0.join("a");
        let a = create(&d, p, 1, None);
        put(&a, "x", b"one");
        set_alloc(&d.join("alloc/generation.alloc"), if enc { 1 << 32 } else { u64::MAX });
        assert!(a.compact(false).is_err(), "{p:?}");
        assert_eq!(read(&a, "x").unwrap(), b"one");
    }
}

/// Decimal strings of the manifest: 2^64 - 1 is a number, 2^64 is not, and no
/// sum of them wraps.
#[test]
fn manifest_numbers_are_bounded() {
    let t = Temp::new("numbers");
    let d = t.0.join("a");
    let a = create(&d, Profile::Baseline, 1, None);
    put(&a, "x", b"hello");
    let man = current(&d).join("manifest.jsonl");
    let good = fs::read_to_string(&man).unwrap();
    for (from, to) in [
        ("\"0\",\"5\"]", vec!["\"0\",\"18446744073709551615\"]", "\"0\",\"18446744073709551616\"]", "\"18446744073709551615\",\"5\"]", "\"18446744073709551615\",\"18446744073709551615\"]", "\"0\",\"4294967295\"]", "\"0\",\"6\"]", "\"0\",\"\"]", "\"0\",\"-1\"]"]),
        ("\"seq\":\"1\"", vec!["\"seq\":\"0\"", "\"seq\":\"18446744073709551616\"", "\"seq\":\"01\""]),
        ("\"loc\":[[0,", vec!["\"loc\":[[1,", "\"loc\":[[255,", "\"loc\":[[256,", "\"loc\":[[4294967296,"]),
    ] {
        assert_eq!(good.matches(from).count(), 1, "{from} in {good}");
        for to in to {
            fs::write(&man, good.replace(from, to)).unwrap();
            assert!(open(&d, Profile::Baseline).and_then(|a| read(&a, "x")).is_err(), "{to}");
        }
    }
    let ver = good.split("\"file_ver\":\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let with = |v: &str| fs::write(&man, good.replace(&format!("\"file_ver\":\"{ver}\""), &format!("\"file_ver\":\"{v}\""))).unwrap();
    with("18446744073709551615"); // parses, but no frame has it and no allocator can follow it
    let a = open(&d, Profile::Baseline).unwrap();
    assert_eq!(a.snapshot().unwrap().stat("x").unwrap().file_ver, u64::MAX);
    assert!(read(&a, "x").is_err() && a.put("y", 1, &mut &b"y"[..]).is_err());
    with("18446744073709551616");
    assert!(open(&d, Profile::Baseline).and_then(|a| read(&a, "x")).is_err());
}

// ---- §17.5

/// Sizes around the frame boundaries: the smallest frame, mixed VARIABLE frames,
/// MAX_FRAME_SIZE and the repartition of longer objects into several immutable
/// frames on the logical grid. Without manifest and index, and with the frames in
/// any physical order, the same objects come back.
#[test]
fn frame_sizes_and_discovery_order() {
    let sizes = [0, 1, 3_000, 4096, 4097, 9_000, MAX - 200, MAX, MAX + 1, 3 * MAX + 77];
    for p in PROFILES {
        let t = Temp::new("sizes");
        let d = t.0.join("a");
        let a = create(&d, p, 1, None);
        for (i, n) in sizes.iter().enumerate() { put(&a, &format!("o{i}"), &data(*n, i as u32)) }
        let g = current(&d);
        let fs_ = frames(&blob(&g, 0));
        let quanta: BTreeSet<u32> = fs_.iter().map(|f| f.1.frame_quanta).collect();
        assert!(quanta.contains(&1) && quanta.contains(&4) && quanta.len() >= 3, "{p:?} {quanta:?}");
        let r = scan(&d, p, false);
        for v in r.all() {
            assert!(v.extents.iter().all(|e| e.offset % QUANTUM == 0) && v.complete, "{}", v.path);
            assert!(v.extents.iter().rev().skip(1).all(|e| e.length % QUANTUM == 0));
        }
        assert!(r.all().iter().find(|v| v.path == "o9").unwrap().extents.len() >= 4);
        // reversed, and rotated, without manifest and index
        let b = fs::read(blob(&g, 0)).unwrap();
        fs::remove_file(g.join("manifest.jsonl")).unwrap();
        fs::remove_dir_all(g.join("index")).unwrap();
        let parts: Vec<&[u8]> = fs_.iter().map(|(at, t)| &b[*at..at + t.frame_quanta as usize * 4096]).collect();
        let mut reversed = parts.clone();
        reversed.reverse();
        let mut rotated = parts.clone();
        rotated.rotate_left(parts.len() / 2);
        for order in [parts, reversed, rotated] {
            fs::write(blob(&g, 0), [&[&b[..64]][..], &order].concat().concat()).unwrap();
            let r = scan(&d, p, false);
            assert!(!r.manifest.loaded);
            let all = r.all();
            assert_eq!(all.len(), sizes.len(), "{p:?}");
            for v in &all {
                let i: usize = v.path[1..].parse().unwrap();
                assert!(extract(&r, v) == data(sizes[i], i as u32), "{p:?} {}", v.path);
                assert!(v.complete && !v.committed && !v.current && !v.conflict, "{p:?} {}: claims more than raw recovery knows", v.path);
            }
        }
    }
}

/// Modification, append and rename write complete new versions: no frame is
/// shared, and raw recovery returns every version on its own.
#[test]
fn versions_share_no_frame() {
    for p in PROFILES {
        let t = Temp::new("versions");
        let d = t.0.join("a");
        let a = create(&d, p, 2, None);
        let v1 = data(2 * MAX + 500, 1);
        let mut v2 = v1.clone();
        v2[5000] ^= 1; // modified in place
        let mut v3 = v2.clone();
        v3.extend_from_slice(b"appended");
        for v in [&v1, &v2, &v3] { put(&a, "a", v) }
        put(&a, "b", &v3); // renamed: the same bytes under a new path
        a.delete("a").unwrap();
        let g = current(&d);
        let mut per_object = BTreeMap::<[u8; 16], u64>::new();
        for b in 0..2 { for (_, t) in frames(&blob(&g, b)) { *per_object.entry(t.object_id).or_default() += t.logical_length } }
        let mut lens: Vec<_> = per_object.into_values().collect();
        lens.sort();
        assert_eq!(lens, [v1.len(), v2.len(), v3.len(), v3.len()].map(|n| n as u64), "{p:?}: a frame serves two versions");
        for no_manifest in [false, true] {
            let r = scan(&d, p, no_manifest);
            let mut all = r.all();
            all.sort_by_key(|v| v.file_ver);
            assert_eq!(all.iter().map(|v| v.path.as_str()).collect::<Vec<_>>(), ["a", "a", "a", "b"]);
            for (v, want) in all.iter().zip([&v1, &v2, &v3, &v3]) {
                assert!(v.complete && extract(&r, v) == *want, "{p:?} v{}", v.file_ver);
                assert_eq!((v.committed, v.current), (!no_manifest, !no_manifest && v.path == "b"));
            }
        }
    }
}

/// Overlapping extents of one version are a conflict, never a choice; a version
/// no manifest record names is labelled "not known to be committed".
#[test]
fn overlaps_conflict_and_uncommitted_versions_are_labelled() {
    let t = Temp::new("overlap");
    let d = t.0.join("a");
    let a = create(&d, Profile::Baseline, 1, None);
    put(&a, "good", &data(9000, 1));
    let p = blob(&current(&d), 0);
    let h = Header::decode(&fs::read(&p).unwrap()[..64]).unwrap();
    let frame = |path: &str, off: u64, ord, v: &[u8]| build_data(&h, path, 70, off, ord, v, MAX as u64).unwrap();
    edit(&p, |b| {
        b.extend(frame("over", 0, 50, &data(8192, 2)));
        b.extend(frame("over", 4096, 51, &data(8192, 3)));
        b.extend(frame("twice", 0, 52, &data(4096, 4)));
        b.extend(frame("twice", 0, 53, &data(4096, 5)));
        b.extend(frame("torn", 0, 54, &data(100, 6)));
    });
    let r = scan(&d, Profile::Baseline, false);
    let all: BTreeMap<_, _> = r.all().into_iter().map(|v| (v.path.clone(), v)).collect();
    assert!(all["over"].conflict && all["twice"].conflict, "{all:?}");
    assert!(all["good"].committed && all["good"].current && !all["good"].conflict);
    assert!(!all["torn"].committed && !all["torn"].current && !all["torn"].conflict && all["torn"].complete);
    assert_eq!(r.default_selection().iter().map(|v| v.path.as_str()).collect::<Vec<_>>(), ["good"]);
}

/// The index is only a hint: missing, lagging, or without an entry that exists.
#[test]
fn index_gaps_fall_back_to_a_scan() {
    for p in PROFILES {
        let t = Temp::new("index");
        let d = t.0.join("a");
        let a = create(&d, p, 1, None);
        for i in 0..6 { put(&a, &format!("o{i}"), &data(5000 + i * 3000, i as u32)) }
        let idx = current(&d).join("index/blob-00.idx");
        let full = fs::read(&idx).unwrap();
        let h = Header::decode(&fs::read(blob(&current(&d), 0)).unwrap()[..64]).unwrap();
        let ih = IndexHeader::decode(&full[..64]).unwrap();
        let recs: Vec<&[u8]> = full[64..].chunks(64).collect();
        let check = |ctx: &str| {
            let a = open(&d, p).unwrap();
            for i in 0..6 { assert!(read(&a, &format!("o{i}")).unwrap_or_else(|e| panic!("{p:?} {ctx} o{i}: {e}")) == data(5000 + i * 3000, i as u32)) }
        };
        let write = |keep: &dyn Fn(&IndexRecord) -> bool| {
            let kept: Vec<_> = recs.iter().filter(|r| keep(&IndexRecord::decode(r, &h).unwrap())).copied().collect();
            let head = IndexHeader { record_count: kept.len() as u64, ..ih.clone() }.encode().unwrap();
            fs::write(&idx, [&[&head[..]][..], &kept].concat().concat()).unwrap();
        };
        let mut offs: Vec<_> = recs.iter().map(|r| IndexRecord::decode(r, &h).unwrap().physical_offset).collect();
        offs.sort();
        // lagging by every possible number of frames
        for n in 0..offs.len() { write(&|r| r.physical_offset < offs[n]); check(&format!("lagging, {n} records")) }
        // one record missing in the middle
        for o in &offs { write(&|r| r.physical_offset != *o); check(&format!("without the record of {o}")) }
        // a writer that meets a defective index rebuilds it instead of sealing the blob
        for (n, o) in offs.iter().enumerate() {
            write(&|r| r.physical_offset != *o);
            let a = open(&d, p).unwrap();
            let mut w = a.writer().unwrap();
            assert!(w.sealed().is_empty(), "{p:?}: blob sealed for a missing index record");
            w.put("extra", 1, &mut &[n as u8][..]).unwrap();
            w.close().unwrap();
            let now = fs::read(&idx).unwrap();
            assert_eq!((now.len() - 64) / 64, recs.len() + n + 1, "{p:?}");
            check("rebuilt");
        }
        let recs = (fs::read(&idx).unwrap().len() - 64) / 64;
        fs::remove_file(&idx).unwrap();
        check("missing");
        // a writer completes it
        put(&open(&d, p).unwrap(), "new", b"n");
        assert_eq!(IndexHeader::decode(&fs::read(&idx).unwrap()[..64]).unwrap().record_count as usize, recs + 1);
        check("rebuilt by the writer");
    }
}

/// `logical_length = MAX_FRAME_SIZE` is decoded; one byte more is refused by the
/// structural check, before anything is decompressed.
#[test]
fn logical_length_limit_precedes_decompression() {
    let h = Header { mode: 0, hash_id: 1, codec_id: 1, parity_scheme: 0, parity_k: 0, parity_m: 0, blob_count: 1, flags: 0, max_frame_quanta: 4, generation_id: 0, archive_id: [1; 32] };
    let zeros = vec![0; MAX];
    let f = stash_rs::fast::build_fast_data(&h, "z", 1, 0, 0, &zeros, 1 << 20).unwrap();
    assert_eq!(f.len(), 4096);
    assert!(stash_rs::fast::decode_fast_member(&h, &f, 1 << 20).unwrap() == zeros);
    assert!(stash_rs::fast::build_fast_data(&h, "z", 1, 0, 0, &vec![0; MAX + 1], 1 << 20).is_err());
    // a frame that is valid but for its claim; its payload is not zstd at all
    let claim = |n: u64| {
        let t = decode_frame_tail(&f).unwrap().trailer;
        let junk = vec![0xEE; t.data_len as usize];
        let t = MasterTrailer { logical_length: n, hash_payload: stash_rs::blake3::blake3(&junk), ..t };
        let mut b = f.clone();
        b[16..16 + junk.len()].copy_from_slice(&junk);
        let tail = encode_tail(&encode_entries(&[Entry { path: "z", offset: 0, length: n, file_ver: 1 }]).unwrap(), &t).unwrap();
        let at = b.len() - tail.len();
        b[at..].copy_from_slice(&tail);
        b
    };
    assert!(parse_plain_frame(&claim(MAX as u64), &h).is_ok(), "accepted by the structural check");
    assert!(stash_rs::fast::decode_fast_member(&h, &claim(MAX as u64), 1 << 20).is_err());
    for n in [MAX as u64 + 1, u32::MAX as u64, u64::MAX] { assert!(parse_plain_frame(&claim(n), &h).is_err(), "{n}") }
}

/// Behind a damaged Prefix every frame found is a resync candidate, up to the end
/// of the blob, and an exhausted budget is reported as unscanned.
#[test]
fn resynchronized_frames_are_candidates() {
    let t = Temp::new("resync");
    let d = t.0.join("a");
    let a = create(&d, Profile::Baseline, 1, None);
    let h = Header::decode(&fs::read(blob(&current(&d), 0)).unwrap()[..64]).unwrap();
    // an object whose content is itself a valid frame on the grid
    let mut evil = vec![0; 4096 - 16];
    evil.extend(build_data(&h, "forged", 99, 0, 9, b"forged", 4096).unwrap());
    put(&a, "first", &data(5000, 1));
    put(&a, "carrier", &evil);
    put(&a, "last", &data(5000, 2));
    let p = blob(&current(&d), 0);
    let at = frames(&p);
    assert!(scan(&d, Profile::Baseline, false).all().iter().all(|v| v.path != "forged"), "a validated extent is never probed");
    edit(&p, |b| b[at[1].0] ^= 1);
    let r = scan(&d, Profile::Baseline, false);
    let all: BTreeMap<_, _> = r.all().into_iter().map(|v| (v.path.clone(), v)).collect();
    assert!(all["forged"].unverified && !all["forged"].committed, "forged frame presented as genuine");
    assert!(!all["first"].unverified && all["last"].committed && all["last"].complete);
    assert!(r.blobs[0].damaged_regions > 0 && r.blobs[0].candidates >= 2);
    let mut rd = BlobReader::open(File::open(&p).unwrap(), MAX as u64).unwrap();
    let s = rd.scan_recovery(100, 5000).unwrap();
    assert!(s.unscanned_from.is_some() && s.frames.len() < 3);
}

/// The same with parity: a record that is merely missing is no reason to rebuild,
/// and one with a wrong hash is not believed.
#[test]
fn a_defective_index_is_not_damage() {
    for p in PROFILES {
        let t = Temp::new("defect");
        let d = t.0.join("a");
        let a = create(&d, p, 2, Some(XOR));
        for i in 0..4 { put(&a, &format!("o{i}"), &data(6000, i)) }
        for b in 0..2 {
            let idx = current(&d).join(format!("index/blob-{b:02X}.idx"));
            let good = edit(&idx, |f| f[64..96].fill(0)); // sorts first: structurally valid
            let a = open(&d, p).unwrap();
            let mut s = a.snapshot().unwrap();
            for i in 0..4 {
                let mut v = vec![];
                s.read_range(&format!("o{i}"), 0, 6000, &mut v).unwrap();
                assert!(v == data(6000, i));
            }
            assert_eq!(s.repairs(), Default::default(), "{p:?}: parity used for an intact frame");
            drop(s);
            assert!(a.verify().unwrap().ok(), "{p:?}");
            fs::write(&idx, good).unwrap();
        }
    }
}

// ---- §17.10

/// CRC, hash and AEAD detect damage for both hash functions; only a parity group
/// repairs it, and never in place.
#[test]
fn detection_is_not_repair() {
    let mut hashes = BTreeSet::new();
    for p in PROFILES {
        for parity in [None, Some(XOR)] {
            let t = Temp::new("detect");
            let base = t.0.join("a");
            let a = create(&base, p, 2, parity);
            let want = data(6000, 7);
            put(&a, "x", &want);
            let (b, (at, tr)) = (0..2).flat_map(|b| frames(&blob(&current(&base), b)).into_iter().map(move |f| (b, f))).find(|(_, f)| f.1.block_type != 1).unwrap();
            hashes.insert(tr.hash_id);
            let file = blob(&current(&base), b);
            let end = at + tr.frame_quanta as usize * 4096;
            // payload, stored hash, Prefix, Pre-Trailer
            for hit in [at + 100, end - 5, at + 5, end - 110] {
                let good = edit(&file, |f| f[hit] ^= 0x10);
                let bad = fs::read(&file).unwrap();
                let ar = open(&base, p).unwrap();
                match (parity, read(&ar, "x")) {
                    (None, r) => assert!(r.is_err(), "{p:?} {hit}: damaged data returned"),
                    (Some(_), r) => assert!(r.unwrap() == want, "{p:?} {hit}"),
                }
                assert!(!ar.verify().unwrap().ok(), "{p:?} {hit}");
                if parity.is_none() { assert!(ar.compact(false).is_err(), "{p:?} {hit}: damage compacted") }
                assert_eq!(fs::read(&file).unwrap(), bad, "{p:?} {hit}: a read or a refused compaction changed the blob");
                fs::write(&file, good).unwrap();
            }
        }
    }
    assert_eq!(hashes.into_iter().collect::<Vec<_>>(), [1, 2]);
    // reserved identifiers, behind a valid CRC where there is one
    let h = Header { mode: 0, hash_id: 2, codec_id: 0, parity_scheme: 0, parity_k: 0, parity_m: 0, blob_count: 1, flags: 0, max_frame_quanta: 4, generation_id: 0, archive_id: [1; 32] };
    let f = build_data(&h, "x", 1, 0, 0, b"x", 4096).unwrap();
    for id in (0..=255u8).filter(|i| !(1..=2).contains(i)) {
        assert_eq!(Header { hash_id: id, ..h.clone() }.validate(), Err(Error::Unsupported));
        assert!(IndexHeader { generation_id: 0, archive_id: [1; 32], blob_ordinal: 0, hash_id: id, record_count: 0 }.encode().is_err());
        let mut b = f.clone();
        let n = b.len();
        b[n - 92] = id;
        let len = u32::from_le_bytes(b[n - 100..n - 96].try_into().unwrap());
        let crc = outer_crc(&b[n - 96 - len as usize - 4..n - 104], len, &b[n - 96..]);
        b[n - 104..n - 100].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(decode_frame_tail(&b), Err(Error::Unsupported), "hash_id {id}");
    }
}

// ---- settled against the Go reference

/// The manifest states that an empty object has no bytes: it stays readable
/// without its frame. The frame is still committed data: `verify` reports it, and
/// compaction is GC-blocked (§13.8).
#[test]
fn a_lost_empty_object_is_readable_and_reported() {
    for p in PROFILES {
        let t = Temp::new("empty");
        let d = t.0.join("a");
        let a = create(&d, p, 1, None);
        put(&a, "empty", b"");
        put(&a, "full", b"full");
        assert!(a.verify().unwrap().ok());
        fs::OpenOptions::new().write(true).open(blob(&current(&d), 0)).unwrap().set_len(64).unwrap();
        let a = open(&d, p).unwrap();
        assert_eq!(read(&a, "empty").unwrap(), b"", "{p:?}");
        assert!(read(&a, "full").is_err());
        let r = a.verify().unwrap();
        assert_eq!(r.failed.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["empty", "full"], "{p:?}");
        assert_eq!((r.versions, r.bytes), (2, 0), "failed versions are counted");
        assert!(a.compact(false).is_err());
        let mut s = a.snapshot().unwrap();
        assert!(s.read_range("empty", 1, 0, std::io::sink()).is_err() && s.read_range("empty", 0, 1, std::io::sink()).is_err());
    }
}

/// A group none of whose members validates is still named by the tails.
#[test]
fn a_group_known_only_by_its_tails_is_counted() {
    for p in PROFILES {
        let t = Temp::new("tails");
        let d = t.0.join("a");
        let a = create(&d, p, 2, Some(XOR));
        put(&a, "x", &data(6000, 1));
        put(&a, "y", &data(6000, 2));
        assert_eq!(a.verify().unwrap().groups.healthy, 2);
        for b in 0..2 { let (at, _) = frames(&blob(&current(&d), b))[0]; edit(&blob(&current(&d), b), |f| f[at + 100] ^= 1); }
        let r = open(&d, p).unwrap().verify().unwrap();
        assert_eq!((r.groups.total, r.groups.healthy, r.groups.unrecoverable, r.groups.unreferenced), (2, 1, 1, 0), "{p:?} {:?}", r.groups);
        assert_eq!((r.versions, r.failed.len()), (2, 1));
    }
}

/// Every frame is valid, but the PARITY is that of other data: it would rebuild
/// garbage, so `verify` must not call the group healthy.
#[test]
fn parity_that_does_not_match_is_found() {
    for (scheme, k, m) in [(1, 1, 1), (2, 1, 1)] {
        let t = Temp::new("inconsistent");
        let d = t.0.join("a");
        let a = create(&d, Profile::Baseline, 2, Some(ProfileParity { scheme, k, m }));
        put(&a, "x", &data(6000, 1));
        let g = current(&d);
        let (b, (at, tr)) = (0..2).flat_map(|b| frames(&blob(&g, b)).into_iter().map(move |f| (b, f))).find(|(_, f)| f.1.block_type == 1).unwrap();
        edit(&blob(&g, b), |f| {
            let end = at + tr.frame_quanta as usize * 4096;
            f[at + 500] ^= 1;
            let hash = sha256(&f[at + 16..at + 16 + tr.data_len as usize]);
            f[end - 32..end].copy_from_slice(&hash);
            let crc = outer_crc(&f[end - 108..end - 104], 8, &f[end - 96..end]);
            f[end - 104..end - 100].copy_from_slice(&crc.to_le_bytes());
        });
        fs::remove_file(g.join(format!("index/blob-{b:02X}.idx"))).unwrap();
        let r = open(&d, Profile::Baseline).unwrap().verify().unwrap();
        assert!(r.blobs.iter().all(|b| b.damaged.is_empty()) && r.failed.is_empty());
        assert_eq!((r.groups.total, r.groups.healthy, r.groups.inconsistent), (1, 0, 1));
        assert!(!r.ok());
    }
}

/// A deletion whose record a second compaction dropped does not keep the oldest
/// generation forever; a truncated manifest still does.
#[test]
fn gc_without_the_deletion_history() {
    for p in PROFILES {
        for parity in [None, Some(XOR)] {
            let t = Temp::new("gc");
            let d = t.0.join("a");
            let a = create(&d, p, 2, parity);
            for i in 0..4 { put(&a, &format!("o{i}"), &data(3000 + i * 5000, i as u32)) }
            a.compact(true).unwrap();
            a.delete("o1").unwrap();
            a.delete("o3").unwrap();
            a.compact(true).unwrap();
            let gens = |d: &Path| fs::read_dir(d).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("generation-")).count();
            assert_eq!(gens(&d), 3);
            // the current manifest lost a live object: nothing older may go
            let g = current(&d);
            let man = g.join("manifest.jsonl");
            let good = fs::read(&man).unwrap();
            let lines: Vec<_> = good.split_inclusive(|c| *c == b'\n').collect();
            fs::write(&man, lines[..lines.len() - 1].concat()).unwrap();
            assert!(open(&d, p).unwrap().gc().unwrap().is_empty(), "{p:?}: GC trusted a truncated manifest");
            assert_eq!(gens(&d), 3);
            fs::write(&man, &good).unwrap();
            // damage of the current generation: nothing is proven
            let f = blob(&g, 0);
            let at = frames(&f)[0].0;
            let ok = edit(&f, |b| b[at + 60] ^= 1);
            assert!(open(&d, p).unwrap().gc().unwrap_or_default().is_empty());
            fs::write(&f, ok).unwrap();
            let a = open(&d, p).unwrap();
            assert_eq!(a.gc().unwrap().len(), 2, "{p:?} {parity:?}");
            assert_eq!(gens(&d), 1);
            assert!(read(&a, "o2").unwrap() == data(13_000, 2) && a.verify().unwrap().ok());
        }
    }
}

/// §2.1.3.1: a PARITY ordinal of this generation beyond the reservation proves a
/// rolled back allocator; a copied one, of an older generation, proves nothing.
#[test]
fn native_parity_ordinals_are_checked() {
    let p = Profile::Secure;
    let t = Temp::new("ordinals");
    let d = t.0.join("a");
    let a = create(&d, p, 2, Some(XOR));
    for i in 0..5 { put(&a, &format!("o{i}"), &data(6000, i)) }
    // a blob whose highest ordinal belongs to a PARITY frame
    let rollback = |d: &Path| -> (PathBuf, u64) {
        let g = current(d);
        for b in 0..2 {
            let f = frames(&blob(&g, b));
            let (_, top) = f.iter().max_by_key(|f| f.1.frame_ordinal).unwrap();
            if top.block_type == 1 { return (g.join(format!("alloc/blob-{b:02X}.alloc")), top.frame_ordinal) }
        }
        panic!("no blob ends with a PARITY ordinal")
    };
    let (f, top) = rollback(&d);
    let old = set_alloc(&f, top);
    assert!(a.put("x", 1, &mut &b"x"[..]).is_err(), "rolled back allocator accepted");
    set_alloc(&f, top + 1);
    a.put("x", 1, &mut &b"x"[..]).unwrap();
    assert!(old > top);
    // copied groups keep the ordinals of their first generation
    let t = Temp::new("copied");
    let d = t.0.join("a");
    let a = create(&d, p, 2, Some(XOR));
    for i in 0..5 { put(&a, &format!("o{i}"), &data(6000, i)) }
    a.compact(false).unwrap();
    let (f, top) = rollback(&d);
    set_alloc(&f, top);
    put(&a, "x", b"x");
    assert!(a.verify().unwrap().ok());
}
