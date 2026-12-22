//! P3 scale probe: create an archive with N small objects through one writer
//! session. usage: bigarchive <dir> <N> [fast|secure|baseline] [blobs] [k m]
use stash_rs::{archive::*, profiles::{Profile, ProfileParity}};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::Path::new(&a[1]);
    let n: u64 = a[2].parse().unwrap();
    let p = match a.get(3).map(String::as_str).unwrap_or("fast") { "secure" => Profile::Secure, "baseline" => Profile::Baseline, _ => Profile::Fast };
    let blobs: u8 = a.get(4).map_or(4, |b| b.parse().unwrap());
    let parity = a.get(5).map(|k| { let m: u8 = a[6].parse().unwrap(); ProfileParity { scheme: if m == 1 { 1 } else { 2 }, k: k.parse().unwrap(), m } });
    let key = p.codecs().encrypted.then_some([0x11; 32]);
    let (ar, _) = Archive::create(dir, CreateOptions { codecs: p.codecs(), blobs, max_frame_size: 64 << 10, parity, ..Default::default() }, key, Limits::default()).unwrap();
    let mut w = ar.writer().unwrap();
    for i in 0..n {
        let body = format!("object number {i}\n");
        w.put(&format!("d{:03}/f{:09}", i % 997, i), body.len() as u64, &mut body.as_bytes()).unwrap();
        if i % 50_000 == 0 { eprintln!("{i}"); }
    }
    w.close().unwrap();
}
