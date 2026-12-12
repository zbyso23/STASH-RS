#![cfg(all(feature = "crypto-system", feature = "zstd-system"))]
//! P3: writer sessions (one cold start, many operations); a session dropped
//! without `close` leaves a lagging index that readers and the next writer handle.
use stash_rs::{archive::*, profiles::*};
use std::fs;

#[test]
fn session_puts_and_deletes_then_lagging_index_after_drop() {
    for (name, p, parity) in [("fast", Profile::Fast, None), ("secure-xor", Profile::Secure, Some(ProfileParity { scheme: 1, k: 2, m: 1 })), ("base-rs", Profile::Baseline, Some(ProfileParity { scheme: 2, k: 2, m: 2 }))] {
        let d = std::env::temp_dir().join(format!("p3sess-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let key = p.codecs().encrypted.then_some([4u8; 32]);
        let (a, _) = Archive::create(&d, CreateOptions { codecs: p.codecs(), blobs: 4, max_frame_size: 16 << 10, parity, fixed: false }, key, Limits::default()).unwrap();
        let mut w = a.writer().unwrap();
        for i in 0..300u32 {
            let v = format!("object {i}").repeat(i as usize % 50 + 1);
            w.put(&format!("d/{i:03}"), v.len() as u64, &mut v.as_bytes()).unwrap();
        }
        for i in (0..300u32).step_by(3) {
            w.delete(&format!("d/{i:03}")).unwrap();
        }
        let big = vec![9u8; 100_000];
        w.put_stream("big", &mut &big[..]).unwrap();
        w.close().unwrap();
        let s = a.snapshot().unwrap();
        assert_eq!(s.list().len(), 201, "{name}");
        // a session that is not closed: frames and manifest are durable, the index lags
        let mut w = a.writer().unwrap();
        w.put("late", 4, &mut &b"late"[..]).unwrap();
        w.delete("big").unwrap();
        drop(w);
        let mut s = a.snapshot().unwrap();
        let mut v = vec![];
        s.read_range("late", 0, 4, &mut v).unwrap();
        assert_eq!(v, b"late");
        assert!(s.stat("big").is_none());
        assert!(a.verify().unwrap().ok(), "{name}");
        // the next writer completes the lagging index by a verified scan
        let mut w = a.writer().unwrap();
        w.put("after", 5, &mut &b"after"[..]).unwrap();
        w.close().unwrap();
        assert_eq!(a.snapshot().unwrap().list().len(), 202);
        let _ = fs::remove_dir_all(&d);
    }
}
