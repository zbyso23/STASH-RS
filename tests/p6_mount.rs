#![cfg(all(feature = "crypto-system", feature = "zstd-system", feature = "fuse"))]
//! P6: read-only FUSE mount (SPEC §18.2, SPEC_ADDON A6). Runs only with
//! STASH_FUSE_TEST=1 (needs /dev/fuse and fusermount3). Every file-system
//! call runs in a child process under `timeout`, and the session is always
//! unmounted, so a fault cannot hang the test host.
use stash_rs::{archive::*, mount::{Mount, MountOptions}};
use std::{fs, io::Cursor, path::Path, process::Command};

fn sh(cmd: &str) -> (i32, String) {
    let o = Command::new("timeout").args(["10", "sh", "-c", cmd]).output().unwrap();
    assert_ne!(o.status.code(), Some(124), "timed out: {cmd}");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

#[test]
fn mount_read_only_snapshot() {
    if std::env::var_os("STASH_FUSE_TEST").is_none() {
        eprintln!("skipped: set STASH_FUSE_TEST=1");
        return;
    }
    let d = std::env::temp_dir().join(format!("p6-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let (a, m) = (d.join("a"), d.join("m"));
    fs::create_dir(&m).unwrap();
    let mut o = CreateOptions::default();
    o.codecs.encrypted = true;
    let (ar, _) = Archive::create(&a, o, Some([5; 32]), Limits::default()).unwrap();
    let mut w = ar.writer().unwrap();
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    w.put("dir/big", big.len() as u64, &mut Cursor::new(&big)).unwrap();
    for i in 0..200 {
        let b = format!("file {i}\n");
        w.put(&format!("dir/many/f{i:03}"), b.len() as u64, &mut Cursor::new(b.as_bytes())).unwrap();
    }
    w.put("dir/shadow", 1, &mut Cursor::new(b"x")).unwrap();
    w.put("dir/shadow/inner", 2, &mut Cursor::new(b"in")).unwrap();
    w.close().unwrap();
    let before = sh(&format!("cd {} && find . -type f ! -path './pins/*' -exec sha256sum {{}} + | sort", a.display())).1;
    let mnt = Mount::prepare(&ar, &a).unwrap();
    assert_eq!((mnt.summary.shadowed_count, mnt.summary.files), (1, 202));
    let session = mnt.spawn(&m, &MountOptions::default()).unwrap();
    let r = std::panic::catch_unwind(|| {
        let p = m.display();
        assert_eq!(sh(&format!("ls {p}/dir")).1, "big\nmany\nshadow\n");
        assert_eq!(sh(&format!("ls {p}/dir/many | wc -l")).1.trim(), "200");
        assert_eq!(sh(&format!("cat {p}/dir/many/f123")).1, "file 123\n");
        assert_eq!(sh(&format!("cat {p}/dir/shadow/inner")).1, "in");
        let (c, out) = sh(&format!("sha256sum < {p}/dir/big"));
        assert_eq!(c, 0);
        let want = sh(&format!("printf '' | python3 -c \"import hashlib,sys;sys.stdout.write(hashlib.sha256(bytes((i*7%251) for i in range(3000000))).hexdigest())\"")).1;
        assert!(out.starts_with(&want), "{out} vs {want}");
        assert_eq!(sh(&format!("stat -c '%A %s' {p}/dir/big {p}/dir")).1, "-r--r--r-- 3000000\ndr-xr-xr-x 0\n");
        for op in ["touch {p}/n", "mkdir {p}/x", "rm {p}/dir/big", "mv {p}/dir {p}/y", "sh -c 'echo z >> {p}/dir/big'"] {
            let (c, out) = sh(&op.replace("{p}", &p.to_string()));
            assert!(c != 0 && out.contains("Read-only file system"), "{op}: {out}");
        }
        assert_eq!(sh(&format!("cat {p}/dir/nope")).0, 1);
    });
    session.umount_and_join().unwrap();
    let after = sh(&format!("cd {} && find . -type f ! -path './pins/*' -exec sha256sum {{}} + | sort", a.display())).1;
    assert_eq!(before, after, "the archive is never modified (SPEC §18.2)");
    assert!(fs::read_dir(a.join("pins")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".pin")), "pin removed at unmount");
    if let Err(e) = r {
        std::panic::resume_unwind(e);
    }
    fs::remove_dir_all(&d).unwrap();
}
