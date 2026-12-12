use stash_rs::wire::*;
#[test]
fn canonical_paths_independent_vectors() {
    for l in include_str!("vectors/canonical_paths.tsv").lines() {
        let (expected, hex) = l.split_once('\t').unwrap();
        let b: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(validate_path(&b).is_ok(), expected == "1", "{hex}");
    }
    assert!(validate_path("a/é/한".as_bytes()).is_ok());
    assert!(validate_path("a/e\u{301}".as_bytes()).is_err());
    assert!(validate_path("\u{1100}\u{1161}".as_bytes()).is_err());
    assert!(validate_path("\u{2ebf0}".as_bytes()).is_err());
}
#[test]
fn entry_codec_exact_and_bounded() {
    let b = [
        1, 0, 0, 0, 1, b'a', 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0,
    ];
    let entries = decode_entries(&b).unwrap();
    assert_eq!(
        entries,
        vec![Entry {
            path: "a",
            offset: 1,
            length: 2,
            file_ver: 3
        }]
    );
    assert_eq!(encode_entries(&entries).unwrap(), b);
    assert_eq!(decode_entries(&[0; 4]).unwrap(), vec![]);
    for n in 0..b.len() {
        assert!(decode_entries(&b[..n]).is_err());
    }
    assert!(decode_entries(&[255; 4]).is_err());
    let mut bad = b.to_vec();
    bad.push(0);
    assert!(decode_entries(&bad).is_err());
    assert!(encode_entries(&[Entry {
        path: "../a",
        offset: 0,
        length: 0,
        file_ver: 0
    }])
    .is_err());
}
