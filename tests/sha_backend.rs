use stash_rs::core::{Sha256, ShaBackend};
#[test]
fn backend_equivalence() {
    for n in (0..260).chain([4096,65536]) {
        let data: Vec<u8> = (0..n).map(|i| (i*37+11) as u8).collect();
        let mut scalar = Sha256::new_scalar(); scalar.update(&data).unwrap(); let expected=scalar.finish();
        for backend in [ShaBackend::Scalar,ShaBackend::ShaNi] {
            if let Some(mut h)=Sha256::with_backend(backend) {
                for chunk in data.chunks(63) {h.update(chunk).unwrap();}
                assert_eq!(h.finish(),expected);
                let mut h=Sha256::with_backend(backend).unwrap(); h.update(&data).unwrap(); assert_eq!(h.finish(),expected);
            }
        }
        let mut h=Sha256::new();h.update(&data).unwrap();assert_eq!(h.finish(),expected);
    }
}
#[test]
fn backend_selection(){assert_eq!(Sha256::new().backend(),ShaBackend::best());#[cfg(not(feature="hw-accel"))] assert!(!ShaBackend::ShaNi.available());}
