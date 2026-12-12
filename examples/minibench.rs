use stash_rs::{core::sha256,wire::*};
use std::{hint::black_box,time::Instant};
fn bench<F:FnMut(usize)->u64>(name:&str,n:usize,bytes:usize,mut f:F){
 let mut times=Vec::new(); let mut check=0u64;
 for trial in 0..6 {let start=Instant::now();let mut sum=0u64;for i in 0..n{sum=sum.wrapping_add(black_box(f(black_box(i))));} let ns=start.elapsed().as_nanos() as f64/n as f64; if trial>0{times.push(ns);} check=sum;}
 times.sort_by(f64::total_cmp);println!("{name}\t{n}\t{bytes}\t{:.3}\t{:.3}\t{:.3}\t{check}",times[2],times[0],times[4]);
}
fn main(){
 let data:Vec<Vec<u8>>=(0..16).map(|k|(0..65536).map(|i|(i*31+k*17) as u8).collect()).collect();
 for size in [4096,65536]{let n=if size==4096{8192}else{512};bench(&format!("crc32c_{size}"),n,size,|i|u64::from(crc32c(&[&data[i%16][..size]])));bench(&format!("sha256_{size}"),n,size,|i|u64::from(sha256(&data[i%16][..size])[0]));}
 let h=Header{mode:0,hash_id:2,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:1,flags:0,max_frame_quanta:1024,generation_id:0,archive_id:[0;32]};
 let headers:Vec<_>=(0..16).map(|i|{let mut h=h.clone();h.generation_id=i;h.encode().unwrap()}).collect();
 let prefixes:Vec<_>=(1..=16).map(|i|encode_prefix(i).unwrap()).collect();
 let lebs:Vec<_>=(1..=4096).map(|i|encode_path_len(i).unwrap().0).collect();
 bench("header_decode",2_000_000,64,|i|Header::decode(black_box(&headers[i%16])).unwrap().generation_id);
 bench("prefix_decode",2_000_000,16,|i|u64::from(decode_prefix(black_box(&prefixes[i%16]),black_box(&h)).unwrap()));
 bench("leb128_decode",2_000_000,0,|i|u64::from(decode_path_len(black_box(&lebs[i%4096])).unwrap().0));
}
