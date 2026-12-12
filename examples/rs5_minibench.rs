//! Single-thread parity microbenchmark; allocation included, setup excluded.
use stash_rs::parity::Code;
use std::{hint::black_box,time::Instant};
fn main(){
 let c=Code::new(2,10,4).unwrap();
 println!("op\tbytes_per_shard\tmedian_ns\tchecksum");
 for n in [4096,65536] {
  let d:Vec<Vec<u8>>=(0..10).map(|i|(0..n).map(|j|((i*73+j*31+j/251)%256) as u8).collect()).collect();
  let p=c.encode(&d,4*n).unwrap();
  let all:Vec<_>=d.iter().cloned().chain(p).collect();
  for op in ["encode","recover"] {
   let mut times=Vec::new();let mut check=0u64;
   for run in 0..6 {let start=Instant::now();let mut sum=0u64;
    for _ in 0..32 {let v=if op=="encode" {c.encode(black_box(&d),4*n).unwrap().remove(0)}else{let mut s:Vec<_>=all.iter().cloned().map(Some).collect();s[0]=None;c.reconstruct(black_box(&mut s),n).unwrap();s[0].take().unwrap()};sum+=u64::from(black_box(v[n/2]));}
    if run>0{times.push(start.elapsed().as_nanos()/32);}check=sum;
   }times.sort_unstable();println!("{op}\t{n}\t{}\t{check}",times[2]);
  }
 }
}
