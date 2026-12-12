use stash_rs::{checked::*, wire::{crc32c,Crc32c,crc_with_zero_field,encode_path_len,decode_path_len,Error}};
#[test]
fn checked_boundaries() {
 let vals=[0,1,2,u32::MAX as u64,1<<32,u64::MAX/2,u64::MAX-1,u64::MAX];
 for a in vals { for b in vals {
  assert_eq!(add(a,b).ok(),u64::try_from(a as u128+b as u128).ok());
  assert_eq!(mul(a,b).ok(),u64::try_from(a as u128*b as u128).ok());
  assert_eq!(sub(a,b).ok(),if a>=b {Some(a-b)} else {None});
  for limit in vals {assert_eq!(range_end(a,b,limit).ok(),u64::try_from(a as u128+b as u128).ok().filter(|v|*v<=limit));}
 }}
 assert_eq!(sum(&[]),Ok(0)); assert_eq!(sum(&[1,2,3]),Ok(6)); assert_eq!(sum(&[u64::MAX,1]),Err(Error::Overflow));
 assert_eq!(to_slice_len(isize::MAX as u64),Ok(isize::MAX as usize)); assert_eq!(to_slice_len(isize::MAX as u64+1),Err(Error::Overflow));
}
#[test]
fn incremental_crc() {
 assert_eq!(Crc32c::new().finish(),0); assert_eq!(crc32c(&[b"123456789"]),0xe3069283);
 let data:Vec<u8>=(0..1024).map(|i|(i*37) as u8).collect();
 for split in 0..=data.len() {let mut c=Crc32c::new();c.update(&data[..split]);c.update(&[]);c.update(&data[split..]);assert_eq!(c.finish(),crc32c(&[&data]));}
 for off in 0..=data.len()-4 {let mut copy=data.clone();copy[off..off+4].fill(0);assert_eq!(crc_with_zero_field(&data,off),Ok(crc32c(&[&copy])));}
 assert!(crc_with_zero_field(&data,usize::MAX).is_err());assert!(crc_with_zero_field(&data,data.len()-3).is_err());
}
#[test]
fn all_encoder_inputs() {for n in 0..=u16::MAX {match encode_path_len(n){Ok((bytes,k))=>{assert!((1..=4096).contains(&n));assert_eq!(decode_path_len(&bytes[..k]),Ok((n,k)));},Err(_)=>assert!(!(1..=4096).contains(&n))}}}
#[test]
fn go_primitive_corpus() {
 let data:Vec<u8>=(0..1024).map(|i|(i*37) as u8).collect();
 let mut count=0;
 for line in include_str!("vectors/go_primitives.tsv").lines(){let f:Vec<_>=line.split('\t').collect();let a:u64=f[1].parse().unwrap();let b:u64=f[2].parse().unwrap();let c:u64=f[3].parse().unwrap();let result=match f[0]{"add"=>add(a,b),"sub"=>sub(a,b),"mul"=>mul(a,b),"range"=>range_end(a,b,c),"sum"=>sum(&[a,b,c]),"int"=>to_slice_len(a).map(|v|v as u64),"crc"=>{let mut crc=Crc32c::new();crc.update(&data[..a as usize]);crc.update(&data[a as usize..]);Ok(crc.finish() as u64)},_=>panic!("unknown op")};assert_eq!(result.map(|v|v.to_string()).unwrap_or_else(|_|"ERR".into()),f[4],"{line}");count+=1;}
 assert_eq!(count,2251);
}
