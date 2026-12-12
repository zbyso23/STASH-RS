use stash_rs::wire::*;
fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len()%2,0);
    (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
}
fn hex(b:&[u8])->String { b.iter().map(|x|format!("{x:02x}")).collect() }
fn outcome<T>(r:Result<T>, f:impl FnOnce(T)->String)->String { r.map(f).unwrap_or_else(|_|"ERR".into()) }
#[test]
fn go_wire_corpus() {
    let mut count=0;
    for (i,line) in include_str!("vectors/go_wire.tsv").lines().enumerate() {
        let fields:Vec<_>=line.split('\t').collect(); assert_eq!(fields.len(),3);
        let b=unhex(fields[1]);
        let actual=match fields[0] {
            "leb"=>outcome(decode_path_len(&b),|(n,k)|format!("{n},{k}")),
            "lebenc"=>outcome(encode_path_len(u16::from_le_bytes(b.try_into().unwrap())),|(b,n)|hex(&b[..n])),
            "header"=>outcome(Header::decode(&b),|h|hex(&h.encode().unwrap())),
            "prefix0"|"prefix1"=>{
                let h=Header{mode:if fields[0]=="prefix0"{0}else{1},hash_id:1,codec_id:0,parity_scheme:0,parity_k:0,parity_m:0,blob_count:2,flags:0,max_frame_quanta:16,generation_id:0,archive_id:[0;32]};
                outcome(decode_prefix(&b,&h),|q|q.to_string())
            },
            "crc"=>format!("{:08x}",crc32c(&[&b])),
            _=>panic!("unknown corpus operation"),
        };
        assert_eq!(actual,fields[2],"corpus line {}: {}",i+1,fields[0]); count+=1;
    }
    assert_eq!(count,86548);
}
