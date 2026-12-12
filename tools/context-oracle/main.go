// Calls original STASH wire and canonical path functions. The only substitute
// dependency is Go's bundled x/text normalization tables (Unicode 15.0).
package main

import (
 "bufio"
 "encoding/binary"
 "encoding/hex"
 "fmt"
 "os"
 "strings"
 "unicode/utf8"
 "stash/internal/wire"
 "stash/internal/canonpath"
 "golang.org/x/text/unicode/norm"
)
func must(e error){if e!=nil{panic(e)}}
func verdict(e error) string {if e!=nil{return "ERR"};return "OK"}
func emit(op,input,expected string){fmt.Printf("%s\t%s\t%s\n",op,input,expected)}
func main(){
 if norm.Version!="15.0.0"{panic(norm.Version)}
 if len(os.Args)!=3{panic("usage: oracle paths_spec.tsv scalar_output.bin")}
 geometry(); trailers(); tails(); paths(os.Args[1],os.Args[2]);
}
func geometry(){
 for _,q:=range []uint32{1,2,16,1024,0x100000}{
  s:=wire.FrameSize(q); emit("parity",fmt.Sprint(q),fmt.Sprint(wire.ParityShardLen(q)))
  vals:=[]uint64{0,1,7,8,116,124,s-124,s-116,s-115,s,s+1,0xffffffff,0xffffffffffffffff};
  for _,d:=range vals{for _,p:=range vals{l,e:=wire.ComputeLayout(q,d,p);v:="ERR";if e==nil{v=fmt.Sprintf("%d,%d,%d,%d,%d,%d,%d",l.FrameSize,l.PayloadStart,l.PayloadEnd,l.PaddingLen,l.PreTrailerStart,l.PreTrailerLen,l.TrailerStart)};emit("layout",fmt.Sprintf("%d,%d,%d",q,d,p),v)}}
  aligned:=(uint64(0xffffffffffffffff)-64)/4096*4096+64
  for _,off:=range []uint64{0,63,64,65,4096,4160,aligned,0xffffffffffffffff}{for _,limit:=range []uint64{0,64,s+63,s+64,s+65,0xffffffffffffffff}{n,e:=wire.FrameEnd(off,q,limit);v:="ERR";if e==nil{v=fmt.Sprint(n)};emit("end",fmt.Sprintf("%d,%d,%d",off,q,limit),v)}}
  h:=wire.ArchiveHeader{Mode:wire.ModeFixed,HashID:1,BlobCount:1,MaxFrameQuanta:q}
  for _,n:=range []uint64{0,1,2,0xffffffff,0xffffffffffffffff/s,0xffffffffffffffff/s+1,0xffffffffffffffff}{o,e:=wire.FixedSlotOffset(n,&h);v:="ERR";if e==nil{v=fmt.Sprint(o)};emit("slot",fmt.Sprintf("%d,%d",q,n),v)}
 }
}
func trailers(){
 for _,mode:=range []wire.FrameSizeMode{0,1}{for _,enc:=range []uint8{0,1}{for _,parity:=range []wire.ParityScheme{0,1,2}{
  h:=wire.ArchiveHeader{Mode:mode,HashID:1,BlobCount:3,MaxFrameQuanta:2,Flags:enc,ParityScheme:parity};if parity!=0{h.ParityK=2;h.ParityM=1;if parity==2{h.ParityM=2}}
  hb,e:=h.AppendBinary(nil);must(e);q:=uint32(1);if mode==1{q=2};p:=wire.FramePrefix{FrameQuanta:q}
  for _,kind:=range []wire.BlockType{0,1,2}{
   t:=wire.MasterTrailer{HashID:1,BlockType:kind,FrameQuanta:q,DataLen:9+uint32(enc)*28}
   if kind==0{t.ObjectID[0]=1;t.LogicalLength=9};if kind==1{t.DataLen=uint32(wire.ParityShardLen(q))}
   if parity!=0{t.GroupID=1;t.GroupK=h.ParityK;t.GroupM=h.ParityM;if kind==1{t.GroupIndex=t.GroupK}}
   b,e:=t.AppendBinary(nil);must(e)
   // Exhaustively mutate single bits; CRC validation is separately exercised by tails.
   for pos:=range b{for bit:=0;bit<8;bit++{x:=append([]byte(nil),b...);x[pos]^=1<<bit;v,e:=wire.DecodeMasterTrailer(x);if e==nil{e=wire.ValidateTrailer(&v,&h,p)};emit("trailer_context",fmt.Sprintf("%x,%d,%x",hb,q,x),verdict(e))}}
   emit("trailer_context",fmt.Sprintf("%x,%d,%x",hb,q,b),verdict(wire.ValidateTrailer(&t,&h,p)))
  }
 }}}
}
func tails(){
 t:=wire.MasterTrailer{HashID:1,BlockType:1,FrameQuanta:1,DataLen:3972,GroupID:1,GroupIndex:1,GroupK:1,GroupM:1}
 b,e:=t.AppendBinary(nil);must(e);tail:=make([]byte,108);copy(tail[12:],b);binary.LittleEndian.PutUint32(tail[8:12],8);binary.LittleEndian.PutUint32(tail[4:8],wire.OuterCRC(tail[:4],8,tail[12:]));
 run:=func(x []byte,size uint64){v,e:=wire.DecodeTail(x,size);s:="ERR";if e==nil{out,e:=v.Trailer.AppendBinary(nil);must(e);s=fmt.Sprintf("%x,%x",v.Body,out)};emit("tail",fmt.Sprintf("%d,%x",size,x),s)}
 for n:=0;n<=len(tail);n++{run(tail[len(tail)-n:],4096)}
 for i:=range tail{for bit:=0;bit<8;bit++{x:=append([]byte(nil),tail...);x[i]^=1<<bit;run(x,4096);if i>=12{binary.LittleEndian.PutUint32(x[4:8],wire.OuterCRC(x[:4],8,x[12:]));run(x,4096)}}}
 for _,size:=range []uint64{0,1,4095,4096,4097,8192,0x100000000}{run(tail,size)}
}
func entriesValid(b []byte) bool {
 e:=wire.Entry{Path:string(b),Offset:123,Length:456,FileVer:789}
 // Construct entry bytes independently of production AppendEntries.
 raw:=[]byte{1,0,0,0};raw=binary.AppendUvarint(raw,uint64(len(b)));raw=append(raw,b...);raw=binary.LittleEndian.AppendUint64(raw,123);raw=binary.LittleEndian.AppendUint64(raw,456);raw=binary.LittleEndian.AppendUint64(raw,789)
 got,err:=wire.DecodeEntries(raw);encoded,err2:=wire.AppendEntries(nil,[]wire.Entry{e});if (err==nil)!=(err2==nil){panic("entry encode/decode validity differs")};if err==nil{if len(got)!=1||got[0]!=e||string(encoded)!=string(raw){panic("entry encoding mismatch")};return true};return false
}
func paths(path,scalarOut string){
 f,e:=os.Open(path);must(e);defer f.Close();sc:=bufio.NewScanner(f);sc.Buffer(make([]byte,4096),65536)
 for sc.Scan(){a:=strings.SplitN(sc.Text(),"\t",2);b,e:=hex.DecodeString(a[1]);must(e);ok:=canonpath.Validate(string(b))==nil;if entriesValid(b)!=ok{panic("path/entry validity differs")};v:="ERR";if ok{v="OK"};emit("path",a[1],v)};must(sc.Err())
 bitmap:=make([]byte,0x110000/8);for cp:=0;cp<0x110000;cp++{if !utf8.ValidRune(rune(cp)){continue};if canonpath.Validate(string(rune(cp)))==nil{bitmap[cp/8]|=1<<uint(cp%8)}};must(os.WriteFile(scalarOut,bitmap,0600))
}
