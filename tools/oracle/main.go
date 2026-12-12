// Offline differential oracle: calls unmodified STASH Go wire primitives.
package main
import("fmt"; "encoding/binary"; "stash/internal/wire")
func emit(op string,b []byte, value string){fmt.Printf("%s\t%x\t%s\n",op,b,value)}
func main(){
 h:=wire.ArchiveHeader{HashID:1, BlobCount:2, MaxFrameQuanta:16}; hb,_:=h.AppendBinary(nil)
 for i:=0;i<65536;i++ {b:=[]byte{byte(i),byte(i>>8)}; n,k,e:=wire.DecodePathLen(b); v:="ERR";if e==nil{v=fmt.Sprintf("%d,%d",n,k)};emit("leb",b,v)}
 for i:=0;i<=4097;i++ {b,e:=wire.AppendPathLen(nil,i);v:="ERR";if e==nil{v=fmt.Sprintf("%x",b)};emit("lebenc",[]byte{byte(i),byte(i>>8)},v)}
 for i:=0;i<64;i++ {for j:=0;j<256;j++ {b:=append([]byte(nil),hb...);b[i]=byte(j);x,e:=wire.DecodeArchiveHeader(b);v:="ERR";if e==nil{out,e:=x.AppendBinary(nil);if e!=nil{panic(e)};v=fmt.Sprintf("%x",out)};emit("header",b,v)}}
 for _,mode:=range []byte{0,1}{h.Mode=wire.FrameSizeMode(mode);for _,q:=range []uint32{0,1,2,15,16,17,0x100000,0x100001,0xffffffff}{b:=make([]byte,16);copy(b,"STFR");binary.LittleEndian.PutUint32(b[4:],q);binary.LittleEndian.PutUint32(b[8:],wire.CRC32C(b[:8],b[12:]));p,e:=wire.DecodeFramePrefix(b,&h);v:="ERR";if e==nil{v=fmt.Sprint(p.FrameQuanta)};emit(fmt.Sprintf("prefix%d",mode),b,v)}}
 var state uint32=0x5a17;for n:=0;n<512;n++{b:=make([]byte,n);for i:=range b{state^=state<<13;state^=state>>17;state^=state<<5;b[i]=byte(state)};emit("crc",b,fmt.Sprintf("%08x",wire.CRC32C(b)))}
}
