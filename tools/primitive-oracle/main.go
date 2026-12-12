package main
import("fmt"; "math"; "stash/internal/checked"; "stash/internal/wire")
func emit(op string,a,b,c uint64,v uint64,e error){s:=fmt.Sprint(v);if e!=nil{s="ERR"};fmt.Printf("%s\t%d\t%d\t%d\t%s\n",op,a,b,c,s)}
func main(){
 vals:=[]uint64{0,1,2,math.MaxUint32,1<<32,math.MaxUint64/2,math.MaxUint64-1,math.MaxUint64}
 for _,a:=range vals{for _,b:=range vals{v,e:=checked.Add64(a,b);emit("add",a,b,0,v,e);v,e=checked.Sub64(a,b);emit("sub",a,b,0,v,e);v,e=checked.Mul64(a,b);emit("mul",a,b,0,v,e);for _,c:=range vals{v,e=checked.RangeEnd(a,b,c);emit("range",a,b,c,v,e);v,e=checked.Sum64(a,b,c);emit("sum",a,b,c,v,e)}}}
 for _,a:=range append(vals,math.MaxInt64,1<<63){v,e:=checked.ToInt(a);emit("int",a,0,0,uint64(v),e)}
 data:=make([]byte,1024);for i:=range data{data[i]=byte(i*37)};for i:=0;i<=len(data);i++{emit("crc",uint64(i),0,0,uint64(wire.CRC32C(data[:i],data[i:])),nil)}
}
