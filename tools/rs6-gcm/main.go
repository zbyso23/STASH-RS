package main
import("crypto/aes";"crypto/cipher";"fmt")
func main(){var x uint64=123; gen:=func(n int)[]byte{b:=make([]byte,n);for i:=range b{x^=x<<13;x^=x>>7;x^=x<<17;b[i]=byte(x)};return b};for _,n:=range []int{0,1,15,16,17,31,32,63,64,65,127,128,255,256,1024,4096,65536}{for _,a:=range []int{0,1,15,16,17,64,111,255}{k:=gen(32);nonce:=gen(12);ad:=gen(a);p:=gen(n);b,_:=aes.NewCipher(k);g,_:=cipher.NewGCM(b);s:=g.Seal(append([]byte{},nonce...),nonce,p,ad);fmt.Printf("%x\t%x\t%x\t%x\t%x\n",k,nonce,ad,p,s)}}}
