package main
import("crypto/sha256";"fmt")
func main(){for n:=0;n<1024;n++{b:=make([]byte,n);for i:=range b{b[i]=byte(i*31+n*17)};fmt.Printf("%x\n",sha256.Sum256(b))}}
