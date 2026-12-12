package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"time"
)

var sink []byte
var sum [32]byte

func measure(f func(), n int) float64 {
	for i := 0; i < n; i++ {
		f()
	}
	t := make([]float64, 5)
	for j := range t {
		s := time.Now()
		for i := 0; i < n; i++ {
			f()
		}
		t[j] = float64(time.Since(s).Nanoseconds()) / float64(n)
	}
	sort.Float64s(t)
	return t[2]
}
func main() {
	fmt.Println("operation,size,ns_per_op")
	key := make([]byte, 32)
	for i := range key {
		key[i] = 7
	}
	aad := []byte("benchmark")
	for _, size := range []int{4096, 65536} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte((i*17 + i/97) % 256)
		}
		n := 1000
		if size == 65536 {
			n = 200
		}
		block, _ := aes.NewCipher(key)
		g, _ := cipher.NewGCM(block)
		nonce := make([]byte, 12)
		for i := range nonce {
			nonce[i] = 255
		}
		stored := g.Seal(append([]byte{}, nonce...), nonce, data, aad)
		var seq uint64
		ops := []struct {
			name string
			f    func()
		}{{"sha256", func() { sum = sha256.Sum256(data) }}, {"hmac", func() { h := hmac.New(sha256.New, key); h.Write(data); sink = h.Sum(nil) }}, {"gcm_seal", func() {
			seq++
			var nonce [12]byte
			binary.LittleEndian.PutUint64(nonce[:], seq)
			b, _ := aes.NewCipher(key)
			a, _ := cipher.NewGCM(b)
			sink = a.Seal(append([]byte{}, nonce[:]...), nonce[:], data, aad)
		}}, {"gcm_open", func() {
			b, _ := aes.NewCipher(key)
			a, _ := cipher.NewGCM(b)
			var e error
			sink, e = a.Open(nil, stored[:12], stored[12:], aad)
			if e != nil {
				panic(e)
			}
		}}}
		for _, o := range ops {
			fmt.Printf("%s,%d,%.2f\n", o.name, size, measure(o.f, n))
		}
	}
}
