#!/usr/bin/env bash
# Go-writes / Rust-reads interop matrix. usage: go2rs.sh <outdir>
set -u
S=${STASH_GO:?set STASH_GO to the Go stash binary}
RS=${STASH_RS_EXAMPLES:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/examples}/interop_dump
OUT=$1; rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"
KEY=$(printf '%064x' 0x5eed); echo $KEY > key.hex
# dataset
mkdir -p data/sub/deep; head -c 300000 /dev/urandom > data/medium.bin; head -c 9500000 /dev/urandom > data/large.bin
yes "compressible line of text" | head -c 2000000 > data/text.txt; : > data/empty.txt
for i in $(seq 1 40); do echo "small file $i" > data/sub/s$i.txt; done; echo "deep" > data/sub/deep/x.txt; printf 'caf\xc3\xa9' > "data/sub/žluťoučký kůň.txt"
printf "%s\n" config result > /dev/null
res=results.tsv; : > $res
run(){ # name, create-flags, ops, rsprofile
  local name=$1 flags=$2 ops=$3 prof=$4 a="$OUT/arc-$1"
  if [[ $prof == secure ]]; then export STASH_KEY=$KEY; else unset STASH_KEY; fi
  { $S create $flags "$a" && (cd data && $S put "$a" .) ; } > "log-$name.txt" 2>&1 || { echo -e "$name\tGO-CREATE-FAIL" >> $res; return; }
  case $ops in
   *mut*) (head -c 5000 /dev/urandom > /tmp/m.bin; cp /tmp/m.bin data/sub/s1.txt; cd data && $S put "$a" sub/s1.txt; $S rm "$a" sub/s2.txt medium.bin) >> "log-$name.txt" 2>&1;;
  esac
  case $ops in *compact*) $S compact "$a" >> "log-$name.txt" 2>&1 || { echo -e "$name\tGO-COMPACT-FAIL" >> $res; return; };; esac
  $S verify "$a" >> "log-$name.txt" 2>&1 || echo "GO VERIFY FAIL" >> "log-$name.txt"
  rm -rf "exp-$name"; $S export "$a" "exp-$name" >> "log-$name.txt" 2>&1
  (cd "exp-$name" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do printf "%s\t%s\t%s\n" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done) | LC_ALL=C sort -t$'\t' -k3 > "go-$name.tsv"
  timeout 300 $RS "$a" auto $KEY > "rs-raw-$name.tsv" 2>&1; local rc=$?
  LC_ALL=C sort -t$'\t' -k3 "rs-raw-$name.tsv" > "rs-$name.tsv"
  if [[ $rc -eq 0 ]] && diff -q "go-$name.tsv" "rs-$name.tsv" >/dev/null; then echo -e "$name\tPASS\t$(wc -l < go-$name.tsv) objects" >> $res
  else echo -e "$name\tFAIL(rc=$rc)\t$(head -c 200 rs-raw-$name.tsv | tr '\n\t' '  ')" >> $res; fi
}
for prof in baseline fast secure; do
for blobs in 1 2 4; do
  for par in none xor rs; do
   [[ $blobs == 1 && $par != none ]] && continue
   pf=""; [[ $par == xor ]] && pf="-parity xor -k 3"; [[ $par == rs ]] && pf="-parity rs -k 4 -m 2"
   for mode in variable fixed; do
    run "$prof-b$blobs-$par-$mode" "-profile $prof -blobs $blobs $pf -mode $mode -frame-size 64K" plain $prof
   done
  done
  run "$prof-b$blobs-mut" "-profile $prof -blobs $blobs" mut $prof
  run "$prof-b$blobs-mut-compact" "-profile $prof -blobs $blobs $( [[ $blobs -gt 1 ]] && echo -parity xor -k 3)" mut,compact $prof
 done
 run "$prof-4m-default" "-profile $prof" plain $prof
done
# non-profile custom combos (wire-legal, not named profiles)
run "custom-blake3-store" "-hash blake3 -blobs 1" plain baseline
run "custom-sha-zstd" "-compression zstd -blobs 1" plain fast
run "custom-blake3-dense" "-hash blake3 -compression zstd-dense -blobs 1" plain fast
run "custom-secure-zstd" "-hash sha256 -compression zstd-fast -blobs 1 -key-file $OUT/key.hex" plain secure
echo DONE >> $res
