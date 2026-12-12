#!/usr/bin/env bash
# CLI-vs-CLI differential: Go `stash` and `stash-rs` alternate on one archive.
# usage: cli-diff.sh <outdir> <datadir>   (STASH_GO, STASH_RS env: binaries)
set -u
G=${STASH_GO:?set STASH_GO}; R=${STASH_RS:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/stash-rs}
OUT=$1; DATA=$(realpath "$2"); rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"; KEY=$(printf '%064x' 0xc0ffee); echo $KEY > key.hex
res=results.tsv; : > $res
cmp_out(){ # label cmd... : run both binaries with the same args, compare stdout+exit
  local label=$1; shift
  "$G" "$@" > go.out 2>go.err; local ge=$?; "$R" "$@" > rs.out 2>rs.err; local re=$?
  if [[ $ge == $re ]] && diff -q go.out rs.out >/dev/null; then return 0; fi
  echo "    $label: go=$ge rs=$re $(diff go.out rs.out | head -4 | tr '\n' '|' | cut -c1-200) $(head -c 150 rs.err | tr '\n' ' ')" >> detail.txt; return 1
}
tree(){ (cd "$1" && find . -type f | LC_ALL=C sort | while read -r f; do echo "$(sha256sum "$f" | cut -c1-16) $f"; done); }
scenario(){ local name=$1 creator=$2; shift 2; local a=$OUT/a-$name; local ok=1; : > detail.txt
  if [[ "$*" == *secure* || "$*" == *key* ]]; then export STASH_KEY=$KEY; else unset STASH_KEY; fi
  "$creator" create "$@" "$a" > create.out 2>&1 || { echo -e "$name\tCREATE-FAIL\t$(tail -1 create.out)" >> $res; return; }
  "$G" put -q "$a" "$DATA/sub" >/dev/null 2>&1 || { ok=0; echo "    go put failed" >> detail.txt; }
  "$R" put -q -prefix rs/ "$a" "$DATA/medium.bin" "$DATA/text.txt" "$DATA/empty.txt" >/dev/null 2>rs.err || { ok=0; echo "    rs put failed: $(cat rs.err)" >> detail.txt; }
  printf 'from stdin\n' | "$R" put -q -as std/in.txt "$a" - >/dev/null 2>&1 || { ok=0; echo "    rs put stdin failed" >> detail.txt; }
  "$R" put -q -as sub/s1.txt "$a" "$DATA/sub/s2.txt" >/dev/null 2>&1 || ok=0
  cmp_out info-1 info "$a" || { sed -i 's/^archive id.*//' go.out rs.out; diff -q go.out rs.out >/dev/null || ok=0; }
  cmp_out ls ls "$a" || ok=0; cmp_out ls-l ls -l "$a" || ok=0; cmp_out ls-prefix ls "$a" rs/ || ok=0
  cmp_out stat stat "$a" sub/s1.txt rs/text.txt || ok=0
  "$G" get "$a" rs/text.txt > g1; "$R" get "$a" sub/s3.txt > r1; cmp -s g1 "$DATA/text.txt" && cmp -s r1 "$DATA/sub/s3.txt" || { ok=0; echo "    get mismatch" >> detail.txt; }
  "$G" rm "$a" sub/s4.txt >/dev/null 2>&1; "$R" rm "$a" sub/s5.txt rs/empty.txt 2>rs.err || { ok=0; echo "    rs rm: $(cat rs.err)" >> detail.txt; }
  "$G" verify "$a" > gv.out 2>&1 || { ok=0; echo "    go verify after mixed writes: $(tail -2 gv.out|tr '\n' ' ')" >> detail.txt; }
  "$R" verify "$a" > rv.out 2>&1 || { ok=0; echo "    rs verify: $(tail -3 rv.out|tr '\n' ' ')" >> detail.txt; }
  rm -rf eg er; "$G" export "$a" eg 2>/dev/null; "$R" export "$a" er 2>/dev/null; [[ "$(tree eg)" == "$(tree er)" ]] || { ok=0; echo "    export trees differ" >> detail.txt; }
  "$R" compact "$a" >/dev/null 2>rs.err || { ok=0; echo "    rs compact: $(cat rs.err)" >> detail.txt; }
  "$G" verify "$a" > gv.out 2>&1 || { ok=0; echo "    go verify after rs compact: $(tail -2 gv.out|tr '\n' ' ')" >> detail.txt; }
  "$G" put -q -as after/go.txt "$a" "$DATA/sub/s6.txt" >/dev/null 2>&1 || { ok=0; echo "    go put after rs compact failed" >> detail.txt; }
  "$G" compact "$a" >/dev/null 2>&1 || { ok=0; echo "    go compact failed" >> detail.txt; }
  "$R" put -q -as after/rs.txt "$a" "$DATA/sub/s7.txt" >/dev/null 2>rs.err || { ok=0; echo "    rs put after go compact: $(cat rs.err)" >> detail.txt; }
  "$R" verify "$a" > rv.out 2>&1 || { ok=0; echo "    rs verify after go compact: $(tail -3 rv.out|tr '\n' ' ')" >> detail.txt; }
  "$G" verify "$a" > gv.out 2>&1 || { ok=0; echo "    go verify final: $(tail -2 gv.out|tr '\n' ' ')" >> detail.txt; }
  cmp_out ls-final ls -l "$a" || ok=0
  rm -rf eg er; "$G" export "$a" eg 2>/dev/null; "$R" export "$a" er 2>/dev/null; [[ "$(tree eg)" == "$(tree er)" ]] || { ok=0; echo "    final export trees differ" >> detail.txt; }
  "$R" compact -keep-old "$a" >/dev/null 2>&1 && "$R" gc "$a" > gc.out 2>&1 && "$G" verify "$a" >/dev/null 2>&1 || { ok=0; echo "    rs compact -keep-old / gc / go verify: $(cat gc.out 2>/dev/null)" >> detail.txt; }
  if [[ $ok == 1 ]]; then echo -e "$name\tPASS" >> $res; else echo -e "$name\tFAIL" >> $res; cat detail.txt >> $res; fi
}
for creator in "$G" "$R"; do c=$([[ $creator == "$G" ]] && echo go || echo rs)
  scenario $c-default $creator
  scenario $c-baseline-b1 $creator -profile baseline -blobs 1
  scenario $c-fast-64k $creator -profile fast -frame-size 64K
  scenario $c-secure-xor $creator -profile secure -key-file "$OUT/key.hex" -blobs 3 -parity xor -k 2 -frame-size 64K
  scenario $c-fast-rs-fixed $creator -profile fast -blobs 4 -parity rs -k 2 -m 2 -mode fixed -frame-size 64K
  scenario $c-blake3-dense $creator -hash blake3 -compression zstd-dense -blobs 2
  scenario $c-key-zstd-rsnt $creator -key-file "$OUT/key.hex" -compression zstd -blobs 2 -parity rs -k 4 -m 2 -frame-size 64K
done
echo DONE >> $res
