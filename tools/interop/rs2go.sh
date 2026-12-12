#!/usr/bin/env bash
# Rust-writes / Go-verifies-and-reads matrix. usage: rs2go.sh <outdir> <datadir>
set -u
S=${STASH_GO:?set STASH_GO to the Go stash binary}; W=${STASH_RS_EXAMPLES:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/examples}/interop_write; RS=${STASH_RS_EXAMPLES:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/examples}/interop_dump
OUT=$1; DATA=$2; rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"; KEY=$(printf '%064x' 0x5eed)
res=results.tsv; : > $res
run(){ local sc=$1 prof=${1%%-*} a="$OUT/arc-$1"
 if [[ $prof == secure || ( $prof == c* && ${prof:3:1} == 1 ) ]]; then export STASH_KEY=$KEY; else unset STASH_KEY; fi
 timeout 300 $W "$sc" "$a" "$DATA" $KEY > "log-$sc.txt" 2>&1 || { echo -e "$sc\tRS-WRITE-FAIL\t$(tail -c 200 log-$sc.txt|tr '\n' ' ')" >> $res; return; }
 timeout 300 $RS "$a" auto $KEY 2>&1 | LC_ALL=C sort -t$'\t' -k3 > "rs-$sc.tsv"
 local vr; timeout 300 $S verify "$a" >> "log-$sc.txt" 2>&1; vr=$?
 rm -rf "exp-$sc"; timeout 300 $S export "$a" "exp-$sc" >> "log-$sc.txt" 2>&1; local er=$?
 (cd "exp-$sc" 2>/dev/null && find . -type f | sed 's|^\./||' | while read -r f; do printf "%s\t%s\t%s\n" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done) | LC_ALL=C sort -t$'\t' -k3 > "go-$sc.tsv"
 local n; n=$(wc -l < rs-$sc.tsv)
 if [[ $vr -eq 0 && $er -eq 0 && $n -gt 0 ]] && diff -q "go-$sc.tsv" "rs-$sc.tsv" >/dev/null; then echo -e "$sc\tPASS\t$n objects" >> $res
 else echo -e "$sc\tFAIL(verify=$vr export=$er)\t$(grep -v '^$' log-$sc.txt | tail -2 | tr '\n\t' '  ' | cut -c1-260)" >> $res; fi
}
for p in baseline; do for k in b1 b4 linked packed; do run $p-$k; done; run $p-b1-mut; run $p-b4-mut; run $p-b1-mut-compact; run $p-b4-mut-compact; done
for p in pbaseline fast secure c100 c120 c131 c211 c101; do for k in b1 b4 linked xor rs packed; do run $p-$k; done; run $p-b1-mut; run $p-xor-mut; run $p-b1-mut-compact; run $p-xor-mut-compact; run $p-linked-mut; done
echo DONE >> $res
