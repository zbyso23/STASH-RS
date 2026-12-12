#!/usr/bin/env bash
# Mixed-writer: Go create -> Rust mutate -> Go verify, Go put -> Rust dump vs Go export
set -u; S=${STASH_GO:?set STASH_GO}; M=${STASH_RS_EXAMPLES:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/examples}/interop_mutate; RS=${STASH_RS_EXAMPLES:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/examples}/interop_dump
OUT=$1; DATA=$2; rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"; KEY=$(printf '%064x' 0x5eed); res=results.tsv; : > $res
for prof in baseline fast secure; do for lay in "-blobs 1" "-blobs 3 -parity xor -k 2" "-blobs 2 -parity rs -k 4 -m 2" "-blobs 4 -parity rs -k 2 -m 2 -mode fixed"; do for rc in 0 1; do
 n="$prof$(echo $lay | tr -d ' -')$([[ $rc == 1 ]] && echo -rcompact)"; if [[ $rc == 1 ]]; then export INTEROP_COMPACT=1; else unset INTEROP_COMPACT; fi; a="$OUT/arc-$n"; if [[ $prof == secure ]]; then export STASH_KEY=$KEY; else unset STASH_KEY; fi
 { $S create -profile $prof $lay -frame-size 64K "$a" && (cd $DATA && $S put "$a" .); } > log-$n.txt 2>&1
 $M auto "$a" rust/added.bin sub/s3.txt $KEY >> log-$n.txt 2>&1; mr=$?
 $S verify "$a" >> log-$n.txt 2>&1; v1=$?
 (cd $DATA && $S put "$a" sub/s4.txt) >> log-$n.txt 2>&1; gp=$?
 $S verify "$a" >> log-$n.txt 2>&1; v2=$?
 $RS "$a" auto $KEY | LC_ALL=C sort -t$'\t' -k3 > rs-$n.tsv; rr=$?
 rm -rf exp-$n; $S export "$a" exp-$n >/dev/null 2>&1; (cd exp-$n && find . -type f | sed 's|^\./||' | while read -r f; do printf "%s\t%s\t%s\n" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done) | LC_ALL=C sort -t$'\t' -k3 > go-$n.tsv
 d=same; diff -q go-$n.tsv rs-$n.tsv >/dev/null || d=DIFF
 echo -e "$n\trust-mutate=$mr go-verify=$v1 go-put=$gp go-verify2=$v2 rs-read=$rr cmp=$d\t$(grep -iE 'error|fail|stash ' log-$n.txt | grep -v '^stored' | head -2 | tr '\n' ' ' | cut -c1-250)" >> $res
done; done; done
