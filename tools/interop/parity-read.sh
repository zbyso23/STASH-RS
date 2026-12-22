#!/usr/bin/env bash
# Reads of damaged parity archives, Go vs Rust: per object the exit code and
# content of `get`, and the versions/groups/result lines of `verify`.
# usage: STASH_GO=... [STASH_RS=...] parity-read.sh <outdir>
set -u; G=${STASH_GO:?}; R=${STASH_RS:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/stash-rs}
OUT=$1; rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT" || exit 1; res=results.tsv; : > $res; bad=0
mkdir src; for i in 1 2 3 4 5 6; do head -c $((i*700)) /dev/urandom > src/s$i; done; for n in 0 30000 90000 200000; do head -c $n /dev/urandom > src/b$n; done
# b0 is empty. Go does not check the frame of an empty object: when it is lost, Go
# calls its group "not referenced" and Rust reports it (patches/go/0003). EMPTY=0
# leaves b0 out; then `verify` must agree in every case.
[[ ${EMPTY:-1} == 0 ]] && rm src/b0
reads(){ for p in $(cd src && ls); do "$1" get "$2" "src/$p" > o 2>/dev/null; echo "$p $? $(sha256sum < o)"; done; }
verdict(){ "$1" verify "$2" 2>/dev/null | grep -E '^(versions|groups|result)'; }
for cfg in "fast:-profile fast -blobs 3 -parity xor -k 2" "secure:-profile secure -blobs 3 -parity rs -k 4 -m 2" "base:-profile baseline -blobs 4 -parity rs -k 2 -m 2" "fixed:-profile secure -blobs 3 -parity xor -k 2 -mode fixed"; do
 n=${cfg%%:*}; unset STASH_KEY; case $n in secure|fixed) STASH_KEY=$(printf '%064x' 9); export STASH_KEY;; esac
 for w in go rs; do [[ $w == go ]] && W=$G || W=$R; rm -rf base; "$W" create ${cfg#*:} -frame-size 64K base >/dev/null && "$W" put -q base src >/dev/null 2>&1 || { echo "setup failed: $n $w"; exit 1; }
  for b in 0 1 01; do for d in flip zero truncate delete; do
   rm -rf a a2; cp -r base a
   for x in $(echo $b | fold -w1); do f=a/generation-0000000000000000/frames/blob-0$x.stash; s=$(stat -c %s $f)
    case $d in flip) for ((o=104;o<s;o+=4096)); do printf '\xa5' | dd of=$f bs=1 seek=$o conv=notrunc 2>/dev/null; done;; zero) truncate -s 64 $f; truncate -s $s $f;; truncate) truncate -s 64 $f;; delete) rm $f;; esac; done
   cp -r a a2; reads "$G" a > g.r; reads "$R" a2 > r.r; verdict "$G" a > g.v; verdict "$R" a2 > r.v
   cmp -s g.r r.r && c=SAME || { c=DIFF; bad=1; }; cmp -s g.v r.v && v=SAME || { v=DIFF; [[ ${EMPTY:-1} == 0 ]] && bad=1; }
   printf '%s\t%s\tblobs %s\t%s\treads %s\tverify %s\t%s\t%s\n' $n $w $b $d $c $v "$(grep -c ' 0 ' g.r)/$(grep -c ' 0 ' r.r)" "$( [[ $v == DIFF ]] && diff g.v r.v | tr '\n' ' ')" >> $res
  done; done; done; done
cut -f5,6 $res | sort | uniq -c; exit $bad
