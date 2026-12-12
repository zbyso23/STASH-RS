#!/usr/bin/env bash
# Repairing compaction: Go `stash compact` vs `stash-rs compact` on identical damaged copies.
set -u; G=${STASH_GO:?}; R=${STASH_RS:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/stash-rs}
OUT=$1; DATA=$(realpath "$2"); rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"; KEY=$(printf '%064x' 7); res=results.tsv; : > $res
for prof in fast secure baseline; do [[ $prof == secure ]] && export STASH_KEY=$KEY || unset STASH_KEY
 for lay in "-blobs 3 -parity xor -k 2" "-blobs 4 -parity rs -k 2 -m 2 -mode fixed" "-blobs 2 -parity rs -k 4 -m 2"; do
  for dmg in none delete-blob delete-blob0 flip truncate; do
   rm -rf a b; "$G" create -profile $prof $lay -frame-size 64K a >/dev/null; "$G" put -q a "$DATA/sub" "$DATA/medium.bin" 2>/dev/null; B=a/generation-0000000000000000/frames
   case $dmg in delete-blob) rm $B/blob-01.stash;; delete-blob0) rm $B/blob-00.stash;; flip) printf '\xff\xff' | dd of=$B/blob-00.stash bs=1 seek=400 conv=notrunc 2>/dev/null;; truncate) sz=$(stat -c %s $B/blob-01.stash); truncate -s $((sz-30000)) $B/blob-01.stash;; esac
   cp -a a b; "$G" compact a >/dev/null 2>&1; ge=$?; "$R" compact b > r.out 2>&1; re=$?; "$G" verify b >/dev/null 2>&1; gv=$?
   rm -rf ea eb; "$G" export a ea >/dev/null 2>&1; "$G" export b eb >/dev/null 2>&1; d=$(diff -r ea eb >/dev/null && echo same || echo DIFF)
   st=DIFF; [[ $ge == $re && ( $ge != 0 || ( $gv == 0 && $d == same ) ) ]] && st=SAME
   echo -e "$prof ${lay// /} $dmg\tgo=$ge rs=$re go-verify(rs)=$gv content=$d\t$st\t$(grep -E 'frames copied|GC-blocked' r.out | head -1)" >> $res
  done; done; done
