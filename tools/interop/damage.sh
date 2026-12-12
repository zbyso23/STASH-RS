#!/usr/bin/env bash
# Damage-injection: Go `stash verify` vs `stash-rs verify` exit codes (0 ok, 3 damage, 1 error).
set -u; G=${STASH_GO:?}; R=${STASH_RS:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/stash-rs}
OUT=$1; DATA=$(realpath "$2"); rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"; KEY=$(printf '%064x' 0xbeef); res=results.tsv; : > $res
mk(){ rm -rf a; "$G" create "$@" a >/dev/null 2>&1 && "$G" put -q a "$DATA/sub" "$DATA/medium.bin" >/dev/null 2>&1; }
blob(){ echo a/generation-0000000000000000/frames/blob-0$1.stash; }
for cfg in "fast:-profile fast -blobs 2" "secure:-profile secure -blobs 3 -parity xor -k 2" "base-rs:-profile baseline -blobs 4 -parity rs -k 2 -m 2"; do n=${cfg%%:*}; fl=${cfg#*:}
 [[ $n == secure ]] && export STASH_KEY=$KEY || unset STASH_KEY
 for dmg in none flip-payload flip-trailer truncate-tail delete-blob zero-index torn-manifest; do
  mk $fl
  case $dmg in
   flip-payload) printf '\xff' | dd of=$(blob 0) bs=1 seek=$((64+200)) conv=notrunc 2>/dev/null;;
   flip-trailer) sz=$(stat -c %s $(blob 0)); printf '\x55' | dd of=$(blob 0) bs=1 seek=$((sz-40)) conv=notrunc 2>/dev/null;;
   truncate-tail) sz=$(stat -c %s $(blob 1)); truncate -s $((sz-5000)) $(blob 1);;
   delete-blob) rm $(blob 1);;
   zero-index) : > a/generation-0000000000000000/index/blob-00.idx;;
   torn-manifest) printf '{"seq":"77' >> a/generation-0000000000000000/manifest.jsonl;;
  esac
  cp -a a a2
  "$G" verify a > g.out 2>&1; ge=$?; "$R" verify a2 > r.out 2>&1; re=$?
  echo -e "$n\t$dmg\tgo=$ge\trs=$re\t$([[ $ge == $re ]] && echo SAME || echo DIFF)\t$(tail -1 r.out | cut -c1-120)" >> $res; rm -rf a2
 done; done
