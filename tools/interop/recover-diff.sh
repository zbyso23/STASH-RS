#!/usr/bin/env bash
# recover/salvage differential: Go `stash` vs `stash-rs` on identical damaged copies.
set -u; G=${STASH_GO:?}; R=${STASH_RS:-$(cd "$(dirname "$0")/../.." && pwd)/target/release/stash-rs}
OUT=$1; DATA=$(realpath "$2"); rm -rf "$OUT"; mkdir -p "$OUT"; cd "$OUT"; KEY=$(printf '%064x' 0xfeed); res=results.tsv; : > $res
tree(){ (cd "$1" 2>/dev/null && find . -type f | LC_ALL=C sort | while read -r f; do echo "$(sha256sum "$f" | cut -c1-16) $f"; done); }
blob(){ echo $1/generation-0000000000000000/frames/blob-0$2.stash; }
for cfg in "fast:-profile fast -blobs 2 -frame-size 64K" "base-xor:-profile baseline -blobs 3 -parity xor -k 2 -frame-size 64K" "secure-rs:-profile secure -blobs 4 -parity rs -k 2 -m 2 -frame-size 64K" "custom-1:-hash blake3 -compression zstd -blobs 1 -frame-size 64K"; do n=${cfg%%:*}; fl=${cfg#*:}
 [[ $n == secure* ]] && export STASH_KEY=$KEY || unset STASH_KEY
 for dmg in none flip-payload truncate-tail delete-blob torn-manifest garbage-manifest delete-root keyless; do
  rm -rf src; "$G" create $fl src >/dev/null 2>&1; "$G" put -q src "$DATA/sub" "$DATA/medium.bin" "$DATA/text.txt" >/dev/null 2>&1; "$G" rm src sub/s2.txt >/dev/null 2>&1; (cd $DATA && "$G" put -q -as sub/s1.txt src/../src text.txt) >/dev/null 2>&1
  case $dmg in
   flip-payload) printf '\xff\xff' | dd of=$(blob src 0) bs=1 seek=$((64+300)) conv=notrunc 2>/dev/null;;
   truncate-tail) sz=$(stat -c %s $(blob src 0)); truncate -s $((sz-70000)) $(blob src 0);;
   delete-blob) rm -f $(blob src 1) $(blob src 0 | sed 's/blob-00/blob-01/');;
   torn-manifest) printf '{"seq":"9' >> src/generation-0000000000000000/manifest.jsonl;;
   garbage-manifest) sz=$(stat -c %s src/generation-0000000000000000/manifest.jsonl); printf 'XXXXXXXX' | dd of=src/generation-0000000000000000/manifest.jsonl bs=1 seek=$((sz/2)) conv=notrunc 2>/dev/null;;
   delete-root) rm -f src/root.current;;
   keyless) ;;
  esac
  cp -a src srcR
  if [[ $dmg == keyless ]]; then [[ $n == secure* ]] || { rm -rf srcR; continue; }; ( unset STASH_KEY; "$G" recover src > g.out 2>g.err; echo $? > g.rc; "$R" recover srcR > r.out 2>r.err; echo $? > r.rc ); ge=$(cat g.rc); re=$(cat r.rc)
  else "$G" recover src > g.out 2>g.err; ge=$?; "$R" recover srcR > r.out 2>r.err; re=$?; fi
  out=SAME; diff -q g.out r.out >/dev/null || out=DIFF
  sal=-; if [[ $dmg != keyless ]]; then rm -rf gs rs; "$G" salvage src gs > gs.out 2>&1; gse=$?; "$R" salvage srcR rs > rs.out 2>&1; rse=$?
    "$G" verify rs >/dev/null 2>&1; gv=$?; rm -rf eg er; "$G" export gs eg >/dev/null 2>&1; "$G" export rs er >/dev/null 2>&1
    [[ "$(tree eg)" == "$(tree er)" ]] && t=same || t=DIFF; sal="go=$gse rs=$rse goverify(rs)=$gv tree=$t"; fi
  echo -e "$n\t$dmg\trecover go=$ge rs=$re out=$out\tsalvage $sal" >> $res
  if [[ $out == DIFF ]]; then echo "--- $n $dmg"; diff g.out r.out | head -12; fi >> diffs.txt
  rm -rf srcR
 done; done
