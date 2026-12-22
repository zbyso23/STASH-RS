#!/usr/bin/env bash
# Wall time, CPU time and peak memory of the CLI, Rust against Go, on one large
# file and many small ones. usage: STASH_GO=... [STASH_RS=...] bench-cli.sh <new dir>
# BIG=<bytes> (600000000), FILES=<number> (20000), PROFILES="fast|baseline|..."
set -eu; G=${STASH_GO:?}; HERE=$(cd "$(dirname "$0")" && pwd); R=${STASH_RS:-$HERE/../target/release/stash-rs}
OUT=$1; mkdir "$OUT"; cd "$OUT"; IFS='|' read -ra P <<< "${PROFILES:-fast|secure|baseline|fast -parity xor -k 3}"
head -c "${BIG:-600000000}" /dev/urandom > big
python3 - "${FILES:-20000}" <<'PY'
import os, random, sys
random.seed(1)
words = [bytes(random.choices(b"abcdefghijklmnop ", k=9)) for _ in range(500)]
for i in range(int(sys.argv[1])):
    d = f"many/{i % 50}"; os.makedirs(d, exist_ok=True)
    with open(f"{d}/{i}", "wb") as f: f.write(b"".join(random.choices(words, k=random.randint(1, 900))))
PY
n=0; for p in "${P[@]}"; do for x in "go $G" "rs $R"; do n=$((n+1)); a=a$n; X=${x#* }
  if [[ $p == secure* ]]; then STASH_KEY=$(printf '%064x' 5); export STASH_KEY; else unset STASH_KEY; fi
  # shellcheck disable=SC2086
  "$X" create -profile $p -blobs 4 $a > /dev/null
  while read -r name args; do
    r=$("$HERE/measure.py" timeout 300 "$X" $args 2>&1 >/dev/null | tail -1); printf '%-24s %-12s %s %s\n' "$p" "$name" "${x%% *}" "${r%% exit*}"
  done <<< "put-big put -q $a big
get-big get $a big
put-many put -q $a many
verify verify $a
export export $a e$n
recover recover $a
compact compact $a"
done; done
