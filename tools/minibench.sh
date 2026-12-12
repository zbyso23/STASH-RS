#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source_zip=$(realpath "${1:?Usage: tools/minibench.sh STASH-master.zip}")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
unzip -q "$source_zip" -d "$tmp/original"
mkdir -p "$tmp/module/internal/wire" "$tmp/module/internal/checked" "$tmp/module/cmd/bench"
for f in consts errors crc header prefix leb128 geometry; do cp "$tmp/original/STASH-master/internal/wire/$f.go" "$tmp/module/internal/wire/"; done
cp "$tmp/original/STASH-master/internal/checked/checked.go" "$tmp/module/internal/checked/"
cp tools/minibench-go/main.go "$tmp/module/cmd/bench/"
printf 'module stash\n\ngo 1.23\n' > "$tmp/module/go.mod"
(cd "$tmp/module"; GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -o "$tmp/go-bench" ./cmd/bench)
cargo build --offline --release --example minibench --target-dir "$tmp/rust-target"
rb=$(find "$tmp/rust-target" -type f -name minibench -executable | head -1)
runner=(); if [[ -n "${BENCH_CPU:-}" ]]; then runner=(taskset -c "$BENCH_CPU"); fi
{ rustc --version; go version; uname -m; grep -m1 'model name' /proc/cpuinfo; echo "BENCH_CPU=${BENCH_CPU:-unpinned}"; } > reports/minibench-environment.txt
printf 'operation\titerations\tbytes\tmedian_ns\tmin_ns\tmax_ns\tchecksum\n' > reports/minibench-go.tsv
GOMAXPROCS=1 "${runner[@]}" "$tmp/go-bench" >> reports/minibench-go.tsv
printf 'operation\titerations\tbytes\tmedian_ns\tmin_ns\tmax_ns\tchecksum\n' > reports/minibench-rust.tsv
"${runner[@]}" "$rb" >> reports/minibench-rust.tsv
python3 - <<'PY'
import csv
from pathlib import Path
r=list(csv.DictReader(open('reports/minibench-rust.tsv'),delimiter='\t'));g=list(csv.DictReader(open('reports/minibench-go.tsv'),delimiter='\t'))
assert len(r)==len(g)==7
lines=['operation\tgo_ns\trust_ns\trust_over_go\tchecksum_match']
for a,b in zip(g,r):
 assert all(a[k]==b[k] for k in ['operation','iterations','bytes','checksum'])
 lines.append(f"{a['operation']}\t{a['median_ns']}\t{b['median_ns']}\t{float(b['median_ns'])/float(a['median_ns']):.3f}\ttrue")
Path('reports/minibench-comparison.tsv').write_text('\n'.join(lines)+'\n');print('\n'.join(lines))
PY
