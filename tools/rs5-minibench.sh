#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source_zip=$(realpath "$1")
project=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -q "$source_zip" -d "$work"
mkdir -p "$work/internal/"{parity,wire}
cp "$work/STASH-master/internal/parity/parity.go" "$work/internal/parity/"
cp "$work/STASH-master/internal/wire/"{consts,errors}.go "$work/internal/wire/"
cp tools/rs5-bench-go/main.go "$work/"
printf 'module stash\n\ngo 1.23\n' > "$work/go.mod"
mkdir -p reports
(cd "$work"; GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go run .) > reports/rs5k-bench-go.tsv
cargo run --offline --release --example rs5_minibench > reports/rs5k-bench-rust.tsv
paste reports/rs5k-bench-go.tsv reports/rs5k-bench-rust.tsv
