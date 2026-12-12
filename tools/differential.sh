#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
source_zip=$(realpath "${1:?Usage: tools/differential.sh STASH-master.zip}")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
unzip -q "$source_zip" -d "$tmp/original"
mkdir -p "$tmp/module/internal/wire" "$tmp/module/internal/checked" "$tmp/module/cmd/oracle"
for f in consts errors crc header prefix leb128 geometry; do cp "$tmp/original/STASH-master/internal/wire/$f.go" "$tmp/module/internal/wire/"; done
cp "$tmp/original/STASH-master/internal/checked/checked.go" "$tmp/module/internal/checked/"
cp tools/oracle/main.go "$tmp/module/cmd/oracle/"
printf 'module stash\n\ngo 1.23\n' > "$tmp/module/go.mod"
(cd "$tmp/module"; GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go run ./cmd/oracle) > "$tmp/corpus.tsv"
cmp "$tmp/corpus.tsv" tests/vectors/go_wire.tsv
cargo test --offline --test differential
