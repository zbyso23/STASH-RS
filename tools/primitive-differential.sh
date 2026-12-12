#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source_zip=$(realpath "${1:?Usage: tools/primitive-differential.sh STASH-master.zip [--generate]}")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
unzip -q "$source_zip" -d "$tmp/original"
mkdir -p "$tmp/module/internal/wire" "$tmp/module/internal/checked" "$tmp/module/cmd/oracle"
for f in consts errors crc header prefix leb128 geometry; do cp "$tmp/original/STASH-master/internal/wire/$f.go" "$tmp/module/internal/wire/"; done
cp "$tmp/original/STASH-master/internal/checked/checked.go" "$tmp/module/internal/checked/"
cp tools/primitive-oracle/main.go "$tmp/module/cmd/oracle/"
printf 'module stash\n\ngo 1.23\n' > "$tmp/module/go.mod"
(cd "$tmp/module"; GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go run ./cmd/oracle) > "$tmp/corpus.tsv"
if [[ ${2:-} == --generate ]]; then cp "$tmp/corpus.tsv" tests/vectors/go_primitives.tsv; else cmp "$tmp/corpus.tsv" tests/vectors/go_primitives.tsv; fi
cargo test --offline --test primitives
