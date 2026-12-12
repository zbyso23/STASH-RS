#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source_zip=$(realpath "$1")
project=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -q "$source_zip" -d "$work"
cd "$work"
mkdir -p internal/{parity,wire}
cp STASH-master/internal/parity/parity.go internal/parity/
cp STASH-master/internal/wire/{consts,errors}.go internal/wire/
cp "$project/tools/rs5-go/main.go" .
printf 'module stash\n\ngo 1.23\n' > go.mod
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go run . "$project/tests/vectors/rs5/cases.txt"
