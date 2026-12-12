#!/usr/bin/env bash
# Build the original Go `stash` CLI offline from the reference ZIP and the vendor ZIP.
# usage: build-go.sh <STASH-master.zip> <stash-vendor.zip> <outdir>
set -euo pipefail
ref=$(realpath "$1"); ven=$(realpath "$2"); out=$(realpath -m "$3"); mkdir -p "$out"; cd "$out"
rm -rf STASH-master; unzip -q "$ref"; cd STASH-master; unzip -q "$ven"
go build -mod=vendor -o "$out/stash" ./cmd/stash
echo "built $out/stash"; echo "export STASH_GO=$out/stash"
