#!/usr/bin/env bash
# Build the Go reference CLI from public Git repositories (no module proxy).
# usage: build-go-git.sh <outdir>      then: export STASH_GO=<outdir>/stash
set -euo pipefail
mkdir -p "$1"; out=$(realpath "$1"); d=$out/deps; mkdir -p "$d"
get(){ [[ -d $d/$3 ]] || git -c advice.detachedHead=false clone -q --depth 1 -b "$2" "https://github.com/$1" "$d/$3"; }
get hanwen/go-fuse v2.7.2 fuse; get klauspost/compress v1.17.11 compress; get zeebo/blake3 v0.2.4 blake3
get golang/text v0.20.0 text; get klauspost/cpuid v2.0.12 cpuid
[[ -d $d/sys ]] || { git clone -q --filter=blob:none --no-checkout https://github.com/golang/sys "$d/sys"; git -C "$d/sys" -c advice.detachedHead=false checkout -q bc2c85ada10a; }
rm -rf "$out/src"; git clone -q "${STASH_GO_REPO:-https://github.com/zbyso23/STASH}" "$out/src"; cd "$out/src"
for r in github.com/hanwen/go-fuse/v2=fuse github.com/klauspost/compress=compress github.com/zeebo/blake3=blake3 golang.org/x/text=text golang.org/x/sys=sys github.com/klauspost/cpuid/v2=cpuid; do
  go mod edit -replace "${r%%=*}=$d/${r##*=}"
done
GOFLAGS=-mod=mod GOPROXY=off go build -o "$out/stash" ./cmd/stash
echo "built $out/stash from $(git rev-parse --short HEAD)"
