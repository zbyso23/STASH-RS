#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOMAXPROCS=1
cargo build --offline --release --example rs6_minibench --features crypto-system,zstd-system
go build -o /tmp/stash-rs6-bench-$$ tools/rs6-bench-go/main.go
trap 'rm -f /tmp/stash-rs6-bench-$$' EXIT
cargo run --offline --release --example rs6_minibench --features crypto-system,zstd-system
/tmp/stash-rs6-bench-$$
