#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v rustc >/dev/null
command -v cargo >/dev/null
rustc --version
cargo --version
for mode in debug release; do
    args=()
    if [[ "$mode" == release ]]; then args+=(--release); fi
    cargo test --offline -j 1 "${args[@]}" --features crypto-system,zstd-system
    cargo test --offline -j 1 "${args[@]}" --no-default-features
done
