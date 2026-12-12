#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v rustc >/dev/null || ! command -v cargo >/dev/null; then
  echo 'BLOCKED: rustc/cargo unavailable; no Rust tests executed.' >&2
  exit 127
fi
rustc --version
cargo --version
cargo test --offline --all-targets
cargo test --offline --release --all-targets
cargo test --offline --doc
echo 'PASS: debug, release and doctests completed.'
