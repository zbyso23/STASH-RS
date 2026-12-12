#!/usr/bin/env bash
set -euo pipefail
source_zip=$(realpath "${1:?Usage: tools/verify-wire.sh STASH-master.zip}")
cd "$(dirname "$0")/.."
bash tools/test.sh
bash tools/differential.sh "$source_zip"
bash tools/primitive-differential.sh "$source_zip"
bash tools/record-differential.sh "$source_zip"
bash tools/context-differential.sh "$source_zip"
echo 'PASS: offline Rust regression and isolated Go oracle (documented NFC exception; not full archive conformance).'
