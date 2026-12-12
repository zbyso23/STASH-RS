#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source_zip=$(realpath "${1:?Usage: tools/context-differential.sh STASH-master.zip}")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
unzip -q "$source_zip" -d "$tmp/original"
mkdir -p "$tmp/module/internal" "$tmp/module/cmd/oracle" "$tmp/module/xtext/unicode"
for d in wire checked canonpath; do cp -a "$tmp/original/STASH-master/internal/$d" "$tmp/module/internal/"; done
# Go's toolchain ships Unicode 15.0 normalization source, not the exact
# x/text v0.20.0 version declared by STASH. Keep this explicit in the logs.
groot=$(go env GOROOT)
vend=${STASH_XTEXT_VENDOR:-$groot/src/vendor}
cp -a "$vend/golang.org/x/text/unicode/norm" "$tmp/module/xtext/unicode/"
cp -a "$vend/golang.org/x/text/transform" "$tmp/module/xtext/"
cp "$vend/golang.org/x/text/LICENSE" "$tmp/module/xtext/"
ver=$(awk '/^# golang.org\/x\/text v/{print $3; exit}' "$vend/modules.txt")
[[ -n $ver ]] || { echo 'BLOCKED: Cannot identify bundled x/text version'; exit 1; }
echo "Go: $(go version); Unicode oracle dependency: x/text $ver (toolchain bundled, NOT exact original v0.20.0)"
printf 'module golang.org/x/text\n\ngo 1.23\n' > "$tmp/module/xtext/go.mod"
printf 'module stash\n\ngo 1.23\nrequire golang.org/x/text %s\nreplace golang.org/x/text => ./xtext\n' "$ver" > "$tmp/module/go.mod"
cp tools/context-oracle/main.go "$tmp/module/cmd/oracle/"
root=$PWD
(cd "$tmp/module"; export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off; go test -count=1 ./internal/wire ./internal/checked ./internal/canonpath; go run ./cmd/oracle "$root/tests/vectors/paths_spec.tsv" "$tmp/scalars.bin" > "$tmp/corpus.tsv")
if [[ ${REGENERATE:-0} == 1 ]]; then cp "$tmp/corpus.tsv" tests/vectors/go_context.tsv; cp "$tmp/scalars.bin" tests/vectors/go_scalars.bin; fi
cmp "$tmp/corpus.tsv" tests/vectors/go_context.tsv
cmp "$tmp/scalars.bin" tests/vectors/go_scalars.bin
cargo test --offline --test context_differential -- --nocapture
