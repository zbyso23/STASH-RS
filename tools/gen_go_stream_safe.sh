#!/usr/bin/env bash
# Rebuild the compatibility-only nonstarter counts from a locally bundled Go x/text.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
vend=${STASH_XTEXT_VENDOR:-$(go env GOROOT)/src/vendor}
ver=$(awk '/^# golang.org\/x\/text v/{print $3; exit}' "$vend/modules.txt")
[[ -n "$ver" ]]
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/unicode" "$tmp/cmd"
cp -a "$vend/golang.org/x/text/unicode/norm" "$tmp/unicode/"
cp -a "$vend/golang.org/x/text/transform" "$tmp/"
cp "$vend/golang.org/x/text/LICENSE" "$tmp/"
printf 'module golang.org/x/text\n\ngo 1.23\n' > "$tmp/go.mod"
cat > "$tmp/unicode/norm/stash_counts.go" <<'GO'
package norm
func StashCounts(r rune) (uint8,uint8) { p:=NFC.PropertiesString(string(r)); return p.nLeadingNonStarters(),p.nTrailingNonStarters() }
GO
cat > "$tmp/cmd/main.go" <<'GO'
package main
import("fmt";"golang.org/x/text/unicode/norm";"unicode/utf8")
func main(){fmt.Printf("// Generated from Go NFC stream-safe properties, Unicode %s.\n",norm.Version);fmt.Println("pub const GO_NONSTARTERS: &[(u32,u8,u8)] = &[");for r:=rune(0);r<=utf8.MaxRune;r++ {if !utf8.ValidRune(r){continue};a,b:=norm.StashCounts(r);if a!=0||b!=0{fmt.Printf("    (0x%X,%d,%d),\n",r,a,b)}};fmt.Println("]; ")}
GO
(cd "$tmp"; GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go run ./cmd) > "$tmp/out"
{ printf '// x/text %s; compatibility policy only; not normative STASH Unicode tables.\n' "$ver"; cat "$tmp/out"; } > "$root/src/go_stream_safe_tables.rs"
