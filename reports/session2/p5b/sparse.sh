#!/bin/bash
# sparse.sh <dir> [create flags]: Go creates, deletes; Go compacts copy a, Rust compacts copy b; compare
G=/home/claude/gobuild/stash; R=/home/claude/rs/stash-rs/target/debug/stash-rs; W=$1; shift
rm -rf $W; mkdir -p $W/src/d
for i in $(seq 1 12); do head -c $((i*${STEP:-5000}+${BASE:-100})) /dev/urandom > $W/src/d/f$i.bin; done
for i in $(seq 1 30); do echo "small object $i $(head -c 30 /dev/urandom | base64)" > $W/src/s$i.txt; done
[ -z "$NOKEY" ] && export STASH_KEY=$(printf '%064x' 0x5eed)
$G create $W/a "$@" >/dev/null || exit 1; (cd $W && /home/claude/gobuild/stashbatch a src) || exit 1
(cd $W && $G rm a src/d/f2.bin src/d/f3.bin src/d/f7.bin src/s1.txt src/s2.txt src/s5.txt src/s9.txt src/s10.txt src/s11.txt src/s12.txt)
if [ -n "$DMG" ]; then B=$(ls $W/a/generation-*/frames/blob-01.stash); python3 -c "
import os,sys;n='$B';s=os.path.getsize(n);f=open(n,'r+b');f.seek(s//2);b=bytearray(f.read(64));f.seek(s//2);f.write(bytes(x^0xA5 for x in b))"; fi
cp -a $W/a $W/b; cp -a $W/a $W/o
echo "go: $($G compact $W/a | tail -n +2 | head -1)"
echo "rs: $($R compact $W/b | tail -n +2 | head -1)"
for x in a b; do du -sb $W/$x/generation-* | awk '{printf "%s ", $1}'; $G verify $W/$x >/dev/null; gv=$?; $R verify $W/$x >/dev/null; echo "$x go-verify=$gv rs-verify=$?"; $G export $W/$x $W/x$x >/dev/null; done
diff -r $W/xa $W/xb >/dev/null && echo "export identical" || echo "EXPORT DIFF"
# second round by the other implementation
$R compact $W/a >/dev/null && $G compact $W/b >/dev/null && $G verify $W/a >/dev/null && $R verify $W/b >/dev/null && echo "cross recompact ok" || echo "CROSS FAIL"
