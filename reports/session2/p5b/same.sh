#!/bin/bash
# same.sh <workdir> <damage: half|zero> [create flags]: Go-created damaged archive pruned by Go and by Rust; compare
G=/home/claude/gobuild/stash; R=/home/claude/rs/stash-rs/target/debug/stash-rs
W=$1; D=$2; shift 2
rm -rf "$W"; mkdir -p "$W/src/sub/deep"
printf 'hello\n' > $W/src/a.txt; : > $W/src/empty
python3 -c "import sys;sys.stdout.write('log line with words\n'*30000)" > $W/src/sub/text.log
head -c 400000 /dev/urandom > $W/src/sub/deep/rand
for i in 1 2 3 4 5 6 7 8; do head -c $((i*7000)) /dev/urandom > $W/src/sub/f$i.bin; done
for i in 1 2 3 4 5 6 7 8 9; do echo "small $i" > $W/src/sub/s$i.txt; done
[ -z "$NOKEY" ] && export STASH_KEY=$(printf '%064x' 0x5eed)
$G create $W/a -blobs ${BLOBS:-2} "$@" >/dev/null || exit 1
(cd $W && $G put a src >/dev/null) || exit 1
for bb in ${DB:-01}; do
B=$(ls $W/a/generation-*/frames/blob-$bb.stash)
python3 - "$B" $D <<'P'
import sys,os
n=sys.argv[1];s=os.path.getsize(n);f=open(n,'r+b')
if sys.argv[2]=='zero': f.seek(4096); f.write(b'\0'*(s-4096))
else:
  f.seek(s//2);b=bytearray(f.read(64));f.seek(s//2);f.write(bytes(x^0xA5 for x in b))
P
done
cp -a $W/a $W/b
NG=$($G compact $W/a 2>&1 | grep -o 'emergency-prune [0-9]*' | awk '{print $2}')
NR=$(STASH_RS_TRACE=1 $R compact $W/b 2>&1 | grep -o 'emergency-prune [0-9]*' | awk '{print $2}')
echo "lost: go=$NG rs=$NR"
[ -z "$NG" ] && { $G compact $W/a 2>&1 | tail -2; exit 1; }
$G compact $W/a -keep-old -emergency-prune $NG -operator ops -reason r | grep EMERG
$R compact $W/b -keep-old -emergency-prune ${NR:-0} -operator ops -reason r | grep EMERG
for x in a b; do
  for T in $G $R; do $T health $W/$x -v | sed '1s/, .* by/ by/' | sed 's/^\(  extent .*\), [0-9a-f]*)$/\1)/' > $W/h.$x.$(basename $T); $T ls $W/$x -pruned | sed 's/generation [0-9]*/generation N/' > $W/l.$x.$(basename $T); $T verify $W/$x > $W/v.$x.$(basename $T) 2>&1; echo "verify $x by $(basename $T): $?"; done
done
sed -i 's/-> [0-9]*/-> N/' $W/h.*
for f in h l; do for x in a.stash a.stash-rs b.stash b.stash-rs; do cmp -s $W/$f.a.stash $W/$f.$x || { echo "DIFF $f $x"; diff $W/$f.a.stash $W/$f.$x | head -10; }; done; done
$G export $W/a $W/xa >/dev/null; $G export $W/b $W/xb >/dev/null; diff -r $W/xa $W/xb >/dev/null && echo "export identical" || echo "EXPORT DIFF"
diff -r $W/xa/src $W/src | grep -c "Only in" 
