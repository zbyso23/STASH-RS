#!/bin/bash
# usage: run.sh <tool> <workdir> [create flags...]
T=$1; W=$2; shift 2
rm -rf "$W"; mkdir -p "$W/src/sub/deep"
printf 'hello\n' > $W/src/a.txt; : > $W/src/empty
python3 -c "import sys;sys.stdout.write('log line with words\n'*30000)" > $W/src/sub/text.log
head -c 400000 /dev/urandom > $W/src/sub/deep/rand
for i in 1 2 3 4 5 6; do head -c $((i*7000)) /dev/urandom > $W/src/sub/f$i.bin; done
A=$W/arch
${CT:-$T} create $A -blobs 2 "$@" >/dev/null || exit 1
(cd $W && ${CT:-$T} put $A src >/dev/null) || exit 1
B=$(ls $A/generation-*/frames/blob-${DB:-01}.stash)
python3 - "$B" <<'P'
import sys,os
n=sys.argv[1];s=os.path.getsize(n);f=open(n,'r+b');f.seek(s//2);b=bytearray(f.read(64));f.seek(s//2);f.write(bytes(x^0xA5 for x in b))
P
echo "== compact"; $T compact $A; echo "exit $?"
echo "== compact prune no reason"; $T compact $A -emergency-prune 1 -operator ops; echo "exit $?"
N=$($T compact $A 2>&1 | grep -o 'emergency-prune [0-9]*' | awk '{print $2}')
echo "== prune N=$N"; $T compact $A -emergency-prune $N -operator ops -reason "disk sector loss"; echo "exit $?"
echo "== health"; $T health $A -v
echo "== ls -pruned"; $T ls $A -pruned
echo "== get"; P=$($T ls $A -pruned | head -1 | awk '{print $NF}'); $T get $A $P >/dev/null; echo "exit $?"
echo "== verify"; $T verify $A; echo "exit $?"
echo "== ls"; $T ls $A
