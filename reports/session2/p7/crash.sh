#!/bin/bash
# crash.sh <work> <profile flags...>: SPEC §17.6 crash injection over put / rm / compact / gc
R=${R:-/home/claude/rs/stash-rs/target/debug/stash-rs}; G=/home/claude/gobuild/stash
W=$1; shift; rm -rf $W; mkdir -p $W/src/d $W/src2; cd $W
[ -z "$NOKEY" ] && export STASH_KEY=$(printf '%064x' 0x7a11)
for i in $(seq 1 12); do head -c $((i*9000+17)) /dev/urandom > src/d/f$i; done; for i in $(seq 1 8); do echo "small $i" > src/s$i; done
head -c 300000 /dev/urandom > src2/big; for i in 1 2 3; do echo "n $i" > src2/n$i; done
log(){ cat $1 2>/dev/null; }
# baseline B0: archive + src committed (nonces logged)
STASH_RS_NONCE_LOG=$W/n.base $R create B0 "$@" >/dev/null && STASH_RS_NONCE_LOG=$W/n.base $R put -q B0 src || exit 1
expect_set(){ $R ls $1 2>/dev/null | awk '{print $NF}' | sort; }
check(){ # archive, label, allowed-sets...
  local A=$1 L=$2; shift 2
  STASH_RS_NONCE_LOG=$A.n $R put -q $A $W/src/s1 -as probe/after-crash >/dev/null 2>$A.err || { echo "FAIL $L: writer recovery: $(head -c 300 $A.err)"; return; }
  $R verify $A >/dev/null 2>&1 || { echo "FAIL $L: rs verify"; return; }
  $G verify $A >/dev/null 2>&1 || echo "GOFIND $L: go verify reports problems"
  local got=$($R ls $A | awk '{print $NF}' | grep -v '^probe/' | sort | md5sum)
  local ok=0; for s in "$@"; do [ "$got" = "$s" ] && ok=1; done
  if [ $ok = 0 ]; then # put of a directory commits per object: any subset of the new objects
    [ -n "$SUBSET" ] && { comm -23 <($R ls $A | awk '{print $NF}' | grep -v '^probe/' | sort) <(sort -u $SUBSET) | grep -q . || ok=1; }
  fi
  [ $ok = 1 ] || { echo "FAIL $L: live set not a committed state"; return; }
  rm -rf $A.x; $R export $A $A.x >/dev/null 2>&1; for p in $($R ls $A | awk '{print $NF}' | grep -v '^probe/'); do cmp -s $A.x/$p $W/$p || { echo "FAIL $L: content $p"; return; }; done
  if [ -z "$NOKEY" ]; then d=$(sort $A.n | uniq -d | head -1); [ -n "$d" ] && { echo "FAIL $L: NONCE REUSE $d"; return; }; fi
  $R gc $A >/dev/null 2>&1 || { echo "FAIL $L: gc after recovery"; return; }
  ls -d $A/retired-* >/dev/null 2>&1 && { echo "FAIL $L: retired leftovers after gc"; return; }
  $R verify $A >/dev/null 2>&1 || { echo "FAIL $L: rs verify after gc"; return; }
  echo "ok   $L"
}
run_op(){ # name, setup-cmd (on $A), op-cmd (on $A), states...
  local name=$1 setup=$2 op=$3; shift 3
  rm -rf P; cp -a B0 P; cp n.base n.P; (A=P; export STASH_RS_NONCE_LOG=$W/n.P; eval "$setup") >/dev/null 2>&1
  rm -f fp.log; (A=P2; rm -rf P2; cp -a P P2; export STASH_RS_FAILPOINT_LOG=$W/fp.log; eval "$op") >/dev/null 2>&1
  for fp in $(sort fp.log | uniq -c | awk '{print $2":"$1}'); do
    n=${fp%%:*}; c=${fp##*:}
    ks=$(python3 -c "c=$c;print(' '.join(str(k) for k in sorted({1,2,(c+1)//2,c-1,c}) if 1<=k<=c))")
    modes="abort"; case $n in frame.write|manifest.append|sweep.copy|merge.append) modes="abort torn";; esac
    for k in $ks; do for m in $modes; do
      A=C.$name.$n.$k.$m; rm -rf $A $A.n; cp -a P $A; cp n.P $A.n
      spec="$n:$k"; [ $m = torn ] && spec="$n:$k:torn"
      (export STASH_RS_FAILPOINT=$spec STASH_RS_NONCE_LOG=$W/$A.n; eval "$op") >/dev/null 2>&1; rc=$?
      [ $rc = 134 ] || { echo "note $name $spec: exit $rc (not reached)"; }
      check $A "$name $spec" "$@"
      rm -rf $A $A.x $A.n $A.err
    done; done
  done
}
S0=$(expect_set B0 | md5sum)
# put: new objects (each its own commit)
NEW=$W/new.list; (cd $W && find src2 -type f | sort) > $NEW; ALL=$W/all.list; (expect_set B0; cat $NEW) | sort > $ALL
SUBSET=$ALL run_op put ":" "(cd $W && \$R put -q \$A src2)" "$S0"
SUBSET=""
# rm: two objects
S1=$(expect_set B0 | grep -v 'src/d/f3$\|src/s2$' | md5sum)
run_op rm ":" "\$R rm \$A src/d/f3 src/s2" "$S0" "$S1" "$(expect_set B0 | grep -v 'src/d/f3$' | md5sum)"
# compact after deletions (rewrites sparse groups), and gc
run_op compact "\$R rm \$A src/d/f3 src/s2 src/d/f7" "\$R compact \$A" "$(expect_set B0 | grep -v 'src/d/f3$\|src/s2$\|src/d/f7$' | md5sum)"
run_op gc "\$R rm \$A src/d/f5; \$R compact -keep-old \$A" "\$R gc \$A" "$(expect_set B0 | grep -v 'src/d/f5$' | md5sum)"
