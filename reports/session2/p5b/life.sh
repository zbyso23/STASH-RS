#!/bin/bash
# life.sh <dir>: after same.sh, cross lifecycle on a (Go-pruned) and b (Rust-pruned)
G=/home/claude/gobuild/stash; R=/home/claude/rs/stash-rs/target/debug/stash-rs; W=$1
[ -z "$NOKEY" ] && export STASH_KEY=$(printf "%064x" 0x5eed)
for x in a b; do
  for T in $R $G; do cp -a $W/$x $W/$x.$(basename $T); done
done
# acknowledge one path by rm, restore another by put; compact by the other tool; listing must agree
for x in a b; do for T in $R $G; do
  A=$W/$x.$(basename $T); O=$([ $T = $R ] && echo $G || echo $R)
  P1=$($T ls $A -pruned | sed -n 1p | awk '{print $NF}'); P2=$($T ls $A -pruned | sed -n 2p | awk '{print $NF}')
  $T rm $A $P1 2>&1 | head -2
  echo restored > $W/restored; $T put $A $W/restored -as $P2 -q 2>&1 | head -2
  $O compact $A > /dev/null || echo "COMPACT FAIL by $O on $x.$(basename $T)"
  $T compact $A > /dev/null || echo "COMPACT2 FAIL by $T on $x.$(basename $T)"
  for V in $G $R; do $V verify $A > /dev/null || echo "VERIFY FAIL $V on $x.$(basename $T)"; $V ls $A -pruned > $W/lp.$x.$(basename $T).$(basename $V); $V health $A | sed 's/, .* by/ by/;s/-> [0-9]*/-> N/' > $W/hh.$x.$(basename $T).$(basename $V); done
  cmp -s $W/lp.$x.$(basename $T).stash $W/lp.$x.$(basename $T).stash-rs || { echo "LS DIFF $x.$(basename $T)"; diff $W/lp.$x.$(basename $T).stash $W/lp.$x.$(basename $T).stash-rs | head; }
  cmp -s $W/hh.$x.$(basename $T).stash $W/hh.$x.$(basename $T).stash-rs || { echo "HEALTH DIFF $x.$(basename $T)"; diff $W/hh.$x.$(basename $T).stash $W/hh.$x.$(basename $T).stash-rs | head; }
  n=$(wc -l < $W/lp.$x.$(basename $T).stash); echo "$x.$(basename $T): pruned listing $n (P1=$P1 rm, P2=$P2 restored) get P2: $($G get $A $P2)"
done; done
