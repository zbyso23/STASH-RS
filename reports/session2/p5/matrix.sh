#!/bin/bash
cd /home/claude/p5t
pass=0; fail=0
while IFS='|' read -r env args; do
  [ -z "$env$args" ] && continue
  out=$(eval "$env ./same.sh /tmp/pm $args" 2>&1; eval "$env ./life.sh /tmp/pm" 2>&1)
  if echo "$out" | grep -q "DIFF\|FAIL\|invalid\|error\|panicked\|lost: go= \|rs=$"; then fail=$((fail+1)); echo "FAIL: $env | $args"; echo "$out" | grep -v "^verify .*: 0$\|^stored\|^exported" | head -20
  else pass=$((pass+1)); echo "ok:   $env | $args :: $(echo "$out" | grep -m1 '^lost')"; fi
done <<'C'
NOKEY=1 BLOBS=2|half
BLOBS=2|half
NOKEY=1 BLOBS=2|half -mode fixed -frame-size 16K
BLOBS=2|half -compression zstd -hash blake3
NOKEY=1 BLOBS=2|half -profile fast
BLOBS=2|half -profile secure
NOKEY=1 BLOBS=3 DB='01 02'|zero -parity xor -k 2
NOKEY=1 BLOBS=3 DB='01 02'|zero -parity xor -k 2 -frame-size 16K
BLOBS=3 DB='01 02'|zero -parity xor -k 2 -frame-size 16K
BLOBS=3 DB='01 02'|zero -profile secure -parity xor -k 2 -frame-size 16K
NOKEY=1 BLOBS=3 DB='01 02'|zero -profile fast -parity xor -k 2 -frame-size 16K
NOKEY=1 BLOBS=4 DB='01 02 03'|zero -parity rs -k 2 -m 2 -frame-size 16K
BLOBS=4 DB='01 02 03'|zero -compression zstd -parity rs -k 2 -m 2 -frame-size 16K
NOKEY=1 BLOBS=4 DB='01 02 03'|zero -mode fixed -parity rs -k 2 -m 2 -frame-size 16K
BLOBS=4 DB='01 02 03'|zero -mode fixed -parity rs -k 3 -m 1 -frame-size 16K
NOKEY=1 BLOBS=5 DB='01 03'|half -parity rs -k 3 -m 1 -frame-size 16K
BLOBS=3 DB='00 01'|zero -profile secure -parity xor -k 2 -frame-size 64K
C
echo "PASS $pass FAIL $fail"
