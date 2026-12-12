#!/bin/bash
# mount-smoke.sh <archive> <mountpoint> <srcdir>: every step under a timeout; always unmounted
R=${R:-/home/claude/rs/stash-rs/target/debug/stash-rs}; A=$1; M=$2; S=$3
cleanup(){ pkill -INT -f "stash-rs mount $A $M" 2>/dev/null; sleep 1; pkill -9 -f "stash-rs mount $A $M" 2>/dev/null; fusermount3 -uz $M 2>/dev/null; umount -l $M 2>/dev/null; true; }
trap cleanup EXIT
t(){ timeout 10 "$@"; local r=$?; [ $r = 124 ] && echo "TIMEOUT: $*"; return $r; }
mkdir -p $M; ($R mount $A $M > $M.log 2>&1 &); for i in 1 2 3 4 5 6 7 8 9 10; do mount | grep -q " $M " && break; sleep 0.5; done
cat $M.log
t ls -la $M | head -5
t diff -r $S $M/$(basename $S) && echo "TREE+CONTENT IDENTICAL"
f=$(cd $S && find . -type f | head -1); t python3 -c "import os,sys;p=sys.argv[1];print('xattrs',os.listxattr(p),os.getxattr(p,'user.stash.version'),os.getxattr(p,'user.stash.extents'))" "$M/$(basename $S)/$f"
for op in "touch $M/new" "mkdir $M/x" "rm -f $M/$(basename $S)/$f" "mv $M/$(basename $S) $M/y" "sh -c 'echo z >> $M/$(basename $S)/$f'" "python3 -c \"open('$M/$(basename $S)/$f','r+')\""; do out=$(t sh -c "$op" 2>&1); echo "$op -> $(echo "$out" | grep -o 'Read-only file system' | head -1)"; done
t stat -c '%A %U %s %n' $M/$(basename $S) $M/$(basename $S)/$f
t df -h $M | tail -1
pkill -INT -f "stash-rs mount $A $M"; sleep 1.5; mount | grep -q " $M " && echo "STILL MOUNTED after SIGINT" || echo "unmounted on SIGINT"
