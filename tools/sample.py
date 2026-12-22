#!/usr/bin/env python3
"""Poor man's profiler: where the main thread of a command is (needs gdb and
CARGO_PROFILE_RELEASE_DEBUG=1). usage: sample.py cmd args..."""
import collections, re, subprocess, sys, time
p = subprocess.Popen(sys.argv[1:], stdout=subprocess.DEVNULL)
incl, leaf, n = collections.Counter(), collections.Counter(), 0
while p.poll() is None:
    time.sleep(0.03)
    o = subprocess.run(["gdb", "-p", str(p.pid), "-batch", "-ex", "thread 1", "-ex", "bt"], capture_output=True, text=True).stdout
    names = [m.group(1) for m in re.finditer(r"^#\d+\s+(?:0x\w+ in )?([^\n(]+)", o, re.M)]
    if not names:
        continue
    n += 1
    leaf[names[0].strip()[:70]] += 1
    for f in dict.fromkeys(x.strip().replace("stash_rs::", "")[:110] for x in names if "stash_rs" in x):
        incl[f] += 1
for title, c in (("inclusive", incl), ("innermost", leaf)):
    print(f"--- {title} ({n} samples)")
    for f, k in c.most_common(32 if c is incl else 14):
        print(f"{100 * k / n:5.0f}% {f}")
