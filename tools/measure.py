#!/usr/bin/env python3
"""Run a command; print wall time, CPU time and peak RSS to stderr. usage: measure.py cmd args..."""
import os, resource, subprocess, sys, time
t = time.time()
c = subprocess.call(sys.argv[1:])
u = resource.getrusage(resource.RUSAGE_CHILDREN)
print(f"{time.time() - t:7.1f} s wall  {u.ru_utime + u.ru_stime:7.1f} s cpu  {u.ru_maxrss / 1024:6.0f} MiB  exit {c}  {os.path.basename(sys.argv[1])} {' '.join(a for a in sys.argv[2:4])}", file=sys.stderr)
sys.exit(c)
