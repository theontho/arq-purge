#!/usr/bin/env python3
"""Run a command and report wall time and peak RSS of its process tree (Linux/macOS)."""
import resource, subprocess, sys, time
start = time.monotonic()
code = subprocess.run(sys.argv[1:]).returncode
peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
peak_mb = peak / 1024 if sys.platform != "darwin" else peak / 1024 / 1024
print(f"[measure] exit={code} wall={time.monotonic() - start:.1f}s peak_rss={peak_mb:.0f}MB", file=sys.stderr)
sys.exit(code)
