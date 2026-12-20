#!/usr/bin/env python3
"""Show where a stuntkey command spends its run time (not just imports).

    python scripts/profile_runtime.py [--top 25] -- status --no-mcp

Runs the command under cProfile in a throwaway home folder (no real keys are
read) and prints the functions with the most cumulative time.
"""
from __future__ import annotations

import argparse
import os
import pstats
import shutil
import subprocess
import sys
import tempfile


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("command", nargs="*", default=["status", "--no-mcp"])
    args = ap.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    home = tempfile.mkdtemp(prefix="skprof")
    out = os.path.join(home, "prof.out")
    try:
        env = dict(os.environ, HOME=home, USERPROFILE=home,
                   PYTHONPATH=root + os.pathsep + os.environ.get("PYTHONPATH", ""))
        subprocess.run([sys.executable, "-m", "cProfile", "-o", out, "-m", "stuntkey", *args.command],
                       cwd=home, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pstats.Stats(out).strip_dirs().sort_stats("cumulative").print_stats(args.top)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
