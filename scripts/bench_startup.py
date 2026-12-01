#!/usr/bin/env python3
"""Print the median wall time of stuntkey's commands, one process each.

    python scripts/bench_startup.py [--runs 15] [--many 57]

Times `python -m stuntkey <command>` from a fresh process (the cost a person
or a hook pays), plus `scan` of --many small files as 57 separate processes
versus one process given all the paths (what the one-process mode is for).
Nothing here touches the network or a real key: the files hold made-up text.
Run it from a source checkout or an installed copy; folders on a slow mount
(network drives, containers) show per-file open latency, a local disk does not.
"""
from __future__ import annotations

import argparse
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def run(cmd, cwd, env, stdin=None):
    t = time.perf_counter()
    subprocess.run(cmd, cwd=cwd, env=env, input=stdin, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    return (time.perf_counter() - t) * 1000


def median_ms(cmd, runs, cwd, env):
    run(cmd, cwd, env)                                   # warm the file cache, not counted
    return statistics.median(run(cmd, cwd, env) for _ in range(runs))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=15)
    ap.add_argument("--many", type=int, default=57)
    args = ap.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    home = tempfile.mkdtemp(prefix="skbench")
    work = tempfile.mkdtemp(prefix="skwork")
    try:
        env = dict(os.environ, HOME=home, USERPROFILE=home,
                   PYTHONPATH=root + os.pathsep + os.environ.get("PYTHONPATH", ""))
        py = [sys.executable, "-m", "stuntkey"]
        one = os.path.join(work, "one.env")
        with open(one, "w") as f:
            f.write("PLAIN=hello\n")
        files = []
        for i in range(args.many):
            p = os.path.join(work, f"f{i}.env")
            with open(p, "w") as f:
                f.write(f"NAME{i}=value\n")
            files.append(p)
        rows = [("--version", py + ["--version"]),
                ("hook check", py + ["hook", "check"]),
                ("scan (one file)", py + ["scan", "--no-mcp", one]),
                ("status", py + ["status"]),
                ("get (unknown service)", py + ["get", "no-such-service"]),
                ("doctor", py + ["doctor"])]
        print(f"python {sys.version.split()[0]}, {args.runs} runs each, median of fresh processes")
        for name, cmd in rows:
            print(f"  {name:<24} {median_ms(cmd, args.runs if name != 'doctor' else 3, work, env):7.0f} ms")
        t = time.perf_counter()
        for p in files:
            run(py + ["scan", "--no-mcp", p], work, env)
        separate = (time.perf_counter() - t) * 1000
        t = time.perf_counter()
        run(py + ["scan", "--no-mcp", *files], work, env)
        together = (time.perf_counter() - t) * 1000
        print(f"  scan {args.many} files, {args.many} processes   {separate:7.0f} ms")
        print(f"  scan {args.many} files, 1 process     {together:7.0f} ms")
        return 0
    finally:
        shutil.rmtree(home, True)
        shutil.rmtree(work, True)


if __name__ == "__main__":
    sys.exit(main())
