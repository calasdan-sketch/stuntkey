#!/usr/bin/env python3
"""Print how long stuntkey's commands take to start, one process each.

    python scripts/bench_startup.py [--runs 30] [--many 57] [--exe PROGRAM] [--json]

Times `python -m stuntkey <command>` (or PROGRAM, e.g. the stand-alone build)
from a fresh process (the cost a person or a hook pays), plus `scan` of --many
small files as 57 separate processes versus one process given all the paths
(what the one-process mode is for).

Columns: p50 and p95 of --runs warm runs, and "cold": ONE run with Python's
saved bytecode switched off, so every module is compiled again. That is a
worst case (the first run after an install), not a cold disk; a cold disk
cannot be measured from here. For --exe the cold column means nothing (the
program carries its bytecode inside). The first row, "python doing nothing",
is the floor: no Python program on this computer can start faster.
Nothing here touches the network or a real key: the files hold made-up text.
Run it from a source checkout or an installed copy; folders on a slow mount
(network drives, containers) show per-file open latency, a local disk does not.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def run(cmd, cwd, env, stdin=None):
    t = time.perf_counter()
    # no keyboard: a command that would ask a question must not wait for one
    subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   **({"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}))
    return (time.perf_counter() - t) * 1000


HOOK_INPUT = b'{"tool_name":"Bash","tool_input":{"command":"ls"}}'


def percentile(sorted_ms, pct):
    """Nearest-rank percentile: the smallest value with at least pct% at or below it."""
    rank = max(1, -(-len(sorted_ms) * pct // 100))
    return sorted_ms[int(rank) - 1]


def measure(cmd, runs, cwd, env, stdin=None):
    """p50 and p95 of `runs` warm runs, and one cold run with no bytecode cache."""
    cold_cache = tempfile.mkdtemp(prefix="skpyc")
    try:
        cold = run(cmd, cwd, dict(env, PYTHONPYCACHEPREFIX=cold_cache), stdin)
    finally:
        shutil.rmtree(cold_cache, True)
    run(cmd, cwd, env, stdin)                            # warm the file cache, not counted
    times = sorted(run(cmd, cwd, env, stdin) for _ in range(runs))
    return {"p50": statistics.median(times), "p95": percentile(times, 95), "cold": cold}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--many", type=int, default=57)
    ap.add_argument("--exe", help="time this built stuntkey program instead of python -m stuntkey")
    ap.add_argument("--json", action="store_true", help="print the numbers as one JSON object")
    args = ap.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    home = tempfile.mkdtemp(prefix="skbench")
    work = tempfile.mkdtemp(prefix="skwork")
    try:
        env = dict(os.environ, HOME=home, USERPROFILE=home)
        if args.exe:
            py = [os.path.abspath(args.exe)]
        else:
            env["PYTHONPATH"] = root + os.pathsep + os.environ.get("PYTHONPATH", "")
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
        rows = [("python doing nothing", [sys.executable, "-c", "pass"]),
                ("--version", py + ["--version"]),
                ("hook check", py + ["hook", "check"]),
                ("scan (one file)", py + ["scan", "--no-mcp", one]),
                ("status", py + ["status"]),
                ("get (unknown service)", py + ["get", "no-such-service"]),
                ("doctor", py + ["doctor"])]
        results = {}
        for name, cmd in rows:
            results[name] = measure(cmd, args.runs if name != "doctor" else 3, work, env,
                                    HOOK_INPUT if name == "hook check" else None)
        t = time.perf_counter()
        for p in files:
            run(py + ["scan", "--no-mcp", p], work, env)
        separate = (time.perf_counter() - t) * 1000
        t = time.perf_counter()
        run(py + ["scan", "--no-mcp", *files], work, env)
        together = (time.perf_counter() - t) * 1000
        what = os.path.basename(args.exe) if args.exe else f"python {sys.version.split()[0]} -m stuntkey"
        machine = f"{platform.system()} {platform.release()} {platform.machine()}"
        if args.json:
            print(json.dumps({"what": what, "machine": machine, "runs": args.runs,
                              "date": time.strftime("%Y-%m-%d"), "ms": results,
                              "scan_many": {"files": args.many, "separate_ms": separate,
                                            "one_process_ms": together}}))
            return 0
        print(f"{what}, {machine}, {time.strftime('%Y-%m-%d')}, {args.runs} warm runs each")
        print(f"  {'':<24} {'p50':>7} {'p95':>7} {'cold':>7}   (ms)")
        for name, r in results.items():
            print(f"  {name:<24} {r['p50']:7.0f} {r['p95']:7.0f} {r['cold']:7.0f}")
        print(f"  scan {args.many} files, {args.many} processes   {separate:7.0f} ms")
        print(f"  scan {args.many} files, 1 process     {together:7.0f} ms")
        return 0
    finally:
        shutil.rmtree(home, True)
        shutil.rmtree(work, True)


if __name__ == "__main__":
    sys.exit(main())
