#!/usr/bin/env python3
"""Show which imports cost the most when a stuntkey command starts.

    python scripts/profile_imports.py [--top 15] -- status --no-mcp
    python scripts/profile_imports.py --hook

Runs `python -X importtime -m stuntkey <command>` in a throwaway home folder
(no real keys are read) and prints the slowest imports by cumulative time,
plus how many stuntkey modules and how many modules in total were loaded.
Use it with scripts/bench_startup.py when a command gets slow.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

HOOK_INPUT = b'{"tool_name":"Bash","tool_input":{"command":"ls"}}'


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--hook", action="store_true", help="profile `hook check` with a harmless Bash call")
    ap.add_argument("command", nargs="*", default=["--version"])
    args = ap.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    home = tempfile.mkdtemp(prefix="skprof")
    try:
        env = dict(os.environ, HOME=home, USERPROFILE=home,
                   PYTHONPATH=root + os.pathsep + os.environ.get("PYTHONPATH", ""))
        command = ["hook", "check"] if args.hook else args.command
        proc = subprocess.run([sys.executable, "-X", "importtime", "-m", "stuntkey", *command],
                              cwd=home, env=env, input=HOOK_INPUT if args.hook else None,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    rows = []
    for line in proc.stderr.decode("utf-8", "replace").splitlines():
        if not line.startswith("import time:") or "cumulative" in line:
            continue
        self_us, cumulative_us, name = line[len("import time:"):].split("|")
        rows.append((int(cumulative_us), int(self_us), name.strip()))
    ours = [r for r in rows if r[2].startswith("stuntkey")]
    print(f"{' '.join(command)}: {len(rows)} modules, {len(ours)} from stuntkey, "
          f"{sum(r[1] for r in rows) / 1000:.0f} ms spent importing")
    for cumulative_us, self_us, name in sorted(rows, reverse=True)[:args.top]:
        print(f"  {cumulative_us / 1000:7.1f} ms total  {self_us / 1000:6.1f} ms own  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
