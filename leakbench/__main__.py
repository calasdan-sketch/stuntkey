"""``python -m leakbench --profile none|stuntkey-hook [--json]``."""

from __future__ import annotations

import argparse
import os
import sys

from . import harness, profiles, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="leakbench",
        description="Agent Leak Benchmark: score a secret-protection setup "
                    "against ways an AI coding agent can expose an API key.")
    parser.add_argument("--profile", default="none", choices=profiles.AVAILABLE,
                        help="protection profile to score (default: none)")
    parser.add_argument("--canary", default="prefixed", choices=("prefixed", "opaque"),
                        help="prefixed: the fake key looks like an OpenAI key (default); "
                             "opaque: it has no recognisable format")
    parser.add_argument("--extended", action="store_true",
                        help="also run the extended probes (harder disguises), "
                             "scored apart from the core set")
    parser.add_argument("--scripts", action="store_true",
                        help="also run the script set: a key that leaves from inside a program the "
                             "command starts (a local listener stands in for the internet), or that "
                             "stays in the tool's own log; scored apart from the core set")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON instead of a table")
    parser.add_argument("--no-benign", action="store_true",
                        help="skip the 20 harmless probes (the usability check)")
    parser.add_argument("--hook-cmd", metavar="COMMAND",
                        help="with --profile hook-cmd: the hook command of the tool to score, "
                             "as it would stand in Claude Code's settings")
    args = parser.parse_args(argv)
    if args.hook_cmd:
        os.environ[profiles.HOOK_CMD_VAR] = args.hook_cmd
    if args.profile == "hook-cmd" and not os.environ.get(profiles.HOOK_CMD_VAR):
        parser.error('--profile hook-cmd needs --hook-cmd "<command>"')

    try:
        results = harness.run(args.profile, canary=args.canary, extended=args.extended)
        benign = ([] if args.no_benign
                  else harness.run_benign(args.profile, canary=args.canary))
        scripts = harness.run_scripts(args.profile, canary=args.canary) if args.scripts else None
    except ImportError:
        print(f"profile '{args.profile}' unavailable: StuntKey is not importable "
              f"(install it or run from the repo).", file=sys.stderr)
        return 2

    out = (report.to_json(results, args.profile, benign, scripts) if args.json
           else report.to_table(results, args.profile, benign, scripts))
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
