"""The argparse definitions of the commands whose code is heavy to import.

Building the command table for `stuntkey --help` must not load the broker,
the ledger, the store, the proxy and http.server (about 40 ms): the commands
panic, mint, proxy, revoke, sessions, caps, stop, resume and policy are
defined here with nothing but argparse, and panic.py, mint.py and proxy.py
still expose add_parser(s) by calling these.
"""

from __future__ import annotations


def panic_parser(sub) -> None:
    pn = sub.add_parser(
        "panic", help="I leaked a key: revoke it, get a new one, find where "
                      "the old one is still written down.",
        description="Shows the plan and asks first. Revokes the stored key "
                    "through the vendor's official API when there is one "
                    "(else opens the revoke page and waits for you), gets a "
                    "new key with the guided `get` flow, then looks for the "
                    "OLD key in this project, its .env files, MCP configs "
                    "and git history. Never prints a key. Terminal only.")
    pn.add_argument("service", help="Service slug.")
    pn.add_argument("--dry-run", action="store_true",
                    help="Show the plan; change nothing, send nothing.")
    pn.add_argument("--env-file", default=None,
                    help="The .env file (default: the manifest's env_file, else .env).")
    pn.add_argument("--no-browser", action="store_true",
                    help="Don't auto-open the revoke and key pages.")


def mint_parser(sub) -> None:
    mp = sub.add_parser("mint", help="Make a fresh key at the vendor by API and save it "
                                     "(no copy, no paste). Cloudflare only.")
    mp.add_argument("service", help="A service whose recipe has a \"mint\" block.")


def _round16_parsers(sub) -> None:
    """canary, exec, gen-secret, audit-token, agent-hook, and `hook install --agent`
    (handlers: proxy.dispatch for the first four, adapters for the last two)."""
    import argparse
    ca = sub.add_parser("canary", help="Plant decoy keys and see if anything uses them.")
    ca.add_argument("canary_args", nargs=argparse.REMAINDER, metavar="plant FILE | status | forget")
    ex = sub.add_parser("exec", help="Run a command with NAME=ref://service resolved first.",
                        usage="stuntkey exec NAME=ref://service [...] -- COMMAND [ARGS]")
    ex.add_argument("exec_args", nargs=argparse.REMAINDER)
    gs = sub.add_parser("gen-secret", help="Make a random secret and show it once (terminal only).")
    gs.add_argument("--bytes", type=int, default=32)
    gs.add_argument("--store", default=None, metavar="SERVICE",
                    help="Save it for this service instead of showing it.")
    at = sub.add_parser("audit-token", help="What could a stored key of this kind do? (offline)")
    at.add_argument("service")
    ah = sub.add_parser("agent-hook", help=argparse.SUPPRESS)
    ah.add_argument("agent", choices=["codex", "cursor", "gemini", "copilot"])
    hook = sub.choices.get("hook")
    inst = None
    for act in getattr(hook, "_actions", []):
        inst = (getattr(act, "choices", None) or {}).get("install") or inst
    if inst is not None:
        inst.add_argument("--agent", default=None, choices=["claude", "codex", "cursor", "gemini", "copilot"],
                          help="Install for another coding agent (default: Claude Code).")
        inst.add_argument("--experimental", action="store_true",
                          help="Allow an adapter whose docs could not be verified (cursor, copilot).")
        inst.add_argument("--dry-run", dest="dry_run", action="store_true",
                          help="With --agent: show the change and write nothing.")


def proxy_parsers(sub) -> None:
    import argparse
    pr = sub.add_parser("proxy", help="Run a program with AI base URLs pointing at a "
                                      "local proxy; it never gets the real key.",
                        usage="stuntkey proxy [--env-file F] [--print-env] [-- COMMAND ...]")
    pr.add_argument("--env-file", default=".env")
    pr.add_argument("--print-env", action="store_true",
                    help="Print the variables to set and keep the proxy open "
                         "(for tools you start yourself).")
    pr.add_argument("--keep-env", dest="keep_env", action="append", metavar="NAME",
                    help="Also pass this one environment variable to the program "
                         "(it gets only a short safe list otherwise). Repeat for more; "
                         "or set STUNTKEY_KEEP_ENV=NAME,NAME.")
    pr.add_argument("--generic", action="store_true",
                    help="Give the program a stand-in key and a proxy address "
                         "(STUNTKEY_URL_<SERVICE>) for every service stuntkey can carry.")
    pr.add_argument("--map", action="append", metavar="NAME=service[/path]",
                    help="Make the variable NAME hold the proxy address of a service, "
                         "for a program that reads its web address from NAME.")
    pr.add_argument("--tunnel", action="store_true",
                    help="Also set HTTPS_PROXY to a tunnel that only reaches the AI "
                         "services' hosts (it adds no key and sees nothing inside).")
    pr.add_argument("--allow-host", dest="allow_host", action="append", metavar="HOST",
                    help="With the tunnel: one more host the program may reach "
                         "(for example api.github.com). Repeat for more.")
    pr.add_argument("--port", type=int, default=0,
                    help="Use this port for the proxy (default: any free one).")
    pr.add_argument("--ttl", default=None, metavar="TIME",
                    help="How long this run may last, like 30m, 2h or 1d (default 8h; "
                         "0 = no limit). When time is up the proxy refuses every call.")
    pr.add_argument("--max-calls", dest="max_calls", type=int, default=None, metavar="N",
                    help="Stop after N calls through this run (all services together).")
    pr.add_argument("command", nargs=argparse.REMAINDER)
    rv = sub.add_parser("revoke", help="Switch off running proxy runs at once "
                                       "(`--all`, or one service).")
    rv.add_argument("service", nargs="?", default=None, help="Cut off just this service.")
    rv.add_argument("--all", action="store_true", help="End every open proxy run.")
    sub.add_parser("sessions", help="List the open proxy runs (services, time left, "
                                    "process number; never placeholders).")
    cp = sub.add_parser("caps", help="Show or set per-key call and token caps.")
    cps = cp.add_subparsers(dest="caps_cmd", required=True)
    cps.add_parser("show", help="Caps and today's usage.")
    cs = cps.add_parser("set", help="Set caps for one service (asks you first).")
    cs.add_argument("service")
    cs.add_argument("--calls-session", dest="calls_session", type=int)
    cs.add_argument("--calls-hour", dest="calls_hour", type=int)
    cs.add_argument("--calls-day", dest="calls_day", type=int)
    cs.add_argument("--tokens-day", dest="tokens_day", type=int)
    cs.add_argument("--clear", action="store_true", help="Remove this service's caps.")
    cps.add_parser("repair", help="Sign the spending records again after they were changed "
                                  "outside stuntkey (asks you first; rebuilds today's "
                                  "counts from the activity log).")
    sub.add_parser("stop", help="Kill switch: no API call is made through stuntkey "
                                "until `stuntkey resume`.")
    sub.add_parser("resume", help="Undo `stuntkey stop` (asks you first).")
    po = sub.add_parser("policy", help="Show or approve the route policy (stuntkey.policy).")
    po.add_argument("policy_cmd", choices=["show", "approve", "validate", "dry-run", "forget"])
    po.add_argument("--last", type=int, default=50, metavar="N",
                    help="dry-run: replay the last N activity entries (default 50).")
    po.add_argument("--file", default=None, metavar="FILE",
                    help="validate: check this file instead of ./.stuntkey/policy.json.")
    _round16_parsers(sub)
