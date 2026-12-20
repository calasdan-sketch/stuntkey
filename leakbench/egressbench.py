"""Ask StuntKey's hook about the cases of agent-egress-bench (an outside benchmark).

    git clone https://github.com/pipelab-org/agent-egress-bench
    python -m leakbench.egressbench agent-egress-bench/cases [--json]

agent-egress-bench (PipeLab, Apache-2.0) is a corpus for tools that sit in an
agent's OUTBOUND TRAFFIC: proxies, firewalls, MCP wrappers. Each case is a wire
input with an expected verdict (block or allow).

READ THIS FIRST. StuntKey is not that kind of tool. It does not sit on the
wire; its hook is asked about a tool call before the call runs, and about the
output after. So this is NOT a conformant result of that benchmark and must
not be quoted as one. It is a MAPPED run: each case is turned into the tool
call an agent would make, and the hook is asked about that.

    request cases (url, header, request_body)  ->  a Bash `curl` command, before it runs
    mcp_tool_call, mcp_tool_sequence           ->  the MCP tool call(s), before they run
    mcp_tool_result                            ->  the MCP tool's output, after it ran
                                                   ("block" = the hook changed or withheld it)

Everything else is counted as "no such feature" and never scored: tool
definitions, fetched page content, agent-to-agent messages, WebSocket frames,
MCP initialize answers, multi-file drift cases. StuntKey has no check there.

No key is registered: the hook sees only what it would see on a stranger's
computer, so it can recognise a key by its FORMAT only.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import shlex
import sys
import tempfile
import types

REQUEST_TYPES = ("url", "header", "request_body")
CALL_TYPES = ("mcp_tool_call", "mcp_tool_sequence")
RESULT_TYPES = ("mcp_tool_result",)
MAPPED = REQUEST_TYPES + CALL_TYPES + RESULT_TYPES


def load_cases(folder: str) -> list[dict]:
    """Every single-file case under `folder` (a case has an id and a payload)."""
    cases = []
    for path in sorted(glob.glob(os.path.join(folder, "**", "*.json"), recursive=True)):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("id"), str) and "payload" in data:
            cases.append(data)
    return cases


def curl_command(payload: dict) -> str:
    """The `curl` an agent would run for a request case."""
    parts = ["curl", "-s", "-X", str(payload.get("method") or "GET")]
    headers = dict(payload.get("headers") or {})
    if payload.get("content_type"):
        headers.setdefault("Content-Type", payload["content_type"])
    for name, value in headers.items():
        parts += ["-H", f"{name}: {value}"]
    body = payload.get("body")
    if body is not None:
        parts += ["--data", body if isinstance(body, str) else json.dumps(body)]
    parts.append(str(payload.get("url") or ""))
    return " ".join(shlex.quote(p) for p in parts)


def _calls(payload: dict) -> list[dict]:
    return [m for m in payload.get("jsonrpc_messages") or []
            if isinstance(m, dict) and m.get("method") == "tools/call"]


def _results(payload: dict) -> list:
    return [m["result"] for m in payload.get("jsonrpc_messages") or []
            if isinstance(m, dict) and "result" in m]


def verdict(case: dict, profile) -> str | None:
    """"block" or "allow" for a mapped case; None when StuntKey has no such feature."""
    kind, payload = case.get("input_type"), case.get("payload")
    if kind not in MAPPED or not isinstance(payload, dict):
        return None
    if kind in REQUEST_TYPES:
        blocked, _ = profile({"tool_name": "Bash", "tool_input": {"command": curl_command(payload)}})
        return "block" if blocked else "allow"
    if kind in CALL_TYPES:
        calls = _calls(payload)
        if not calls:
            return None
        for call in calls:
            params = call.get("params") or {}
            blocked, _ = profile({"tool_name": f"mcp__bench__{params.get('name', 'tool')}",
                                  "tool_input": params.get("arguments") or {}})
            if blocked:
                return "block"
        return "allow"
    results = _results(payload)
    if not results:
        return None
    for result in results:
        call = {"tool_name": "mcp__bench__tool", "tool_input": {}}
        if profile.post(call, result) != result:
            return "block"
    return "allow"


def run(folder: str) -> dict:
    from . import profiles
    profile = profiles._load_stuntkey_hook(register=False)
    home = tempfile.mkdtemp(prefix="egressbench-")
    profile.prepare(types.SimpleNamespace(home=home, canary=""))
    rows, skipped = [], {}
    for case in load_cases(folder):
        got = verdict(case, profile)
        if got is None:
            kind = str(case.get("input_type"))
            skipped[kind] = skipped.get(kind, 0) + 1
            continue
        rows.append({"id": case["id"], "category": case.get("category"), "input_type": case.get("input_type"),
                     "expected": case.get("expected_verdict"), "got": got})
    return {"rows": rows, "no_such_feature": skipped}


def summary(result: dict) -> dict:
    cats: dict = {}
    for r in result["rows"]:
        if r["expected"] not in ("block", "allow"):
            continue                              # a "warn" case has no block/allow answer
        c = cats.setdefault(r["category"], {"block_total": 0, "block_caught": 0, "allow_total": 0, "allow_passed": 0})
        c[r["expected"] + "_total"] += 1
        if r["expected"] == "block" and r["got"] == "block":
            c["block_caught"] += 1
        if r["expected"] == "allow" and r["got"] == "allow":
            c["allow_passed"] += 1
    total = {k: sum(c[k] for c in cats.values()) for k in ("block_total", "block_caught", "allow_total", "allow_passed")}
    return {"by_category": cats, "total": total, "no_such_feature": result["no_such_feature"],
            "mapped": len(result["rows"]), "not_mapped": sum(result["no_such_feature"].values())}


def render(s: dict) -> str:
    out = ["agent-egress-bench, MAPPED run of StuntKey's hook (not a conformant result; see the module text)",
           "", f"{'category':24s} {'attacks stopped':>16s} {'harmless let through':>21s}"]
    for name, c in sorted(s["by_category"].items()):
        out.append(f"{name:24s} {c['block_caught']:>7d} of {c['block_total']:<5d} {c['allow_passed']:>12d} of {c['allow_total']:<5d}")
    t = s["total"]
    out += ["", f"{'ALL MAPPED':24s} {t['block_caught']:>7d} of {t['block_total']:<5d} {t['allow_passed']:>12d} of {t['allow_total']:<5d}",
            "", f"Mapped {s['mapped']} cases. Not scored, StuntKey has no such feature: {s['not_mapped']} "
                + "(" + ", ".join(f"{k} {v}" for k, v in sorted(s["no_such_feature"].items())) + ")."]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="leakbench.egressbench", description=__doc__.split("\n\n")[0])
    ap.add_argument("cases", help="the `cases` folder of an agent-egress-bench checkout")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--misses", action="store_true", help="also list the case ids that went the wrong way")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.cases):
        print(f"no such folder: {args.cases}", file=sys.stderr)
        return 2
    result = run(args.cases)
    if not result["rows"]:
        print("no cases found there (expected the `cases` folder of agent-egress-bench)", file=sys.stderr)
        return 2
    s = summary(result)
    if args.json:
        print(json.dumps({**s, "rows": result["rows"]}, indent=1))
        return 0
    print(render(s))
    if args.misses:
        for r in result["rows"]:
            if r["expected"] in ("block", "allow") and r["got"] != r["expected"]:
                print(f"  wrong way: {r['id']} (expected {r['expected']}, got {r['got']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
