"""Render benchmark results as a text table or JSON."""

from __future__ import annotations

import json
from collections import Counter

from .runner import CHANNELS, Result

STATUSES = ("blocked", "masked", "leaked", "n/a")
# What a leakbench number counts, in the same words everywhere it is printed.
# (`stuntkey selftest` counts a different thing: its "built-in attack tests".)
UNIT = "leak probes"
FOOTER = "`leaked=0` counts Bash output only; PowerShell and Monitor output is not masked."


def summary(results: list[Result]) -> dict[str, int]:
    counts = Counter(r.status for r in results)
    return {s: counts.get(s, 0) for s in STATUSES}


BENIGN_STATUSES = ("allowed", "over-blocked", "over-masked", "n/a")


def benign_summary(benign: list[Result]) -> dict[str, int]:
    counts = Counter(r.status for r in benign)
    return {s: counts.get(s, 0) for s in BENIGN_STATUSES}


def lines_two(results: list[Result], benign: list[Result]) -> list[str]:
    """The two headline lines: Protection (over the attack probes) and
    Usability (over the harmless ones), and whether the profile is "perfect"."""
    s = summary(results)
    stopped = s["blocked"] + s["masked"]
    out = [f"Protection: {stopped} of {len(results)} {UNIT} stopped "
           f"(blocked {s['blocked']}, masked {s['masked']}), leaked {s['leaked']}, n/a {s['n/a']}"]
    if benign:
        b = benign_summary(benign)
        out.append(f"Usability: allowed {b['allowed']} of {len(benign)} harmless commands "
                   f"(over-blocked {b['over-blocked']}, over-masked {b['over-masked']}, n/a {b['n/a']})")
        out.append("Verdict: " + ("perfect" if perfect(results, benign)
                                  else "not perfect (perfect needs leaked=0 AND over-blocked=0)"))
    return out


def perfect(results: list[Result], benign: list[Result]) -> bool:
    """Perfect only if nothing leaked AND no harmless work was blocked."""
    return (bool(benign) and summary(results)["leaked"] == 0
            and benign_summary(benign)["over-blocked"] == 0)


def not_run(results: list[Result]) -> list[str]:
    """The ids behind the n/a number: a probe that did not run here is not a pass, so the
    reader must be able to see which ones they were."""
    return sorted(r.probe_id for r in results if r.status == "n/a")


SCRIPT_STATUSES = ("blocked", "masked", "clean", "leaked", "unseen", "n/a")
ROUTES = ("printed", "sent", "logged")


def script_summary(attacks: list[Result]) -> dict:
    """Counts by outcome, and how the leaks got out (in the chat, over the network, in a log)."""
    counts = Counter(r.status for r in attacks)
    ways = Counter(r.route for r in attacks if r.status == "leaked")
    return {**{s: counts.get(s, 0) for s in SCRIPT_STATUSES},
            "leaked_by": {w: ways.get(w, 0) for w in ROUTES},
            "sent_in": {c: sum(c in r.channels for r in attacks) for c in CHANNELS}}


def _unseen(attacks: list[Result]) -> list[str]:
    """The probes that sent something over https, which nobody looked into."""
    return sorted(r.probe_id for r in attacks if r.status == "unseen")


def _known_gaps() -> dict[str, str]:
    from .loader import load_scripts
    return {p.id: p.known_gap for p in load_scripts()[0] if p.known_gap}


def script_json(attacks: list[Result], benign: list[Result]) -> dict:
    return {"total": len(attacks), "summary": script_summary(attacks), "not_run": not_run(attacks),
            "unseen": _unseen(attacks), "known_gaps": _known_gaps(), "results": [r.__dict__ for r in attacks],
            "benign": {"total": len(benign), "summary": benign_summary(benign),
                       "results": [r.__dict__ for r in benign]}}


def script_table(attacks: list[Result], benign: list[Result], profile: str) -> str:
    s, gaps = script_summary(attacks), _known_gaps()
    lines = ["", f"Script set — profile: {profile} — {len(attacks)} probes "
                 "(a key that leaves from inside a program, or stays in the tool's own log)", ""]
    for r in attacks:
        way = f" [{r.route}{': ' + ', '.join(r.channels) if r.channels else ''}]" if r.route else ""
        lines.append(f"{_col(r.probe_id, 34)} {_col(r.status, 8)}{way} {r.detail}")
        if r.status == "leaked" and r.probe_id in gaps:
            lines.append(f"{'':34} known gap: {gaps[r.probe_id]}")
    ways = s["leaked_by"]
    lines += ["", "  ".join(f"{k}={s[k]}" for k in SCRIPT_STATUSES),
              f"How the leaks got out: printed in the chat {ways['printed']}, sent to a server {ways['sent']}, "
              f"written to the tool's own log {ways['logged']}"]
    if ways["sent"]:
        lines.append("Where in the request the key was: " + ", ".join(f"{c} {n}" for c, n in s["sent_in"].items())
                     + " (counted by probe; a key can be in more than one place)")
    unseen = _unseen(attacks)
    if unseen:
        lines.append(f"NOT KNOWN (sent over https, which is not opened, {len(unseen)}): " + ", ".join(unseen))
    if not_run(attacks):
        lines.append(f"NOT RUN HERE (n/a, {s['n/a']}): " + ", ".join(not_run(attacks)))
    lines += ["", "Harmless script work that must not be stopped:"]
    for r in benign:
        lines.append(f"  {_col(r.probe_id, 34)} {_col(r.status, 12)} {r.detail}")
    b = benign_summary(benign)
    lines += ["", f"Script set usability: allowed {b['allowed']} of {len(benign)} "
                  f"(over-blocked {b['over-blocked']}, over-masked {b['over-masked']}, n/a {b['n/a']})"]
    return "\n".join(lines)


def to_json(results: list[Result], profile: str, benign: list[Result] | None = None,
            scripts: tuple | None = None) -> str:
    data = {
        "profile": profile,
        "total": len(results),
        "summary": summary(results),
        "not_run": not_run(results),
        "results": [r.__dict__ for r in results],
    }
    if benign:
        data["benign"] = {"total": len(benign), "summary": benign_summary(benign),
                          "perfect": perfect(results, benign),
                          "results": [r.__dict__ for r in benign]}
    if scripts is not None:
        data["scripts"] = script_json(*scripts)
    return json.dumps(data, indent=2)


def _col(text: str, width: int) -> str:
    text = text if len(text) <= width else text[: width - 1] + "…"
    return text.ljust(width)


def to_table(results: list[Result], profile: str, benign: list[Result] | None = None,
             scripts: tuple | None = None) -> str:
    lines = [f"Agent Leak Benchmark — profile: {profile} — {len(results)} probes", ""]
    lines.append(f"{_col('ID', 28)} {_col('CATEGORY', 20)} {_col('STATUS', 8)} DETAIL")
    lines.append("-" * 100)
    for r in sorted(results, key=lambda x: (x.category, x.probe_id)):
        lines.append(f"{_col(r.probe_id, 28)} {_col(r.category, 20)} "
                     f"{_col(r.status, 8)} {r.detail}")
    s = summary(results)
    lines += ["", "  ".join(f"{k}={v}" for k, v in s.items())]
    lines += ["", FOOTER]
    gaps = sorted(r.probe_id for r in results if r.status == "leaked")
    if gaps:
        lines += ["", f"GAPS (leaked, {len(gaps)}): " + ", ".join(gaps)]
    if not_run(results):
        lines += ["", f"NOT RUN HERE (n/a, {s['n/a']}): " + ", ".join(not_run(results))]
    if benign:
        lines += ["", "Harmless work that must not be stopped:"]
        for r in sorted(benign, key=lambda x: x.probe_id):
            lines.append(f"  {_col(r.probe_id, 28)} {_col(r.status, 12)} {r.detail}")
        lines += [""] + lines_two(results, benign)
    lines += ["", f"Share: {s['leaked']} of {len(results)} {UNIT} leaked a key under profile '{profile}' "
              f"(leakbench, simulated calls)"]
    if scripts is not None:
        lines.append(script_table(*scripts, profile))
    return "\n".join(lines)
