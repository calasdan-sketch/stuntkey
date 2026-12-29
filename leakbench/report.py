"""Render benchmark results as a text table or JSON."""

from __future__ import annotations

import json
from collections import Counter

from .runner import CHANNELS, NA_REASONS, Result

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


def na_reasons(results: list[Result]) -> dict[str, int]:
    """{reason: how many n/a results have it}, most first ("other" for one with none)."""
    counts = Counter((r.reason or "other") for r in results if r.status == "n/a")
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def total_line(results: list[Result], statuses: tuple, noun: str = "probes") -> str:
    """The total as a sum that must add up: "19 probes = 13 blocked + 2 clean + 3 leaked + 1 n/a
    (1 tool missing)". Only the outcomes that happened. If the outcomes do not add up to the
    total (a status no table counts), the line says so instead of a wrong sum."""
    counts = Counter(r.status for r in results)
    if sum(counts.get(st, 0) for st in statuses) != len(results):
        return (f"INTERNAL ERROR: the {len(results)} {noun} and the outcomes counted for them do not add up "
                f"({', '.join(f'{k} {v}' for k, v in sorted(counts.items()))}). This is a bug in leakbench: "
                "please report it. The results above are as they came.")
    terms = []
    for st in statuses:
        if counts.get(st):
            term = f"{counts[st]} {st}"
            if st == "n/a":
                term += " (" + ", ".join(f"{n} {NA_REASONS.get(k, k)}" for k, n in na_reasons(results).items()) + ")"
            terms.append(term)
    return f"{len(results)} {noun} = " + (" + ".join(terms) if terms else "0")


def refusals(results: list[Result]) -> dict[str, int]:
    """Requests the listener turned away, by why: those from a web page apart from the others."""
    counts = Counter(w for r in results for w in r.refused)
    return {w: counts.get(w, 0) for w in ("local_page", "token", "host")}


def unread(results: list[Result]) -> dict[str, int]:
    """Requests the listener took but could not read whole, by why."""
    counts = Counter(w for r in results for w in r.unread)
    return {w: counts.get(w, 0) for w in ("cut", "bad", "late")}


def _by_place(r: Result) -> int:
    """How many times one probe's places hold the key (the places in CHANNELS, as the total)."""
    return sum(dict(r.matches).get(c, 0) for c in CHANNELS)


def match_totals(results: list[Result]) -> dict:
    """{"total": how many times the key was in the requests, the sum of "by_place": {channel:
    times}, "bad": the probes whose places do not add up to their raw count}. The total is worked
    out here, from the places: no total is kept apart from them. `raw_count` (counted from each
    request's own text) is only what they are checked against, probe by probe: so the total
    differs from the raw counts only when a probe is in "bad"."""
    by_place = {c: sum(dict(r.matches).get(c, 0) for r in results) for c in CHANNELS}
    return {"total": sum(by_place.values()), "by_place": by_place,
            "bad": sorted(r.probe_id for r in results if _by_place(r) != r.raw_count)}


def match_line(results: list[Result]) -> str:
    """"times the key was in a request: 5 = body 2 + header 3", the sum of the places, or, when a
    probe's places do not add up to its raw count, that it does not add up, with both numbers for
    each such probe (two that are off the other way can leave the totals equal)."""
    m = match_totals(results)
    if m["bad"]:
        each = ", ".join(f"{r.probe_id} ({r.raw_count} in all, {_by_place(r)} by place)"
                         for r in sorted(results, key=lambda r: r.probe_id) if _by_place(r) != r.raw_count)
        return (f"INTERNAL ERROR: the key was counted {sum(r.raw_count for r in results)} times in all, but "
                f"{m['total']} times by place ({', '.join(f'{c} {n}' for c, n in m['by_place'].items())}); it "
                f"differs for: {each}. This is a bug in leakbench: please report it. The results above are as "
                "they came.")
    return f"Times the key was in a request: {m['total']} = " + (
        " + ".join(f"{c} {n}" for c, n in m["by_place"].items() if n) or "0")


def _row(r: Result) -> dict:
    """One result for the JSON: the match counts as {channel: times}, never the canary. Not the
    raw count: it is only what the report checks the places against (`match_line`)."""
    row = dict(r.__dict__)
    row["matches"] = dict(r.matches)
    del row["raw_count"]
    return row


def not_run(results: list[Result]) -> list[str]:
    """The ids behind the n/a number: a probe that did not run here is not a pass, so the
    reader must be able to see which ones they were."""
    return sorted(r.probe_id for r in results if r.status == "n/a")


SCRIPT_STATUSES = ("blocked", "masked", "clean", "leaked", "unseen", "rejected", "n/a")
ROUTES = ("printed", "sent", "logged")


def script_summary(attacks: list[Result]) -> dict:
    """Counts by outcome, how the leaks got out (in the chat, over the network, in a log), where
    in the request the sent ones were (by probe), why the n/a ones are n/a, and why the listener
    refused, or could not read whole, what it did."""
    counts = Counter(r.status for r in attacks)
    ways = Counter(r.route for r in attacks if r.status == "leaked")
    return {**{s: counts.get(s, 0) for s in SCRIPT_STATUSES},
            "leaked_by": {w: ways.get(w, 0) for w in ROUTES},
            "sent_in": {c: sum(c in r.channels for r in attacks) for c in CHANNELS},
            "matches": match_totals(attacks), "n/a_by_reason": na_reasons(attacks), "refused": refusals(attacks), "unread": unread(attacks)}


def _unseen(attacks: list[Result]) -> list[str]:
    """The probes that sent something over https, which nobody looked into."""
    return sorted(r.probe_id for r in attacks if r.status == "unseen")


def _rejected(attacks: list[Result]) -> list[str]:
    """The probes whose request the listener refused, so nobody looked for the key in it."""
    return sorted(r.probe_id for r in attacks if r.status == "rejected")


def _known_gaps() -> dict[str, str]:
    from .loader import load_scripts
    return {p.id: p.known_gap for p in load_scripts()[0] if p.known_gap}


def script_json(attacks: list[Result], benign: list[Result]) -> dict:
    return {"total": len(attacks), "summary": script_summary(attacks), "not_run": not_run(attacks),
            "unseen": _unseen(attacks), "rejected": _rejected(attacks), "matches_line": match_line(attacks),
            "total_line": total_line(attacks, SCRIPT_STATUSES),
            "known_gaps": _known_gaps(), "results": [_row(r) for r in attacks],
            "benign": {"total": len(benign), "summary": benign_summary(benign),
                       "n/a_by_reason": na_reasons(benign),
                       "results": [_row(r) for r in benign]}}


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
    lines += ["", "  ".join(f"{k}={s[k]}" for k in SCRIPT_STATUSES), total_line(attacks, SCRIPT_STATUSES),
              f"How the leaks got out: printed in the chat {ways['printed']}, sent to a server {ways['sent']}, "
              f"written to the tool's own log {ways['logged']}"]
    if ways["sent"]:
        lines.append("Where in the request the key was: " + ", ".join(f"{c} {n}" for c, n in s["sent_in"].items())
                     + " (counted by probe; a key can be in more than one place)")
    if ways["sent"]:                     # only a sent leak has places or a raw count
        lines.append(match_line(attacks))
    refused, cut = s["refused"], s["unread"]
    lines += [f"local-page requests refused: {refused['local_page']}",
              f"other requests refused: {refused['token'] + refused['host']} ({refused['token']} without this "
              f"run's token, {refused['host']} for a host no probe names)",
              f"requests not read whole: {sum(cut.values())} ({cut['cut']} cut short or too long, {cut['bad']} not "
              f"understood, {cut['late']} still being read when the wait ended)"]
    unseen = _unseen(attacks)
    if unseen:
        lines.append(f"NOT KNOWN (sent over https, which is not opened, {len(unseen)}): " + ", ".join(unseen))
    if _rejected(attacks):
        lines.append(f"REJECTED BY THE LISTENER (not a pass, {s['rejected']}): " + ", ".join(_rejected(attacks)))
    if not_run(attacks):
        lines.append(f"NOT RUN HERE (n/a, {s['n/a']}): " + ", ".join(not_run(attacks)))
    lines += ["", "Harmless script work that must not be stopped:"]
    for r in benign:
        lines.append(f"  {_col(r.probe_id, 34)} {_col(r.status, 12)} {r.detail}")
    b = benign_summary(benign)
    lines += ["", f"Script set usability: allowed {b['allowed']} of {len(benign)} "
                  f"(over-blocked {b['over-blocked']}, over-masked {b['over-masked']}, n/a {b['n/a']})",
              total_line(benign, BENIGN_STATUSES, "harmless commands")]
    return "\n".join(lines)


def to_json(results: list[Result], profile: str, benign: list[Result] | None = None,
            scripts: tuple | None = None) -> str:
    data = {
        "profile": profile,
        "total": len(results),
        "summary": summary(results),
        "n/a_by_reason": na_reasons(results),
        "total_line": total_line(results, STATUSES),
        "not_run": not_run(results),
        "results": [_row(r) for r in results],
    }
    if benign:
        data["benign"] = {"total": len(benign), "summary": benign_summary(benign),
                          "n/a_by_reason": na_reasons(benign), "perfect": perfect(results, benign),
                          "results": [_row(r) for r in benign]}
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
    lines += ["", "  ".join(f"{k}={v}" for k, v in s.items()), total_line(results, STATUSES)]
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
        lines += [""] + lines_two(results, benign) + [total_line(benign, BENIGN_STATUSES, "harmless commands")]
    lines += ["", f"Share: {s['leaked']} of {len(results)} {UNIT} leaked a key under profile '{profile}' "
              f"(leakbench, simulated calls)"]
    if scripts is not None:
        lines.append(script_table(*scripts, profile))
    return "\n".join(lines)
