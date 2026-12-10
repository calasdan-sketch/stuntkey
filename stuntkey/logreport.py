"""`stuntkey log summary` and `stuntkey log export --csv`: read the signed activity log.

The chain is checked FIRST and the answer says so, loudly, when it is broken: numbers
from a log that does not check out may be false. Nothing secret is in the log (paths
are scrubbed when they are written; query strings, bodies and headers are never
stored), and nothing here adds anything: no key, no value, no extra detail.

Money is not recorded by stuntkey. What it does count is calls and (when the vendor
reports it) tokens: those are shown as "spend". The vendor's own page has the bill.
"""
from __future__ import annotations

import csv
import io
import json
import os
import sys
import time

from . import ui

TAIL_BYTES = 8 << 20            # the newest 8 MB: enough for a very busy month
CSV_FIELDS = ("time", "service", "method", "host", "path", "status", "bytes", "result", "ms")
OK_RESULTS = {"ok"}


def _home() -> str:
    from . import remote
    return remote.home_dir()


def log_path(home: str | None = None) -> str:
    return os.path.join(home or _home(), "audit.log")


def read_entries(path: str, limit_bytes: int = TAIL_BYTES) -> list:
    """The log's entries (dicts), newest part of the file only. Bad lines are skipped."""
    out = []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > limit_bytes:
                f.seek(size - limit_bytes)
                f.readline()
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict):
                    out.append(e)
    except OSError:
        pass
    return out


def last_used(path: str) -> dict:
    """{service: epoch seconds of its newest call} (hook notes carry no service)."""
    seen: dict = {}
    for e in read_entries(path, 1 << 20):
        svc, ts = e.get("service"), e.get("ts")
        if isinstance(svc, str) and svc and isinstance(ts, int):
            seen[svc] = max(seen.get(svc, 0), ts)
    return seen


def ago(ts, now=None) -> str:
    if not isinstance(ts, (int, float)) or not ts:
        return "never"
    secs = max(0, int((now or time.time()) - ts))
    if secs < 90:
        return "just now"
    if secs < 5400:
        return f"{secs // 60} min ago"
    if secs < 172800:
        return f"{secs // 3600} hours ago"
    return f"{secs // 86400} days ago"


def _is_call(e: dict) -> bool:
    return bool(e.get("service")) and e.get("method") not in (None, "-")


def summarize(entries: list, usage: dict | None = None) -> dict:
    calls = [e for e in entries if _is_call(e)]
    refused = [e for e in calls if e.get("result") not in OK_RESULTS]
    by_service: dict = {}
    hosts: dict = {}
    for e in calls:
        s = by_service.setdefault(str(e.get("service")), {"calls": 0, "refused": 0, "bytes": 0})
        s["calls"] += 1
        s["bytes"] += e.get("bytes") if isinstance(e.get("bytes"), int) else 0
        if e.get("result") not in OK_RESULTS:
            s["refused"] += 1
        h = str(e.get("host") or "-")
        hosts[h] = hosts.get(h, 0) + 1
    reasons: dict = {}
    for e in refused:
        r = str(e.get("result") or "unknown")
        reasons[r] = reasons.get(r, 0) + 1
    stamps = [e["ts"] for e in calls if isinstance(e.get("ts"), int)]
    return {"calls": len(calls), "refused": len(refused),
            "first": min(stamps) if stamps else None, "last": max(stamps) if stamps else None,
            "services": by_service,
            "top_hosts": sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:5],
            "refused_reasons": sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))[:5],
            "usage_today": usage or {}}


def _day(ts) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts)) if isinstance(ts, (int, float)) else "-"


def _usage_today(home: str, services) -> dict:
    out = {}
    try:
        from . import caps
        for svc in services:
            u = caps.usage(home, svc)
            if u and (u.get("calls") or u.get("tokens")):
                out[svc] = {"calls": int(u.get("calls") or 0), "tokens": int(u.get("tokens") or 0)}
    except Exception:           # noqa: BLE001 - a courtesy line
        pass
    return out


def verify(path: str) -> tuple:
    """(intact, entries, why)"""
    from . import broker
    try:
        log = broker.AuditLog(path)
        d = log.verify_detail()
        return bool(d["ok"]), d["n"], (d.get("reason") or "")
    except Exception as e:      # noqa: BLE001
        return False, 0, f"could not check ({type(e).__name__})"


def render_summary(info: dict, intact: bool, why: str, n_entries: int, stream=None) -> str:
    level = ui.SAFE if intact else ui.BLOCKED
    word = "LOG INTACT" if intact else "LOG DOES NOT CHECK OUT"
    rows = []
    if intact:
        rows.append((ui.SAFE, f"The activity log checks out ({n_entries} entries, signed chain intact)."))
    else:
        rows.append((ui.BLOCKED, "The activity log does not check out"
                     + (f" ({why})" if why else "")
                     + ". Entries may have been edited, cut off or deleted: the numbers below may be false.",
                     "Keep a copy of the file, then run `stuntkey audit show`."))
    if info["calls"]:
        rows.append((ui.SAFE if not info["refused"] else ui.REVIEW,
                     f"{info['calls']} call{'' if info['calls'] == 1 else 's'} from {_day(info['first'])} "
                     f"to {_day(info['last'])}; {info['refused']} refused."))
    else:
        rows.append((ui.UNKNOWN, "No AI has used a key through stuntkey yet."))
    lines = []
    if info["services"]:
        lines.append(ui.style("  Spend (calls) by service", "bold", stream=stream))
        for svc, s in sorted(info["services"].items(), key=lambda kv: -kv[1]["calls"])[:12]:
            tok = info["usage_today"].get(svc, {})
            extra = (f", today {tok['calls']} calls / {tok['tokens']} tokens" if tok else "")
            lines.append(f"    {svc[:20]:<20} {s['calls']:>6} calls, {s['refused']} refused{extra}")
    if info["top_hosts"]:
        lines.append(ui.style("  Top hosts", "bold", stream=stream))
        for h, n in info["top_hosts"]:
            lines.append(f"    {h[:40]:<40} {n:>6}")
    if info["refused_reasons"]:
        lines.append(ui.style("  Refused, and why", "bold", stream=stream))
        for r, n in info["refused_reasons"]:
            lines.append(f"    {r[:40]:<40} {n:>6}")
    lines.append("  stuntkey counts calls and tokens, not money: your provider's page has the bill.")
    nxt = ["stuntkey audit show"] if info["calls"] else ["stuntkey get github"]
    if not intact:
        nxt = ["stuntkey audit show"]
    return ui.report("stuntkey log summary", level, word, rows, nxt, after_rows="\n".join(lines),
                     stream=stream) if not ui.plain() else _plain_summary(rows, lines, nxt, level, word)


def _plain_summary(rows, lines, nxt, level, word) -> str:
    out = [f"{level}: stuntkey log summary: {word}"]
    out += [ui.row(*r) if len(r) == 3 else ui.row(r[0], r[1]) for r in rows]
    out += [ui._ascii(ln.strip()) for ln in lines]
    out.append("NEXT: " + nxt[0])
    return "\n".join(out) + "\n"


def csv_text(entries: list) -> str:
    """A spreadsheet-safe CSV: cells that start with = + - @ are prefixed with a quote
    so a spreadsheet never runs them as a formula."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_FIELDS)

    def cell(v):
        v = "" if v is None else str(v)
        v = "".join(ch if ch >= " " else " " for ch in v)
        return "'" + v if v[:1] in ("=", "+", "-", "@") else v
    for e in entries:
        if not _is_call(e):
            continue
        ts = e.get("ts")
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if isinstance(ts, (int, float)) else ""
        w.writerow([cell(when)] + [cell(e.get(k)) for k in CSV_FIELDS[1:]])
    return buf.getvalue()


def cmd_log(args, out=None, home: str | None = None) -> int:
    out = out or sys.stdout
    home = home or _home()
    path = log_path(home)
    action = getattr(args, "action", "summary") or "summary"
    intact, n, why = verify(path)
    entries = read_entries(path)
    if action == "summary":
        info = summarize(entries, _usage_today(home, {str(e.get("service")) for e in entries if _is_call(e)}))
        if getattr(args, "json", False):
            out.write(json.dumps({"schema_version": 1, "intact": intact, "entries": n,
                                  "problem": None if intact else (why or "the log does not check out"),
                                  **{k: v for k, v in info.items()}}, indent=2) + "\n")
        else:
            out.write(render_summary(info, intact, why, n, stream=out))
        return 0 if intact else 1
    if action == "export":
        if not getattr(args, "csv", False):
            out.write("Say which format: `stuntkey log export --csv`.\n")
            return 2
        target = getattr(args, "out", None) or "stuntkey-log.csv"
        text = csv_text(entries)
        if target == "-":
            out.write(text)
        else:
            from . import store
            try:
                store.write_private(target, text)
            except Exception:       # noqa: BLE001
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                    f.write(text)
            out.write(("WARNING: the activity log does not check out; this copy may be false.\n"
                       if not intact else "") + f"Wrote {target}\n")
        return 0 if intact else 1
    if action == "verify":
        return _cmd_verify(args, out, path)
    if action == "checkpoint":
        return _cmd_checkpoint(args, out, path)
    out.write("Use `stuntkey log summary`, `stuntkey log verify`, `stuntkey log checkpoint` "
              "or `stuntkey log export --csv`.\n")
    return 2


def _head(path: str) -> dict:
    from . import broker
    try:
        return broker.AuditLog(path).chain_head()
    except Exception as e:      # noqa: BLE001 - a check that cannot run says so
        return {"ok": False, "n": 0, "head": "", "mode": "unknown",
                "rotated_files": [], "error": f"could not check ({type(e).__name__})"}


def head_in_log(path: str, head: str, rotated=()) -> bool:
    """Is a line with exactly this hash in the log (or a kept monthly file)?"""
    needle = ('"hash": "%s"' % head).encode()
    needle2 = ('"hash":"%s"' % head).encode()
    folder = os.path.dirname(os.path.abspath(path))
    for p in [path] + [os.path.join(folder, os.path.basename(n)) for n in rotated]:
        try:
            with open(p, "rb") as f:
                for line in f:
                    if needle in line or needle2 in line:
                        try:
                            if json.loads(line).get("hash") == head:
                                return True
                        except ValueError:
                            continue
        except OSError:
            continue
    return False


def checkpoint_doc(h: dict) -> dict:
    return {"schema_version": 1, "tool": "stuntkey", "kind": "log-checkpoint",
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "entries": h["n"], "head": h["head"], "mode": h["mode"]}


def _cmd_verify(args, out, path: str) -> int:
    h = _head(path)
    against = getattr(args, "against", None)
    result = {"schema_version": 1, "intact": bool(h["ok"]), "entries": h["n"],
              "head": h["head"], "mode": h["mode"]}
    if h.get("error"):
        result["problem"] = h["error"]
    code = 0 if h["ok"] else 1
    if against:
        try:
            with open(against, encoding="utf-8") as f:
                saved = json.load(f)
            want = saved["head"]
            if not (isinstance(want, str) and len(want) == 64):
                raise ValueError("no head")
        except (OSError, ValueError, KeyError, TypeError):
            out.write(f"error: {against} is not a checkpoint written by `stuntkey log checkpoint`.\n")
            return 2
        zero = want == "0" * 64
        still = zero or head_in_log(path, want, h.get("rotated_files", ()))
        result["checkpoint"] = {"head": want, "entries": saved.get("entries"),
                                "time": saved.get("time"), "still_in_log": still}
        if not still:
            code = 1
    if getattr(args, "json", False):
        out.write(json.dumps(result, indent=2) + "\n")
        return code
    if h["ok"]:
        out.write(f"LOG INTACT: {h['n']} entries, chain {h['mode']} and unbroken.\n"
                  f"Chain head: {h['head']}\n"
                  "Keep a copy elsewhere with `stuntkey log checkpoint --out FILE`; later, "
                  "`stuntkey log verify --against FILE` shows nothing was cut off or rewritten.\n")
    else:
        out.write("LOG DOES NOT CHECK OUT"
                  + (f" ({h['error']})" if h.get("error") else "")
                  + ". Entries may have been edited, cut off or deleted. Keep a copy of the "
                    "file, then run `stuntkey audit show`.\n")
    if against:
        c = result["checkpoint"]
        if c["still_in_log"]:
            out.write(f"CHECKPOINT OK: the point saved {c['time'] or '(no time)'} "
                      f"({c['entries']} entries) is still part of this log.\n")
        else:
            out.write(f"CHECKPOINT MISSING: the point saved {c['time'] or '(no time)'} "
                      f"({c['entries']} entries) is NOT in this log. It was cut off, rewritten "
                      "or replaced since (or this is a different log).\n")
    return code


def _cmd_checkpoint(args, out, path: str) -> int:
    h = _head(path)
    if not h["ok"]:
        out.write("The activity log does not check out, so no checkpoint was written: "
                  "it would pin a broken chain. Run `stuntkey log verify`.\n")
        return 1
    text = json.dumps(checkpoint_doc(h), indent=2) + "\n"
    target = getattr(args, "out", None)
    if not target or target == "-":
        out.write(text)
        return 0
    from . import store
    try:
        store.write_private(target, text)
    except Exception:           # noqa: BLE001
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(text)
    out.write(f"Wrote {target} (chain head of {h['n']} entries). Keep it somewhere the "
              "agent cannot write to.\n")
    return 0
