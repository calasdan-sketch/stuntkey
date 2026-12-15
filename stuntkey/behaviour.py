"""A plain-statistics check for "this is not how this key is normally used".

Idea taken from anomaly detection: learn what normal looks like, then notice what sits far
from it. No neural network and no downloads: it counts. For each service it remembers the
SHAPES of the calls made (the method and the path with ids and numbers taken out) and the
hours of the day they happen in. Once a service has been used enough to have a normal
(MIN_CALLS), a shape or an hour never seen before is reported in the notices file that
`stuntkey status` shows, once per new shape. It never blocks a call and never raises: it is
a smoke alarm, not a lock. The signed spending caps and the permission windows are the locks.

Limits, stated plainly: it only knows what went through stuntkey; it learns from whoever uses
the key first (a misused key from day one looks normal); and the file is plain JSON in
stuntkey's own folder, which the hook keeps agents out of, but it is not signed.
"""
from __future__ import annotations

import json
import os
import re
import time

FILE = "behaviour.json"
MIN_CALLS = 30            # calls a service needs before "normal" means anything
MAX_SHAPES = 200          # a service with more shapes than this is too varied to judge
MAX_SERVICES = 100
_ID = re.compile(r"^(?:\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{32,40}|[A-Za-z0-9_-]{20,})$")


def shape(method: str, path: str) -> str:
    """`GET /v1/users/8841/repos` -> `GET /v1/users/{id}/repos`."""
    clean = str(path or "/").split("?", 1)[0].split("#", 1)[0]
    parts = [("{id}" if _ID.match(p) else p.lower()[:40]) for p in clean.split("/") if p]
    return f"{str(method or 'GET').upper()[:8]} /" + "/".join(parts[:6])


def _load(home: str) -> dict:
    try:
        with open(os.path.join(home, FILE), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(home: str, data: dict) -> None:
    from .store import write_private
    write_private(os.path.join(home, FILE), json.dumps(data, sort_keys=True))


def observe(home: str, service: str, method: str, path: str, now: float | None = None) -> list:
    """Record one call; return plain-words reasons it is unusual (empty when normal or still
    learning). Never raises."""
    try:
        now = time.time() if now is None else now
        hour = time.gmtime(now).tm_hour
        sh = shape(method, path)
        data = _load(home)
        svc = data.setdefault(str(service)[:60], {"calls": 0, "shapes": {}, "hours": [0] * 24})
        reasons = []
        if svc["calls"] >= MIN_CALLS and len(svc["shapes"]) <= MAX_SHAPES:
            if sh not in svc["shapes"]:
                reasons.append(f"{service}: a kind of call not seen before in {svc['calls']} calls ({sh})")
            if not svc["hours"][hour]:
                reasons.append(f"{service}: used at an hour (UTC {hour:02d}:00) it has never been used at")
        svc["calls"] += 1
        if len(svc["shapes"]) <= MAX_SHAPES or sh in svc["shapes"]:
            svc["shapes"][sh] = svc["shapes"].get(sh, 0) + 1
        svc["hours"][hour] += 1
        if len(data) > MAX_SERVICES:
            data = dict(list(data.items())[-MAX_SERVICES:])
        _save(home, data)
        return reasons
    except Exception:
        return []


def report(home: str, service: str, method: str, path: str, notify=None) -> list:
    """observe(), and hand each reason to `notify(home, text)` (caps.notice: the notices file
    `stuntkey status` shows). It is passed in so this module imports nothing from the rest."""
    reasons = observe(home, service, method, path)
    if reasons and notify:
        for r in reasons:
            try:
                notify(home, "unusual use: " + r)
            except Exception:
                pass
    return reasons
