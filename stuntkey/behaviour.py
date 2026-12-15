"""A plain-statistics check for "this is not how this key is normally used".

Idea taken from anomaly detection: learn what normal looks like, then notice what sits far
from it. No neural network and no downloads: it counts. For each service it remembers the
SHAPES of the calls made (the method and the path with ids and numbers taken out) and the
hours of the day they happen in. Once a service has been used enough to have a normal
(MIN_CALLS), a shape or an hour never seen before is reported in the notices file that
`stuntkey status` shows, once per new shape. It never blocks a call and never raises: it is
a smoke alarm, not a lock. The signed spending caps and the permission windows are the locks.

Limits, stated plainly: it only knows what went through stuntkey, and it learns from whoever
uses the key first (a misused key from day one looks normal). The file is signed with the
same secret as the spending records when that secret exists; a file changed by anything
else is thrown away and learning starts again, with a notice saying so. Where there is no
such secret (no keychain), the file is plain JSON in stuntkey's own folder.
"""
from __future__ import annotations

import hashlib
import hmac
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


TAMPERED = "the record of normal use was changed by something other than stuntkey; it was thrown away and learning starts again"


def _sig(key: bytes, services: dict) -> str:
    return hmac.new(key, json.dumps(services, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def _load(home: str, key: bytes | None) -> tuple[dict, bool]:
    """(services, tampered). A signed file whose signature does not match, or an unsigned
    file where a key exists (the signature was taken off), counts as tampered."""
    try:
        with open(os.path.join(home, FILE), encoding="utf-8") as f:
            doc = json.load(f)
    except FileNotFoundError:
        return {}, False
    except (OSError, ValueError):
        return {}, True
    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
        return {}, True
    services = doc["services"]
    if key is not None and not hmac.compare_digest(str(doc.get("sig", "")), _sig(key, services)):
        return {}, True
    return services, False


def _save(home: str, services: dict, key: bytes | None) -> None:
    from .store import write_private
    doc = {"services": services}
    if key is not None:
        doc["sig"] = _sig(key, services)
    write_private(os.path.join(home, FILE), json.dumps(doc, sort_keys=True))


def observe(home: str, service: str, method: str, path: str, now: float | None = None,
            key: bytes | None = None) -> list:
    """Record one call; return plain-words reasons it is unusual (empty when normal or still
    learning). `key`: the signing secret, or None where there is none. Never raises."""
    try:
        now = time.time() if now is None else now
        hour = time.gmtime(now).tm_hour
        sh = shape(method, path)
        data, tampered = _load(home, key)
        svc = data.setdefault(str(service)[:60], {"calls": 0, "shapes": {}, "hours": [0] * 24})
        reasons = [TAMPERED] if tampered else []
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
        _save(home, data, key)
        return reasons
    except Exception:
        return []


def report(home: str, service: str, method: str, path: str, notify=None, key=None) -> list:
    """observe(), and hand each reason to `notify(home, text)` (caps.notice: the notices file
    `stuntkey status` shows). The notice function and the key are passed in so this module
    imports nothing from the rest of stuntkey."""
    reasons = observe(home, service, method, path, key=key)
    if reasons and notify:
        for r in reasons:
            try:
                notify(home, "unusual use: " + r)
            except Exception:
                pass
    return reasons
