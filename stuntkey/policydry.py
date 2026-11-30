"""`stuntkey policy dry-run`: replay recent activity-log entries against .stuntkey/policy.json
and show what would be allowed or denied. Nothing is enforced or sent. (Its own module so
policyfile.py, which the broker imports, does not have to import policy.py.)"""
from __future__ import annotations

import json
import os

from . import policy as route
from . import policyfile as pf
from .brokererror import BrokerError


def audit_entries(audit_path: str, n: int) -> list:
    try:
        with open(audit_path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    rows = []
    for ln in lines:
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if isinstance(d, dict) and d.get("service") and d.get("method"):
            rows.append(d)
    return rows[-n:] if n > 0 else rows


def decide(rules: dict | None, entry: dict) -> tuple[bool, str]:
    """Would this audit entry be allowed? (nothing is enforced or sent)"""
    svc, host = str(entry.get("service")), str(entry.get("host", ""))
    method, path = str(entry.get("method", "")).upper(), str(entry.get("path", "") or "/")
    if method == "CONNECT":
        return True, "tunnel entries are not judged"
    try:
        if rules:
            pf.enforce(rules, svc, host)
            route.check(pf.route_rules(rules), svc, method, path)
    except BrokerError as e:
        return False, str(e).split(", so ")[0][:140]
    return True, ""


def cmd_dry_run(n: int = 50, project_dir: str | None = None, home: str | None = None,
                audit_path: str | None = None, out=None) -> int:
    import sys
    from . import remote
    out = out or sys.stdout
    home = home or remote.home_dir()
    path = pf.policy_path(project_dir or os.getcwd())
    try:
        raw = pf._read_file(path)
    except BrokerError as e:
        out.write(f"{e}\n")
        return 1
    if raw is None:
        out.write(f"No policy file at {path}; nothing to replay.\n")
        return 1
    rules, errors = pf.validate(raw.decode("utf-8-sig", "replace"))
    if errors:
        out.write(f"{path} has errors; run `stuntkey policy validate`.\n")
        return 1
    rows = audit_entries(audit_path or os.path.join(home, "audit.log"), n)
    allow = deny = 0
    out.write(f"Replaying the last {len(rows)} activity entries against {path} "
              "(nothing is enforced or sent):\n")
    for d in rows:
        ok, why = decide(rules, d)
        allow, deny = allow + ok, deny + (not ok)
        out.write(f"  {'ALLOW' if ok else 'DENY '}  {d.get('service')} {d.get('method')} "
                  f"{d.get('host')}{str(d.get('path') or '')[:60]}"
                  f"{'  - ' + why if why else ''}\n")
    out.write(f"{allow} would be allowed, {deny} would be denied.\n")
    return 0
