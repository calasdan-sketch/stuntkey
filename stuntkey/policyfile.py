"""The committable policy file: `.stuntkey/policy.json` in a project.

    {"version": 1,
     "egress": {"deny_unmatched": true, "allow_hosts": ["api.github.com"]},
     "services": {
       "github": {"hosts": ["api.github.com"], "read_only": true,
                  "paths": ["/repos", "/user"], "approval": "session",
                  "caps": {"max_calls": 200}},
       "openai": {"methods": ["GET", "POST"], "paths": ["/v1"], "approval": "always"}}}

JSON (not TOML) so it works on Python 3.10, where `tomllib` does not exist. It holds
rules only, never a key, so it can be committed; `validate` refuses a value that
looks like a key.

What each field does (every one only ever NARROWS what the recipes and
`stuntkey.policy` already allow):
  hosts        the recipe's host must be one of these (a leading `*.` matches subdomains)
  methods      allowed HTTP methods (QUERY / MUTATION as in stuntkey.policy); omitted: all
  read_only    shorthand for methods GET, HEAD, QUERY
  paths        allowed path prefixes (whole segments); omitted: all
  approval     session (default): ask once per run per service+host, then reads pass;
               once: the person's yes is remembered across runs;
               always: ask for every read too.
               (the proxy's prompt-free AI endpoints, chat/messages/embeddings, stay
               prompt-free by design; `always` applies where a window already opens)
  caps         {"max_calls": N}: most calls to this service in one run
  egress       deny_unmatched: a service with no rule here, or a host not listed, is refused

AN AGENT CAN WRITE THIS FILE, so it is not obeyed on its say-so. The last file a person
approved is remembered (its sha256 and its meaning) in a signed record. A changed file
is accepted by itself only when it is at least as strict as that record; anything looser,
or a deleted file, stops every brokered call until a person runs `stuntkey policy approve`.
The signed record lives in ~/.stuntkey, outside the project.
"""
from __future__ import annotations

import difflib
import hashlib
import hmac
import json
import os
import re
import stat
import time

from .brokererror import BrokerError
from .routeutil import _plain_prefix, _shown, _under

FILE_REL = os.path.join(".stuntkey", "policy.json")
STORE = "policyfile.approved"
PURPOSE = "policy"
MAX_BYTES = 64_000
TOP_KEYS = ("version", "egress", "services")
SERVICE_KEYS = ("hosts", "methods", "paths", "read_only", "approval", "caps")
EGRESS_KEYS = ("deny_unmatched", "allow_hosts")
MODES = ("once", "session", "always")
RANK = {"once": 1, "session": 2, "always": 3}
DEFAULT_MODE = "session"
READ_ONLY = frozenset({"GET", "HEAD", "QUERY"})
KNOWN_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "QUERY", "MUTATION"})
_SECRETISH = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{12,}|sk_(live|test)_[A-Za-z0-9]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY)")
_HOST = re.compile(r"(\*\.)?[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,60}", re.ASCII)


def _q(value, n: int = 40) -> str:
    """A name from the file, safe to print: escapes and control characters shown as text."""
    return json.dumps(str(value)[:n])[1:-1]


def policy_path(project_dir: str) -> str:
    return os.path.join(project_dir, FILE_REL)


# ---- parsing with line numbers ---------------------------------------------------

class _Where:
    """Find the line a name is written on (best effort: each name is looked for
    after the previous hit, so errors point at the right service)."""

    def __init__(self, text: str):
        self.text, self.pos = text, 0

    def line(self, *names: str) -> int:
        i = self.pos
        for n in names:
            j = self.text.find(json.dumps(n), i)
            if j < 0:
                j = self.text.find(json.dumps(n))
            if j >= 0:
                i = j
        return self.text.count("\n", 0, i) + 1

    def move_to(self, name: str) -> None:
        j = self.text.find(json.dumps(name), self.pos)
        if j >= 0:
            self.pos = j


def _near(word, options) -> str:
    m = difflib.get_close_matches(str(word).lower(), list(options), n=1, cutoff=0.5)
    return f' - did you mean "{m[0]}"?' if m else ""


def validate(text: str):
    """(rules, errors): rules is the normalized policy or None; errors is a list of
    (line, message). Never raises."""
    errors: list = []
    dups: list = []

    def pairs(items):
        seen = {}
        for k, v in items:
            if k in seen:
                dups.append(k)
            seen[k] = v
        return seen

    def no_const(name):
        raise ValueError(name)
    try:
        data = json.loads(text, object_pairs_hook=pairs, parse_constant=no_const)
    except json.JSONDecodeError as e:
        return None, [(e.lineno, f"not valid JSON: {e.msg} (column {e.colno})")]
    except (ValueError, RecursionError) as e:
        return None, [(1, f"not valid JSON: {str(e)[:60]}")]
    w = _Where(text)
    for d in dups:
        errors.append((w.line(d), f'the name "{_q(d)}" appears twice in one object '
                                  "(the last would win silently)"))
    if not isinstance(data, dict):
        return None, [(1, "the file must be a JSON object")]
    for k in data:
        if k not in TOP_KEYS:
            errors.append((w.line(k), f'unknown key "{_q(k)}"{_near(k, TOP_KEYS)} '
                                      f"(allowed: {', '.join(TOP_KEYS)})"))
    if data.get("version", 1) != 1:
        errors.append((w.line("version"), "version must be 1"))
    eg = data.get("egress", {})
    egress = {"deny_unmatched": False, "allow_hosts": ()}
    if not isinstance(eg, dict):
        errors.append((w.line("egress"), "egress must be an object"))
    else:
        for k in eg:
            if k not in EGRESS_KEYS:
                errors.append((w.line("egress", k), f'unknown key "{_q(k)}" in egress'
                                                    f"{_near(k, EGRESS_KEYS)}"))
        if not isinstance(eg.get("deny_unmatched", False), bool):
            errors.append((w.line("egress", "deny_unmatched"), "deny_unmatched must be true or false"))
        else:
            egress["deny_unmatched"] = eg.get("deny_unmatched", False)
        egress["allow_hosts"] = tuple(_hosts(eg.get("allow_hosts", []), w, ("egress", "allow_hosts"), errors))
    services = data.get("services", {})
    rules: dict = {}
    if not isinstance(services, dict):
        errors.append((w.line("services"), "services must be an object of service names"))
        services = {}
    w.move_to("services")
    for name, rule in services.items():
        w.move_to(name)
        if not _SERVICE.fullmatch(name):
            errors.append((w.line(name), f'the service name "{_q(name)}" must be letters, digits, ".", "_" or "-" '
                                         "only (a name with a space or an odd character would never match a service)"))
            continue
        if str(name).lower() in rules:
            errors.append((w.line(name), f'"{_q(name)}" is the same service as an earlier name in a different '
                                         "letter case (the last would win silently)"))
            continue
        if not isinstance(rule, dict):
            errors.append((w.line(name), f'"{_q(name)}" must be an object'))
            continue
        for k in rule:
            if k not in SERVICE_KEYS:
                errors.append((w.line(name, k), f'"{_q(name)}" has an unknown key '
                               f'"{_q(k)}"{_near(k, SERVICE_KEYS)} (allowed: {", ".join(SERVICE_KEYS)})'))
        r = {"hosts": None, "methods": None, "paths": None, "approval": DEFAULT_MODE,
             "max_calls": None}
        if "hosts" in rule:
            r["hosts"] = tuple(_hosts(rule["hosts"], w, (name, "hosts"), errors))
        if "methods" in rule:
            ms = rule["methods"]
            if not (isinstance(ms, list) and all(isinstance(m, str) for m in ms)):
                errors.append((w.line(name, "methods"), "methods must be a list of text"))
            else:
                for m in ms:
                    if m.upper() not in KNOWN_METHODS:
                        errors.append((w.line(name, "methods"), f'unknown method "{_q(m, 20)}"'
                                       f"{_near(m, [x.lower() for x in KNOWN_METHODS])}"))
                r["methods"] = frozenset(m.upper() for m in ms) & KNOWN_METHODS
        ro = rule.get("read_only", False)
        if not isinstance(ro, bool):
            errors.append((w.line(name, "read_only"), "read_only must be true or false"))
        elif ro:
            r["methods"] = READ_ONLY if r["methods"] is None else (r["methods"] & READ_ONLY)
        if "paths" in rule:
            ps = rule["paths"]
            if not (isinstance(ps, list) and all(isinstance(p, str) for p in ps)):
                errors.append((w.line(name, "paths"), "paths must be a list of text"))
            else:
                good = []
                for p in ps:
                    if _plain_prefix(p):
                        good.append(p)
                    else:
                        errors.append((w.line(name, "paths"), f'path "{_shown(p, 40)}" must '
                                       "start with / and have no `..`, `%`, `;` or backslash"))
                r["paths"] = tuple(good)
        if "approval" in rule:
            a = rule["approval"]
            if a not in MODES:
                errors.append((w.line(name, "approval"), f'approval must be one of {", ".join(MODES)}'
                               f"{_near(a, MODES) if isinstance(a, str) else ''}"))
            else:
                r["approval"] = a
        if "caps" in rule:
            c = rule["caps"]
            if not isinstance(c, dict) or set(c) - {"max_calls"}:
                errors.append((w.line(name, "caps"), 'caps may only hold "max_calls"'))
            elif "max_calls" in c:
                n = c["max_calls"]
                if isinstance(n, bool) or not isinstance(n, int) or n < 1:
                    errors.append((w.line(name, "caps", "max_calls"),
                                   "max_calls must be a whole number, 1 or more"))
                else:
                    r["max_calls"] = n
        rules[str(name).lower()] = r
    for i, ln in enumerate(text.splitlines(), 1):
        if _SECRETISH.search(ln):
            errors.append((i, "this line looks like a key or a private key; a policy file is "
                              "meant to be committed and must hold no secrets"))
    if errors:
        return None, sorted(set(errors))
    return {"egress": egress, "services": rules}, []


def _hosts(value, w, where, errors):
    if not (isinstance(value, list) and all(isinstance(h, str) for h in value)):
        errors.append((w.line(*where), f"{where[-1]} must be a list of host names"))
        return []
    out = []
    for h in value:
        h2 = h.strip().lower()
        if not _HOST.fullmatch(h2) or h2 in ("*", "*."):
            errors.append((w.line(*where), f'"{_q(h)}" is not a host name (no scheme, port or path)'))
        else:
            out.append(h2)
    return out


def parse(raw: bytes, where: str = FILE_REL) -> dict:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BrokerError(f"{where} is not UTF-8 text, so no call was made.", 5) from None
    rules, errors = validate(text)
    if errors:
        ln, msg = errors[0]
        raise BrokerError(f"{where} line {ln}: {msg}. Run `stuntkey policy validate`; "
                          "no call was made.", 5)
    return rules


# ---- enforcement -----------------------------------------------------------------

def host_ok(host: str, patterns) -> bool:
    host = host.lower()
    for p in patterns:
        if p == host or (p.startswith("*.") and host.endswith(p[1:]) and host != p[2:]):
            return True
    return False


def route_rules(rules: dict) -> dict:
    """The part stuntkey.policy's checker understands: {service: (methods, paths)}."""
    out = {}
    for svc, r in rules["services"].items():
        if r["methods"] is None and r["paths"] is None:
            continue
        out[svc] = (frozenset(r["methods"] if r["methods"] is not None else KNOWN_METHODS),
                    tuple(r["paths"] if r["paths"] is not None else ("/",)))
    return out


def enforce(rules: dict, service: str, host: str, calls_so_far: int = 0) -> None:
    """Hosts, egress and the per-run call cap. Raises BrokerError."""
    service, eg = str(service).lower(), rules["egress"]
    r = rules["services"].get(service)
    if r is None:
        if eg["deny_unmatched"]:
            raise BrokerError(f"Your project's policy ({FILE_REL}) lists no rule for '{service}' "
                              "and denies unlisted services, so it was not sent.", 5)
        return
    if r["hosts"] is not None and not host_ok(host, r["hosts"]):
        raise BrokerError(f"Your project's policy does not list {host[:80]} for '{service}', "
                          "so it was not sent.", 5)
    if eg["deny_unmatched"] and r["hosts"] is None and not host_ok(host, eg["allow_hosts"]):
        raise BrokerError(f"Your project's policy denies hosts it does not list, and {host[:80]} "
                          "is not listed, so it was not sent.", 5)
    if r["max_calls"] is not None and calls_so_far >= r["max_calls"]:
        raise BrokerError(f"Your project's policy allows {r['max_calls']} calls to '{service}' "
                          "per run and that is used up, so it was not sent.", 5)


def approval_mode(rules, service: str) -> str:
    if not rules:
        return DEFAULT_MODE
    r = rules["services"].get(str(service).lower())
    return r["approval"] if r else DEFAULT_MODE


# ---- strictness: is B at least as strict as A? ------------------------------------

_DEFAULT = {"hosts": None, "methods": None, "paths": None, "approval": DEFAULT_MODE,
            "max_calls": None}


def _within(host: str, patterns) -> bool:
    return host in patterns or host_ok(host, patterns)


def _eff_hosts(rules: dict, rule: dict):
    """The hosts a rule really allows: its own, else (under deny_unmatched) the egress list, else any."""
    if rule["hosts"] is not None:
        return rule["hosts"]
    eg = rules["egress"]
    return tuple(eg["allow_hosts"]) if eg["deny_unmatched"] else None


def _rule_tighter(old: dict, new: dict, old_hosts="same", new_hosts="same") -> bool:
    old_hosts = old["hosts"] if old_hosts == "same" else old_hosts
    new_hosts = new["hosts"] if new_hosts == "same" else new_hosts
    if old_hosts is not None:
        if new_hosts is None or not all(_within(h, old_hosts) for h in new_hosts):
            return False
    if old["methods"] is not None:
        if new["methods"] is None or not new["methods"] <= old["methods"]:
            return False
    if old["paths"] is not None:
        if new["paths"] is None or not all(any(_under(n, o) for o in old["paths"])
                                           for n in new["paths"]):
            return False
    if RANK[new["approval"]] < RANK[old["approval"]]:
        return False
    if old["max_calls"] is not None:
        if new["max_calls"] is None or new["max_calls"] > old["max_calls"]:
            return False
    return True


def is_tightening(old: dict | None, new: dict) -> bool:
    """True when `new` allows nothing that `old` did not (old None: no policy yet,
    which allows everything and asks once per run)."""
    old = old or {"egress": {"deny_unmatched": False, "allow_hosts": ()}, "services": {}}
    oe, ne = old["egress"], new["egress"]
    if oe["deny_unmatched"]:
        if not ne["deny_unmatched"] or not all(_within(h, oe["allow_hosts"]) for h in ne["allow_hosts"]):
            return False
    for svc in old["services"]:
        if svc not in new["services"]:
            return False          # dropping a rule loosens
    for svc, nr in new["services"].items():
        orr = old["services"].get(svc)
        if orr is None:
            if oe["deny_unmatched"]:
                return False      # a service the old file refused outright is now allowed
            orr = _DEFAULT
        if not _rule_tighter(orr, nr, _eff_hosts(old, orr), _eff_hosts(new, nr)):
            return False
    return True


# ---- the signed record of what a person approved ----------------------------------

def _jsonable(v):
    if isinstance(v, (frozenset, set)):
        return sorted(v)
    if isinstance(v, tuple):
        return list(v)
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    return v


def _revive(doc: dict) -> dict:
    eg = doc["egress"]
    svcs = {}
    for k, r in doc["services"].items():
        svcs[k] = {"hosts": tuple(r["hosts"]) if r["hosts"] is not None else None,
                   "methods": frozenset(r["methods"]) if r["methods"] is not None else None,
                   "paths": tuple(r["paths"]) if r["paths"] is not None else None,
                   "approval": r["approval"], "max_calls": r["max_calls"]}
    return {"egress": {"deny_unmatched": bool(eg["deny_unmatched"]),
                       "allow_hosts": tuple(eg["allow_hosts"])}, "services": svcs}


def _store_path(home: str) -> str:
    return os.path.join(home, STORE)


def _canon(entries: dict) -> bytes:
    return json.dumps({"version": 1, "entries": entries}, sort_keys=True,
                      separators=(",", ":")).encode()


KEY_FN = None      # set by policy.py: keychain.integrity_key (injected so this module stays a leaf)


def _key(home: str, create: bool = False):
    if KEY_FN is None:
        return None
    try:
        return KEY_FN(home, create, PURPOSE)[0]
    except Exception:
        return None


def read_store(home: str) -> tuple[dict, str]:
    """({file key: entry}, problem). A record that does not verify counts as empty."""
    path = _store_path(home)
    if not os.path.lexists(path):
        if _key(home) is not None:       # a key exists, so a record was written once and is gone now
            return {}, "the policy approval record is missing"
        return {}, ""
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read(MAX_BYTES * 4).decode("utf-8"))
        entries, sig = doc["entries"], doc.get("sig", "")
        if not isinstance(entries, dict):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        return {}, "the policy approval record cannot be read"
    key = _key(home)
    if key is not None:
        if not isinstance(sig, str) or not hmac.compare_digest(
                sig, hmac.new(key, _canon(entries), hashlib.sha256).hexdigest()):
            return {}, "the policy approval record does not match its signature"
    elif sig:
        return {}, "the policy approval record is signed but its key cannot be reached"
    return entries, ""


def _write_store(home: str, entries: dict) -> bool:
    """True when the record was saved signed."""
    from .store import write_private
    key = _key(home, True)
    doc = {"version": 1, "entries": entries}
    doc["sig"] = hmac.new(key, _canon(entries), hashlib.sha256).hexdigest() if key else ""
    os.makedirs(home, exist_ok=True)
    write_private(_store_path(home), json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return key is not None


def _fkey(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _find(entries: dict, fk: str) -> str:
    """The record's own spelling of this file's key: a project reached as /Home/X on a
    case-insensitive disk is the same project as /home/x."""
    if fk in entries:
        return fk
    low = fk.lower()
    for k in entries:
        if isinstance(k, str) and k.lower() == low:
            return k
    return fk


def _read_file(path: str):
    parent = os.path.dirname(path)
    if os.path.islink(parent):
        raise BrokerError(f"{parent} is a link, so no call was made (a linked folder could hold a "
                          "different policy file than the one that was approved).", 5)
    if not os.path.lexists(path):
        return None
    if os.path.islink(path) or not os.path.isfile(path):
        raise BrokerError(f"{path} is not a plain file, so no call was made.", 5)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        raise BrokerError(f"{path} could not be opened as a plain file, so no call was made.", 5) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):     # swapped for a pipe or a device after the check
            raise BrokerError(f"{path} is not a plain file, so no call was made.", 5)
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise BrokerError(f"{path} is too big to be a policy file.", 5)
    return raw


_cache: dict = {}


def load_checked(home: str, project_dir: str):
    """The project's policy as it will be enforced, or None when it has none (and
    never had an approved one). Raises BrokerError when the file is broken, was
    loosened or deleted since a person approved it."""
    path = policy_path(project_dir)
    try:
        st = os.stat(path)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    try:
        s2 = os.stat(_store_path(home))
        ssig = (s2.st_mtime_ns, s2.st_size)
    except OSError:
        ssig = None
    ck = (path, home, sig, ssig)
    if ck in _cache:
        return _cache[ck]
    out = _load_uncached(home, path)
    try:
        s2 = os.stat(_store_path(home))
        ssig = (s2.st_mtime_ns, s2.st_size)
    except OSError:
        ssig = None
    _cache.clear()
    _cache[(path, home, sig, ssig)] = out
    return out


def _load_uncached(home: str, path: str):
    raw = _read_file(path)
    entries, problem = read_store(home)
    fk = _find(entries, _fkey(path))
    entry = entries.get(fk)
    if raw is None:
        if entry:
            raise BrokerError(f"The policy file {path} was approved once and is gone now. A "
                              "deleted policy would loosen every rule, so no call was made. "
                              "Put it back, or run `stuntkey policy approve` / `stuntkey "
                              "policy forget` to accept the removal.", 5)
        return None
    if problem and raw is not None:
        raise BrokerError(f"The policy file {path} cannot be checked because {problem}, so no "
                          "call was made. Run `stuntkey policy approve` to start the record again.", 5)
    sha = hashlib.sha256(raw).hexdigest()
    if entry and hmac.compare_digest(str(entry.get("sha256", "")), sha):
        return parse(raw, path)
    new = parse(raw, path)
    old = _revive(entry["rules"]) if entry and isinstance(entry.get("rules"), dict) else None
    if is_tightening(old, new):
        # at least as strict as anything a person approved: take it, remember it
        entries[fk] = dict(entry or {}, sha256=sha, rules=_jsonable(new), auto=True,
                           at=int(time.time()))
        try:
            _write_store(home, entries)
        except OSError:
            pass
        return new
    raise BrokerError(f"The policy file {path} was changed to allow more than a person "
                      "approved" + (f" ({problem})" if problem else "") + ", so no call was "
                      "made. Tightening is automatic; loosening needs a person: run "
                      "`stuntkey policy approve`.", 5)


def describe(rules: dict) -> str:
    lines = []
    eg = rules["egress"]
    if eg["deny_unmatched"]:
        lines.append("egress: deny services and hosts not listed" +
                     (f" (also allowed: {', '.join(eg['allow_hosts'])})" if eg["allow_hosts"] else ""))
    for svc in sorted(rules["services"]):
        r = rules["services"][svc]
        lines.append(f"{svc}: hosts {', '.join(r['hosts']) if r['hosts'] is not None else 'any (the recipe)'}; "
                     f"methods {', '.join(sorted(r['methods'])) if r['methods'] is not None else 'all'}; "
                     f"paths {', '.join(r['paths']) if r['paths'] is not None else 'all'}; "
                     f"approval {r['approval']}; "
                     f"max calls {r['max_calls'] if r['max_calls'] else 'no limit'}")
    return "\n".join(lines) or "(no rules)"


def approve(home: str, project_dir: str, ask) -> int:
    """Show the file as it will be enforced; a yes stores its hash and meaning."""
    path = policy_path(project_dir)
    raw = _read_file(path)
    if raw is None:
        return 0
    rules = parse(raw, path)
    if not ask(f"Use this project policy ({path}):\n" + describe(rules)):
        return 0
    entries, _p = read_store(home)
    fk = _find(entries, _fkey(path))
    old = entries.get(fk) or {}
    entries[fk] = {"sha256": hashlib.sha256(raw).hexdigest(),
                            "rules": _jsonable(rules), "auto": False, "at": int(time.time()),
                            "once": old.get("once", [])}
    _write_store(home, entries)
    _cache.clear()
    return 1


def forget(home: str, project_dir: str) -> bool:
    entries, _p = read_store(home)
    gone = entries.pop(_find(entries, _fkey(policy_path(project_dir))), None) is not None
    if gone:
        _write_store(home, entries)
    _cache.clear()
    return gone


# ---- "remember my yes across runs" (approval: once) --------------------------------

def seen_once(home: str, project_dir: str, service: str, host: str) -> bool:
    entries, _p = read_store(home)
    e = entries.get(_find(entries, _fkey(policy_path(project_dir)))) or {}
    return f"{service}|{host}" in (e.get("once") or [])


def remember_once(home: str, project_dir: str, service: str, host: str) -> None:
    entries, _p = read_store(home)
    fk = _find(entries, _fkey(policy_path(project_dir)))
    e = entries.get(fk)
    if not e:
        return
    once = set(e.get("once") or [])
    once.add(f"{service}|{host}")
    e["once"] = sorted(once)
    _write_store(home, entries)
    _cache.clear()


# ---- commands --------------------------------------------------------------------

def cmd_validate(path: str | None = None, project_dir: str | None = None, out=None) -> int:
    import sys
    out = out or sys.stdout
    path = path or policy_path(project_dir or os.getcwd())
    try:
        raw = _read_file(path)
    except BrokerError as e:
        out.write(f"{e}\n")
        return 1
    if raw is None:
        out.write(f"No policy file at {path}.\n")
        return 1
    rules, errors = validate(raw.decode("utf-8-sig", "replace"))
    if errors:
        for ln, msg in errors:
            out.write(f"{path}:{ln}: {msg}\n")
        return 1
    out.write(f"{path} is valid.\n{describe(rules)}\n")
    return 0
