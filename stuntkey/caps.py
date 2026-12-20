"""Per-key spending caps and the kill switch.

~/.stuntkey/caps.json   {service: {"calls_session": N, "calls_day": N, "tokens_day": N}}
~/.stuntkey/usage/<service>.json   {"day": "YYYY-MM-DD", "calls": N, "tokens": N}
~/.stuntkey/STOP   while it exists, no brokered call is made (`stuntkey stop`)

Usage is shared by every stuntkey process (MCP, serve, proxy, call) and is
updated under the broker's file lock. Caps are checked before each call, and
tokens are only known once the answer is back, so a cap can be passed by the
calls already under way (at most one call each). Tokens are counted from the
`usage` the API reports; an answer without one counts as 0 tokens. The proxy asks
for it on streamed OpenAI-style calls (stream_options.include_usage) and, when a
token cap is set, lowers the request's output ceiling to what is left of the cap
(proxy.shape_body), so one call can pass the cap by its prompt at most.

SIGNED RECORDS (0.9.8). caps.json, every usage record, the hourly record and a small
state file (caps.state: "is stuntkey stopped?") carry an HMAC made with the same kind of
secret that signs the activity log (keychain.integrity_key, purpose "caps"). What that
buys, and what it does not:
  * caps.json edited or re-written without the secret: its values are used only where
    they are STRICTER than the standard caps, and a notice says so.
  * a usage record that is gone, or carries an older day, while the activity log shows
    calls answered today for that key; or one whose signature is wrong: no call is made
    until a person runs `stuntkey caps repair` (the count is rebuilt from the log).
  * the STOP marker deleted: the signed state still says "stopped" until `stuntkey
    resume` writes the signed "resumed" record. The state file deleted as well: treated
    as stopped.
  * Upgrade path: files written by 0.9.7 have no signature. Until a person runs `caps
    show`, `caps set`, `caps repair`, `stop` or `resume` they are read as before; that
    command signs them once as they are. The calls an AI tool makes (MCP, proxy, `call`)
    never adopt unsigned files; on a brand-new folder with nothing to adopt they do make
    the secret, so new installs are signed from the first call.
  * NOT covered: someone who can read the secret (any program running as you can ask the
    keychain) can sign whatever they like, and an older signed copy of a record from the
    same day can be put back (nothing outside your account remembers the newest one).
    With no keychain to keep a secret in, the records stay unsigned, as before.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import re

from .broker import BrokerError, _file_lock

LIMITS = ("calls_session", "calls_hour", "calls_day", "tokens_day")
# Caps every service has when the person has set nothing (round 12). They stop
# a runaway agent loop from burning a key in minutes; they are far above normal
# use by hand. Anything in caps.json for a service overrides the matching
# default (`stuntkey caps set SERVICE --calls-hour 2000`; a very big number
# relaxes it). Tokens have no default: a count is only known after the answer.
DEFAULTS = {"calls_hour": 300, "calls_day": 5000}
NOTICES_FILE = "notices.log"
MAX_NOTICES = 50
NOTICE_REPEAT_SECONDS = 600     # the same notice is not written again for ten minutes
STOPPED = ("stuntkey is stopped (someone ran `stuntkey stop`), so no API call "
           "was made. A person can run `stuntkey resume` to allow calls again.")


def caps_path(home: str) -> str:
    return os.path.join(home, "caps.json")


_PLAIN_SERVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}(?:\.[A-Za-z0-9_-]{1,16}){0,2}\Z")
_DEVICE_NAMES = frozenset({"con", "prn", "aux", "nul", "clock$", *(f"com{i}" for i in range(10)),
                           *(f"lpt{i}" for i in range(10))})


def _file_name(service: str) -> str:
    """The file stem for a service's usage record. An ordinary name is used as it is; a name
    with a slash, `..`, a drive letter, a control character, a Windows device name (con,
    nul, com1 ...) or a trailing dot is replaced by a short hash of itself, so a service
    name can never point the record at a file outside ~/.stuntkey/usage (round 13)."""
    s = str(service)
    if _PLAIN_SERVICE_RE.match(s) and s.split(".")[0].lower() not in _DEVICE_NAMES and not s.endswith("."):
        return s
    return "x-" + hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()[:20]


def usage_path(home: str, service: str) -> str:
    folder = os.path.join(home, "usage")
    try:
        os.makedirs(folder, exist_ok=True)     # the lock file lives beside it
    except OSError:
        pass
    return os.path.join(folder, f"{_file_name(service)}.json")


def stop_path(home: str) -> str:
    return os.path.join(home, "STOP")


# ---- signing --------------------------------------------------------------------

PURPOSE = "caps"                # keychain.integrity_key purpose: its own secret
MAC = "_mac"                    # the signature field in every signed record
STATE_FILE = "caps.state"       # signed {"v": 1, "stopped": bool, "caps": bool}
NEGATIVE_SECONDS = 30.0         # how long "the keychain holds no secret yet" is believed
_BAD = object()
_keys: dict = {}                # real keychain only: {home: secret} (a lookup starts a program)
_no_key: dict = {}              # real keychain only: {home: (when, where)}

STOP_REMOVED = ("stuntkey is stopped: the stop marker was taken away, but not by "
                "`stuntkey resume`, so the stop still holds and no API call was made. "
                "A person can run `stuntkey resume` to allow calls again.")
STATE_GONE = ("stuntkey's signed note of whether it is stopped is missing or was changed "
              "outside stuntkey, so it is treating itself as stopped and no API call was "
              "made. A person can run `stuntkey resume` to allow calls again.")
KEY_LOST = ("stuntkey cannot reach the secret that signs its spending records, so they "
            "cannot be checked and no call was made. A person can run `stuntkey caps "
            "repair` to sign them again.")
NOT_SIGNED_YET = ("The spending records in ~/.stuntkey were written by an older stuntkey "
                  "and are not signed yet. A person can run `stuntkey caps show` once to "
                  "sign them.")
BUSY = "The usage record is busy, so no call was made. Try again."


class _Again(Exception):
    """Another stuntkey program is signing the records right now: look again."""


def state_path(home: str) -> str:
    return os.path.join(home, STATE_FILE)


def _tampered(service: str) -> str:
    return (f"The usage record for the '{_short(service)}' key is missing or was changed "
            "outside stuntkey, and it cannot be trusted, so no call was made. A person can "
            "run `stuntkey caps repair` to rebuild today's count from the activity log "
            "and allow calls again.")


def _key_info(home: str, create: bool = False):
    """(secret or None, where) like keychain.integrity_key; never raises. Only a secret
    from the real keychain is remembered in this process (each look starts a program);
    a test keychain or a key file is read every time."""
    from . import keychain
    real = os.path.realpath(home)
    if real in _keys:
        return _keys[real], "keychain"
    import time
    miss = _no_key.get(real)
    if miss and not create and time.monotonic() - miss[0] < NEGATIVE_SECONDS:
        return None, miss[1]
    try:
        key, where = keychain.integrity_key(home, create=create, purpose=PURPOSE)
        cache = where == "keychain" and keychain.test_backend() is None
    except Exception:
        return None, "unavailable"
    if cache:
        if key is not None:
            _keys[real] = key
            _no_key.pop(real, None)
        else:
            _no_key[real] = (time.monotonic(), where)
    return key, where


def signing_key(home: str) -> bytes | None:
    """The spending records' signing secret, or None (never raises, never makes one)."""
    return _key_info(home)[0]


def _forget_miss(home: str) -> None:
    _no_key.pop(os.path.realpath(home), None)


def _mac(key: bytes, kind: str, name: str, doc: dict) -> str:
    """The signature of one record. `kind` and `name` are signed with it, so a record
    cannot be moved to another service's file or passed off as another kind."""
    plain = {k: v for k, v in doc.items() if k != MAC}
    data = json.dumps({"kind": kind, "name": name, "doc": plain}, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _signed_ok(key: bytes, kind: str, name: str, doc) -> bool:
    mac = doc.get(MAC) if isinstance(doc, dict) else None
    try:
        return isinstance(mac, str) and hmac.compare_digest(mac, _mac(key, kind, name, doc))
    except (TypeError, ValueError):
        return False


def _stem(path: str) -> str:
    return os.path.splitext(os.path.basename(path))[0]


def _put(path: str, doc: dict, key=None, kind: str = "") -> None:
    """Write one record (signed when there is a secret), replacing the old one whole."""
    out = {k: v for k, v in doc.items() if k != MAC}
    if key is not None:
        out[MAC] = _mac(key, kind, _stem(path) if kind in ("usage", "hour") else "", out)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(out, f)
    from . import store
    store._replace(tmp, path)       # retried briefly on Windows (a reader or scanner)


def _load(path: str):
    """The JSON in `path`; None when there is no file; _BAD when it cannot be read."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        return _BAD


def _read_state(home: str, key: bytes):
    doc = _load(state_path(home))
    if doc is None:
        return None
    if (doc is _BAD or not _signed_ok(key, "state", "", doc)
            or not isinstance(doc.get("stopped"), bool)):
        return _BAD
    return doc


def _write_state(home: str, key: bytes, stopped: bool, has_caps: bool) -> None:
    _put(state_path(home), {"v": 1, "stopped": bool(stopped), "caps": bool(has_caps)},
         key, "state")


def _leftovers(home: str) -> bool:
    """Is there anything here that an older stuntkey wrote without a signature?"""
    if os.path.lexists(caps_path(home)) or os.path.lexists(stop_path(home)):
        return True
    try:
        return any(f.endswith((".json", ".hourly"))
                   for f in os.listdir(os.path.join(home, "usage")))
    except OSError:
        return False


def _wait_home(home: str) -> None:
    """Wait for a program that is signing the records (it holds this lock) to finish."""
    with _file_lock(caps_path(home)):
        pass


def _sign_existing(home: str, key: bytes) -> None:
    """Sign what is already here, as it is (the one-time adoption of 0.9.7 files, and
    `caps repair`). A file that cannot be read is left alone: it still stops calls."""
    data = _load(caps_path(home))
    if isinstance(data, dict):
        _save_caps(home, {k: v for k, v in data.items() if k != MAC}, key)
    folder = os.path.join(home, "usage")
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        names = []
    for name in names:
        kind = "usage" if name.endswith(".json") else "hour" if name.endswith(".hourly") else ""
        if not kind:
            continue
        path = os.path.join(folder, name)
        lock = path if kind == "usage" else path[:-7] + ".json"
        with _file_lock(lock) as got:
            doc = _load(path)
            if got and isinstance(doc, dict):
                _put(path, doc, key, kind)


def _trust(home: str, person: bool = False):
    """The signing secret, or None when the records here are not signed (no keychain
    to keep one in, or 0.9.7 files that no person-run command has adopted yet).
    `person`: a command a person runs (never the MCP server, the proxy or `call`); it
    may adopt unsigned files. Raises BrokerError when records were signed but the
    secret is gone."""
    key, where = _key_info(home)
    if key is not None:
        return key
    if os.path.lexists(state_path(home)):
        if where != "unavailable":
            _forget_miss(home)
            key, where = _key_info(home)
            if key is not None:
                return key
        raise BrokerError(KEY_LOST, 5)
    if where == "unavailable":
        return None
    old = _leftovers(home)
    if old and not person:
        notice(home, NOT_SIGNED_YET)
        return None
    os.makedirs(home, exist_ok=True)
    with _file_lock(caps_path(home)) as got:
        if not got:
            raise BrokerError(BUSY, 5)
        _forget_miss(home)
        key, where = _key_info(home, create=True)
        if key is None:
            # Saving can report a failure after the secret was in fact kept (Windows:
            # a scanner holds the new file for a moment). Look once more, still under
            # the lock: a secret left with no signed state beside it reads as
            # tampering on every later call.
            _forget_miss(home)
            key, where = _key_info(home)
        if key is None:
            return None
        if not os.path.lexists(state_path(home)):
            # the state goes first: a program that still thinks the records are
            # unsigned sees it under its own lock and looks again (see _begin)
            _write_state(home, key, os.path.lexists(stop_path(home)),
                         os.path.isfile(caps_path(home)))
            if old:
                _sign_existing(home, key)
                print("stuntkey now signs its spending records (caps, usage, stop). The "
                      "ones already here were signed as they are.")
    return key


def _stop_reason(home: str, key) -> str | None:
    """Why no call may be made (stopped), or None."""
    if os.path.lexists(stop_path(home)):
        return STOPPED
    if key is None:
        return None
    st = _read_state(home, key)
    if st is None:
        _wait_home(home)            # another program may be writing it this moment
        st = _read_state(home, key)
    if st is None or st is _BAD:
        return STATE_GONE
    return STOP_REMOVED if st["stopped"] else None


def stopped(home: str) -> bool:
    """Is stuntkey stopped? For reports; never raises."""
    try:
        if os.path.lexists(stop_path(home)):
            return True
        key = _key_info(home)[0]
        return key is not None and _stop_reason(home, key) is not None
    except Exception:
        return os.path.lexists(stop_path(home))


LOG_TAIL = 8 * 1024 * 1024      # how much of the end of the activity log is looked at


def _log_calls_today(home: str) -> dict:
    """{service: calls answered today} from the activity log beside the records. Only
    a call that got an answer (status above 0) is counted: every such call passed
    begin() first, so a usage record that knows of fewer was changed or removed."""
    out: dict = {}
    path = os.path.join(home, "audit.log")
    today = _today()
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > LOG_TAIL:
                f.seek(size - LOG_TAIL)
                f.readline()
            for raw in f:
                try:
                    e = json.loads(raw)
                    if (isinstance(e, dict) and isinstance(e.get("service"), str)
                            and isinstance(e.get("status"), int) and e["status"] > 0
                            and datetime.date.fromtimestamp(e["ts"]).isoformat() == today):
                        out[e["service"]] = out.get(e["service"], 0) + 1
                except (ValueError, TypeError, KeyError, OverflowError, OSError, RecursionError):
                    continue
    except OSError:
        pass
    return out


def _today() -> str:
    return datetime.date.today().isoformat()


def _raw_caps(home: str):
    data = _load(caps_path(home))
    if data is _BAD:
        raise BrokerError("~/.stuntkey/caps.json cannot be read, so no call was "
                          "made. Fix or delete it with `stuntkey caps set`.", 5) from None
    if data is not None and not isinstance(data, dict):
        raise BrokerError("~/.stuntkey/caps.json is not valid, so no call was made.", 5)
    return data


def load_caps(home: str) -> dict:
    """{service: {limit: int}}. A damaged file refuses everything (fail closed).
    (Whether the file's signature is right is _caps_checked's business.)"""
    return _parse_caps(_raw_caps(home))


def _parse_caps(data) -> dict:
    out = {}
    for s, c in (data or {}).items():
        if not isinstance(c, dict):
            continue
        for k, v in c.items():
            if k not in LIMITS or not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise BrokerError(f"~/.stuntkey/caps.json has a bad value for "
                                  f"'{_short(s)}' {_short(k)}, so no call was made. "
                                  "Fix it with `stuntkey caps set`.", 5)
        out[s] = dict(c)
    return out


UNSIGNED_CAPS = ("~/.stuntkey/caps.json was changed outside `stuntkey caps set` (its "
                 "signature is missing or wrong), so its values count only where they are "
                 "stricter than the standard caps. A person can run `stuntkey caps repair` "
                 "to accept the file as it is.")
CAPS_GONE = ("~/.stuntkey/caps.json was removed outside stuntkey, so only the standard "
             "caps apply. A person can set caps again with `stuntkey caps set`.")


def _save_caps(home: str, caps: dict, key) -> None:
    doc = dict(caps)
    if key is not None:
        doc[MAC] = _mac(key, "caps", "", caps)
    from .store import write_private
    write_private(caps_path(home), json.dumps(doc, indent=2) + "\n")


def _caps_checked(home: str, key) -> tuple:
    """(caps, trusted). Not trusted: records are signed here and caps.json is not signed
    right. With no secret (unsigned or not-yet-adopted records) the file is taken as
    it is, as before."""
    data = _raw_caps(home)
    caps = _parse_caps(data)
    if key is None:
        return caps, True
    if data is None:
        st = _read_state(home, key)
        if isinstance(st, dict) and st.get("caps"):
            notice(home, CAPS_GONE)
        return caps, True
    if _signed_ok(key, "caps", "", data):
        return caps, True
    notice(home, UNSIGNED_CAPS)
    return caps, False


def _effective(home: str, service: str, key) -> dict:
    caps, trusted = _caps_checked(home, key)
    mine = caps.get(service)
    if mine is None:
        low = str(service).lower()
        mine = next((v for k, v in caps.items() if str(k).lower() == low), {})
    if trusted:
        return {**DEFAULTS, **mine}
    # the strictest safe reading: an unsigned file can lower a cap, never raise one
    out = dict(DEFAULTS)
    for k, v in mine.items():
        out[k] = min(v, out[k]) if k in out else v
    return out


def effective_caps(home: str, service: str) -> dict:
    """The caps in force for `service`: DEFAULTS, then caps.json on top. The service name is
    matched without regard to upper / lower case: a cap typed for "OpenAI" holds for
    "openai" (round 13: it used to be skipped, leaving only the standard caps). A
    caps.json whose signature is missing or wrong can only make a cap stricter."""
    return _effective(home, service, _key_info(home)[0])


def tokens_left(home: str, service: str):
    """Tokens still allowed today under the token cap, or None when no token cap is
    set for this key. Never raises (a record that cannot be read gives 0)."""
    try:
        cap = effective_caps(home, service).get("tokens_day")
        if cap is None:
            return None
        return max(0, cap - usage(home, service)["tokens"])
    except (BrokerError, OSError):
        return 0


# ---- notices: a plain line the person can read later ------------------------------
#
# When a cap stops a call, a first-time host asks for permission, or a request is
# refused, a plain line goes to ~/.stuntkey/notices.log (last MAX_NOTICES kept)
# and `stuntkey caps show` prints the newest ones. No pop-up and no toast: a
# real notification from a background process needs a window, and a window an
# agent can trigger is the approval-fatigue problem this file must not add.

def notice(home: str, text: str, now: float | None = None) -> None:
    """Write one plain line, best effort (never raises, never blocks a call)."""
    import time
    try:
        clean = "".join(c if c.isprintable() else "?" for c in str(text))[:300]
        path = os.path.join(home, NOTICES_FILE)
        os.makedirs(home, exist_ok=True)
        now = time.time() if now is None else now
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()[-(MAX_NOTICES - 1):]
        except OSError:
            lines = []
        if lines:
            stamp, _, last = lines[-1].partition("\t")
            try:
                if last == clean and now - float(stamp) < NOTICE_REPEAT_SECONDS:
                    return
            except ValueError:
                pass
        lines.append(f"{now:.0f}\t{clean}")
        from .store import write_private
        write_private(path, "\n".join(lines) + "\n")
    except Exception:
        pass


def recent_notices(home: str, n: int = 10) -> list:
    """The newest notices as 'YYYY-MM-DD HH:MM  text' lines, newest last."""
    out = []
    try:
        with open(os.path.join(home, NOTICES_FILE), encoding="utf-8") as f:
            for line in f.read().splitlines()[-n:]:
                stamp, _, text = line.partition("\t")
                when = datetime.datetime.fromtimestamp(float(stamp)).strftime("%Y-%m-%d %H:%M")
                out.append(f"{when}  {text}")
    except (OSError, ValueError, OverflowError):
        pass
    return out


def _short(text) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))[:40]


def _read_usage(path: str, key=None, home: str | None = None, service: str = "",
                final: bool = True) -> dict:
    """Today's record. With `key` (signed records) the signature is checked and a
    record that is gone or old is compared with the activity log; without it the file
    is read as 0.9.7 did."""
    u = _load(path)
    if u is _BAD:
        raise BrokerError("The usage record in ~/.stuntkey/usage cannot be read, "
                          "so no call was made.", 5) from None
    if key is not None:
        if u is not None:
            if isinstance(u, dict) and MAC not in u and not final:
                raise _Again()              # may be half-way through being adopted
            if not _signed_ok(key, "usage", _stem(path), u):
                raise BrokerError(_tampered(service), 5)
        if u is None or u.get("day") != _today():
            # no record for today: fine on the day's first call, not when the log
            # shows calls already answered today (the record was removed, or an
            # older signed one was put back)
            if home and _log_calls_today(home).get(service):
                raise BrokerError(_tampered(service), 5)
            return {"day": _today(), "calls": 0, "tokens": 0}
    if not isinstance(u, dict) or u.get("day") != _today():
        return {"day": _today(), "calls": 0, "tokens": 0}
    try:
        return {"day": u["day"], "calls": max(0, int(u.get("calls", 0))),
                "tokens": max(0, int(u.get("tokens", 0)))}
    except (TypeError, ValueError, OverflowError):
        raise BrokerError("The usage record in ~/.stuntkey/usage cannot be read, "
                          "so no call was made.", 5) from None


def _write_usage(path: str, u: dict, key=None) -> None:
    _put(path, u, key, "usage")


def usage(home: str, service: str) -> dict:
    """Today's counts, for reports (the signature is not checked here: begin() does)."""
    path = usage_path(home, service)
    with _file_lock(path):
        return _read_usage(path)


def begin(home: str, service: str, session_calls: int) -> None:
    """Before a call: refuse when stopped or over a cap, else count the call.
    `session_calls` is how many calls this process already made for it."""
    if os.path.lexists(stop_path(home)):
        raise BrokerError(STOPPED, 5)
    try:
        for last in (False, True):
            key = _trust(home)
            why = _stop_reason(home, key)
            if why:
                raise BrokerError(why, 5)
            try:
                return _begin(home, service, session_calls, key, last)
            except _Again:
                _forget_miss(home)
                _wait_home(home)
        raise BrokerError(BUSY, 5)
    except OSError:
        # a locked, read-only or full disk: fail closed, in plain words
        raise BrokerError("stuntkey could not update its usage record in "
                          "~/.stuntkey, so no call was made. Check that the folder "
                          "can be written to.", 5) from None


def _hour_now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%dT%H")


def _hour_path(path: str) -> str:
    return path[:-5] + ".hourly"        # beside <service>.json, never listed as a service


def _read_hour(path: str, key=None, u: dict | None = None) -> dict:
    if key is not None:
        h = _load(_hour_path(path))
        if h is None or (isinstance(h, dict) and not _signed_ok(key, "hour", _stem(path), h)):
            # signed records, and this one is gone or not signed right: the safe
            # reading is that every call counted today was made this hour
            return {"hour": _hour_now(), "calls": int((u or {}).get("calls", 0))}
    try:
        with open(_hour_path(path), encoding="utf-8") as f:
            h = json.load(f)
        if isinstance(h, dict) and h.get("hour") == _hour_now():
            return {"hour": h["hour"], "calls": max(0, int(h.get("calls", 0)))}
        if isinstance(h, dict):
            return {"hour": _hour_now(), "calls": 0}       # a record of an earlier hour
    except FileNotFoundError:
        return {"hour": _hour_now(), "calls": 0}           # none yet: this hour starts at 0
    except (OSError, ValueError, TypeError, OverflowError):
        pass
    # round 13: a record that is there but unreadable used to count as "start again at 0", so
    # damaging or editing the file cleared the hourly cap. It now stops the calls instead
    # (the way the daily record does) until a person deletes the file.
    raise BrokerError("The hourly usage record for this key cannot be read, so no call was "
                      "made. A person can delete the file ending in .hourly in "
                      "~/.stuntkey/usage to start the hour again.", 5)


def _begin(home: str, service: str, session_calls: int, key=None,
           final: bool = True) -> None:
    cap = _effective(home, service, key)
    path = usage_path(home, service)
    with _file_lock(path) as got:
        if not got:
            raise BrokerError(BUSY, 5)
        if key is None and os.path.lexists(state_path(home)):
            raise _Again()          # a person's command began signing the records meanwhile
        u = _read_usage(path, key, home, service, final)
        hr = _read_hour(path, key, u)
        over = None
        if "calls_session" in cap and session_calls >= cap["calls_session"]:
            over = f"{cap['calls_session']} calls this session"
        elif "calls_hour" in cap and hr["calls"] >= cap["calls_hour"]:
            over = f"{cap['calls_hour']} calls this hour"
        elif "calls_day" in cap and u["calls"] >= cap["calls_day"]:
            over = f"{cap['calls_day']} calls today"
        elif "tokens_day" in cap and u["tokens"] >= cap["tokens_day"]:
            over = f"{cap['tokens_day']} tokens today"
        if over:
            msg = (f"The '{service}' key has reached its cap of {over}, "
                   "so no call was made. A person can raise it with "
                   "`stuntkey caps set`.")
            notice(home, msg)
            raise BrokerError(msg, 5)
        u["calls"] += 1
        hr["calls"] += 1
        _write_usage(path, u, key)
        try:
            _put(_hour_path(path), hr, key, "hour")
        except OSError:
            pass            # the daily record above is the one that must be right


def add_tokens(home: str, service: str, n: int) -> None:
    if n <= 0:
        return
    path = usage_path(home, service)
    try:
        try:
            key = _trust(home)
        except BrokerError:
            return
        with _file_lock(path) as got:
            if got:
                if key is None and os.path.lexists(state_path(home)):
                    _forget_miss(home)
                    key = _key_info(home)[0]
                    if key is None:
                        return
                try:
                    u = _read_usage(path, key, home, service)
                except BrokerError:
                    return
                u["tokens"] += n
                _write_usage(path, u, key)
    except OSError:
        pass        # the call is over; the next one fails closed in begin()


# ---- tokens from an API answer ---------------------------------------------------

_IN = ("input_tokens", "prompt_tokens")
_OUT = ("output_tokens", "completion_tokens")


class TokenMeter:
    """Reads the `usage` an LLM API reports (OpenAI chat: prompt/completion;
    OpenAI responses and Anthropic: input/output), in a plain JSON answer or
    a stream of server-sent events. Takes the largest input and output seen,
    because Anthropic reports input at the start and output at the end."""

    LIMIT = 2_000_000

    def __init__(self, content_type: str = ""):
        self.sse = "event-stream" in content_type.lower()
        self.inp = self.out = 0
        self._buf = b""

    def _see(self, obj) -> None:
        if not isinstance(obj, dict):
            return
        for holder in (obj, obj.get("message"), obj.get("response")):
            u = holder.get("usage") if isinstance(holder, dict) else None
            if isinstance(u, dict):
                for names, attr in ((_IN, "inp"), (_OUT, "out")):
                    for n in names:
                        v = u.get(n)
                        if isinstance(v, int) and v > getattr(self, attr):
                            setattr(self, attr, v)

    def _line(self, line: bytes) -> None:
        line = line.strip()
        if line.startswith(b"data:"):
            try:
                self._see(json.loads(line[5:]))
            except (ValueError, RecursionError):
                pass

    def feed(self, chunk: bytes) -> None:
        if len(self._buf) > self.LIMIT:
            return
        self._buf += chunk
        if self.sse:
            *lines, self._buf = self._buf.split(b"\n")
            for line in lines:
                self._line(line)

    def total(self) -> int:
        if self.sse:
            self._line(self._buf)
        else:
            try:
                self._see(json.loads(self._buf))
            except (ValueError, RecursionError, UnicodeDecodeError):
                pass
        self._buf = b""
        return self.inp + self.out


def tokens_in(content_type: str, body: bytes) -> int:
    m = TokenMeter(content_type)
    m.feed(body)
    return m.total()


# ---- commands --------------------------------------------------------------------

def _person() -> bool:
    """Is this a command a person ran (not the MCP server working for an AI tool)?"""
    try:
        from . import recipetrust
        return not recipetrust.in_agent_context()
    except Exception:
        return False


def problems(home: str) -> list:
    """Plain lines about records that are not signed right. Empty when all is well.
    Never raises."""
    out = []
    try:
        key, where = _key_info(home)
        if key is None:
            if os.path.lexists(state_path(home)):
                out.append(KEY_LOST)
            elif where != "unavailable" and _leftovers(home):
                out.append(NOT_SIGNED_YET)
            return out
        data = _load(caps_path(home))
        if isinstance(data, dict) and not _signed_ok(key, "caps", "", data):
            out.append(UNSIGNED_CAPS)
        st = _read_state(home, key)
        if st is None or st is _BAD:
            out.append(STATE_GONE)
        elif st["stopped"] and not os.path.lexists(stop_path(home)):
            out.append(STOP_REMOVED)
        log = _log_calls_today(home)
        seen = set()
        for name in _usage_files(home):
            path = os.path.join(home, "usage", name)
            seen.add(name[:-5])
            doc = _load(path)
            if not _signed_ok(key, "usage", name[:-5], doc):
                out.append(_tampered(name[:-5]))
        for service, n in sorted(log.items()):
            stem = _file_name(service)
            if stem in seen:
                doc = _load(os.path.join(home, "usage", stem + ".json"))
                if isinstance(doc, dict) and doc.get("day") == _today():
                    continue
            if _tampered(stem) not in out:
                out.append(_tampered(service))
    except Exception:
        pass
    return out


def cmd_caps(args, home: str, ask) -> int:
    if args.caps_cmd == "repair":
        return cmd_repair(home, ask)
    key = _trust(home, person=_person())
    if args.caps_cmd == "show":
        caps = load_caps(home)
        names = sorted(set(caps) | {f[:-5] for f in _usage_files(home)})
        if not names:
            print("no caps set and no usage yet. `stuntkey caps set SERVICE "
                  "--calls-day 500` sets one.")
        for s in names:
            u = usage(home, s)
            set_ = caps.get(s, {})
            limits = ", ".join(f"{k}={v}" for k, v in _effective(home, s, key).items())
            note = "" if set_ else "  (standard caps; change with `stuntkey caps set`)"
            print(f"  {s:14} today: {u['calls']} calls, {u['tokens']} tokens   ({limits}){note}")
        recent = recent_notices(home)
        if recent:
            print("\n  Recent notices:")
            for line in recent:
                print("   " + line)
        wrong = problems(home)
        if wrong:
            print("\n  Needs a person:")
            for line in wrong:
                print("   " + line)
        if _stop_reason(home, key):
            print("\n  stuntkey is STOPPED: no calls are made until `stuntkey resume`.")
        return 0
    caps, trusted = _caps_checked(home, key)
    if not trusted:
        print("error: " + UNSIGNED_CAPS + " Nothing was changed.")
        return 5
    new = dict(caps.get(args.service, {}))
    for k in LIMITS:
        v = getattr(args, k, None)
        if v is not None:
            if v < 0:
                print("error: a cap cannot be negative.")
                return 2
            new[k] = v
    if args.clear:
        new = {}
    shown = ", ".join(f"{k}={v}" for k, v in new.items()) or "no caps"
    if not ask(f"Set the caps for '{args.service}' to: {shown}"):
        print("not changed: the person did not approve.")
        return 5
    caps[args.service] = new
    if not new:
        caps.pop(args.service)
    _save_caps(home, caps, key)
    if key is not None:
        with _file_lock(caps_path(home)):
            st = _read_state(home, key)
            if isinstance(st, dict) and not st.get("caps"):
                _write_state(home, key, st["stopped"], True)
    print(f"caps for '{args.service}': {shown}")
    return 0


def _usage_files(home: str) -> list:
    try:
        return [f for f in os.listdir(os.path.join(home, "usage")) if f.endswith(".json")]
    except OSError:
        return []


def cmd_repair(home: str, ask) -> int:
    """`stuntkey caps repair`: after a person says yes, sign the caps as they are now,
    rebuild today's counts (the larger of the record and the activity log) and sign
    them. It never lifts a stop: that is `stuntkey resume`."""
    key, where = _key_info(home)
    if key is None and where == "unavailable":
        if os.path.lexists(state_path(home)):
            print("error: stuntkey cannot reach the keychain right now, so it cannot check "
                  "its spending records or sign them again. Unlock the keychain (or sign in "
                  "again) and run this once more.")
            return 1
        print("stuntkey has nowhere to keep a signing secret on this computer, so its "
              "spending records are not signed. Nothing to repair.")
        return 0
    wrong = problems(home)
    if not wrong:
        print("nothing to repair: the spending records are in order.")
        return 0
    had_key = key is not None
    lost = not had_key and os.path.lexists(state_path(home))
    caps = load_caps(home)                      # a damaged file stops here, in plain words
    log = _log_calls_today(home)
    counts: dict = {}
    for name in _usage_files(home):
        doc = _load(os.path.join(home, "usage", name))
        ok = isinstance(doc, dict) and doc.get("day") == _today()
        try:
            counts[name[:-5]] = [max(0, int(doc.get("calls", 0))) if ok else 0,
                                 max(0, int(doc.get("tokens", 0))) if ok else 0]
        except (TypeError, ValueError, OverflowError):
            counts[name[:-5]] = [0, 0]
    for service, n in log.items():
        c = counts.setdefault(_file_name(service), [0, 0])
        c[0] = max(c[0], n)
    cap_words = "; ".join(f"{_short(s)}: " + ", ".join(f"{k}={v}" for k, v in c.items())
                          for s, c in sorted(caps.items())[:8]) or "none (the standard caps apply)"
    if len(caps) > 8:
        cap_words += f"; and {len(caps) - 8} more"
    count_words = "; ".join(f"{_short(s)}: {c[0]} calls, {c[1]} tokens"
                            for s, c in sorted(counts.items())[:8]) or "none"
    if not ask("Repair stuntkey's spending records? They will be signed as follows. "
               f"Caps: {cap_words}. Today's counts: {count_words}."):
        print("not repaired: the person did not approve.")
        return 5
    os.makedirs(home, exist_ok=True)
    with _file_lock(caps_path(home)) as got:
        if not got:
            raise BrokerError(BUSY, 5)
        _forget_miss(home)
        if key is None:
            key = _key_info(home, create=True)[0]
        if key is None:
            print("error: the signing secret could not be made, so nothing was repaired.")
            return 1
        st = _read_state(home, key) if had_key else None
        still = (os.path.lexists(stop_path(home)) or lost
                 or (had_key and not (isinstance(st, dict) and not st["stopped"])))
        _write_state(home, key, still, os.path.isfile(caps_path(home)))
        _sign_existing(home, key)
        for stem, (calls, tokens) in counts.items():
            path = os.path.join(home, "usage", stem + ".json")
            with _file_lock(path) as locked:
                if locked:
                    _put(path, {"day": _today(), "calls": calls, "tokens": tokens}, key, "usage")
                    if _load(_hour_path(path)) is _BAD:
                        try:
                            os.remove(_hour_path(path))
                        except OSError:
                            pass
    print("repaired: the caps and today's counts are signed again.")
    if still:
        print("stuntkey is still stopped: no API call is made until a person runs "
              "`stuntkey resume`.")
    return 0


def cmd_stop(home: str) -> int:
    try:
        os.makedirs(home, exist_ok=True)
        with open(stop_path(home), "w", encoding="utf-8") as f:
            f.write("stopped by `stuntkey stop`\n")
    except OSError:
        print("error: could not create the stop marker in ~/.stuntkey, so stuntkey is "
              "NOT stopped. Check that the folder can be written to.")
        return 1
    try:
        # the signed note: taking the marker away is then not enough to lift the stop
        key = _trust(home, person=_person())
        if key is not None:
            with _file_lock(caps_path(home)):
                st = _read_state(home, key)
                _write_state(home, key, True, st.get("caps", False) if isinstance(st, dict)
                             else os.path.isfile(caps_path(home)))
    except (BrokerError, OSError):
        pass                        # the marker alone already stops every call
    print("stuntkey is stopped: no API call will be made through it until a "
          "person runs `stuntkey resume`.")
    return 0


def cmd_resume(home: str, ask) -> int:
    try:
        key = _trust(home, person=_person())
    except BrokerError as e:
        print(f"error: {e}")
        return 5
    if not _stop_reason(home, key):
        print("stuntkey is not stopped.")
        return 0
    if not ask("Resume stuntkey: allow API calls through it again?"):
        print("still stopped: the person did not approve.")
        return 5
    try:
        if key is not None:
            # the signed "resumed" note goes first; only then is the marker removed
            with _file_lock(caps_path(home)):
                st = _read_state(home, key)
                _write_state(home, key, False, st.get("caps", False) if isinstance(st, dict)
                             else os.path.isfile(caps_path(home)))
        if os.path.lexists(stop_path(home)):
            os.remove(stop_path(home))
    except OSError:
        print("error: could not remove the stop marker, so stuntkey is still stopped.")
        return 1
    print("resumed: API calls are allowed again.")
    return 0
