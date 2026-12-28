"""`stuntkey config validate`: read every settings file stuntkey uses and say, with line
numbers, what is wrong. Read only: nothing is changed and nothing is sent.

Files looked at (only those that exist): the project's .stuntkey/policy.json,
~/.stuntkey/stuntkey.policy, ~/.stuntkey/caps.json, your own recipes in
~/.stuntkey/recipes/, and the project's stuntkey.json.
"""
from __future__ import annotations

import json
import os
import re
import sys

from . import ui


def _line_of(text: str, message: str) -> int:
    """Best guess for the line a semantic error is about: the first quoted word of the
    message that appears in the file, else 1."""
    for word in re.findall(r"['\"`]([^'\"`]{1,40})['\"`]", message or ""):
        i = text.find('"' + word + '"')
        if i >= 0:
            return text.count("\n", 0, i) + 1
    return 1


def _syntax(text: str):
    """(None) when it is JSON, else (line, message)."""
    try:
        json.loads(text)
        return None
    except json.JSONDecodeError as e:
        return e.lineno, f"not valid JSON: {e.msg} (column {e.colno})"
    except (ValueError, RecursionError) as e:
        return 1, f"not valid JSON: {str(e)[:60]}"


def _read(path: str):
    try:
        with open(path, "rb") as f:
            return f.read(2_000_000).decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    except OSError:
        return ""


def _shown(path: str, project: str | None = None) -> str:
    if project:
        base = project.rstrip(os.sep) + os.sep
        if path.startswith(base):
            return path[len(base):]
    home = os.path.expanduser("~").rstrip(os.sep) + os.sep
    if path.startswith(home):
        return "~/" + path[len(home):]
    return path


def check_file(path: str, kind: str) -> list:
    """[(line, message)] for one file; [] when it is fine."""
    text = _read(path)
    if text is None:
        return [(1, "not UTF-8 text (save it as UTF-8)")]
    bad = _syntax(text)
    if bad:
        return [bad]
    try:
        if kind == "project-policy":
            from . import policyfile
            _rules, errs = policyfile.validate(text)
            return list(errs or [])
        if kind == "policy":
            from . import policy
            policy.parse(text.encode("utf-8"), path)
        elif kind == "recipe":
            from . import recipes
            recipes.validate_recipe(json.loads(text))
        elif kind == "caps":
            from . import caps
            caps.load_caps(os.path.dirname(path))
        elif kind == "hook":
            return _check_hook(json.loads(text), text)
        elif kind == "manifest":
            from . import manifest
            manifest.validate(json.loads(text))
    except Exception as e:      # noqa: BLE001 - every validator speaks in its own exception
        msg = str(e)
        return [(_line_of(text, msg), msg[:240])]
    return []


def _check_hook(data, text: str) -> list:
    """~/.stuntkey/hook.json: how strict the git guard is, and the servers keys may also go to."""
    from . import hookguard, keyhosts
    if not isinstance(data, dict):
        return [(1, 'must be one object: {"key_hosts": ["gateway.example.com"]}')]
    out = []
    for name in data:
        if name not in ("key_hosts", "hook_guard", "clean_env"):
            out.append((_line_of(text, repr(name)), f'unknown setting "{name[:40]}" (known: key_hosts, hook_guard, '
                                                    'clean_env)'))
    clean = data.get("clean_env", False)
    if isinstance(clean, dict):
        from . import cleanenv
        for name in clean:
            if name not in cleanenv.SETTING_KEYS:
                out.append((_line_of(text, repr(name)), f'clean_env: unknown setting "{str(name)[:40]}" '
                                                        f'(known: {", ".join(cleanenv.SETTING_KEYS)}), so clean_env '
                                                        'stays off until it is fixed'))
        if "powershell" in clean and not isinstance(clean["powershell"], bool):
            out.append((_line_of(text, "'powershell'"), "clean_env powershell must be true or false; not "
                                                         + repr(clean["powershell"])[:40]))
        keep = clean.get("keep", [])
        for k in [keep] if isinstance(keep, str) else keep if isinstance(keep, list) else [None]:
            if not isinstance(k, str) or not cleanenv.NAME_RE.match(k.strip()):
                out.append((_line_of(text, "'keep'"), "clean_env keep must list variable names, like "
                                                      f"\"GH_TOKEN\"; not {str(k)[:40]!r}"))
    elif not isinstance(clean, bool):
        out.append((_line_of(text, "'clean_env'"), "clean_env must be true, false, or "
                                                   "{\"keep\": [\"GH_TOKEN\"]}; not " + repr(clean)[:40]))
    hosts = data.get("key_hosts", [])
    for h in [hosts] if isinstance(hosts, str) else hosts if isinstance(hosts, list) else [None]:
        if not isinstance(h, str) or not keyhosts.clean_host(h):
            out.append((_line_of(text, "'key_hosts'"), f"key_hosts must name servers, like \"gateway.example.com\"; not {str(h)[:60]!r}"))
    guard = data.get("hook_guard", [])
    for g in [guard] if isinstance(guard, str) else guard if isinstance(guard, list) else [None]:
        if not isinstance(g, str) or g.strip().lower() not in (*hookguard.LEVELS, "none"):
            out.append((_line_of(text, "'hook_guard'"), f"hook_guard must be one of {', '.join(hookguard.LEVELS)}; not {str(g)[:40]!r}"))
    return out


def files_to_check(home: str, project: str | None) -> list:
    out = []
    if project:
        for rel, kind in ((os.path.join(".stuntkey", "policy.json"), "project-policy"),
                          ("stuntkey.json", "manifest")):
            p = os.path.join(project, rel)
            if os.path.isfile(p):
                out.append((p, kind))
    for name, kind in (("stuntkey.policy", "policy"), ("oathkey.policy", "policy"), ("caps.json", "caps"),
                       ("hook.json", "hook")):
        p = os.path.join(home, name)
        if os.path.isfile(p):
            out.append((p, kind))
    rdir = os.path.join(home, "recipes")
    try:
        for n in sorted(os.listdir(rdir)):
            if n.endswith(".json"):
                out.append((os.path.join(rdir, n), "recipe"))
    except OSError:
        pass
    return out


def cmd_config(args, out=None, home: str | None = None, project: str | None = None) -> int:
    from . import manifest, remote
    out = out or sys.stdout
    home = home or remote.home_dir()
    if project is None:
        found = manifest.find()
        project = os.path.dirname(found) if found else os.getcwd()
    rows, problems, results = [], 0, []
    for path, kind in files_to_check(home, project):
        errs = check_file(path, kind)
        results.append({"file": _shown(path, project), "kind": kind, "errors": [{"line": l, "message": m} for l, m in errs]})
        if errs:
            for line, msg in errs:
                problems += 1
                rows.append((ui.BLOCKED, f"{_shown(path, project)}, line {line}: {msg}", ""))
        else:
            rows.append((ui.SAFE, f"{_shown(path, project)} is valid."))
    if not rows:
        rows.append((ui.UNKNOWN, "No settings files found (nothing to check)."))
    if getattr(args, "json", False):
        import json as _json
        out.write(_json.dumps({"schema_version": 1, "ok": problems == 0, "files": results}, indent=2) + "\n")
        return 1 if problems else 0
    lvl = ui.worst(rows)
    word = {ui.SAFE: "ALL VALID", ui.BLOCKED: "ERRORS FOUND", ui.UNKNOWN: "NOTHING TO CHECK"}.get(lvl, "CHECK")
    out.write(ui.report("stuntkey config validate", lvl, word, rows,
                        ["stuntkey doctor"] if problems else [], stream=out))
    return 1 if problems else 0
