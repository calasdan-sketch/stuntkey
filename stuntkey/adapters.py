"""Hook adapters: the Claude Code hook's decisions for other coding agents.

The checks live in hook.py and speak Claude Code's payload (tool_name Bash / Read /
Write / mcp__x__y, tool_input). Each adapter does three small things:
  1. translate the agent's own payload into one or more Claude-shaped payloads,
  2. run the same core (hook.check) on each,
  3. answer in the agent's own "no" format; and `install` writes the agent's config
     with a diff preview, a backup and no duplicates when run twice.

WHAT IS VERIFIED AND WHAT IS NOT (first checked 2026-11-30, checked again 2026-12-15):
  2026-12-15: Gemini CLI's file path (.gemini/settings.json, project and ~ user) and its tool
  names (run_shell_command, read_file, read_many_files, write_file, replace, glob, grep_search,
  list_directory, web_fetch; MCP mcp_<server>_<tool>) were confirmed from geminicli.com and the
  gemini-cli source (packages/core/src/tools/tool-names.ts). Codex: unchanged. Copilot: the page
  now gives the tool names (bash, powershell, view, create, edit, str_replace_editor,
  apply_patch, grep, rg, glob, ...), that a non-zero exit or crash DENIES and a time-out lets
  the call through, and that `bash` / `powershell` pick the command per system; the keys inside
  toolArgs are still not documented. Cursor: every docs address redirected to another
  company's site; Cursor staff on forum.cursor.com describe the payloads used below, a
  byte-order mark at the start of stdin on Windows, and that a hook that cannot start blocks.
  `failClosed` is NOT documented anywhere we could read, so it is no longer written.
  codex   (learn.chatgpt.com/docs/hooks)  VERIFIED: hooks.json locations, PreToolUse payload
          (tool_name, tool_input, cwd), deny JSON (hookSpecificOutput.permissionDecision),
          matcher = regex on tool_name, exit 2 blocks. Codex has no read-file tool in the
          page: files are read through Bash, which is covered. Errors/timeouts let the call
          run (fail-open), so the proxy and `stuntkey scan` are the backstop.
  gemini  (geminicli.com/docs/hooks/reference)  VERIFIED: settings.json `hooks.BeforeTool`
          shape, payload (tool_name, tool_input, mcp_context), exit code 2 blocks (stderr is
          the reason), any other non-zero only WARNS (fail-open), MCP tools are named
          mcp_<server>_<tool>, timeout in ms. NOT stated on the page: the file path
          (~/.gemini/settings.json is Gemini CLI's convention) and the built-in tool names
          (run_shell_command, read_file, ... are from memory): UNVERIFIED mapping.
  cursor  UNVERIFIED. cursor.com/docs/agent/hooks answered with a redirect to another
          company's domain, which was not followed. The event names, payloads and
          `failClosed` below are from the task brief and memory. Needs --experimental.
  copilot PARTLY verified (docs.github.com/en/copilot/reference/hooks-reference): config
          files (.github/hooks/*.json, ~/.copilot/hooks/), schema {version, hooks:{event:
          [{type, bash, timeoutSec}]}}, and that the CLI also reads .claude/settings.json.
          The preToolUse payload and answer fields were in the part of the page that was
          cut off: UNVERIFIED. Needs --experimental.
  claude  the existing `stuntkey hook install`.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import sys
import tempfile
import time

AGENTS = ("claude", "codex", "cursor", "gemini", "copilot")
EXPERIMENTAL = ("cursor", "copilot")
MARK = "stuntkey agent-hook"
MAX_CONFIG = 4_000_000
STATUS = {
    "codex": "verified: https://learn.chatgpt.com/docs/hooks",
    "gemini": "verified: https://geminicli.com/docs/hooks/reference/ and the gemini-cli tool names",
    "cursor": "UNVERIFIED (Cursor's docs redirect off cursor.com; payloads from Cursor staff "
              "on forum.cursor.com)",
    "copilot": "partly verified (tool names and answer fields yes, the keys inside toolArgs no): "
               "https://docs.github.com/en/copilot/reference/hooks-reference",
    "claude": "stuntkey's own hook (stuntkey hook install)",
}


# ---- 1. the agent's payload -> Claude-shaped payloads ----------------------------

def _json_obj(v):
    if isinstance(v, dict):
        return v
    if isinstance(v, str):
        try:
            d = json.loads(v)
            return d if isinstance(d, dict) else {}
        except ValueError:
            return {}
    return {}


def _patch_files(patch: str):
    """[(path, added text)] from a Codex apply_patch body."""
    out, cur, lines = [], None, []
    for ln in str(patch).splitlines():
        m = re.match(r"\*\*\* (?:Add|Update|Delete) File: (.+)$", ln)
        mv = re.match(r"\*\*\* Move to: (.+)$", ln)
        if m or mv:
            if cur is not None:
                out.append((cur, "\n".join(lines)))
            cur, lines = (m or mv).group(1).strip(), []
        elif cur is not None and ln[:1] in ("+", "-", " "):
            lines.append(ln[1:])
    if cur is not None:
        out.append((cur, "\n".join(lines)))
    return out


def _bash(cmd, cwd):
    if isinstance(cmd, list):
        cmd = " ".join(str(c) for c in cmd)
    return {"tool_name": "Bash", "tool_input": {"command": str(cmd or "")}, "cwd": cwd}


def to_core(agent: str, p: dict) -> list:
    """The Claude-shaped payloads the core should check for one agent call."""
    cwd = p.get("cwd") or (p.get("workspace_roots") or [""])[0] if isinstance(
        p.get("workspace_roots"), list) else p.get("cwd") or ""
    base = {"hook_event_name": "PreToolUse", "cwd": cwd or os.getcwd()}
    out: list = []
    if agent == "claude":
        return [p]
    if agent == "codex":
        tn, ti = str(p.get("tool_name") or ""), p.get("tool_input") or {}
        if tn in ("Bash", "shell", "local_shell", "exec_command"):
            out.append(_bash((ti.get("command") or ti.get("cmd") or ti.get("script")) if isinstance(ti, dict) else ti,
                             base["cwd"]))
        elif tn == "apply_patch":
            body = ti.get("command") if isinstance(ti, dict) else ti
            for path, text in _patch_files(body) or [("", str(body))]:
                out.append({"tool_name": "Write", "tool_input": {"file_path": path, "content": text},
                            "cwd": base["cwd"]})
        else:
            out.append({"tool_name": tn, "tool_input": ti, "cwd": base["cwd"]})
    elif agent == "gemini":
        tn, ti = str(p.get("tool_name") or ""), p.get("tool_input") or {}
        ti = ti if isinstance(ti, dict) else {}
        path = ti.get("file_path") or ti.get("absolute_path") or ti.get("path") or ti.get("dir_path") or ""
        if tn == "run_shell_command":
            out.append(_bash(ti.get("command"), base["cwd"]))
        elif tn in ("read_file", "list_directory"):
            out.append({"tool_name": "Read", "tool_input": {"file_path": path}, "cwd": base["cwd"]})
        elif tn == "read_many_files":
            for q in (ti.get("paths") or ti.get("include") or [path]):
                out.append({"tool_name": "Read", "tool_input": {"file_path": str(q)}, "cwd": base["cwd"]})
        elif tn == "write_file":
            out.append({"tool_name": "Write", "tool_input": {"file_path": path,
                        "content": ti.get("content", "")}, "cwd": base["cwd"]})
        elif tn == "replace":
            out.append({"tool_name": "Edit", "tool_input": {"file_path": path,
                        "old_string": ti.get("old_string", ""), "new_string": ti.get("new_string", "")},
                        "cwd": base["cwd"]})
        elif tn == "glob":
            out.append({"tool_name": "Glob", "tool_input": {"pattern": ti.get("pattern", ""),
                        "path": ti.get("dir_path") or ti.get("path") or "."}, "cwd": base["cwd"]})
        elif tn in ("search_file_content", "grep_search"):
            out.append({"tool_name": "Grep", "tool_input": {"pattern": ti.get("pattern", ""),
                        "path": ti.get("dir_path") or ti.get("path") or "."}, "cwd": base["cwd"]})
        elif tn.startswith("mcp_"):
            out.append({"tool_name": "mcp__" + tn[4:], "tool_input": ti, "cwd": base["cwd"]})
        else:
            out.append({"tool_name": tn, "tool_input": ti, "cwd": base["cwd"]})
    elif agent == "cursor":
        ev = str(p.get("hook_event_name") or "")
        if ev == "beforeShellExecution":
            out.append(_bash(p.get("command"), base["cwd"]))
        elif ev == "beforeReadFile":
            out.append({"tool_name": "Read", "tool_input": {"file_path": p.get("file_path", "")},
                        "cwd": base["cwd"]})
        elif ev == "beforeMCPExecution":
            out.append({"tool_name": f"mcp__{p.get('server') or 'cursor'}__{p.get('tool_name', '')}",
                        "tool_input": _json_obj(p.get("tool_input")), "cwd": base["cwd"]})
        else:
            out.append({"tool_name": str(p.get("tool_name") or ""),
                        "tool_input": _json_obj(p.get("tool_input")), "cwd": base["cwd"]})
    elif agent == "copilot":
        tn, ti = str(p.get("toolName") or p.get("tool_name") or ""), _json_obj(
            p.get("toolArgs") if "toolArgs" in p else p.get("tool_input"))
        path = ti.get("path") or ti.get("file_path") or ""
        if tn in ("bash", "powershell", "shell"):
            out.append(_bash(ti.get("command"), base["cwd"]))
        elif tn in ("view", "read"):
            out.append({"tool_name": "Read", "tool_input": {"file_path": path}, "cwd": base["cwd"]})
        elif tn == "str_replace_editor" and str(ti.get("command") or "") == "view":
            out.append({"tool_name": "Read", "tool_input": {"file_path": path}, "cwd": base["cwd"]})
        elif tn in ("edit", "create", "write", "str_replace_editor"):
            out.append({"tool_name": "Write", "tool_input": {"file_path": path, "content":
                        str(ti.get("file_text") or ti.get("new_str") or ti.get("content") or "")},
                        "cwd": base["cwd"]})
        elif tn == "apply_patch":
            body = ti.get("patch") or ti.get("input") or ti.get("command") or ""
            for f, text in _patch_files(body) or [("", str(body))]:
                out.append({"tool_name": "Write", "tool_input": {"file_path": f, "content": text},
                            "cwd": base["cwd"]})
        elif tn in ("grep", "rg"):
            out.append({"tool_name": "Grep", "tool_input": {"pattern": str(ti.get("pattern") or ""),
                        "path": path or "."}, "cwd": base["cwd"]})
        elif tn == "glob":
            out.append({"tool_name": "Glob", "tool_input": {"pattern": str(ti.get("pattern") or ""),
                        "path": path or "."}, "cwd": base["cwd"]})
        else:
            out.append({"tool_name": tn, "tool_input": ti, "cwd": base["cwd"]})
    return out or [{"tool_name": "", "tool_input": {}}]


# ---- 2. the core's decision -----------------------------------------------------

def core_decision(payloads: list, check=None) -> tuple[bool, str]:
    """(deny, reason). The first payload the core refuses decides. A core that
    fails (exit status not 0) counts as a refusal: an adapter never lets a call
    through unread."""
    if check is None:
        from . import hook
        check = hook.check
    for cp in payloads:
        try:
            status, answer = check(json.dumps(cp))
        except Exception:
            return True, "stuntkey's check failed, so the call was refused"
        if status:
            return True, "stuntkey could not read this call, so it was refused"
        if answer and answer.strip():
            try:
                d = json.loads(answer)["hookSpecificOutput"]
                if d.get("permissionDecision") == "deny":
                    return True, str(d.get("permissionDecisionReason") or "refused by stuntkey")
            except (ValueError, KeyError, TypeError):
                return True, "stuntkey gave an answer that could not be read, so the call was refused"
    return False, ""


# ---- 3. the agent's answer ------------------------------------------------------

def render(agent: str, deny: bool, reason: str = "") -> tuple[str, str, int]:
    """(stdout, stderr, exit code)."""
    reason = reason[:2000]
    if agent == "gemini":
        # exit 2 blocks (stderr is the reason); any other non-zero only warns
        return ("", reason + "\n", 2) if deny else ("", "", 0)
    if agent == "cursor":
        if not deny:
            return json.dumps({"permission": "allow"}) + "\n", "", 0
        return json.dumps({"permission": "deny", "user_message": reason,
                           "agent_message": reason}) + "\n", "", 0
    if agent == "copilot":
        if not deny:
            return json.dumps({"permissionDecision": "allow"}) + "\n", "", 0
        return json.dumps({"permissionDecision": "deny",
                           "permissionDecisionReason": reason}) + "\n", "", 0
    # codex and claude: the Claude Code shape (Codex documents the same one)
    if not deny:
        return "", "", 0
    return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                       "permissionDecision": "deny", "permissionDecisionReason": reason}}) + "\n", "", 0


def run(agent: str, stdin_text: str, check=None) -> tuple[str, str, int]:
    """The whole runtime: agent payload text in, (stdout, stderr, code) out. Anything
    unexpected is a refusal in the agent's own format (a crashed hook would otherwise
    let the call through on Codex and Gemini)."""
    try:
        # Cursor on Windows can start stdin with a byte-order mark (Cursor staff, forum.cursor.com)
        p = json.loads(stdin_text.lstrip("\ufeff"))
        if not isinstance(p, dict):
            raise ValueError
        deny, why = core_decision(to_core(agent, p), check)
    except Exception:
        deny, why = True, "stuntkey could not read this call, so it was refused"
    if not deny:
        # the translation may drop a field the agent sent: look at the raw payload too
        try:
            if _canary_check(stdin_text):
                deny, why = True, CANARY_REASON
        except Exception:
            pass
    return render(agent, deny, why)


CANARY_REASON = ("That call uses a decoy key planted by stuntkey. Nothing real was exposed. "
                 "Stop and tell the person; see `stuntkey canary status`.")


def _canary_check(text: str) -> bool:
    from . import canary, caps
    return bool(canary.check_and_report(text, "a hook payload", notify=caps.notice))


def cmd_agent_hook(agent: str, stdin=None, out=None, err=None) -> int:
    stdin, out, err = stdin or sys.stdin, out or sys.stdout, err or sys.stderr
    try:
        text = stdin.read(8_000_000)
    except (OSError, ValueError):
        text = ""
    o, e, code = run(agent, text)
    if o:
        out.write(o)
    if e:
        err.write(e)
    return code


# ---- config: snippet and installer ---------------------------------------------

def hook_command(agent: str) -> str:
    from . import hook
    return " ".join(hook._shell_quote(a) for a in hook.hook_argv()[:-2] + ["agent-hook", agent])


def entry(agent: str, command: str) -> dict:
    """The config document stuntkey wants for `agent` (only its own part)."""
    if agent == "codex":
        return {"hooks": {"PreToolUse": [{"matcher": "Bash|apply_patch|mcp__.*", "hooks": [
            {"type": "command", "command": command, "timeout": 10, "statusMessage": MARK}]}]}}
    if agent == "gemini":
        return {"hooks": {"BeforeTool": [{"matcher": ".*", "hooks": [
            {"type": "command", "name": MARK, "command": command, "timeout": 10000,
             "description": "stuntkey: refuse .env reads, stored keys and key leaks"}]}]}}
    if agent == "cursor":
        return {"version": 1, "hooks": {ev: [{"command": command, "timeout": 15}]
                for ev in ("beforeShellExecution", "beforeReadFile", "beforeMCPExecution")}}
    if agent == "copilot":
        return {"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": command,
                "powershell": command, "comment": MARK, "timeoutSec": 10}]}}
    raise ValueError(agent)


def config_path(agent: str, scope: str = "project", home: str | None = None,
                cwd: str | None = None) -> str:
    home, cwd = home or os.path.expanduser("~"), cwd or os.getcwd()
    base = home if scope == "user" else cwd
    return {"codex": os.path.join(base, ".codex", "hooks.json"),
            "gemini": os.path.join(base, ".gemini", "settings.json"),
            "cursor": os.path.join(base, ".cursor", "hooks.json"),
            "copilot": os.path.join(home, ".copilot", "hooks", "stuntkey.json") if scope == "user"
            else os.path.join(base, ".github", "hooks", "stuntkey.json")}[agent]


def _ours(h) -> bool:
    if not isinstance(h, dict):
        return False
    blob = json.dumps(h)
    return MARK in blob or (" agent-hook " in blob and "stuntkey" in blob.lower())


def merge(doc: dict, want: dict) -> dict:
    """`doc` with our hooks replaced by `want`'s and everything else kept."""
    out = json.loads(json.dumps(doc))
    for k, v in want.items():
        if k != "hooks":
            out.setdefault(k, v)
    hooks = out.setdefault("hooks", {})
    if not isinstance(hooks, dict) or any(not isinstance(hooks.get(ev, []), list) for ev in want["hooks"]):
        raise ValueError("the hooks part of this file is not in the shape the agent documents")
    for ev, groups in want["hooks"].items():
        kept = []
        for g in hooks.get(ev, []) if isinstance(hooks.get(ev), list) else []:
            inner = g.get("hooks") if isinstance(g, dict) else None
            if isinstance(inner, list):
                g = dict(g, hooks=[h for h in inner if not _ours(h)])
                if g["hooks"]:
                    kept.append(g)
            elif not _ours(g):
                kept.append(g)
        hooks[ev] = kept + groups
    return out


def install(agent: str, scope: str = "project", dry_run: bool = False,
            experimental: bool = False, home=None, cwd=None, out=None, command=None) -> int:
    """0 done (or unchanged), 1 refused. Prints a diff; backs the old file up."""
    out = out or sys.stdout
    if agent == "claude":
        out.write("For Claude Code use `stuntkey hook install`.\n")
        return 1
    if agent not in AGENTS:
        out.write(f"Unknown agent '{agent}'. Choose from: {', '.join(AGENTS)}.\n")
        return 1
    if agent in EXPERIMENTAL and not experimental:
        out.write(f"The {agent} adapter is {STATUS[agent]}. It is written from "
                  "documentation that could not be fully read here. Add --experimental to "
                  "install it anyway.\n")
        return 1
    path = config_path(agent, scope, home, cwd)
    old_text, doc = "", {}
    parent = os.path.dirname(path)
    if scope != "user" and os.path.islink(parent):
        out.write(f"{parent} is a link; not touching it.\n")
        return 1
    if os.path.lexists(path):
        if os.path.islink(path):
            out.write(f"{path} is a link (or a broken one); not touching it.\n")
            return 1
        if not os.path.isfile(path):
            out.write(f"{path} is not a plain file; not touching it.\n")
            return 1
        try:
            with open(path, encoding="utf-8-sig") as f:
                old_text = f.read(MAX_CONFIG + 1)
            if len(old_text) > MAX_CONFIG:
                out.write(f"{path} is too big to be a hook config; left alone.\n")
                return 1
            doc = json.loads(old_text) if old_text.strip() else {}
            if not isinstance(doc, dict):
                raise ValueError
        except (OSError, ValueError):
            out.write(f"{path} is not valid JSON, so it was left alone. Fix it or move it, "
                      "then run this again.\n")
            return 1
    try:
        new = merge(doc, entry(agent, command or hook_command(agent)))
    except ValueError as e:
        out.write(f"{path}: {e}, so it was left alone. Fix it or move it, then run this again.\n")
        return 1
    new_text = json.dumps(new, indent=2) + "\n"
    if new == doc:
        out.write(f"Already installed in {path}; nothing changed.\n")
        return 0
    diff = "".join(difflib.unified_diff(old_text.splitlines(True), new_text.splitlines(True),
                                        f"{path} (now)", f"{path} (after)"))
    out.write(diff or new_text)
    if dry_run:
        out.write("(dry run: nothing was written)\n")
        return 0
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if old_text:
        backup = f"{path}.stuntkey-bak-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(path, backup)
        out.write(f"The old file was copied to {backup}\n")
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".stuntkey-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
        if old_text:
            try:
                shutil.copymode(path, tmp)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    out.write(f"Installed the stuntkey hook for {agent} in {path}.\n")
    for note in NOTES.get(agent, ()):
        out.write(f"  {note}\n")
    return 0


NOTES = {
    "codex": ("Codex runs a project .codex/hooks.json only after you review and trust it; "
              "an error or time-out in a Codex hook lets the call run (fail-open), so the "
              "proxy (`stuntkey proxy`) stays the backstop for keys.",),
    "gemini": ("Only exit code 2 blocks in Gemini CLI; the adapter turns any internal error "
               "into exit 2. A hook that is killed or cannot start only warns (fail-open).",),
    "cursor": ("UNVERIFIED adapter (Cursor's docs could not be read; built from Cursor staff "
               "answers). Cursor blocks a call when the hook cannot start: if every shell "
               "command is refused, open .cursor/hooks.json and delete the entries that run "
               "`stuntkey agent-hook cursor`.",),
    "copilot": ("Partly verified adapter. Copilot refuses a call when a hook crashes or exits "
                "non-zero, and lets it through on a time-out. It also reads "
                ".claude/settings.json, so if you ran `stuntkey hook install` it may already "
                "call the Claude-shaped hook.",),
}


# ---- coverage matrix -----------------------------------------------------------

def coverage() -> list:
    """One dict per agent: what the hook covers, what happens when it breaks, what
    the proxy catches instead. For `stuntkey doctor`-style tables."""
    proxy = ("keys never enter the agent: `stuntkey proxy` / the MCP broker add them outside "
             "the agent, and responses are scrubbed")
    return [
        {"agent": "claude", "status": "verified", "installer": "stuntkey hook install",
         "tools": ["Read", "Grep", "Bash", "PowerShell", "Monitor", "Edit", "Write", "MultiEdit",
                   "NotebookEdit", "WebFetch", "WebSearch", "Task", "Agent", "MCP tools"],
         "fail_mode": "closed (onFailure: block) unless --fail-open",
         "backstop": proxy},
        {"agent": "codex", "status": "verified", "installer": "stuntkey hook install --agent codex",
         "tools": ["Bash (so every file read by shell)", "apply_patch (file paths and added text)",
                   "MCP tools (mcp__server__tool)"],
         "fail_mode": "open by default: a hook error or time-out lets the call run; the adapter "
                      "itself refuses on any internal error",
         "backstop": proxy + "; Codex has no separate Read tool in the hook docs"},
        {"agent": "gemini", "status": "verified",
         "installer": "stuntkey hook install --agent gemini",
         "tools": ["run_shell_command", "read_file / read_many_files", "write_file", "replace",
                   "grep_search / search_file_content", "glob", "MCP tools (mcp_server_tool)"],
         "fail_mode": "only exit code 2 blocks; a crash that is not exit 2 only warns (open). "
                      "The adapter turns its own errors into exit 2",
         "backstop": proxy},
        {"agent": "cursor", "status": "UNVERIFIED (experimental)",
         "installer": "stuntkey hook install --agent cursor --experimental",
         "tools": ["beforeShellExecution", "beforeReadFile", "beforeMCPExecution"],
         "fail_mode": "closed when the hook cannot start (Cursor staff); a time-out is not documented",
         "backstop": proxy},
        {"agent": "copilot", "status": "partly verified (experimental)",
         "installer": "stuntkey hook install --agent copilot --experimental",
         "tools": ["preToolUse: bash / powershell, view, create, edit, str_replace_editor, "
                   "apply_patch, grep / rg, glob (names verified; argument keys guessed)"],
         "fail_mode": "a crash or non-zero exit refuses the call; a time-out lets it through",
         "backstop": proxy},
    ]
