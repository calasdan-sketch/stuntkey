"""`stuntkey status` (one-screen health), `stuntkey fix`, `stuntkey help`,
`stuntkey update-check` and `stuntkey completion`.

Plain words, one next step per problem. Nothing here shows a key or phones
home: the only network use is `update-check --online`, and only because the
person typed that word.

Every check returns an Item: a level (green / yellow / red), what is wrong in
plain words, the ONE next step, and - when stuntkey can repair it by itself -
a fixer. `fix` lists the repairs, asks once, and makes them. Each repair is
the same safe write the setup commands already do (backup first, other
people's entries kept, atomic)."""
from __future__ import annotations

import json
import os
import shlex
import socket
import sys

from . import filestore, ostext
from . import recipes as recipes_mod

GREEN, YELLOW, RED = "green", "yellow", "red"
DEFAULT_PORT = 8787
CLEAN_ENV_STEP = ("Run `stuntkey clean-env` to remove the plaintext copy "
                  "(a backup is kept, and `stuntkey undo` puts it back).")

# Filled in by extras.py when it loads (it owns these two helpers). They are handed
# over instead of imported so this module never imports extras/cmds/cli (that would
# add to the import cycles the release test watches).
HELPERS: dict = {"self_check": None, "ensure_log_key": None}


class Item:
    def __init__(self, key: str, level: str, text: str, step: str = "",
                 fixer=None, fix_text: str = "", optional: bool = False,
                 manual: str = ""):
        self.key, self.level, self.text = key, level, text
        self.step, self.fixer, self.fix_text = step, fixer, fix_text
        # optional: yellow on purpose, nothing is required (file storage).
        # manual: what a person types when `fix` cannot do it (said once).
        self.optional, self.manual = optional, manual

    def as_dict(self) -> dict:
        return {"check": self.key, "level": self.level, "text": self.text,
                "next_step": self.step, "can_fix": self.fixer is not None}


def _p(x) -> str:
    return recipes_mod.printable(str(x))


# ----------------------------------------------------------------- the checks

def _program_of(handler: dict) -> str | None:
    """The program a stored hook handler would start (never run here)."""
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    if "args" in handler:
        return cmd
    try:
        tokens = shlex.split(cmd, posix=False)
    except ValueError:
        return None
    if not tokens:
        return None
    tok = tokens[0]
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'":
        tok = tok[1:-1]
    return tok


def _program_exists(program: str | None) -> bool:
    if not program:
        return False
    if os.path.isabs(program):
        return os.path.isfile(program)
    import shutil
    return shutil.which(program) is not None


def fix_hook(path: str) -> str:
    """Install or repair our hook in the settings file `path`. Keeps every
    other hook, keeps a one-string (shell form) hook as it was, and always
    leaves the hook set to block when it fails."""
    from . import hook
    data = hook.load_settings(path)
    had = os.path.exists(path)
    shell_form = None
    try:
        groups = hook._pretool_list(data, create=False) or []
        mine = list(hook._our_handlers(groups))
        if mine and "args" not in mine[0][1] and isinstance(mine[0][1].get("command"), str):
            shell_form = True
    except hook.SettingsError:
        pass
    handler = hook.hook_handler(shell_form=shell_form, fail_closed=True)
    # Test BEFORE writing: a safety check that cannot run, set to block on failure,
    # would stop every Claude Code action.
    # A busy computer can make the first try time out: try once more before failing.
    if not (hook.self_test(handler) or hook.self_test(handler)):
        raise RuntimeError("a test run of the safety check did not answer as expected, "
                           "so I did not switch it on (Claude Code would have been "
                           "blocked). Run `stuntkey doctor` and read the first red line, "
                           "then run `stuntkey fix` again")
    result = hook.merge_install(data, handler)
    if result != "unchanged":
        hook.save_settings(path, data, had)
    return result


def _hook_items(path: str, label: str, required: bool) -> list:
    from . import hook
    out = []
    try:
        data = hook.load_settings(path)
        groups = hook._pretool_list(data, create=False) or []
        post_groups = hook._pretool_list(data, create=False, event="PostToolUse") or []
        session_groups = hook._pretool_list(data, create=False, event=hook.SESSION_EVENT) or []
    except hook.SettingsError as e:
        return [Item(f"hook:{label}", RED,
                     f"Claude Code's settings file cannot be read, so I left it alone "
                     f"({_p(e)[:160]}).",
                     f"Open {_p(path)} in {ostext.text_editor()}, fix or delete it, then run `stuntkey fix`.")]
    mine = list(hook._our_handlers(groups))
    fixer = lambda p=path: fix_hook(p)       # noqa: E731
    if not mine:
        if required:
            out.append(Item(
                "hook:user", RED,
                "The safety check for Claude Code is not switched on, so Claude can "
                "still open your .env files.",
                "Run `stuntkey fix`.", fixer,
                f"switch on the Claude Code safety check ({_p(path)})"))
        return out
    group, handler = mine[0]
    program = _program_of(handler)
    if not _program_exists(program):
        out.append(Item(
            f"hook:{label}", RED,
            f"The safety check points at a program that is gone ({_p(program or 'unknown')}). "
            "This usually happens after an upgrade or a move. Until it is repaired, "
            "Claude Code cannot run it.",
            "Run `stuntkey fix`.", fixer,
            f"point the safety check at the program that is installed now ({_p(path)})"))
        return out
    notes = []
    if not list(hook._our_handlers(post_groups)):
        notes.append("it does not yet hide keys in what a command prints")
    elif list(hook._our_handlers(post_groups))[0][0].get("matcher") != hook.POST_MATCHER:
        notes.append("its hiding of keys in command output is out of date")
    if group.get("matcher") != hook.MATCHER:
        notes.append("it does not watch every tool this version of stuntkey does")
    if handler.get("onFailure") != "block":
        notes.append("if it breaks, Claude's action goes through instead of being stopped")
    if hook.is_legacy(handler):
        notes.append("it is the old oathkey version")
    has_step = bool(list(hook._our_handlers(session_groups)))
    clean_on = hook._clean_env_on()
    if clean_on and not has_step:
        notes.append("clean_env is on, but the step that empties the key variables when a session "
                     "starts is missing, so Bash commands keep the keys (after the fix, start a new session)")
    elif has_step and not clean_on:
        notes.append("it runs a step at every session start that only clean_env needs, and clean_env is off")
    if notes:
        out.append(Item(
            f"hook:{label}", YELLOW,
            "The Claude Code safety check works but needs updating: "
            + "; ".join(notes) + ".",
            "Run `stuntkey fix`.", fixer,
            f"update the safety check ({_p(path)})"))
    else:
        out.append(Item(f"hook:{label}", GREEN,
                        "The Claude Code safety check is switched on."
                        + (" (this project)" if label == "project" else "")))
    return out


def fix_clients(names: list) -> None:
    from . import clients
    tg = clients.targets()
    for n in names:
        path, key = tg[n]
        p = clients.plan(path, key)
        if not p["already"]:
            clients.apply(p)


def _client_items() -> list:
    """Is stuntkey plugged into the AI apps found here, and does each entry still
    point at a program that exists?"""
    from . import clients
    out, found, broken, outdated = [], [], [], []
    tg = clients.targets()
    want = clients.server_entry()
    for name, (path, key) in tg.items():
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8-sig") as f:
                data = json.loads(f.read() or "{}")
            entry = (data.get(key) or {}).get(clients.NAME)
            legacy = (data.get(key) or {}).get(clients.LEGACY_NAME)
        except (OSError, ValueError, AttributeError):
            out.append(Item(f"client:{name}", YELLOW,
                            f"{clients.LABELS.get(name, name)}'s settings file cannot be "
                            f"read ({_p(path)}), so I left it alone.",
                            f"Open it in {ostext.text_editor()} and fix or delete it, then run `stuntkey fix`."))
            continue
        if legacy is not None:
            outdated.append(name)
            found.append(name)
        if not isinstance(entry, dict):
            continue
        found.append(name)
        if not _program_exists(entry.get("command")):
            broken.append(name)
        elif entry.get("args") != want["args"]:
            outdated.append(name)
    found = sorted(set(found))
    if broken:
        names = sorted(set(broken))
        out.append(Item(
            "client:broken", RED,
            "stuntkey is plugged into " + ", ".join(clients.LABELS.get(n, n) for n in names)
            + ", but the program it points at is gone (after an upgrade or a move), "
            "so that app cannot use your keys.",
            "Run `stuntkey fix`, then restart that app.",
            lambda n=names: fix_clients(n),
            "point " + ", ".join(clients.LABELS.get(n, n) for n in names)
            + " at the program that is installed now"))
    if outdated:
        names = sorted(set(outdated) - set(broken))
        if names:
            out.append(Item(
                "client:outdated", YELLOW,
                "The stuntkey entry in " + ", ".join(clients.LABELS.get(n, n) for n in names)
                + " is out of date.",
                "Run `stuntkey fix`, then restart that app.",
                lambda n=names: fix_clients(n),
                "update the stuntkey entry in "
                + ", ".join(clients.LABELS.get(n, n) for n in names)))
    if not found:
        apps = [n for n in ("claude-desktop", "cursor") if os.path.exists(tg[n][0])]
        if apps:
            out.append(Item(
                "client:none", YELLOW,
                "stuntkey is not plugged into your AI apps yet ("
                + ", ".join(clients.LABELS[n] for n in apps) + " found).",
                "Run `stuntkey fix`, then restart that app.",
                lambda n=apps: fix_clients(n),
                "plug stuntkey into " + ", ".join(clients.LABELS[n] for n in apps)))
        elif not _claude_code_seen():
            out.append(Item(
                "client:none", YELLOW,
                "No AI app was found to plug stuntkey into (looked for Claude Desktop, "
                "Cursor and Claude Code).",
                "Install one of them, then run `stuntkey fix`."))
    elif not (broken or outdated):
        out.append(Item("client:ok", GREEN,
                        "stuntkey is plugged into " + ", ".join(
                            clients.LABELS.get(n, n) for n in found) + "."))
    out += _claude_code_items()
    return out


def _claude_code_seen() -> bool:
    from . import claudecode
    return claudecode.detected()


def fix_claude_code() -> None:
    """Plug stuntkey into Claude Code for every folder (its own command does
    the writing). Raises with a plain sentence when it cannot."""
    from . import claudecode, undo
    ok, why = claudecode.add_user_scope()
    if not ok:
        raise RuntimeError(why)
    undo.note_claude_user()


def _claude_code_items() -> list:
    """Claude Code, all folders. Only for a person who uses Claude Code (its
    folder exists)."""
    from . import claudecode
    if not claudecode.detected():
        return []
    state = claudecode.state()
    if state == "ok":
        return [Item("claude-code:user", GREEN,
                     "stuntkey is plugged into Claude Code for all your folders.")]
    cli = claudecode.cli_path()
    if state == "unreadable":
        return [Item("claude-code:user", YELLOW,
                     "Claude Code's own settings file (~/.claude.json) cannot be read, "
                     "so I left it alone.",
                     f"Open it in {ostext.text_editor()} and fix or delete it, then run `stuntkey fix`.")]
    what = ("is out of date" if state == "outdated" else "is not plugged into Claude Code "
            "for all your folders (only a folder that has its own .mcp.json)")
    if cli is None:
        return [Item("claude-code:user", YELLOW,
                     f"stuntkey {what}, and I cannot find the `claude` program to do it "
                     "for you.",
                     "Type this one command: " + claudecode.one_command())]
    return [Item("claude-code:user", YELLOW,
                 f"stuntkey {what}.",
                 "Run `stuntkey fix`, then close and reopen Claude Code.",
                 fix_claude_code,
                 "plug stuntkey into Claude Code for all your folders",
                 manual="Type this one command in a terminal, then close and reopen "
                        "Claude Code: " + claudecode.one_command())]


def _keychain_item() -> Item:
    from . import keychain
    try:
        backend = keychain.detect_backend()
    except Exception:           # noqa: BLE001
        backend = None
    if backend is None:
        if filestore.chosen():
            return Item("keychain", YELLOW,
                        "File storage: this computer has no OS keychain, so your keys are "
                        "kept in an owner-only .env file. It works, but it is weaker than "
                        "a keychain (any program running as you can read the file).",
                        "To get a keychain later: "
                        + ostext.install_keyring_step() + ", then run `stuntkey setup`.",
                        optional=True)
        return Item("keychain", RED,
                    ostext.no_keychain_text(),
                    "Run `stuntkey setup --file-store` to keep keys in an owner-only .env "
                    "file (weaker than a keychain), or " + ostext.install_keyring_step()
                    + " and run `stuntkey status` again.",
                    manual="Run `stuntkey setup --file-store`")
    try:
        keychain.read("stuntkey-health-check", "PROBE", backend)
    except Exception:           # noqa: BLE001
        return Item("keychain", RED,
                    f"{keychain.label(backend)} did not answer. It may be locked or busy.",
                    ostext.unlock_step() + ", then run `stuntkey status` again.")
    return Item("keychain", GREEN, f"{keychain.label(backend)} works.")


def fix_home() -> None:
    from . import remote
    remote.private_dir(remote.home_dir())
    fn = HELPERS.get("ensure_log_key")
    if fn:
        fn()


def _home_items() -> list:
    from . import remote
    home = remote.home_dir()
    try:
        os.makedirs(home, exist_ok=True)
        probe = os.path.join(home, ".health-probe")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("x")
        os.unlink(probe)
    except OSError:
        return [Item("home", RED,
                     f"stuntkey cannot write to its own folder ({_p(home)}).",
                     "Check that the folder is not read-only or inside a locked "
                     "cloud-sync folder.")]
    out = []
    try:
        from . import broker
        log = broker.AuditLog(os.path.join(home, "audit.log"))
        d = log.verify_detail()
        if not d["ok"]:
            out.append(Item("log", RED,
                            "The activity log does not check out: entries may have been "
                            "changed or removed.",
                            "Run `stuntkey audit show` to see it."))
        elif d.get("key") == "none_yet":
            out.append(Item("log", YELLOW,
                            "The activity log has no signature key yet, so it cannot "
                            "prove nobody edited it.",
                            "Run `stuntkey fix`.", fix_home,
                            "set up the activity log so any edit to it can be noticed"))
        elif d.get("key") == "unavailable" and d["n"]:
            out.append(Item("log", YELLOW,
                            "The activity log cannot be signed on this computer, so edits "
                            "to it would not be noticed.",
                            "Run `stuntkey status` again after the keychain works."))
        else:
            out.append(Item("log", GREEN,
                            f"The activity log is intact ({d['n']} entries)."))
    except Exception:           # noqa: BLE001
        out.append(Item("log", YELLOW, "The activity log could not be checked.",
                        "Run `stuntkey audit` for details."))
    return out


def _port_item(port: int) -> Item:
    """Only a note, never a warning: the port matters only to a person who
    opens the stuntkey web page (`stuntkey serve`)."""
    s = socket.socket()
    s.settimeout(0.3)
    try:
        busy = s.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        busy = False
    finally:
        s.close()
    if busy:
        it = Item("port", GREEN,
                  f"Note, not a problem: another program is using port {port}. This "
                  f"only matters if you use the stuntkey web page; then run "
                  f"`stuntkey serve --port {port + 1}`. Nothing to fix.")
        it.quiet = False
        it.note_only = True         # information, not a check that passed: shown as [i], not [ok]
        return it
    it = Item("port", GREEN, f"The web page's port ({port}) is free.")
    it.quiet = True             # nothing to say: left out of the screen
    return it


def _files_item() -> Item | None:
    fn = HELPERS.get("self_check")
    if fn is None:
        return None
    try:
        res = fn()
    except Exception:           # noqa: BLE001
        return None
    if res["state"] == "changed":
        return Item("files", RED,
                    "The installed stuntkey files do not match what the installer wrote: "
                    "a file was changed or is missing.",
                    "Run `pipx reinstall stuntkey`.")
    return None


# Set to a dict only while collect() runs, so its checks ask the keychain once
# per (catalog, .env file) instead of once per check. None everywhere else:
# two separate calls always look again.
_PLACES_MEMO: dict | None = None


def key_places_full(catalog: dict | None = None, env_file: str = ".env") -> dict:
    """Where each service's key is: {"safe": [in the keychain], "loose": [ONLY in
    the .env file], "both": [in the keychain AND a plaintext copy in .env],
    "unavailable": [the keychain did not answer, so nothing could be said]}.
    An example value in a .env file (sk-xxxx, your_key_here) is not a key and
    counts for nothing. Never returns a value."""
    from . import remote
    from . import scan as scan_mod
    if catalog is None:
        catalog = recipes_mod.load_recipes()
    memo_key = (id(catalog), env_file)
    if _PLACES_MEMO is not None and memo_key in _PLACES_MEMO:
        return {k: list(v) for k, v in _PLACES_MEMO[memo_key].items()}
    res = {"safe": [], "loose": [], "both": [], "unavailable": []}
    for service, recipe in sorted(catalog.items()):
        in_keychain = False
        try:
            remote.collect_values(recipe, "")           # no .env: the keychain only
            in_keychain = True
        except remote.RemoteError as e:
            if "did not answer" in str(e):
                res["unavailable"].append(service)
                continue
        in_env = False
        try:
            # round 3: the .env file is looked at even when the keychain has the key
            values = remote.collect_values(recipe, env_file, backend=False)
            in_env = all(not scan_mod.is_placeholder(str(v)) for v in values.values())
        except remote.RemoteError:
            pass
        if in_keychain and in_env:
            res["both"].append(service)
        if in_keychain:
            res["safe"].append(service)
        elif in_env:
            res["loose"].append(service)
    if _PLACES_MEMO is not None:
        _PLACES_MEMO[memo_key] = {k: list(v) for k, v in res.items()}
    return res


def key_places(catalog: dict | None = None, env_file: str = ".env") -> tuple:
    """([services with a key in the keychain], [services whose key is ONLY in
    the .env file]). See key_places_full for the rest."""
    r = key_places_full(catalog, env_file)
    return r["safe"], r["loose"]


def pending_recipe_keys(catalog: dict | None, env_file: str = ".env") -> list:
    """Services whose key is in the .env file but whose recipe (made by you with
    `get <site>`) is not approved yet: stuntkey will not use or count that key
    until `stuntkey recipe approve <service>`. Never returns a value."""
    out = []
    try:
        from . import connect_import, remote
        cat = catalog if catalog is not None else recipes_mod.load_recipes()
        waiting = [r for r in cat.values()
                   if r.get("_needs_approval") and remote.recipe_use_problem(r)]
        if not waiting or not os.path.isfile(env_file):
            return out
        with open(env_file, encoding="utf-8", errors="replace") as f:
            pairs = connect_import.parse_env(f.read())
        have = {k for k, v in pairs if v}
        for r in waiting:
            if any(v in have for v in recipes_mod.env_vars(r)):
                out.append(r["service"])
    except Exception:           # noqa: BLE001 - advice only
        return []
    return sorted(out)


def _keys_item(catalog: dict | None, env_file: str = ".env") -> Item:
    try:
        r = key_places_full(catalog, env_file)
    except Exception:           # noqa: BLE001
        return Item("keys", YELLOW, "Could not look up which keys are saved.", "")
    have, loose, both, down = r["safe"], r["loose"], r["both"], r["unavailable"]
    if filestore.active():
        # no keychain here and the person chose file storage: a key in the .env
        # file is where keys are SUPPOSED to be, not a leak to move
        down = []
        have, loose = [], sorted(set(loose) | set(r["safe"]))
        if loose:
            return Item("keys", GREEN, f"{len(loose)} key(s) saved in the .env file "
                        "(file storage): " + ", ".join(loose[:8])
                        + ("..." if len(loose) > 8 else "") + ".")
        waiting = pending_recipe_keys(catalog, env_file)
        if waiting:
            return _waiting_item(waiting)
        return Item("keys", YELLOW, "No key is saved yet.",
                    "Run `stuntkey get github` (or `stuntkey try` for a practice run).")
    if down and not have and not loose:
        return Item("keys", YELLOW,
                    "Keychain unavailable: I could not check which keys are saved "
                    "(it may be locked or busy).",
                    ostext.unlock_step() + ", then run `stuntkey status` again.")
    note = ""
    if loose:
        note = (f"{len(loose)} more only in a .env file, not protected: "
                + ", ".join(loose[:8]) + ("..." if len(loose) > 8 else "") + ".")
    if both:
        note = (note + " " if note else "") + (
            f"{len(both)} also have a plaintext copy in a .env file: "
            + ", ".join(both[:8]) + ("..." if len(both) > 8 else "")
            + " (remove that copy: it is a second, unprotected place for the key).")
    if down:
        note = (note + " " if note else "") + "Keychain unavailable for some: " \
            + ", ".join(down[:4]) + "."
    if have:
        text = (f"{len(have)} key(s) saved in your keychain: " + ", ".join(have[:8])
                + ("..." if len(have) > 8 else "") + ".")
        if note:
            # a key ONLY in a .env file still has to be moved; a key that is already
            # in the keychain just needs its plaintext copy taken out
            step = ("Run `stuntkey setup` to move them into the keychain." if loose
                    else CLEAN_ENV_STEP if both else "")
            return Item("keys", YELLOW, text + " " + note, step)
        return Item("keys", GREEN, text)
    if loose:
        return Item("keys", YELLOW,
                    "No key is in your keychain. " + note,
                    "Run `stuntkey setup` to move them into the keychain.")
    waiting = pending_recipe_keys(catalog, env_file)
    if waiting:
        return _waiting_item(waiting)
    return Item("keys", YELLOW, "No key is saved yet.",
                "Run `stuntkey get github` (or `stuntkey try` for a practice run).")


def _waiting_item(waiting: list) -> Item:
    names = ", ".join(waiting[:4]) + ("..." if len(waiting) > 4 else "")
    return Item("keys", YELLOW,
                f"{len(waiting)} key(s) are saved ({names}) but the recipe for "
                f"{'it is' if len(waiting) == 1 else 'them is'} not approved yet, so "
                "stuntkey will not use it.",
                f"Open a terminal and run `stuntkey recipe approve {waiting[0]}`, "
                "read what it says, and answer yes.")


def collect(catalog: dict | None = None, port: int = DEFAULT_PORT,
            env_file: str = ".env", include_port: bool = False) -> list:
    """Every check, as Items. `include_port`: also the web-page port note; it
    is only of use to a person who runs `stuntkey serve`, so it is left out
    unless asked for."""
    global _PLACES_MEMO
    _PLACES_MEMO = {}
    try:
        return _collect(catalog, port, env_file, include_port)
    finally:
        _PLACES_MEMO = None


def _collect(catalog: dict | None, port: int, env_file: str, include_port: bool) -> list:
    from . import hook
    items = []
    items.append(_keychain_item())
    items += _hook_items(hook.user_settings_path(), "user", required=True)
    proj = hook.project_settings_path()
    if os.path.exists(proj) and os.path.abspath(proj) != os.path.abspath(hook.user_settings_path()):
        items += _hook_items(proj, "project", required=False)
    items += _client_items()
    items += _home_items()
    items.append(_keys_item(catalog, env_file))
    if include_port:
        port_item = _port_item(port)
        if not getattr(port_item, "quiet", False):
            items.append(port_item)
    f = _files_item()
    if f:
        items.append(f)
    return items


# ----------------------------------------------------------------- the screens

def _line(it: Item) -> str:
    from . import brand
    fn = {GREEN: brand.ok, YELLOW: brand.warn, RED: brand.fail}[it.level]
    if getattr(it, "note_only", False):
        fn = brand.note
    text = fn(_p(it.text))
    if it.step and it.level != GREEN:
        text += f"\n      {'Optional' if it.optional else 'To fix'}: {_p(it.step)}"
    return "  " + text


def verdict(items: list) -> tuple:
    red = sum(i.level == RED for i in items)
    yellow = sum(i.level == YELLOW for i in items)
    if red:
        return RED, ("needs attention: " + (f"{red} problem" if red == 1 else f"{red} problems")
                     + (f", {yellow} to look at" if yellow else ""))
    if yellow:
        return YELLOW, "working; " + (f"{yellow} thing to look at" if yellow == 1
                                      else f"{yellow} things to look at")
    return GREEN, "everything is fine"


READY, ALMOST, ATTENTION = "ready", "almost", "attention"
STATE_WORDS = {READY: "ready", ALMOST: "almost ready", ATTENTION: "needs attention"}


def state(items: list) -> tuple:
    """THE one answer to "how is it going?": (ready | almost | attention, plain
    words). `status`, `overview`, `doctor` and `test` all use this, so they can
    never disagree."""
    lvl, words = verdict(items)
    return {GREEN: READY, YELLOW: ALMOST, RED: ATTENTION}[lvl], words


def state_sentence(items: list) -> str:
    name, words = state(items)
    return f"Overall: {STATE_WORDS[name]} ({words})."


def protected_line(items: list) -> str:
    """The ONE last line of `status`: is this person protected or not? Same
    verdict as `test`, `doctor` and `overview`. Says what "protected" means."""
    name, words = state(items)
    if name == READY:
        return ("PROTECTED: your keys are in the keychain and the safety check is on. "
                "(Not everything is covered: `stuntkey limits`.)")
    return f"NOT PROTECTED YET ({words}). Run `stuntkey fix`."


STALE_CACHE_SECONDS = 24 * 3600


def _stale_cache_path() -> str:
    from . import remote
    return os.path.join(remote.home_dir(), "path-program-version.json")


def _exe_stamp(exe: str) -> list:
    st = os.stat(exe)
    return [os.path.normcase(os.path.abspath(exe)), st.st_mtime_ns, st.st_size]


def _remembered_version(exe: str, now: float | None = None) -> str | None:
    """What the program at `exe` printed for --version the last time it was
    asked, when that file has not changed since and it was under a day ago;
    else None. Starting a second program costs `status` about 150 ms, so it is
    asked once a day or when the file changes. Never raises."""
    import json
    import time
    try:
        with open(_stale_cache_path(), encoding="utf-8") as f:
            doc = json.load(f)
        age = (time.time() if now is None else now) - float(doc["at"])
        if doc["stamp"] == _exe_stamp(exe) and 0 <= age < STALE_CACHE_SECONDS:
            return str(doc["text"])
    except Exception:           # noqa: BLE001 - a bad or missing note just means ask again
        pass
    return None


def _remember_version(exe: str, text: str, now: float | None = None) -> None:
    import json
    import time
    try:
        path = _stale_cache_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"stamp": _exe_stamp(exe), "text": text[:200],
                       "at": time.time() if now is None else now}, f)
    except Exception:           # noqa: BLE001 - advice only
        pass


def stale_program_warning(which=None, run=None, version=None, practice=None) -> str:
    """One plain line when the `stuntkey` found on PATH is OLDER than the
    package being run now (for example after `python -m stuntkey` from a newer
    folder while the installed program is old); "" when fine or unknown. It
    asks that program only for its version number. Never raises."""
    import re
    import shutil
    import subprocess
    from . import __version__
    version = version or __version__
    if practice is None:
        practice = bool(os.environ.get("STUNTKEY_KEYCHAIN"))
    if practice and which is None and run is None:
        return ""                   # a practice or test run never starts the real program
    try:
        exe = (which or shutil.which)("stuntkey")
        if not exe:
            return ""
        me = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
        if me and os.path.normcase(os.path.abspath(exe)) == os.path.normcase(me):
            return ""
        if run is None:
            text = _remembered_version(exe)
            if text is None:
                done = subprocess.run([exe, "--version"], capture_output=True, timeout=8,
                                      stdin=subprocess.DEVNULL)
                text = (done.stdout or b"").decode("utf-8", "replace")
                _remember_version(exe, text)
        else:
            text = run(exe)
        m = re.search(r"(\d+(?:\.\d+)+)", text or "")
        if not m:
            return ""
        theirs = m.group(1)
        if _version_tuple(theirs) < _version_tuple(version):
            return (f"The `stuntkey` program your computer finds first is the older "
                    f"version {theirs}, but this is {version}. Run `pipx upgrade "
                    "stuntkey` so everything uses the new one.")
    except Exception:               # noqa: BLE001 - advice only
        pass
    return ""


LEGEND = "\u2713 done    ! worth a look    \u2717 needs fixing"


def headline(items: list) -> tuple:
    """(GREEN | YELLOW | RED, one plain line). The ONE headline of `status`."""
    red = sum(i.level == RED for i in items)
    yellow = sum(i.level == YELLOW for i in items)
    if red:
        more = f" and {yellow} to look at" if yellow else ""
        return RED, (f"RED - not protected yet: {red} thing{'' if red == 1 else 's'} "
                     f"need{'s' if red == 1 else ''} fixing{more}.")
    if yellow:
        return YELLOW, (f"YELLOW - working, with {yellow} thing{'' if yellow == 1 else 's'} "
                        "to look at.")
    return GREEN, "GREEN - protected: your keys are safe and the safety check is on."


def remember_failed(keys) -> None:
    """See views.remember_failed."""
    from . import views
    views.remember_failed(keys)


def recent_failed(items=None) -> set:
    """See views.recent_failed."""
    from . import views
    return views.recent_failed(items)


def _command_in(step: str) -> str:
    from . import views
    return views.command_in(step)


def next_command(items: list, tried: set | None = None) -> str:
    """The ONE next step (see views.next_command): the most useful command for the worst
    item, never `fix` again after `fix` failed, never `fix` for an item it cannot repair."""
    from . import views
    return views.next_command(items, tried)


def manual_for(it: Item) -> str:
    """What a person does when `fix` could not fix this item: said once."""
    from . import views
    return views.manual_for(it)


def render(items: list, tried: set | None = None, notes=(), stream=None,
           after_rows: str = "") -> str:
    """The `status` screen (shared design: see views.py / ui.py): a verdict, one
    count, a row per check, ONE next command. `tried`: keys of items `fix` just
    attempted and failed: for those the manual step is shown instead of "run fix"
    again."""
    from . import views
    return views.render_items("stuntkey status", items, tried or set(), notes=notes,
                              stream=stream, after_rows=after_rows)


def cmd_health(args=None, catalog=None, out=None) -> int:
    out = out or sys.stdout
    items = collect(catalog)
    if args is not None and getattr(args, "json", False):
        lvl, words = verdict(items)
        out.write(json.dumps({"overall": lvl, "summary": words,
                              "checks": [i.as_dict() for i in items]}, indent=2) + "\n")
    else:
        out.write(render(items))
    return 1 if any(i.level == RED for i in items) else 0


def manual_steps(items: list) -> str:
    """What `fix` cannot do by itself and a person must type: with no `claude`
    program, the exact `claude mcp add` line, and the Claude Desktop route in
    plain words. Empty when there is nothing of the kind."""
    if not any(i.key == "claude-code:user" and not i.fixer for i in items):
        return ""
    from . import claudecode
    return ("\n  By hand (I cannot find the `claude` program):\n"
            "    Claude Code: type this one command in any terminal:\n"
            f"      {_p(claudecode.one_command())}\n"
            "    Claude Desktop: no command needed. `stuntkey fix` adds stuntkey to its "
            "settings file itself\n    (Claude Desktop > Settings > Developer > Edit Config "
            "shows that file); then close and reopen it.\n")


def cmd_fix(args, catalog=None, out=None, ask=None, collector=None) -> int:
    out = out or sys.stdout
    items = (collector or collect)(catalog)
    fixable = [i for i in items if i.fixer]
    if getattr(args, "json", False) and not getattr(args, "yes", False):
        out.write(json.dumps({"fixable": [i.as_dict() for i in fixable]}, indent=2) + "\n")
        return 0
    if not fixable:
        out.write(render(items))
        out.write("  Nothing I can repair by myself.\n")
        out.write(manual_steps(items))
        return 1 if any(i.level == RED for i in items) else 0
    out.write("\n  I can do this for you:\n")
    for i in fixable:
        out.write(f"    - {_p(i.fix_text or i.text)}\n")
    out.write("  Each change keeps a backup copy of the old file. Your keys are not touched.\n")
    out.write(manual_steps(items))
    if not getattr(args, "yes", False):
        if not sys.stdin or not sys.stdin.isatty():
            out.write("  Run it again in a terminal to answer, or add --yes.\n")
            return 1
        try:
            if (ask or input)("  Go ahead? [y/N] ").strip().lower() not in ("y", "yes"):
                out.write("  Not changed.\n")
                return 0
        except (EOFError, KeyboardInterrupt, OSError):
            out.write("  Not changed.\n")
            return 0
    from . import undo
    change = undo.begin("fix")
    try:
        snapshot_files(change)
        failed = apply_fixes(fixable, out)
    finally:
        change.commit()
    out.write("\n  Now I will check again.\n")
    after = (collector or collect)(catalog)
    # a repair that ran and still left its item not green is not offered again:
    # the manual step is said once ("Needs you") instead of "run fix" in a loop
    still = {a.key for a in after if a.level != GREEN}
    tried = {i.key for i in fixable if i.key in still}
    remember_failed(tried)
    out.write(render(after, tried))
    if any(i.key.startswith(("hook", "client", "claude-code")) for i in fixable) and failed == 0:
        out.write("  Close and reopen Claude Code and your other AI apps so they pick "
                  "this up. Changed your mind? `stuntkey undo`.\n")
    return 1 if failed or any(i.level == RED for i in after) else 0


def snapshot_files(change) -> None:
    """Copy the files a fix may change, so `stuntkey undo` can put them back."""
    from . import clients, hook
    try:
        change.snapshot_file(hook.user_settings_path())
        proj = hook.project_settings_path()
        if os.path.exists(proj):
            change.snapshot_file(proj)
        for path, _key in clients.targets().values():
            if os.path.exists(path) or path:
                change.snapshot_file(path)
    except Exception:           # noqa: BLE001 - a missing snapshot must not stop a fix
        pass


def apply_fixes(fixable: list, out, succeeded: list | None = None,
                errors: dict | None = None) -> int:
    """Run each repair once (several items may share one). Returns how many
    failed. `succeeded`, when given, receives the items whose repair worked
    (and ONLY those: a failed step is never reported as done). `errors`, when
    given, maps an item's key to the plain reason its repair failed."""
    failed = 0
    done_fixers = []
    for i in fixable:
        if any(i.fixer is d for d in done_fixers):
            continue
        done_fixers.append(i.fixer)
        try:
            i.fixer()
            out.write(f"  Done: {_p(i.fix_text or i.key)}\n")
            if succeeded is not None:
                succeeded.append(i)
        except Exception as e:      # noqa: BLE001
            failed += 1
            why = _p(getattr(e, 'strerror', None) or e)[:300]
            if errors is not None:
                for j in fixable:
                    if j.fixer is i.fixer:
                        errors[j.key] = why
            out.write(f"  Could not do this one ({_p(i.fix_text or i.key)}): {why}\n")
    return failed


# ----------------------------------------------------------------- limits

LIMITS = [
    ("It lowers the risk. It cannot make it zero.",
     "No independent security expert has reviewed stuntkey yet. It is beta software."),
    ("It cannot stop an AI misusing a key it is allowed to use.",
     "If you let your AI read your GitHub, it can read everything that key can read. "
     "Give each key only the permissions it needs, on the service's own website."),
    ("It does not protect you from a virus or a person already using your account.",
     "Anything running as you on this computer can open your keychain, edit the "
     "activity log and click the permission windows. For risky AI tools, use a "
     "separate Windows account."),
    ("The Claude Code safety check is a guard, not a wall.",
     "It looks for known tricks, and a determined or sneaky command can still get "
     "past it. It cannot hide keys from what Claude reads with Read, Grep or web "
     "tools; those are only checked before they run."),
    ("A script can hide what it does.",
     "The safety check reads a script before Claude runs it and stops the plain "
     "cases: printing a key, or sending it to a server it does not belong to. A "
     "script written to hide that gets past. If a key should be out of reach of "
     "every script, let stuntkey make the call."),
    ("Your AI tool keeps its own record of each chat.",
     "A key that a program printed can sit in that record, even when the AI was "
     "not shown it. `stuntkey scan --transcripts` looks for it."),
    ("The safety check is built for Claude Code.",
     "Codex and Gemini get the same check through an adapter (`stuntkey hook install "
     "--agent codex`, or gemini). The ones for Cursor and Copilot are experimental. "
     "Claude Desktop and VS Code have no safety check, so their file tools can read "
     "a .env file."),
    ("It does not hide your data.",
     "Answers from a service go to your AI, and so to the AI company. Only the key "
     "is hidden, not the rest."),
    ("A program started with `stuntkey run` holds the key.",
     "That program can print it. Only start programs you trust this way."),
    ("It cannot catch every disguise.",
     "Hiding a key inside an answer (odd letter shapes, compressed or scrambled "
     "text) is checked on a best-effort basis."),
    ("The clipboard and screen are not covered.",
     "While you copy a key, other programs or clipboard history may see it for a "
     "moment. Screenshots are not checked."),
    ("The activity log shows accidents and casual edits, not a determined attacker.",
     "Someone using your account can rewrite it."),
    ("It does not phone home.",
     "stuntkey sends nothing about you. It talks only to the services you call. "
     "`stuntkey update-check --online` is the one thing that looks outside, and "
     "only when you type it."),
]


def render_limits() -> str:
    lines = ["", "  What stuntkey does NOT protect against", ""]
    for i, (head, body) in enumerate(LIMITS, 1):
        import textwrap
        lines.append(f"  {i}. {head}")
        for ln in textwrap.wrap(body, 72):
            lines.append(f"     {ln}")
        lines.append("")
    lines.append("  More detail: docs/THREAT_MODEL.md in the project.")
    return "\n".join(lines) + "\n"


def cmd_limits(args=None, out=None) -> int:
    (out or sys.stdout).write(render_limits())
    return 0


# ----------------------------------------------------------------- help

# ONE way in, said the same everywhere: `stuntkey` on its own, `--help`,
# `help`, `start`, the README and docs/guide.md. A test keeps them equal.
START_HERE_STEPS = [
    ("stuntkey setup", "Does it all after one yes: finds loose keys, moves them into "
                       "your keychain, switches the protection on, tests it."),
    ("stuntkey get github", "Adds a key. Use any service name; `stuntkey get` on its "
                            "own shows a short menu."),
    ("Close and reopen your AI app", "then ask it: \"Who am I on GitHub?\""),
]
START_HERE_EXTRA = [
    "Want to practise first? `stuntkey try` uses a pretend key and touches nothing real.",
    "Check it any time: `stuntkey test`. Changed your mind? `stuntkey undo`.",
]


def render_start_here() -> str:
    import textwrap
    lines = ["  Start here (three steps):"]
    for i, (what, text) in enumerate(START_HERE_STEPS, 1):
        lines.append(f"    {i}. {what}")
        lines += textwrap.wrap(text, 76, initial_indent="       ", subsequent_indent="       ")
    for t in START_HERE_EXTRA:
        lines += [""] if t is START_HERE_EXTRA[0] else []
        lines += textwrap.wrap(t, 76, initial_indent="  ", subsequent_indent="    ")
    return "\n".join(lines) + "\n"


# `help --all`: the commands a person may need, 24 in all. Everything else
# (older spellings such as connect / add / import / mint / init / install, and
# expert tools) still works and is listed by `help --everything`.
GROUPS = [
    ("Get started", ["setup", "get", "try", "test", "fix"]),
    ("Use a key", ["run", "call", "list", "rotate", "forget"]),
    ("Keep keys out of your AI's sight", ["scan", "scan-git", "hook", "clean-env"]),
    ("Check that it is working", ["status", "doctor", "audit", "log", "config", "limits", "about"]),
    ("Undo, stop, or recover", ["undo", "uninstall", "stop", "resume", "panic"]),
]

# Every command in the order `help --everything` shows it (the old long list).
GROUPS_EVERYTHING = [
    ("Get started", ["setup", "start", "try", "get", "import", "fix", "test"]),
    ("Use a key", ["run", "call", "serve", "list", "rotate", "recipe"]),
    ("Keep keys out of your AI's sight", ["install", "hook", "scan", "scan-git", "clean-env",
                                           "skill", "setup-agent", "mcp", "wrap"]),
    ("Check that it is working", ["status", "doctor", "overview", "audit", "log", "config", "verify",
                                   "explain", "age", "selftest",
                                   "limits", "about", "update-check", "sessions"]),
    ("Undo, stop, or recover", ["undo", "uninstall", "forget", "stop", "resume", "panic",
                                 "revoke", "migrate"]),
]

# Older spellings and expert tools: kept working, never in the default help.
COMPAT_NOTE = {
    "connect": "older spelling of `get`",
    "add": "make your own service recipe (expert)",
    "import": "move keys from a file (`setup` does this for you)",
    "mint": "make a key at the vendor by API (expert)",
    "init": "write stuntkey.json for a project (expert)",
    "install": "`setup` does this for you",
}

# The five commands a person needs. Shown by plain `stuntkey help` and
# `stuntkey --help`; everything else is behind `help --all`. Fixed text, so
# showing this does not need to build the whole command parser.
CORE = ("setup", "get", "status", "run", "undo")
EVERYDAY = [
    ("setup", "Do it all in one go: find keys, protect them, switch it on, test it."),
    ("get", "Add a key (any service, or any site: `stuntkey get example.com`)."),
    ("status", "One screen: green, yellow or red, and the one next command."),
    ("run", "Start a program that needs a key. The key stays hidden."),
    ("undo", "Put back what setup, fix or get changed last."),
]


def _help_texts(parser) -> dict:
    texts = {}
    for a in getattr(parser, "_actions", []):
        if hasattr(a, "_choices_actions"):
            for c in a._choices_actions:
                texts[c.dest] = c.help or ""
    return texts


def render_everyday() -> str:
    """The short help: five commands, in plain words."""
    lines = ["", "  stuntkey: let your AI use your API keys without holding them.", ""]
    lines += render_start_here().rstrip("\n").split("\n")
    lines += ["", "  The five commands", ""]
    for name, text in EVERYDAY:
        lines.append(_row(name, text))
    lines += ["", "  Something not working? `stuntkey status` shows green, yellow or red and the",
              "  one next command; `stuntkey fix` repairs the usual problems.",
              "",
              f"  `stuntkey help --all` lists the {sum(len(n) for _t, n in GROUPS)} commands most people ever need.",
              "  `stuntkey help --everything` lists every command, including older spellings.",
              "  `stuntkey help <command>` says more about one.",
              "  What stuntkey does NOT protect against: `stuntkey limits`."]
    return "\n".join(lines) + "\n"


def render_help(parser, everything: bool = False) -> str:
    """`help --all` (the curated list) or, with everything=True, every command."""
    texts = _help_texts(parser)
    shown = set()
    lines = ["", "  stuntkey: let your AI use your API keys without holding them.", ""]
    lines += render_start_here().rstrip("\n").split("\n") + [""]
    for title, names in (GROUPS_EVERYTHING if everything else GROUPS):
        lines.append(f"  {title}")
        for n in names:
            if n in texts:
                lines.append(_row(n, texts[n]))
                shown.add(n)
        lines.append("")
    if everything:
        rest = [n for n in texts if n not in shown]
        if rest:
            lines.append("  More (older spellings and expert tools; all still work)")
            for n in sorted(rest):
                note = COMPAT_NOTE.get(n)
                lines.append(_row(n, (note[0].upper() + note[1:]) if note else texts[n]))
            lines.append("")
        lines.append(f"  That is {len(shown) + len(rest)} commands in all.")
    else:
        lines.append(f"  That is {len(shown)} commands. `stuntkey help --everything` lists every")
        lines.append("  one, including older spellings (connect, add, import, mint, ...).")
    lines.append("  `stuntkey <command> --help` says more about one command.")
    from . import exitcodes
    lines += [""] + exitcodes.render().rstrip("\n").split("\n") + [""]
    lines.append("  Something wrong? `stuntkey status`, then `stuntkey fix`.")
    lines.append("  What stuntkey does NOT protect against: `stuntkey limits`.")
    return "\n".join(lines) + "\n"


def _short(text: str) -> str:
    """The first sentence, whole: long ones are wrapped under the name by `_row`, never
    cut with `...`."""
    text = " ".join(str(text).split())
    return text.split(". ")[0].rstrip(".")


def _row(name: str, text: str) -> str:
    from . import ui
    lead = f"    stuntkey {name:<14} "
    import re
    # never let a wrapped line START with "stuntkey ...": it would look like another command
    glued = re.sub(r"(\S+) (stuntkey) (\S+)", "\\1\x00\\2\x00\\3", _short(text))
    return ui.wrap(glued, first=lead, hang=len(lead)).replace("\x00", " ")


# ----------------------------------------------------------------- update-check

PYPI_URL = "https://pypi.org/pypi/stuntkey/json"


def _version_tuple(v: str) -> tuple:
    parts = []
    for piece in str(v).split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def cmd_update_check(args, out=None, fetch=None) -> int:
    from . import __version__
    out = out or sys.stdout
    out.write(f"  You have stuntkey {__version__}.\n")
    if not getattr(args, "online", False):
        out.write("  I did not look online: stuntkey never contacts anyone unless you ask.\n"
                  "  To look for a newer version, run `stuntkey update-check --online`\n"
                  "  (it asks pypi.org for the latest version number and sends nothing "
                  "about you).\n"
                  "  Or just upgrade: `pipx upgrade stuntkey`.\n")
        return 0
    try:
        if fetch is None:
            import urllib.request
            with urllib.request.urlopen(PYPI_URL, timeout=6) as r:   # noqa: S310
                body = r.read(200_000)
        else:
            body = fetch(PYPI_URL)
        latest = json.loads(body)["info"]["version"]
    except Exception:           # noqa: BLE001
        out.write("  I could not reach pypi.org (no internet, or stuntkey is not "
                  "published there yet). Nothing is wrong with your copy.\n")
        return 0
    if _version_tuple(latest) > _version_tuple(__version__):
        out.write(f"  A newer version, {_p(latest)}, is available. Upgrade with: "
                  "`pipx upgrade stuntkey`\n")
    else:
        out.write("  You have the newest version.\n")
    return 0


# ----------------------------------------------------------------- completion

def render_completion(shell: str, names: list) -> str:
    words = " ".join(sorted(set(names)))
    if shell == "bash":
        return (f'_stuntkey() {{ COMPREPLY=( $(compgen -W "{words}" -- '
                '"${COMP_WORDS[COMP_CWORD]}") ); }\n'
                "complete -F _stuntkey stuntkey\n")
    quoted = ", ".join(f"'{w}'" for w in sorted(set(names)))
    return ("Register-ArgumentCompleter -Native -CommandName stuntkey -ScriptBlock {\n"
            "    param($wordToComplete, $commandAst, $cursorPosition)\n"
            f"    @({quoted}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} |\n"
            "        ForEach-Object { [System.Management.Automation.CompletionResult]::new("
            "$_, $_, 'ParameterValue', $_) }\n"
            "}\n")


def cmd_completion(args, parser, out=None) -> int:
    out = out or sys.stdout
    if not getattr(args, "shell", None):
        out.write("  Say which shell you use:\n"
                  "    Install: stuntkey completion powershell >> $PROFILE     (Windows PowerShell)\n"
                  "    Install: stuntkey completion bash >> ~/.bashrc          (bash)\n"
                  "  Then open a new window. (Nothing is changed until you run one of those.)\n")
        return 2
    names = []
    for a in parser._actions:
        if hasattr(a, "choices") and isinstance(a.choices, dict) and "fix" in a.choices:
            names = list(a.choices)
    out.write(render_completion(args.shell, names))
    # Said as comments, so pasting the whole output into the file is harmless.
    if args.shell == "powershell":
        out.write("# Where to paste this: your PowerShell profile. Open it with\n"
                  "#   notepad $PROFILE\n"
                  "# (if it says the file does not exist: New-Item -Force $PROFILE, then try again).\n"
                  "# Paste the lines above at the end, save, and open a new PowerShell window.\n")
    else:
        out.write("# Where to paste this: the end of ~/.bashrc (on a Mac: ~/.bash_profile).\n"
                  "# Paste the lines above there, save, and open a new terminal window.\n")
    return 0
