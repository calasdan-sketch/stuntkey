"""File storage: the supported way to keep keys on a computer with no OS keychain.

Some computers (a Linux server, a container, a desktop without libsecret) have
no keychain stuntkey can drive. Instead of ending in a loop of "run fix" that
cannot fix it, `stuntkey setup` offers ONE honest alternative: keep the keys in
a plain `.env` file that only you can read (mode 0600), listed in `.gitignore`
so it is not committed. It is weaker than a keychain - any program running as
you can read the file - and every screen that shows it says so.

The choice is remembered in `~/.stuntkey/store-mode.json` ({"mode": "file"}).
It only counts while there is NO keychain: once one appears, the keychain wins
and `stuntkey setup` offers to move the keys into it.

Nothing here reads or prints a key.
"""
from __future__ import annotations

import json
import os

FILE_NAME = "store-mode.json"
LABEL = "file storage"
HONEST_BASE = ("File storage keeps keys in an owner-only .env file. That is weaker than "
               "a keychain: any program running as you can read it.")
HONEST_LINE = HONEST_BASE + " It is listed in .gitignore so it is not committed."


def gitignored(root: str, name: str = ".env") -> bool:
    """Is `name` really listed in root/.gitignore right now? (The file is read; nothing
    is assumed from an earlier step that may have failed.)"""
    try:
        with open(os.path.join(root, ".gitignore"), encoding="utf-8", errors="replace") as f:
            lines = {ln.strip() for ln in f.read().splitlines()}
    except OSError:
        return False
    return bool(name in lines or "/" + name in lines or name + "*" in lines or ".env*" in lines)


def honest_line(root: str, name: str = ".env") -> str:
    """The honest sentence for the screen: the .gitignore half is said only when it is true."""
    if gitignored(root, name):
        return HONEST_LINE
    return (HONEST_BASE + f" I could not list {name} in .gitignore, so it is NOT protected from "
            f"being committed: add the line {name} to .gitignore yourself.")


def marker_path() -> str:
    from . import remote
    return os.path.join(remote.home_dir(), FILE_NAME)


def has_keychain() -> bool:
    from . import keychain
    try:
        return keychain.detect_backend() is not None
    except Exception:           # noqa: BLE001 - not knowing means: none
        return False


def chosen() -> bool:
    """The person chose file storage (the marker says so)."""
    try:
        with open(marker_path(), encoding="utf-8") as f:
            doc = json.load(f)
        return isinstance(doc, dict) and doc.get("mode") == "file"
    except (OSError, ValueError):
        return False


def active() -> bool:
    """File storage is what this computer uses now: chosen AND no keychain."""
    return chosen() and not has_keychain()


def enable() -> str:
    """Write the marker (owner-only). Returns its path."""
    from . import remote
    path = marker_path()
    remote.private_dir(os.path.dirname(path))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"mode": "file", "note": HONEST_LINE}, f)
    return path


def disable() -> bool:
    try:
        os.unlink(marker_path())
        return True
    except OSError:
        return False


def gitignore_add(root: str, name: str = ".env") -> str:
    """Make sure `name` is listed in root/.gitignore. "added", "already" or
    "failed" (never raises)."""
    path = os.path.join(root, ".gitignore")
    try:
        text = ""
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace", newline="") as f:
                text = f.read()
        lines = {ln.strip() for ln in text.splitlines()}
        if name in lines or "/" + name in lines or name + "*" in lines or ".env*" in lines:
            return "already"
        eol = "\r\n" if "\r\n" in text else "\n"
        sep = "" if (not text or text.endswith(("\n", "\r"))) else eol
        with open(path, "a", encoding="utf-8", newline="") as f:
            f.write(sep + "# stuntkey: keys kept in a file, never commit them" + eol + name + eol)
        return "added"
    except (OSError, ValueError):
        return "failed"


def protect_env_file(env_file: str, root: str | None = None) -> list:
    """Owner-only mode on the .env file (when it exists) and a .gitignore line.
    Returns plain sentences about what was done (for the screen)."""
    notes = []
    root = root or os.path.dirname(os.path.abspath(env_file)) or "."
    if os.path.isfile(env_file) and os.name == "posix":
        try:
            os.chmod(env_file, 0o600)
            notes.append(f"{os.path.basename(env_file)} is readable only by you (mode 0600).")
        except OSError:
            notes.append(f"I could not make {os.path.basename(env_file)} owner-only.")
    got = gitignore_add(root, os.path.basename(env_file))
    if got == "added":
        notes.append(f"Added {os.path.basename(env_file)} to .gitignore so it is not committed.")
    elif got == "failed":
        notes.append(f"I could not edit .gitignore, so {os.path.basename(env_file)} is NOT "
                     f"protected from being committed: add the line {os.path.basename(env_file)} "
                     "to .gitignore yourself.")
    return notes
