"""The secret-looking values in a project's own keys files, for the output mask.

A program the agent runs (a test runner, a dev server) loads the project's
keys file by itself and can print a value in its output or in an error. Such
a value is in no keychain and may be in no known key format, so the hook's
other two checks miss it. The hook masks these values as well.

Read: the files named `.env` or `.env.<name>` in the folder the tool ran in,
templates left out; and for the hook (project_values) the same files, `<name>.env`
and the usual config files in the rest of the project. The values stay in this
process, which ends with the tool call; nothing is written.

ponytail: only variables whose NAME says secret or whose value is a URL
with a password in it, so `NODE_ENV=development` does not blank out ordinary
words. Widen NAME_RE if a real leak shows a name it misses.
"""
from __future__ import annotations

import os
import re
import time

FILES_MAX = 8
FILE_BYTES = 256 * 1024
VALUE_MIN = 8
NAME_RE = re.compile(r"KEY|TOKEN|SECRET|PASS|CREDENTIAL|AUTH|DSN|PWD", re.I)
URL_RE = re.compile(r"://[^/\s:@]*:[^/\s@]+@")
FILE_RE = re.compile(r"\A\.env(?:\.([\w-]+))?\Z", re.I)
# An address with no password, no query and no long path piece (NEXTAUTH_URL=http://localhost:3000,
# KEYCLOAK_URL=https://auth.example.com/realms/dev) is no secret, though its NAME says AUTH or KEY:
# masking it would hide every dev-server address in the output. A long path piece (a webhook's token)
# or a query string still counts as secret.
# Only a short host (each label 20 characters or fewer, so no token hides in it) and at most two path
# pieces of 12 characters or fewer count as plain, and never under a name that says TOKEN, SECRET, PASS,
# HOOK and the like.
PLAIN_URL_RE = re.compile(
    r"\A[a-z][a-z0-9+.-]*://[\w-]{1,20}(?:\.[\w-]{1,20})*(?::\d+)?(?:/[\w.\-]{0,12}){0,2}/?\Z", re.I)
STRONG_NAME_RE = re.compile(r"TOKEN|SECRET|PASS|PWD|HOOK|CREDENTIAL|DSN", re.I)


def values(cwd: str, templates=frozenset()) -> list[str]:
    """Never raises: a file that cannot be read adds nothing. `templates`:
    the name endings that mark a template (the hook's TEMPLATE_SUFFIXES)."""
    out: list[str] = []
    try:
        names = sorted(n for n in os.listdir(cwd) if FILE_RE.match(n))
    except OSError:
        return out
    for name in names[:FILES_MAX]:
        out += [v for v in _file_values(os.path.join(cwd, name), templates) if v not in out]
    return out


def _file_values(path: str, templates) -> list[str]:
    """The secret-looking values in one .env-style file."""
    from . import store
    named = FILE_RE.match(os.path.basename(path))
    try:
        if named and (named.group(1) or "").lower() in templates or os.path.getsize(path) > FILE_BYTES:
            return []
        found = store.load_env(path)
    except Exception:                          # noqa: BLE001
        return []
    return [value for var, value in found.items()
            if len(value) >= VALUE_MIN and (NAME_RE.search(var) or URL_RE.search(value))
            and not (PLAIN_URL_RE.match(value) and not STRONG_NAME_RE.search(var))]


# ---- the rest of the project, for the hook ------------------------------------------
#
# A command run in one folder can print a key kept in another: the project's top folder, a
# package of a monorepo. This runs after EVERY tool call, so it is held to a few folders and
# a short time. What it does not get to is as it was before: masked when stuntkey stores the
# key, or by its format.
WALK_SECONDS = 0.15
WALK_FOLDERS = 200
WALK_DEPTH = 3
WALK_FILES = 24
WALK_VALUES = 200
NOT_OURS = frozenset({"node_modules", "venv", "env", "vendor", "dist", "build", "target", "site-packages",
                      "__pycache__"})
CONFIG_RE = re.compile(r"\A(?:config|settings|local[_-]settings|secrets?|credentials|appsettings)"
                       r"(?:[._-][\w-]+)*\.(?:json|ya?ml|toml|ini)\Z", re.I)
CONFIG_TEMPLATE_RE = re.compile(r"example|sample|template|dist\b|schema", re.I)
CONFIG_PAIR_RE = re.compile(r"""["']?([\w.-]{1,80})["']?[ \t]*[:=][ \t]*["']?([^\s"',#]{12,8192})""")


def _config_values(path: str) -> list[str]:
    """The keys in one config file. The strict rule of the environment (below) holds here: the
    name ends like a key's and the value looks made by a machine, so settings stay readable."""
    try:
        if os.path.getsize(path) > FILE_BYTES:
            return []
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            text = f.read()
    except OSError:
        return []
    out: list[str] = []
    for name, value in CONFIG_PAIR_RE.findall(text):
        name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|[.-]", "_", name)          # apiKey, api-key: api_Key, api_key
        if value not in out and env_names({name: value}):
            out.append(value)
    return out


def _inside(folder: str, top: str) -> bool:
    folder, top = os.path.normcase(folder), os.path.normcase(top)
    return folder == top or folder.startswith(top.rstrip(os.sep) + os.sep)


def _project_folders(cwd: str, top: str, until: float):
    """The folder of the call, those above it up to the project's top, then those below the top,
    nearest first. Links are not followed."""
    seen, folder = set(), cwd
    while True:
        seen.add(os.path.normcase(folder))
        yield folder
        if os.path.normcase(folder) == os.path.normcase(top) or os.path.dirname(folder) == folder:
            break
        folder = os.path.dirname(folder)
    home = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
    if _inside(home, top):                     # a home folder or a whole drive is no project
        return
    level = [top]
    for _ in range(WALK_DEPTH):
        below: list[str] = []
        for parent in level:
            if time.perf_counter() >= until or len(seen) >= WALK_FOLDERS:
                return
            try:
                with os.scandir(parent) as entries:
                    below += sorted(e.path for e in entries if e.name.lower() not in NOT_OURS
                                    and not e.name.startswith(".") and e.is_dir(follow_symlinks=False)
                                    and not (hasattr(e, "is_junction") and e.is_junction()))
            except OSError:
                continue
        for folder in below:
            if time.perf_counter() >= until or len(seen) >= WALK_FOLDERS:
                return
            if os.path.normcase(folder) not in seen:
                seen.add(os.path.normcase(folder))
                yield folder
        level = below


def project_values(cwd: str, root: str | None = None, templates=frozenset()) -> list[str]:
    """values() for the whole project. `root`: the project's top folder, as the AI tool names
    it; it counts only when `cwd` is inside it. Never raises."""
    until = time.perf_counter() + WALK_SECONDS
    out = values(cwd, templates)
    cwd = os.path.abspath(cwd)
    top = os.path.abspath(root) if root and _inside(cwd, os.path.abspath(root)) else cwd
    read = 0
    for folder in _project_folders(cwd, top, until):
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            keys_file = FILE_RE.match(name) or name.lower().endswith(".env")
            if not keys_file and (not CONFIG_RE.match(name) or CONFIG_TEMPLATE_RE.search(name)):
                continue
            if read >= WALK_FILES or len(out) >= WALK_VALUES or time.perf_counter() >= until:
                return out
            read += 1
            path = os.path.join(folder, name)
            found = _file_values(path, templates) if keys_file else _config_values(path)
            out += [v for v in found if v not in out]
    return out


# ---- the keys in this program's own environment ------------------------------------
#
# Claude Code starts the hook with the same environment it gives the commands it runs
# (documented: "a hook process inherits the parent environment"). So a key exported in
# the person's shell is here too, and a script that prints it can be masked by VALUE,
# whatever the key looks like and even when stuntkey was never given it.
#
# Stricter than the .env rule above, because an environment is full of ordinary words:
# the name must END like a key's name (GIT_AUTHOR_NAME, SSH_AUTH_SOCK and CACHE_KEY do
# not) or be one of the usual names in keyhosts.py, and the value must look made by a
# machine, not a path, an address, a word, a few words with dashes between them, or the
# PLACE a key is kept (`arn:aws:secretsmanager:...`, `op://vault/item`, `secrets/app.json`).
# So a password a person made up (`hunter2hunter2`) is not masked, and the docs say so.
ENV_NAME_RE = re.compile(
    r"(?:\A|_)(?:(?:API|ACCESS|SECRET|PRIVATE|AUTH|SIGNING|ENCRYPTION|MASTER|SERVICE|LICENSE|DEPLOY|APP|ADMIN|ROLE)_?KEY|"
    r"TOKEN|PAT|SECRET|PASSWORD|PASSWD|PASS|PWD|CREDENTIALS?|DSN)(?:_\d+)?\Z", re.I)
# OPENAI_KEY, STRIPE_KEY: any other name with KEY at its end, when the value is long and random
ENV_ANY_KEY_RE = re.compile(r"_KEY\Z", re.I)
ENV_NOT_RE = re.compile(r"PUBLIC|PUBLISHABLE|\AGPG_KEY\Z|\A(?:OLD)?PWD\Z|\ASTUNTKEY_|"
                        r"(?:\A|_)(?:CACHE|SORT|PARTITION|PRIMARY|FOREIGN|I18N|CSRF)_|"
                        r"_(?:CLIENT|APP|ACCOUNT|ACCESS_KEY)_S?ID\Z", re.I)
ENV_VALUE_MIN = 12
ENV_VALUES_MAX = 64
_WORDY_RE = re.compile(r"[A-Za-z]*\d{0,5}\Z|\d+\Z")
_KEPT_AT_RE = re.compile(r"arn:|projects/|secrets?/|config/|keys?/|certs?/|alias/|[a-z][\w+.-]*:/|@Microsoft\.|\w+:secret/|"
                         r".*\.(?:json|pem|key|crt|cer|p12|pfx|jks|txt|ya?ml|env|pub|asc|gpg)\Z", re.I)


def _random(part: str, least: int) -> bool:
    """A piece that no person would type: long enough, letters and digits mixed, not a word and a number."""
    if len(part) < least or _WORDY_RE.match(part) or not re.search(r"\d", part) or not re.search(r"[A-Za-z]", part):
        return re.search(r"[a-z][A-Z]{2,}[a-z]", part) is not None and len(part) >= 16
    return len(set(part)) >= 6


def _looks_made(value: str, least: int = 8) -> bool:
    """Random-looking text, not a path, a plain address, a number or words."""
    if re.search(r"\s", value) or re.match(r"[/~.$]|[A-Za-z]:[\\/]", value) or PLAIN_URL_RE.match(value):
        return False
    if URL_RE.search(value):
        return True
    if _KEPT_AT_RE.match(value) or re.fullmatch(r"0x[0-9A-Fa-f]+|[0-9A-F]{8,16}", value):    # (a GPG key's number)
        return False
    if re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value, re.I):
        return True
    # with a `+` or `=` in it the text is base64, and a `/` there is one more letter
    return any(_random(x, least) for x in re.split(r"[-_.:@]" if re.search(r"[+=]", value) else r"[-_./:@]", value))


def env_names(environ=None) -> dict:
    """{name: value} of the variables in the environment that hold a key."""
    from . import keyhosts
    env = os.environ if environ is None else environ
    out: dict = {}
    for var, value in env.items():
        if len(out) >= ENV_VALUES_MAX:
            break
        if not ENV_VALUE_MIN <= len(value) <= 8192 or ENV_NOT_RE.search(var):
            continue
        if _looks_made(value) if ENV_NAME_RE.search(var) or var in keyhosts.OWNERS else \
                ENV_ANY_KEY_RE.search(var) and len(value) >= 20 and _looks_made(value, 16):
            out[var] = value
    return out


def env_values(environ=None) -> list[str]:
    """The key values in the environment, for the output mask. Never written anywhere."""
    return list(dict.fromkeys(env_names(environ).values()))
