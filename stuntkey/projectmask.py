"""The secret-looking values in a project's own keys files, for the output mask.

A program the agent runs (a test runner, a dev server) loads the project's
keys file by itself and can print a value in its output or in an error. Such
a value is in no keychain and may be in no known key format, so the hook's
other two checks miss it. The hook masks these values as well.

Read: the files named `.env` or `.env.<name>` in the folder the tool ran in,
templates left out. The values stay in this process; nothing is written.

ponytail: that one folder only (a keys file in a parent or child folder is
not read), and only variables whose NAME says secret or whose value is a URL
with a password in it, so `NODE_ENV=development` does not blank out ordinary
words. Widen NAME_RE if a real leak shows a name it misses.
"""
from __future__ import annotations

import os
import re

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
    from . import store
    out: list[str] = []
    try:
        names = sorted(n for n in os.listdir(cwd) if FILE_RE.match(n))
    except OSError:
        return out
    for name in names[:FILES_MAX]:
        suffix = (FILE_RE.match(name).group(1) or "").lower()
        path = os.path.join(cwd, name)
        try:
            if suffix in templates or os.path.getsize(path) > FILE_BYTES:
                continue
            found = store.load_env(path)
        except Exception:                      # noqa: BLE001
            continue
        for var, value in found.items():
            if PLAIN_URL_RE.match(value) and not STRONG_NAME_RE.search(var):
                continue
            if len(value) >= VALUE_MIN and value not in out and (
                    NAME_RE.search(var) or URL_RE.search(value)):
                out.append(value)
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
