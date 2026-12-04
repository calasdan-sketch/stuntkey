"""Start stuntkey from stuntkey.pyz (this file is the .pyz's own __main__.py).

stuntkey reads its recipes and SKILL.md as plain files, which a zip cannot
give. So the first run unpacks the package once into
~/.stuntkey/pyz/<first 16 hex of the .pyz's sha256>/ and runs it from there;
a changed .pyz gets a new folder. Unpacked into a temporary folder first and
renamed, so a half-unpacked copy is never used.

The folder is NOT trusted because it is there. On every start the SHA-256 of
every file in it is compared with the same file inside the .pyz (the list of
names and hashes is worked out from the .pyz itself, never read from the
folder). A changed, missing or extra file, a link anywhere in it, or a folder
that is itself a link means the copy is thrown away and unpacked again. An
extra file matters as much as a changed one: the folder goes first on the
module path, so a planted `json.py` there would be loaded in place of
Python's own.

What this does not cover: Python's compiled copies (`__pycache__/*.pyc`), which
Python writes beside the sources so the next start is fast. One is allowed only
for a source file that is in the .pyz, and never as a link, but its CONTENT
cannot be checked without compiling everything again (about a third of a second
on every start, the hook included). Set STUNTKEY_PYZ_NO_BYTECODE=1 to pay that
and close it: no compiled copy is then read or written, and one found in the
folder counts as a planted file. Someone who can write there as you can also
replace the .pyz itself; run a risky agent as another user.
"""
import hashlib
import io
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile

if sys.version_info < (3, 10):
    sys.stderr.write("stuntkey needs Python 3.10 or newer. Install Python 3.10+ "
                     "from python.org, then run again.\n")
    sys.exit(1)

NO_BYTECODE = "STUNTKEY_PYZ_NO_BYTECODE"
_SAFE_NAME = re.compile(r"stuntkey(?:/[A-Za-z0-9_][A-Za-z0-9_.+ -]*)+\Z")
_PYC = re.compile(r"(.*/)__pycache__/([^/]+?)\.[A-Za-z0-9_-]+(?:\.opt-[A-Za-z0-9]+)?\.pyc\Z")


def _no_bytecode() -> bool:
    return os.environ.get(NO_BYTECODE, "") not in ("", "0")


def _zip_hashes(data: bytes) -> dict:
    """{name: sha256} of every packaged file, read from the .pyz's own bytes."""
    want = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            name = info.filename
            if not name.startswith("stuntkey/") or name.endswith("/"):
                continue
            if not _SAFE_NAME.match(name) or ".." in name.split("/"):
                raise SystemExit("stuntkey.pyz holds a file name it should not "
                                 f"({name[:60]!r}); it was not run. Download it again.")
            want[name] = hashlib.sha256(z.read(info)).hexdigest()
    return want


def _is_link(path: str) -> bool:
    return os.path.islink(path) or getattr(os.path, "isjunction", lambda p: False)(path)


def _file_hash(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()


def _folder_ok(dest: str, want: dict) -> bool:
    """Is `dest` exactly the files of the .pyz: every one there with the right
    SHA-256, nothing else (but Python's own compiled copies of those files), and
    no link or odd file anywhere?"""
    try:
        if _is_link(dest) or not stat.S_ISDIR(os.lstat(dest).st_mode):
            return False
        seen = 0
        for root, dirs, files in os.walk(dest):
            rel_root = os.path.relpath(root, dest).replace(os.sep, "/")
            rel_root = "" if rel_root == "." else rel_root + "/"
            for name in dirs:
                full = os.path.join(root, name)
                if _is_link(full) or not stat.S_ISDIR(os.lstat(full).st_mode):
                    return False
            for name in files:
                full, rel = os.path.join(root, name), rel_root + name
                if _is_link(full) or not stat.S_ISREG(os.lstat(full).st_mode):
                    return False
                if rel in want:
                    if _file_hash(full) != want[rel]:
                        return False
                    seen += 1
                    continue
                m = _PYC.match(rel)
                if not m or _no_bytecode() or (m.group(1) + m.group(2) + ".py") not in want:
                    return False
        return seen == len(want)
    except OSError:
        return False


def _remove(path: str) -> None:
    """Take a copy that failed the check out of the way (a link is unlinked, never
    followed)."""
    try:
        if _is_link(path) or not os.path.isdir(path):
            os.unlink(path)
            return
        aside = tempfile.mkdtemp(prefix="bad-", dir=os.path.dirname(path))
        os.rename(path, os.path.join(aside, "x"))
        shutil.rmtree(aside, ignore_errors=True)
    except OSError:
        shutil.rmtree(path, ignore_errors=True)


def _unpacked(pyz: str) -> str:
    with open(pyz, "rb") as f:
        data = f.read()
    tag = hashlib.sha256(data).hexdigest()[:16]
    want = _zip_hashes(data)
    base = os.path.join(os.path.expanduser("~"), ".stuntkey", "pyz")
    dest = os.path.join(base, tag)
    if os.path.lexists(base) and _is_link(base):
        raise SystemExit(f"{base} is a link to another place, so stuntkey did not run from "
                         "it. Remove the link and run again.")
    if _folder_ok(dest, want):
        return dest
    os.makedirs(base, mode=0o700, exist_ok=True)
    if os.path.lexists(dest):
        sys.stderr.write("stuntkey: its unpacked copy had been changed, so it was thrown "
                         "away and unpacked again from stuntkey.pyz.\n")
        _remove(dest)
    tmp = tempfile.mkdtemp(dir=base)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        z.extractall(tmp, sorted(want))
    try:
        os.rename(tmp, dest)
    except OSError:                       # another run unpacked it first, or it would not go
        if _folder_ok(dest, want):
            shutil.rmtree(tmp, ignore_errors=True)
            return dest
        return tmp                        # a fresh private copy, for this run only
    return dest


def main() -> int:
    pyz = os.path.dirname(os.path.abspath(__file__))
    if _no_bytecode():
        sys.dont_write_bytecode = True
    sys.path.insert(0, _unpacked(pyz))
    import stuntkey
    stuntkey.PYZ = pyz                     # MCP entries and hooks start this file again
    from stuntkey.cli import main as cli_main
    return cli_main()


if __name__ == "__main__":
    sys.exit(main())
