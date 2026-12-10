#!/usr/bin/env python3
"""Build the stand-alone stuntkey program for the computer this runs on.

    python -m pip install pyinstaller
    python packaging/binary/build.py [--out DIR]

Writes DIR/stuntkey-<version>-<os>-<cpu>.zip (Windows) or .tar.gz (macOS,
Linux), default DIR: dist/binary, and prints its path and SHA-256. Inside is
one folder, `stuntkey/`, holding the program (`stuntkey` or `stuntkey.exe`)
and its private copy of Python (`_internal/`). It needs no Python on the
computer that runs it. Homebrew, Scoop and winget install from these files.

Why a folder and not one self-unpacking file: the one-file form unpacks itself
on every start (about 0.7 s on Windows, measured 2026-12-10), and the Claude
Code hook starts stuntkey before every tool call. The folder form starts as
fast as a pip install.

It is built for one operating system and one processor type at a time: the
release workflow runs this on each of them. After building it starts the
program (`--version`, then `selftest`) and fails if either is wrong, so a
broken build never gets a name.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OS_NAMES = {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}
CPU_NAMES = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}


def version() -> str:
    with open(os.path.join(ROOT, "stuntkey", "__init__.py"), encoding="utf-8") as f:
        return re.search(r'__version__ = "([^"]+)"', f.read()).group(1)


def asset_name(system: str | None = None, machine: str | None = None) -> str:
    """stuntkey-<version>-<os>-<cpu>.zip on Windows, .tar.gz elsewhere. Raises
    on a computer type the release does not cover, instead of inventing a name."""
    system = system or platform.system()
    machine = (machine or platform.machine()).lower()
    if system not in OS_NAMES or machine not in CPU_NAMES:
        raise SystemExit(f"no release name for {system} on {machine}")
    name = f"stuntkey-{version()}-{OS_NAMES[system]}-{CPU_NAMES[machine]}"
    return name + (".zip" if system == "Windows" else ".tar.gz")


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check(program: str) -> None:
    """Start the built program in an empty home folder: right version, and its
    own attack tests pass. Raises SystemExit otherwise."""
    home = tempfile.mkdtemp(prefix="stuntkey-bin-home-")
    try:
        env = dict(os.environ, HOME=home, USERPROFILE=home, STUNTKEY_TEST_HOME=home)
        answer = subprocess.run([program, "--version"], capture_output=True, timeout=120,
                                stdin=subprocess.DEVNULL, env=env, cwd=home)
        if version() not in answer.stdout.decode("utf-8", "replace"):
            raise SystemExit(f"the built program answered {answer.stdout!r}, not version {version()}")
        tests = subprocess.run([program, "selftest"], capture_output=True, timeout=900,
                               stdin=subprocess.DEVNULL, env=env, cwd=home)
        if tests.returncode != 0:
            tail = tests.stdout.decode("utf-8", "replace")[-1500:]
            raise SystemExit(f"the built program failed its own selftest:\n{tail}")
    finally:
        shutil.rmtree(home, ignore_errors=True)


def pack(folder: str, archive: str) -> None:
    """Put `folder` into `archive` under the one top-level name `stuntkey/`."""
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for base, _dirs, files in os.walk(folder):
                for name in sorted(files):
                    full = os.path.join(base, name)
                    z.write(full, os.path.join("stuntkey", os.path.relpath(full, folder)))
    else:
        with tarfile.open(archive, "w:gz") as t:      # keeps the executable bits
            t.add(folder, arcname="stuntkey")


def build(out_dir: str) -> str:
    work = tempfile.mkdtemp(prefix="stuntkey-bin-")
    try:
        subprocess.run(
            [sys.executable, "-m", "PyInstaller", "--onedir", "--console", "--clean",
             "--noconfirm", "--name", "stuntkey", "--paths", ROOT,
             # what to pack from the stuntkey package: see hooks/hook-stuntkey.py
             "--additional-hooks-dir", os.path.join(ROOT, "packaging", "binary", "hooks"),
             "--distpath", os.path.join(work, "dist"), "--workpath", os.path.join(work, "build"),
             "--specpath", work, os.path.join(ROOT, "packaging", "binary", "entry.py")],
            check=True, cwd=work)
        folder = os.path.join(work, "dist", "stuntkey")
        shutil.copy2(os.path.join(ROOT, "LICENSE"), os.path.join(folder, "LICENSE"))
        check(os.path.join(folder, "stuntkey.exe" if os.name == "nt" else "stuntkey"))
        os.makedirs(out_dir, exist_ok=True)
        final = os.path.join(out_dir, asset_name())
        pack(folder, final)
        return final
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "dist", "binary"))
    args = ap.parse_args()
    final = build(os.path.abspath(args.out))
    print(f"{final}\n{sha256(final)}  {os.path.basename(final)}\n"
          f"{os.path.getsize(final) / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
