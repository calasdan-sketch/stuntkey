# Packaging: stuntkey.pyz, the stand-alone program, Homebrew, Scoop, winget and npx

None of these is published yet. This page says how to build each one and how
to submit it. PyPI stays the main way in (`pipx install stuntkey`).

## The stand-alone program (needs no Python)

```
python -m pip install pyinstaller==6.22.3
python packaging/binary/build.py       # writes dist/binary/stuntkey-<version>-<os>-<cpu>.zip or .tar.gz
```

It builds for the computer it runs on only. The release workflow runs it on
five: macOS arm64 and x64, Linux x64 and arm64, Windows x64. Each build starts
itself and runs `stuntkey selftest` before it is given a name; the files go on
the GitHub release, in `SHA256SUMS`, with a build provenance attestation.

Inside the archive is one folder, `stuntkey/`: the program and `_internal/`,
its private copy of Python. Keep them together. It is a folder and not one
self-unpacking file because the one-file form unpacks itself on every start
(about 0.7 s on Windows, measured 2026-12-10), and the Claude Code hook starts
stuntkey before every tool call.

What is and is not checked (2026-12-10):

- Windows x64: built and tried on Windows 11 (selftest passes).
- Linux x64: built and tried in a Debian container, started through a link
  the way Homebrew installs it (selftest passes).
- macOS (both) and Linux arm64: **not built or tried yet.** They are first
  built when the release workflow runs.
- The programs are **not code-signed**. Windows SmartScreen or an antivirus
  may warn about the `.exe`; macOS may refuse a copy downloaded with a
  browser (Homebrew downloads are not affected by that check). A signing
  certificate costs money every year.
- The stand-alone program cannot compare itself with pip's list of installed
  files (there is none), so that one install self-check does not run in it.
- `stuntkey try` and `stuntkey verify` start a small practice program with
  Python. With no Python on the computer they say they could not start it.

Start-up time is in [Start-up speed](#start-up-speed-measured) below.

## Homebrew (macOS, Linux) and Scoop (Windows)

`packaging/homebrew/stuntkey.rb` and `packaging/scoop/stuntkey.json` are
templates: the version and the hashes are placeholders, because the programs
are built by the release workflow. After a release:

```
gh release download v<version> --repo calasdan-sketch/stuntkey --pattern SHA256SUMS
python packaging/make_release.py --from-sums SHA256SUMS --out <folder>
```

writes `<folder>/homebrew-tap/Formula/stuntkey.rb` and
`<folder>/scoop-bucket/bucket/stuntkey.json`, filled. It stops if a file is
missing from `SHA256SUMS`. Then:

- Homebrew: commit the formula to the repository `calasdan-sketch/homebrew-tap`
  (it does not exist yet). People install with
  `brew install calasdan-sketch/tap/stuntkey`. The plain `brew install stuntkey`
  needs a place in Homebrew's own list, which asks for a known, widely used project.
  Check first on a Mac: install from the tap, then `brew test stuntkey` and
  `brew audit --strict stuntkey`. **The formula has not been run by Homebrew yet.**
- Scoop: commit the manifest to `calasdan-sketch/scoop-bucket` (does not exist
  yet). People run `scoop bucket add calas https://github.com/calasdan-sketch/scoop-bucket`
  then `scoop install stuntkey`. **Not tried with Scoop yet.**

The formula links `bin/stuntkey` to the program, and `stuntkey hook install`
writes that link's path, so the hook keeps working after `brew upgrade`.

## stuntkey.pyz (one file, any Python 3.10+)

```
python scripts/build_pyz.py            # writes dist/stuntkey.pyz and dist/stuntkey-<version>-windows.zip
python dist/stuntkey.pyz doctor
```

The release workflow builds both files on every `v*` tag, attaches them to
the GitHub release, lists them in `SHA256SUMS` and gives them a build
provenance attestation. They are not uploaded to PyPI.

On its first run the `.pyz` unpacks itself once into
`~/.stuntkey/pyz/<hash>/` (stuntkey reads its recipes and `SKILL.md` as files).
`install`, `setup-agent`, `wrap`, `scan-git --install-hook` and `hook install`
write `python <flag> <path to stuntkey.pyz> ...`, so keep the file where it is.

## winget (Windows)

The package is a **portable zip**: the stand-alone Windows program from the
top of this page (`stuntkey-<version>-windows-x64.zip`). It needs no Python.
`ArchiveBinariesDependOnPath: true` puts the folder on PATH instead of making
a link to the `.exe`, because the program needs the `_internal` folder beside it.

Until 2026-12-10 the manifest pointed at the Python-based zip and its
`stuntkey.cmd` launcher. `winget validate` refuses that ("The file type of the
referenced file is not allowed"), so it could not have been accepted. The
manifest as it is now passes `winget validate` (winget 1.x on Windows 11,
2026-12-10). **A real `winget install` has not been tried:** it downloads from
the GitHub release, which does not exist yet. The `.exe` is unsigned, so
winget's automatic scan may hold the submission.

The manifests (schema 1.10.0) are in
`packaging/winget/manifests/c/Calas/StuntKey/0.9.11/`.

To submit a release:

1. Push the tag and wait for the GitHub release.
2. Fill the hash. Easiest: download the release's `SHA256SUMS`, then
   `python packaging/make_release.py --from-sums SHA256SUMS --out <temp folder>`
   writes a filled COPY of the manifest (the committed one keeps
   its placeholder). By hand: replace
   `REPLACE_WITH_THE_SHA256_OF_THE_ZIP_FROM_SHA256SUMS` with the line for
   `stuntkey-<version>-windows-x64.zip` in the release's `SHA256SUMS`. For a new
   version, also change `0.9.11` in all three files, the folder name and the URL.
   Before submitting, run the gate on the filled copy:
   `SK_RELEASE_CHECK=1 SK_MANIFEST_DIR=<filled folder> python -m pytest tests/test_r14_release.py`.
3. Check it on a Windows PC:
   `winget validate --manifest <folder>`, then
   `winget install --manifest <folder>` (turn on local manifests first:
   `winget settings --enable LocalManifestFiles`, as admin), then open a new
   window and run `stuntkey doctor`.
4. Fork https://github.com/microsoft/winget-pkgs, copy the folder to the same
   path under `manifests/`, and open a pull request. `wingetcreate submit
   <folder>` does the fork and the pull request for you.

Without winget, `packaging/winget/install-stuntkey.cmd` installs from PyPI
with pipx if it is there, else `py -m pip install --user stuntkey`.

## One-script install for someone with no Python (Windows)

`packaging/windows/install.ps1` checks for Python 3.10+, offers to install Python 3.12 with
winget (asks once, no admin), installs pipx, runs `pipx install stuntkey` (or `-Wheel <file>`),
then starts the guided first run. `-WhatIf` prints the plan and changes nothing; `-Yes` skips the
one question; `-NoStart` skips the first run. It only talks to PyPI, winget and python.org.

A single self-unpacking `.exe` was tried (round 14, and again 2026-12-10) and is
not shipped: every start takes about 0.7 s. The stand-alone folder build replaced it.

## npx (Node.js)

`packaging/npm/` is a package called `stuntkey` with no dependencies.
`bin/stuntkey.js` finds Python 3.10+ (`py -3`, `python` or `python3`) and runs
the `stuntkey.pyz` shipped next to it, or `python -m stuntkey` when there is
none. Without Python it says: "Install Python 3.10+ from python.org, then run
again."

To publish:

```
python scripts/build_pyz.py packaging/npm      # puts stuntkey.pyz in the package
cd packaging/npm
# set "version" in package.json to the release version
npm pack --dry-run                             # check the list: bin/stuntkey.js, stuntkey.pyz, README.md, package.json
npm publish
```

`packaging/npm/stuntkey.pyz` is git-ignored; build it fresh each time.

## Start-up speed (measured)

Measured 2026-12-10 with `scripts/bench_startup.py --runs 30`: each
command started 30 times as a fresh process, in an empty home folder, no
network. Milliseconds; p50 is the middle run, p95 the slow end. Run the same
script to get your own numbers; they change with the computer and with what
else it is doing.

| Command | pip install, Windows 11 (Python 3.12.10) | Stand-alone, Windows 11 | Stand-alone, Linux x64 (container, 10 runs) |
|---|---|---|---|
| Python doing nothing (the floor) | 56 / 64 | 45 / 71 | 10 / 12 |
| `--version` | 81 / 108 | 85 / 106 | 66 / 74 |
| `hook check` (one Bash command) | 132 / 154 | 110 / 139 | 88 / 97 |
| `scan` (one file) | 144 / 168 | 120 / 140 | 98 / 108 |
| `status` | 246 / 276 | 180 / 202 | 126 / 143 |
| `get` (unknown service) | 211 / 233 | 157 / 176 | 133 / 149 |
| `doctor` | 283 / 291 | 213 / 222 | 128 / 134 |

Each cell is p50 / p95.

What this says, plainly:

- The goals set for this round were `status` under 150 ms and the hook under
  50 ms. **On Windows neither is met.** `status` is 180 ms (it was 394 ms
  before this round); the hook is 110 ms. On Linux `status` is 126 ms; the
  hook is 88 ms.
- The hook goal cannot be met by a Python program on this Windows PC: Python
  takes about 50 ms to start and do nothing. A hook under 50 ms needs a small
  compiled program in front of stuntkey. That is not built.
- First run after an install is slower (Python compiles the code once): on
  this PC `status` took 1.8 s that one time from a pip install, 0.5 s from
  the stand-alone program.
- macOS is not measured yet.

What changed to get here: `status` asked the other `stuntkey` on PATH for its
version on every run (about 150 ms); it now asks once a day, and again when
that program changes. `status` looked in the keychain more than once per run;
now once. The network libraries load only when a call is sent.
