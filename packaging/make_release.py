"""Build the release files into a fresh folder, or fill COPIES of the package-manager files.

Standard library only (the wheel step uses `python -m build` when it is installed).
Nothing in the repo is changed: the committed templates keep their placeholders, and
the output goes to a folder you name (default: a new temp folder).

    python packaging/make_release.py [--out DIR] [--skip-wheel]

Writes into DIR:
    stuntkey-<version>-windows.zip   (stuntkey.pyz with a launcher; needs Python)
    stuntkey.pyz
    stuntkey-<version>-py3-none-any.whl     (unless --skip-wheel or `build` is missing)
    SHA256SUMS                       (sha256 of each file, "hash  name" lines)

    python packaging/make_release.py --from-sums SHA256SUMS [--out DIR]

builds nothing. The stand-alone programs are built by the release workflow, one per
operating system, so their hashes exist only in that release's SHA256SUMS. This reads
them and writes filled copies:
    DIR/homebrew-tap/Formula/stuntkey.rb
    DIR/scoop-bucket/bucket/stuntkey.json
    DIR/winget/manifests/c/Calas/StuntKey/<version>/*.yaml
It stops if a file is missing from SHA256SUMS. Nothing is published.
"""
import argparse
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLACEHOLDER = "REPLACE_WITH_THE_SHA256_OF_THE_ZIP_FROM_SHA256SUMS"
MANIFEST_REL = os.path.join("packaging", "winget", "manifests", "c", "Calas", "StuntKey")


def _load_build_pyz():
    path = os.path.join(ROOT, "scripts", "build_pyz.py")
    spec = importlib.util.spec_from_file_location("build_pyz_for_release", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fill_manifest(src_dir: str, dst_dir: str, sha: str) -> list:
    """Copy the manifest files, replacing the placeholder with `sha`. Returns the new paths."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("not a sha256: %r" % sha)
    os.makedirs(dst_dir, exist_ok=True)
    written = []
    for name in sorted(os.listdir(src_dir)):
        with open(os.path.join(src_dir, name), encoding="utf-8", newline="") as f:
            text = f.read()
        text = text.replace(PLACEHOLDER, sha.upper())
        out = os.path.join(dst_dir, name)
        with open(out, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        written.append(out)
    return written


def build_wheel(out_dir: str) -> str:
    """Build the wheel with `python -m build --no-isolation` into out_dir; '' if not possible."""
    if importlib.util.find_spec("build") is None:
        return ""
    # build from a copy so no build/ or *.egg-info folder appears in the repo
    stage = tempfile.mkdtemp(prefix="stuntkey-wheel-src-")
    try:
        for item in ("stuntkey", "pyproject.toml", "README.md", "LICENSE", "MANIFEST.in"):
            src = os.path.join(ROOT, item)
            if os.path.isdir(src):
                shutil.copytree(src, os.path.join(stage, item),
                                ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]"))
            elif os.path.exists(src):
                shutil.copy(src, stage)
        r = subprocess.run([sys.executable, "-m", "build", "--wheel", "--no-isolation",
                            "--outdir", out_dir], cwd=stage, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stdout[-800:] + r.stderr[-800:])
            return ""
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    for n in os.listdir(out_dir):
        if n.endswith(".whl"):
            return os.path.join(out_dir, n)
    return ""


def make_release(out_dir: str, skip_wheel: bool = False) -> dict:
    bp = _load_build_pyz()
    version = bp.version()
    os.makedirs(out_dir, exist_ok=True)
    pyz, win = bp.build(out_dir)
    files = [win, pyz]
    if not skip_wheel:
        whl = build_wheel(out_dir)
        if whl:
            files.append(whl)
    sums = os.path.join(out_dir, "SHA256SUMS")
    with open(sums, "w", encoding="utf-8", newline="\n") as f:
        for p in files:
            f.write("%s  %s\n" % (sha256_of(p), os.path.basename(p)))
    return {"version": version, "zip": win, "sums": sums, "files": files}


PACKAGE_MANAGERS = (      # template in the repo -> where the filled copy goes
    (os.path.join("packaging", "homebrew", "stuntkey.rb"),
     os.path.join("homebrew-tap", "Formula", "stuntkey.rb")),
    (os.path.join("packaging", "scoop", "stuntkey.json"),
     os.path.join("scoop-bucket", "bucket", "stuntkey.json")),
)


def fill_package_managers(sums_path: str, out_dir: str, version: str = "") -> list:
    """Fill COPIES of the Homebrew formula and the Scoop manifest from a release's
    SHA256SUMS (the stand-alone programs are built by the release workflow, one
    per operating system, so their hashes exist only there). Raises ValueError
    when a file the templates name is not in SHA256SUMS. Returns the new paths."""
    version = version or _load_build_pyz().version()
    sums = {}
    with open(sums_path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2:
                sums[parts[1].lstrip("*")] = parts[0].lower()

    def sha_for(platform) -> str:           # "macos-arm64", or a regex match holding it
        platform = platform if isinstance(platform, str) else platform.group(1)
        prefix = "stuntkey-%s-%s." % (version, platform)
        found = [h for name, h in sums.items() if name.startswith(prefix)]
        if len(found) != 1 or not re.fullmatch(r"[0-9a-f]{64}", found[0]):
            raise ValueError("SHA256SUMS has no single sha256 for %s*" % prefix)
        return found[0]

    written = []
    for src, dst in PACKAGE_MANAGERS:
        with open(os.path.join(ROOT, src), encoding="utf-8") as f:
            text = f.read()
        text = re.sub(r"REPLACE_SHA256_([a-z0-9]+-[a-z0-9]+)", sha_for, text)
        text = text.replace("REPLACE_VERSION", version)
        out = os.path.join(out_dir, dst)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        written.append(out)
    # winget installs the same Windows zip as Scoop
    return written + fill_manifest(
        os.path.join(ROOT, MANIFEST_REL, version),
        os.path.join(out_dir, "winget", "manifests", "c", "Calas", "StuntKey", version),
        sha_for("windows-x64"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", help="folder to write into (default: a new temp folder)")
    ap.add_argument("--skip-wheel", action="store_true", help="do not build the wheel")
    ap.add_argument("--from-sums", metavar="SHA256SUMS",
                    help="only fill the Homebrew, Scoop and winget files from this "
                         "release's SHA256SUMS file; builds nothing")
    a = ap.parse_args(argv)
    out = a.out or tempfile.mkdtemp(prefix="dist-release-")
    if a.from_sums:
        for p in fill_package_managers(a.from_sums, out):
            print("wrote  :", p)
        print("Nothing was published. Copy each file into its own repository to publish.")
        return 0
    res = make_release(out, a.skip_wheel)
    print("version:", res["version"])
    for p in res["files"] + [res["sums"]]:
        print("wrote  :", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
