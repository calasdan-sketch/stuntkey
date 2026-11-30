"""The release workflow runs the whole test suite from the unpacked sdist, so MANIFEST.in must
ship every kind of file the tests read. A release dry run (2026-11-30) found the sdist missing
tests/golden/*.txt, tests/data/*.txt, docs/*.md, packaging/*.ps1|py and shim/ and 4 modules failed."""
import fnmatch
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _directives():
    with open(os.path.join(ROOT, "MANIFEST.in"), encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    return [ln.split() for ln in lines]


def _covered(rel):
    """True when a MANIFEST.in recursive-include / include line pulls `rel` in."""
    rel = rel.replace(os.sep, "/")
    for d in _directives():
        if d[0] == "include" and any(fnmatch.fnmatch(rel, pat) for pat in d[1:]):
            return True
        if d[0] == "recursive-include" and rel.startswith(d[1].rstrip("/") + "/"):
            name = rel.rsplit("/", 1)[-1]
            if any(fnmatch.fnmatch(name, pat) for pat in d[2:]):
                return True
    return False


class SdistCarriesWhatTheTestsRead(unittest.TestCase):
    def test_every_file_under_tests_is_shipped(self):
        missing = []
        for dp, dns, fns in os.walk(os.path.join(ROOT, "tests")):
            dns[:] = [d for d in dns if d != "__pycache__"]
            for fn in fns:
                if fn.endswith((".pyc", ".pyo")):
                    continue
                rel = os.path.relpath(os.path.join(dp, fn), ROOT)
                if not _covered(rel):
                    missing.append(rel)
        self.assertEqual(missing, [], "MANIFEST.in does not ship these test files")

    def test_the_docs_scripts_and_shims_the_tests_open_are_shipped(self):
        for rel in ("docs/SECURITY_REVIEW_BRIEF.md", "docs/packaging.md", "packaging/make_release.py",
                    "packaging/windows/install.ps1", "shim/pyproject.toml", "shim-oathkey/pyproject.toml"):
            if os.path.exists(os.path.join(ROOT, rel)):
                self.assertTrue(_covered(rel), rel + " is not in MANIFEST.in")


if __name__ == "__main__":
    unittest.main()
