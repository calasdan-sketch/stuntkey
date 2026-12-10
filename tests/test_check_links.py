"""The offline link checker finds broken links and anchors, and this repository has none."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import check_links  # noqa: E402


def _run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = check_links.main(list(argv))
    return rc, out.getvalue()


class CheckLinks(unittest.TestCase):
    def test_finds_broken_file_and_anchor_and_accepts_good_ones(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "docs"))
            with open(os.path.join(d, "README.md"), "w") as f:
                f.write("# Title\n\n## What it does not do\n\n"
                        "[ok](docs/a.md) [ok2](docs/a.md#second-part) [ok3](#what-it-does-not-do)\n"
                        "[gone](docs/missing.md) [badanchor](docs/a.md#nope) [web](https://example.com/x)\n"
                        "```\n[in fence](nothing.md)\n```\n`[in code](nothing2.md)`\n")
            with open(os.path.join(d, "docs", "a.md"), "w") as f:
                f.write("# A\n\n## Second part\n\n[back](../README.md#title)\n")
            with open(os.path.join(d, "docs", "p.html"), "w") as f:
                f.write('<a href="a.md">x</a><a href="#top">y</a><a href="nope.html">z</a><h1 id="top">t</h1>')
            rc, out = _run("--root", d)
            self.assertEqual(rc, 1)
            self.assertIn("docs/missing.md", out)
            self.assertIn("docs/a.md#nope", out)
            self.assertIn("nope.html", out)
            self.assertNotIn("nothing", out)
            self.assertNotIn("a.md#second-part", out)
            self.assertIn("3 broken", out)

    def test_this_repository_has_no_broken_relative_links(self):
        rc, out = _run("--root", ROOT, "--repo-url", "https://github.com/calasdan-sketch/stuntkey")
        self.assertEqual(rc, 0, out)


if __name__ == "__main__":
    unittest.main()
