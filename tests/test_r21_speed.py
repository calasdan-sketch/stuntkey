"""Round 21 speed. Budgets are generous (a slow, busy machine must still pass):
they catch a change that makes something 10x slower, not a few milliseconds.
`python scripts/bench_startup.py` prints the real medians."""
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

import _isolation  # noqa: F401
from stuntkey import cryptokeys
from stuntkey import recipes as recipes_mod
from stuntkey import scan as scan_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = recipes_mod.load_recipes(recipes_mod.RECIPES_DIR)


def timed(argv, cwd, env):
    t = time.perf_counter()
    done = subprocess.run([sys.executable, "-m", "stuntkey", *argv], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=120)
    return time.perf_counter() - t, done


class Startup(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sk21sh")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.env = dict(os.environ, HOME=self.home, USERPROFILE=self.home, PYTHONPATH=ROOT)

    def median(self, argv, n=3):
        times = [timed(argv, self.home, self.env)[0] for _ in range(n)]
        return statistics.median(times)

    def test_version_is_quick(self):
        self.assertLess(self.median(["--version"]), 3.0)

    def test_single_file_scan_is_quick(self):
        f = os.path.join(self.home, "a.env")
        open(f, "w").write("A=1\n")
        self.assertLess(self.median(["scan", "--no-mcp", f]), 5.0)

    def test_many_files_in_one_process_beat_one_process_each(self):
        files = []
        for i in range(30):
            p = os.path.join(self.home, f"f{i}.env")
            open(p, "w").write(f"N{i}=v\n")
            files.append(p)
        t_one, done = timed(["scan", "--no-mcp", *files], self.home, self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        t_each = 0.0
        for p in files[:6]:                       # six separate processes, scaled up
            t_each += timed(["scan", "--no-mcp", p], self.home, self.env)[0]
        self.assertLess(t_one, t_each / 6 * 30 / 3)   # at least 3x faster than 30 processes

    def test_scan_does_not_import_the_heavy_modules(self):
        code = ("import sys; sys.path.insert(0, %r)\n"
                "from stuntkey import cli\n"
                "cli.main(['scan','--no-mcp','--json',%r])\n"
                "bad=[m for m in ('stuntkey.connect','stuntkey.validate','stuntkey.proxy',"
                "'stuntkey.broker','urllib.request','ssl','http.client') if m in sys.modules]\n"
                "print('HEAVY', bad)\n" % (ROOT, os.path.join(ROOT, "LICENSE")))
        done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                              cwd=tempfile.gettempdir(), timeout=60)
        self.assertIn("HEAVY []", done.stdout, done.stdout + done.stderr)


class Throughput(unittest.TestCase):
    def test_two_hundred_small_files_in_one_scan(self):
        d = tempfile.mkdtemp(prefix="sk21t")
        self.addCleanup(shutil.rmtree, d, True)
        for i in range(200):
            os.makedirs(os.path.join(d, f"pkg{i % 10}"), exist_ok=True)
            with open(os.path.join(d, f"pkg{i % 10}", f"m{i}.py"), "w") as f:
                f.write("def f():\n    return 1\n" * 40)
        t = time.perf_counter()
        r = scan_mod.scan_path(d, CATALOG)
        self.assertLess(time.perf_counter() - t, 30.0)
        self.assertEqual(r.files_scanned, 200)

    def test_a_big_text_file_is_scanned_in_bounded_time(self):
        rng = random.Random(3)
        words = list(cryptokeys.wordlist())
        text = "\n".join(" ".join(rng.choice(words) for _ in range(12)) for _ in range(20000))
        t = time.perf_counter()
        scan_mod.scan_text(text, "big.txt", scan_mod.build_rules(CATALOG), CATALOG)
        self.assertLess(time.perf_counter() - t, 60.0)

    def test_text_that_is_only_listed_words_stops_early(self):
        words = list(cryptokeys.wordlist())
        t = time.perf_counter()
        hits = cryptokeys.find(" ".join(words[:2] * 100000))
        self.assertLess(time.perf_counter() - t, 20.0)
        self.assertEqual(hits, [])                    # a word list is not a phrase

    def test_hit_count_is_capped(self):
        rng = random.Random(5)
        words = list(cryptokeys.wordlist())
        text = " ".join(rng.choice(words) for _ in range(100000))
        self.assertLessEqual(len(cryptokeys.find(text, max_hits=10)), 10)

    def test_base58_blob_without_a_valid_checksum_costs_little(self):
        rng = random.Random(6)
        blob = "".join(rng.choice(cryptokeys.B58) for _ in range(1_000_000))
        t = time.perf_counter()
        self.assertEqual(cryptokeys.find(blob), [])
        self.assertLess(time.perf_counter() - t, 10.0)


if __name__ == "__main__":
    unittest.main()
