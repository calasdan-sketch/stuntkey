"""`stuntkey scan --transcripts` and the sandbox entry `doctor` suggests. Made-up keys only."""
import contextlib
import gzip
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import cli, gitscan, sandboxcheck, scrub, transcriptscan

STORED = "lb77aa0912bbcdef99aa12cd34ef5678"
INENV = "Zq9abcDEF12345xyzzz1"
FORMAT = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


class Home(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sktr")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.proj = os.path.join(self.home, "work")
        os.makedirs(self.proj)
        env = {"HOME": self.home, "USERPROFILE": self.home, "MY_API_KEY": INENV,
               "STUNTKEY_KEYCHAIN": "file:" + os.path.join(self.home, "kc")}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
            os.environ.pop(name, None)
        old = os.getcwd()
        os.chdir(self.proj)
        self.addCleanup(os.chdir, old)
        scrub.remember_key("other/OTHER_KEY", STORED)

    def chat(self, name, text, folder=(".claude", "projects", "p")):
        path = os.path.join(self.home, *folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "user"}) + "\n" + json.dumps({"out": text}) + "\n")
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["scan", "--transcripts", *argv])
        for key in (STORED, INENV, FORMAT):
            self.assertNotIn(key, out.getvalue() + err.getvalue())
        return code, out.getvalue()


class Transcripts(Home):
    def test_clean(self):
        self.chat("a.jsonl", "nothing here, sk-xxxxxxxxxxxxxxxxxxxxxxxx is a stand-in")
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("No key found", out)

    def test_each_kind_is_found(self):
        self.chat("a.jsonl", f"curl said {STORED} is wrong")
        self.chat("b.jsonl", f"token {FORMAT}", (".codex", "sessions", "2026"))
        self.chat("c.txt", f"Error: {INENV}", (".claude", "projects", "p", "s1", "tool-results"))
        self.chat("d.jsonl", "fine")
        code, out = self.run_cli("--json")
        self.assertEqual(code, 1)
        got = json.loads(out)["transcripts"]
        self.assertEqual(got["files"], 4)
        kinds = {os.path.basename(f["file"]): f["kinds"] for f in got["findings"]}
        self.assertEqual(kinds, {"a.jsonl": [transcriptscan.KINDS[0]], "b.jsonl": [transcriptscan.KINDS[1]],
                                 "c.txt": [transcriptscan.KINDS[2]]})
        self.assertTrue(all(f["lines"] == 1 for f in got["findings"]))

    def test_stuntkeys_own_log_is_looked_at(self):
        path = transcriptscan.own_log()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"path": "/v1/" + STORED}) + "\n")
        code, out = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("leave this file", out)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no pipes in folders here")
    def test_a_pipe_is_left_out(self):
        self.chat("a.jsonl", "fine")
        os.mkfifo(os.path.join(self.home, ".claude", "projects", "p", "x.log"))
        self.assertEqual(self.run_cli()[0], 0)

    def test_no_limit_that_is_never_reached(self):
        for argv in (["--seconds", "nan"], ["--seconds", "0"], ["--seconds", "-1"], ["."+os.sep+"x"], ["--agent-configs"], ["--sarif"]):
            self.assertEqual(self.run_cli(*argv)[0], 2, argv)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["scan", "--seconds", "5"]), 2)

    def test_a_key_across_the_edge_of_a_piece(self):
        self.chat("long.jsonl", "a " * ((transcriptscan.CHUNK - 40) // 2) + STORED + " b" * 9000)
        self.assertEqual(self.run_cli()[0], 1)

    def test_other_folders_and_the_newest_first(self):
        old = self.chat("old.jsonl", "fine", ("elsewhere", "projects", "p"))
        self.chat("new.jsonl", "fine", ("codexhome", "sessions"))
        os.utime(old, (1, 1))
        where = {"CLAUDE_CONFIG_DIR": os.path.join(self.home, "elsewhere"), "CODEX_HOME": os.path.join(self.home, "codexhome")}
        got = transcriptscan.files(transcriptscan.roots(self.home, where))
        self.assertEqual([os.path.basename(p) for p in got], ["new.jsonl", "old.jsonl"])

    def test_one_that_cannot_be_opened_is_not_clean(self):
        self.chat("a.jsonl", "fine")
        with mock.patch.object(transcriptscan, "_pieces", side_effect=OSError):
            code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("Could not be opened: 1", out)

    def test_no_chats_at_all_is_said(self):
        self.assertIn("No saved chats", self.run_cli()[1])

    def test_out_of_time_is_not_clean(self):
        self.chat("a.jsonl", "fine")
        code, out = self.run_cli("--seconds", "0.0000001")
        self.assertEqual(code, 2)
        self.assertIn("NOT LOOKED AT, or only in part: 1", out)


class PackedAndSkipped(Home):
    """A chat this does not read must never make the scan look clean."""

    def path(self, name):
        folder = os.path.join(self.home, ".claude", "projects", "p")
        os.makedirs(folder, exist_ok=True)
        return os.path.join(folder, name)

    def raw(self, name, data):
        with open(self.path(name), "wb") as f:
            f.write(data)

    def result(self):
        code, out = self.run_cli("--json")
        return code, json.loads(out)["transcripts"]

    def test_a_key_in_a_gz_chat_is_found(self):
        self.raw("a.jsonl.gz", gzip.compress(("fine\n" + STORED + "\n").encode()))
        code, got = self.result()
        self.assertEqual((code, got["files"], got["chats"], got["skipped"]), (1, 1, 1, 0))
        self.assertEqual(got["findings"][0]["lines"], 1)

    def test_a_kind_that_is_not_read_is_counted_and_is_not_clean(self):
        self.chat("a.jsonl", "fine")
        self.raw("b.jsonl.bz2", b"BZh9")
        code, got = self.result()
        self.assertEqual((code, got["files"], got["skipped"]), (2, 1, 1))
        code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("NOT LOOKED AT: 1 file of a kind", out)

    def test_only_skipped_files_are_not_called_no_chats(self):
        self.raw("a.bin", b"x")
        self.assertNotIn("No saved chats", self.run_cli()[1])

    def test_a_found_key_still_exits_1(self):
        self.chat("a.jsonl", STORED)
        self.raw("b.bin", b"x")
        self.assertEqual(self.run_cli()[0], 1)

    def test_md_notes_are_read(self):
        self.raw("MEMORY.md", ("note " + STORED).encode())
        self.assertEqual(self.run_cli()[0], 1)

    def test_zst_without_python_314_is_skipped(self):
        self.raw("a.jsonl.zst", b"\x28\xb5\x2f\xfd")
        with mock.patch.object(transcriptscan, "zstd", None):
            code, got = self.result()
            self.assertEqual((code, got["skipped"]), (2, 1))
            self.assertIn("3.14", self.run_cli()[1])

    @unittest.skipIf(transcriptscan.zstd is None, "zstd came with Python 3.14")
    def test_zst_with_python_314_is_read(self):
        self.raw("a.jsonl.zst", transcriptscan.zstd.compress((STORED + "\n").encode()))
        self.assertEqual(self.run_cli()[0], 1)
        self.raw("a.jsonl.zst", b"not zstd at all")
        self.assertEqual(self.result()[1]["unreadable"], 1)

    def test_a_broken_gz_is_not_clean(self):
        whole = gzip.compress(b"fine\n" * 1000)
        for data in (b"not gzip", whole[:len(whole) // 2], whole[:10] + b"\xff" * 40):
            self.raw("a.jsonl.gz", data)
            code, got = self.result()
            self.assertEqual((code, got["unreadable"], got["files"]), (2, 1, 0), data[:12])

    def test_a_key_before_the_damage_is_found(self):
        filler = "".join(f"{os.urandom(30).hex()}\n" for _ in range(2000))     # so the unpacker hands out lines early
        whole = gzip.compress((STORED + "\n" + filler).encode())
        self.raw("a.jsonl.gz", whole[:len(whole) // 2])
        code, got = self.result()
        self.assertEqual((code, got["unreadable"], len(got["findings"])), (1, 1, 1))
        self.assertEqual((got["outcomes"]["could_not_be_opened"], got["damaged_part_way"], got["read"]["files"]),
                         (1, 1, 1))
        self.assertIn("Could not be opened: 1 (1 of them was damaged part-way", self.run_cli()[1])

    def test_the_unpacked_size_is_capped(self):
        self.raw("a.jsonl.gz", gzip.compress(b"a " * 5000 + STORED.encode()))     # one long line
        with mock.patch.object(transcriptscan, "UNPACKED", 1000):
            code, got = self.result()
            self.assertEqual((code, got["cut"], got["files"], got["findings"]), (2, 1, 0, []))
            self.assertIn("Only the first", self.run_cli()[1])
        self.assertEqual(self.run_cli()[0], 1)

    def test_exactly_the_cap_is_not_cut(self):
        self.raw("a.jsonl.gz", gzip.compress(b"a" * 1000))
        with mock.patch.object(transcriptscan, "UNPACKED", 1000):
            code, got = self.result()
        self.assertEqual((code, got["cut"], got["files"]), (0, 0, 1))

    def test_a_file_that_lstat_cannot_look_at_is_counted(self):
        self.chat("a.jsonl", "fine")
        self.chat("gone.jsonl", "fine")
        real = os.lstat

        def lstat(path, *a, **k):
            if str(path).endswith("gone.jsonl"):
                raise PermissionError(13, "no")
            return real(path, *a, **k)
        with mock.patch.object(transcriptscan.os, "lstat", lstat):
            code, got = self.result()
        self.assertEqual((code, got["unreadable"]), (2, 1))

    def test_a_folder_that_cannot_be_listed_is_counted(self):
        def walk(folder, onerror=None):
            onerror(PermissionError(13, "no", folder))
            onerror(FileNotFoundError(2, "not installed", folder))
            return iter(())
        tally = {}
        with mock.patch.object(transcriptscan.os, "walk", walk):
            transcriptscan.files(["x"], tally)
        self.assertEqual(tally, {"skipped": 0, "unreadable": 1, "folders": 1, "links": 0, "folder_links": 0})


def _at_noon(path, day):
    """Give a file a modification time at noon (local time) of `day`."""
    when = time.mktime(time.strptime(day + " 12:00", "%Y-%m-%d %H:%M"))
    os.utime(path, (when, when))


class FakeClock:
    """time for transcriptscan only: `left` readings of 0, then always past any limit."""

    def __init__(self, left):
        self.left = left

    def perf_counter(self):
        self.left -= 1
        return 0.0 if self.left >= 0 else 1e9

    def __getattr__(self, name):                 # monotonic, strftime, localtime ...
        return getattr(time, name)


class TheReport(Home):
    """0.9.12: which days were read, and what happened to each file found, each counted once."""
    path, raw, result = PackedAndSkipped.path, PackedAndSkipped.raw, PackedAndSkipped.result

    def test_the_days_and_the_count_of_files_read(self):
        _at_noon(self.chat("a.jsonl", "fine"), "2026-11-01")
        _at_noon(self.chat("b.jsonl", "fine"), "2026-12-24")
        code, got = self.result()
        self.assertEqual(got["read"], {"files": 2, "from": "2026-11-01", "to": "2026-12-24"})
        code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("read 2 files, last changed between 2026-11-01 and 2026-12-24:", out)
        self.assertNotIn("PARTIAL", out)

    def test_one_day(self):
        _at_noon(self.chat("a.jsonl", "fine"), "2026-12-24")
        self.assertIn("read 1 file, last changed on 2026-12-24:", self.run_cli()[1])
        _at_noon(self.chat("b.jsonl", "fine"), "2026-12-24")
        self.assertIn("read 2 files, all last changed on 2026-12-24:", self.run_cli()[1])

    def test_an_empty_file_is_read(self):
        self.raw("a.jsonl", b"")
        _at_noon(self.path("a.jsonl"), "2026-12-20")
        _at_noon(self.chat("b.jsonl", "fine"), "2026-12-24")
        code, got = self.result()
        self.assertEqual((code, got["outcomes"]["read_in_full"], got["read"]["files"], got["found"]), (0, 2, 2, 2))
        self.assertEqual(got["read"]["from"], "2026-12-20")
        self.assertIn("Found 2 files, all read in full.", self.run_cli()[1])

    def test_links_are_counted_not_followed_and_not_clean(self):
        target = self.chat("real.jsonl", "fine", folder=("elsewhere",))
        folder = os.path.join(self.home, "elsewhere")
        self.chat("a.jsonl", "fine")
        try:
            os.symlink(target, os.path.join(self.home, ".claude", "projects", "p", "linked.jsonl"))
            os.symlink(folder, os.path.join(self.home, ".claude", "projects", "linked-folder"),
                       target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("links cannot be made here")
        code, got = self.result()
        self.assertEqual(got["outcomes"]["link_not_followed"], 1)
        self.assertEqual(got["folder_links_not_followed"], 1)
        self.assertEqual((got["found"], sum(got["outcomes"].values())), (2, 2))
        self.assertEqual((code, got["partial"], got["read"]["files"]), (2, True, 1))
        code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("2 files found = 1 read in full + 1 link not followed. Each is counted once:", out)
        self.assertIn("NOT LOOKED AT: 1 link to a file (links are not followed).", out)
        self.assertIn("NOT LOOKED AT: 1 link to a folder (links are not followed), so the files in it are "
                      "not counted above.", out)
        self.assertIn("No key found in them. PARTIAL", out)

    def test_every_file_found_is_counted_once(self):
        self.chat("a.jsonl", "fine")                                            # read in full
        self.raw("b.jsonl.gz", gzip.compress((STORED + "\n" + "a " * 5000).encode()))   # a key, then cut
        self.raw("c.bin", b"x")                                                 # a kind not read
        self.chat("d.jsonl", "fine")                                            # lstat fails
        self.chat("e.jsonl", "fine")                                            # opening fails
        real_lstat, real_open = os.lstat, transcriptscan._open

        def lstat(path, *a, **k):
            if str(path).endswith("d.jsonl"):
                raise PermissionError(13, "no")
            return real_lstat(path, *a, **k)

        def opener(path):
            if path.endswith("e.jsonl"):
                raise OSError(5, "no")
            return real_open(path)
        with mock.patch.object(transcriptscan, "UNPACKED", 1000), \
                mock.patch.object(transcriptscan.os, "lstat", lstat), \
                mock.patch.object(transcriptscan, "_open", opener):
            code, got = self.result()
            text = self.run_cli()[1]
        self.assertEqual(got["outcomes"], {"read_in_full": 1, "size_cap": 1, "time_limit": 0,
                                           "kind_not_read": 1, "could_not_be_opened": 2, "link_not_followed": 0})
        self.assertEqual(got["found"], 5)
        self.assertEqual(sum(got["outcomes"].values()), got["found"])
        self.assertEqual(code, 1)
        # the keys from before 0.9.12 are kept as they were: the cut file with a key counts in
        # "files" (looked at) AND in "cut"; the new numbers count it once
        self.assertEqual((got["files"], got["cut"], got["skipped"], got["unreadable"]), (2, 1, 1, 2))
        self.assertEqual(got["read"]["files"], 2)
        for line in ("5 files found = 1 read in full + 1 only the first 0 MB read + 1 of a kind not read + 2 could "
                     "not be opened. Each is counted once:",
                     "Read in full: 1",
                     "Only the first 0 MB looked at, once unpacked: 1 file",
                     "NOT LOOKED AT: 1 file of a kind", "Could not be opened: 2"):
            self.assertIn(line, text)

    def test_the_time_limit_in_part_and_not_reached(self):
        for name in ("a.jsonl", "b.jsonl", "c.jsonl"):
            self.chat(name, "fine")
        # the start, before a, after a's one piece, before b, after b's piece: the time is up
        with mock.patch.object(transcriptscan, "time", FakeClock(4)):
            code, got = self.result()
        self.assertEqual((code, got["outcomes"]["read_in_full"], got["outcomes"]["time_limit"],
                          got["time_limit_in_part"], got["not_reached"]), (2, 1, 2, 1, 2))
        self.assertEqual((got["found"], got["read"]["files"], got["partial"]), (3, 2, True))
        with mock.patch.object(transcriptscan, "time", FakeClock(4)):
            code, out = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("NOT LOOKED AT, or only in part: 2 older files (time limit: 1 read in part, "
                      "1 not reached)", out)
        self.assertIn("No key found in them. PARTIAL", out)

    def test_a_folder_that_could_not_be_opened_is_apart_from_the_files(self):
        self.chat("a.jsonl", "fine")
        real = os.walk

        def walk(folder, onerror=None):
            if folder.endswith("sessions"):
                onerror(PermissionError(13, "no", folder))
                return iter(())
            return real(folder, onerror=onerror)
        with mock.patch.object(transcriptscan.os, "walk", walk):
            code, got = self.result()
            out = self.run_cli()[1]
        self.assertEqual((code, got["found"], got["folders_not_opened"], got["unreadable"]), (2, 1, 1, 1))
        self.assertEqual(sum(got["outcomes"].values()), 1)
        self.assertIn("NOT LOOKED AT: 1 folder could not be opened, so the files in it are not counted above.",
                      out)

    def test_the_numbers_always_add_up(self):
        import random
        rng = random.Random(1227)
        base = os.path.join(self.home, ".claude", "projects")
        for round_ in range(12):
            shutil.rmtree(base, True)
            os.makedirs(os.path.join(base, "p"))
            made = []
            for i in range(rng.randint(0, 9)):
                kind = rng.choice(("chat", "empty", "gz", "badgz", "bin", "link", "dirlink"))
                path = os.path.join(base, "p", f"f{i}")
                if kind == "chat":
                    made.append(self.chat(f"f{i}.jsonl", "fine"))
                elif kind == "empty":
                    open(path + ".jsonl", "wb").close()
                elif kind == "gz":
                    with open(path + ".jsonl.gz", "wb") as f:
                        f.write(gzip.compress(b"fine\n"))
                elif kind == "badgz":
                    with open(path + ".jsonl.gz", "wb") as f:
                        f.write(b"\x1f\x8bnot gzip")
                elif kind == "bin":
                    with open(path + ".bin", "wb") as f:
                        f.write(b"x")
                else:
                    try:
                        if kind == "link" and made:
                            os.symlink(made[0], path + ".jsonl")
                        elif kind == "dirlink":
                            os.symlink(os.path.join(base, "p"), os.path.join(base, f"d{i}"),
                                       target_is_directory=True)
                    except (OSError, NotImplementedError):
                        pass
            code, got = self.result()
            self.assertEqual(sum(got["outcomes"].values()), got["found"], round_)
            self.assertLessEqual(got["read"]["files"], got["found"] + 1, round_)     # (+ stuntkey's own log)
            self.assertEqual(code, 2 if got["partial"] else 0, round_)

    def miscounted(self):
        real = transcriptscan.scan

        def scan(*a, **k):
            got = real(*a, **k)
            got["outcomes"]["read_in_full"] += 1           # a counter bumped twice in one branch
            return got
        return mock.patch.object(transcriptscan, "scan", scan)

    def run_quiet(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with self.miscounted(), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["scan", "--transcripts", *argv])
        for key in (STORED, INENV, FORMAT):
            self.assertNotIn(key, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_counts_that_do_not_add_up_are_said_and_not_shown(self):
        self.chat("a.jsonl", "fine")
        code, out, err = self.run_quiet()
        self.assertEqual(code, 2)                          # nothing found, but the numbers cannot be trusted
        self.assertIn("internal error: the 1 files found and the 2 counted in their outcomes do not add up", err)
        self.assertIn(transcriptscan.COUNTS_WRONG, out)
        self.assertNotIn("files found =", out)
        self.assertNotIn("Found 1 file", out)
        code, out, err = self.run_quiet("--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["transcripts"]["found"], 1)          # the JSON is still given
        self.assertIn("internal error", err)
        self.assertTrue(transcriptscan.adds_up(transcriptscan.scan()))
        self.assertTrue(transcriptscan.adds_up({"found": 3}))           # a result from before 0.9.12

    def test_a_key_found_is_still_reported_when_the_counts_are_wrong(self):
        path = self.chat("a.jsonl", "the key " + STORED)
        code, out, err = self.run_quiet()
        self.assertEqual(code, 1)                          # a key found is a key found
        self.assertIn("1 of them holds a key:", out)
        self.assertIn(os.path.basename(path), out)
        self.assertIn("Replace each of those keys", out)
        self.assertIn(transcriptscan.COUNTS_WRONG, out)
        self.assertIn("internal error", err)
        code, out, _err = self.run_quiet("--json")
        got = json.loads(out)["transcripts"]
        self.assertEqual((code, [f["file"] for f in got["findings"]]), (1, [path]))

    def test_all_read_in_full_is_one_line(self):
        self.chat("a.jsonl", "fine")
        self.chat("b.jsonl", "fine")
        out = self.run_cli()[1]
        self.assertIn("Found 2 files, all read in full.", out)
        self.assertNotIn("add up to", out)


class SandboxOnWindows(unittest.TestCase):
    def rows(self, platform):
        checks = []

        def add(name, ok, detail, fix="", info=False, gap=False):
            checks.append((name, (ok or info) and not gap, detail, info))
        with mock.patch.object(sandboxcheck.sys, "platform", platform), \
                mock.patch("stuntkey.selftest.checked", return_value=(1, 1, True)):
            gitscan._doctor_stuntkey_checks(add)
        return [c for c in checks if c[0] == "Claude Code sandbox"]

    def test_native_windows_does_not_read_ok(self):
        for platform in ("win32", "cygwin", "msys"):
            (_name, ok, detail, info), = self.rows(platform)
            self.assertFalse(ok, platform)
            self.assertTrue(info)                     # and doctor does not fail for it
            self.assertTrue(detail.startswith("not covered without WSL2"), detail)

    def test_elsewhere_it_is_as_before(self):
        for platform in ("linux", "darwin"):
            (_name, ok, detail, _info), = self.rows(platform)
            self.assertTrue(ok, platform)
            self.assertNotIn("not covered", detail)

    def test_it_does_not_make_doctor_fail(self):
        with mock.patch.object(sandboxcheck, "native_windows", return_value=True), \
                mock.patch("stuntkey.selftest.checked", return_value=(1, 1, True)):
            got = gitscan.doctor()
        row, = [c for c in got["checks"] if c["check"] == "Claude Code sandbox"]
        self.assertFalse(row["ok"])
        self.assertEqual(got["ok"], all(c["ok"] for c in got["checks"] if c is not row))
        text = gitscan.format_doctor(got)
        self.assertIn("[info] Claude Code sandbox: not covered without WSL2", text)


class SandboxEntry(unittest.TestCase):
    def test_names_and_paths_only(self):
        d = tempfile.mkdtemp(prefix="sksb")
        self.addCleanup(shutil.rmtree, d, True)
        for name in (".env", ".env.example"):
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write("A=1\n")
        text = sandboxcheck.suggestion(d, {"MY_API_KEY": INENV, "LANG": "C"})
        self.assertNotIn(INENV, text)
        creds = json.loads(text)["sandbox"]["credentials"]
        self.assertEqual(creds, {"files": [{"path": os.path.join(d, ".env"), "mode": "deny"}],
                                 "envVars": [{"name": "MY_API_KEY", "mode": "deny"}]})
        self.assertEqual(sandboxcheck.suggestion(os.path.join(d, "none"), {}), "")

    def test_the_printed_setting_is_only_json(self):
        d = tempfile.mkdtemp(prefix="sksb a folder with spaces ")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
            f.write("A=1\n")
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        os.chdir(d)
        self.addCleanup(os.chdir, old)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["doctor", "--sandbox-setting"]), 0)
        paths = [f["path"] for f in json.loads(out.getvalue())["sandbox"]["credentials"]["files"]]
        self.assertEqual([os.path.basename(p) for p in paths], [".env"])
        self.assertIn("merge", err.getvalue())


if __name__ == "__main__":
    unittest.main()
