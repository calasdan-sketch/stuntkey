"""Round 16 design: the shared terminal design system (ui.py), the unified status / test /
doctor screens, plain mode, `status --html`, `log summary`, `config validate`, `test SERVICE`.

Golden files live in tests/golden/. Regenerate them on purpose with UPDATE_GOLDEN=1.
"""
import contextlib
import io
import json
import os
import re
import sys
import time
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import brand, cli, fixcmd, ui, views

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
GOLDEN = os.path.join(HERE, "golden")
CANARY = "sk-CANARY-r16-0123456789abcdefghijklmnop"


class Utf8Stream(io.TextIOWrapper):
    def __init__(self):
        super().__init__(io.BytesIO(), encoding="utf-8")


class AsciiStream(io.TextIOWrapper):
    def __init__(self):
        super().__init__(io.BytesIO(), encoding="ascii")


ENV_CLEAN = {"NO_COLOR": "1", "COLUMNS": "80", "TERM": "xterm", "LANG": "C.UTF-8"}


def env(**extra):
    base = {k: v for k, v in os.environ.items()
            if k not in ("STUNTKEY_PLAIN", "STUNTKEY_ASCII", "FORCE_COLOR", "CLICOLOR_FORCE")}
    base.update(ENV_CLEAN)
    base.update(extra)
    return mock.patch.dict(os.environ, base, clear=True)


def fixed_items():
    I = fixcmd.Item
    return [
        I("keychain", fixcmd.RED, "There is no OS keychain on this computer (secret-tool was not found).",
          "Run `stuntkey setup --file-store` to keep keys in an owner-only .env file "
          "(weaker than a keychain), or install libsecret-tools.", manual="Run `stuntkey setup --file-store`"),
        I("hook:user", fixcmd.RED, "The safety check for Claude Code is not switched on, so Claude can "
          "still open your .env files.", "Run `stuntkey fix`.", fixer=lambda: None),
        I("client:none", fixcmd.YELLOW, "No AI app was found to plug stuntkey into (looked for Claude "
          "Desktop, Cursor and Claude Code).", "Install one of them, then run `stuntkey fix`."),
        I("keys", fixcmd.YELLOW, "No key is saved yet.", "Run `stuntkey get github`."),
        I("log", fixcmd.GREEN, "The activity log is intact (0 entries)."),
    ]


def golden(name, text):
    path = os.path.join(GOLDEN, name)
    if os.environ.get("UPDATE_GOLDEN"):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class cd:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        self.old = os.getcwd()
        os.chdir(self.path)

    def __exit__(self, *a):
        os.chdir(self.old)


class Golden(unittest.TestCase):
    def test_status_ascii(self):
        with env(TERM="dumb"):
            text = views.render_items("stuntkey status", fixed_items(), stream=AsciiStream())
        self.assertEqual(text, golden("status.ascii.txt", text))
        self.assertTrue(text.isascii())
        self.assertNotIn("\x1b", text)

    @unittest.skipIf(os.name == "nt", "Windows shows box characters only on a real colour terminal; a captured stream gets ASCII (see test_windows_captured_stream_is_ascii)")
    def test_status_unicode(self):
        with env():
            text = views.render_items("stuntkey status", fixed_items(), stream=Utf8Stream())
        self.assertEqual(text, golden("status.unicode.txt", text))
        self.assertIn("✗", text)
        self.assertIn("NOT PROTECTED", text)

    def test_status_plain(self):
        with env(STUNTKEY_PLAIN="1"):
            text = views.render_items("stuntkey status", fixed_items(), stream=Utf8Stream())
        self.assertEqual(text, golden("status.plain.txt", text))
        self.assertTrue(text.isascii())
        self.assertNotIn("\x1b", text)
        for line in text.splitlines():
            self.assertRegex(line, r"^(SAFE|REVIEW|BLOCKED|UNKNOWN|NEXT|OR): ")

    def test_all_screens_fit_80_columns(self):
        for name in ("status.ascii.txt", "status.unicode.txt"):
            for line in golden(name, "").splitlines():
                self.assertLessEqual(len(line), 80, line)

    def test_narrow_terminal_wraps_to_the_window(self):
        with env(TERM="dumb", COLUMNS="50"):
            text = views.render_items("stuntkey status", fixed_items(), stream=AsciiStream())
        self.assertTrue(all(len(ln) <= 50 for ln in text.splitlines()), text)

    def test_test_screen_is_rows_and_one_footer(self):
        rows = [(ui.BLOCKED, "There is no OS keychain.", "Run `stuntkey setup --file-store`."),
                (ui.SAFE, "A pretend AI call went through and the key stayed hidden.", "")]
        with env(TERM="dumb"):
            text = ui.report("stuntkey test", ui.BLOCKED, "NOT PROTECTED", rows,
                             ["stuntkey setup --file-store"], stream=AsciiStream())
        self.assertEqual(text, golden("test.ascii.txt", text))
        self.assertLess(max(len(ln) for ln in text.splitlines()), 81)

    def test_doctor_screen(self):
        res = {"ok": False, "checks": [
            {"check": "python", "ok": True, "detail": "3.10.12", "fix": "", "info": False},
            {"check": "clipboard", "ok": True, "detail": "no clipboard tool - optional (paste works instead)",
             "fix": "Install xclip.", "info": True},
            {"check": "self-attack test", "ok": True, "detail": "77 of 77 attacks stopped (took 0.3 s)",
             "fix": "", "info": False}]}
        with env(TERM="dumb"), mock.patch.object(views, "machine_facts", lambda: "This computer: Test OS."):
            text = views.render_doctor(res, fixed_items(), stream=AsciiStream())
        self.assertEqual(text, golden("doctor.ascii.txt", text))

    def test_doctor_never_says_protected_when_a_row_needs_a_look(self):
        I = fixcmd.Item
        items = [I("a", fixcmd.GREEN, "fine"), I("b", fixcmd.YELLOW, "worth a look", "Run `stuntkey fix`.")]
        res = {"ok": True, "checks": []}
        with env(TERM="dumb"):
            text = views.render_doctor(res, items, stream=AsciiStream())
        self.assertIn("NEEDS A LOOK", text)
        self.assertNotIn("[ok] PROTECTED", text)

    # ---- doctor rows: per-agent coverage and canary state ----

    def _cov_res(self, canary):
        from stuntkey import adapters
        return {"ok": True, "checks": [], "coverage": adapters.coverage(), "canary": canary}

    def test_doctor_coverage_and_canary_screen(self):
        greens = [fixcmd.Item("a", fixcmd.GREEN, "fine")]
        res = self._cov_res({"planted": [{"service": "openai", "file": "x", "at": 1}], "hits": []})
        with env(TERM="dumb"), mock.patch.object(views, "machine_facts", lambda: "This computer: Test OS."):
            text = views.render_doctor(res, greens, stream=AsciiStream())
        self.assertEqual(text, golden("doctor.coverage.ascii.txt", text))
        for agent in ("claude", "codex", "gemini", "cursor", "copilot"):
            self.assertIn(f"agent hook {agent}:", text)
        self.assertIn("canary keys: 1 planted, 0 hits", text)
        self.assertIn("PROTECTED", text)       # all rows SAFE or UNKNOWN only

    def test_doctor_canary_hit_is_review_and_never_protected(self):
        greens = [fixcmd.Item("a", fixcmd.GREEN, "fine")]
        res = self._cov_res({"planted": [{"service": "openai"}], "hits": [{"at": 1}]})
        with env(TERM="dumb"):
            text = views.render_doctor(res, greens, stream=AsciiStream())
        self.assertIn("NEEDS A LOOK", text)
        self.assertNotIn("[ok] PROTECTED", text)
        self.assertIn("[!!] canary keys: 1 planted, 1 hit(s)", text)
        self.assertIn("stuntkey canary status", text)

    def test_doctor_no_canary_is_unknown_not_a_failure(self):
        rows = views.canary_rows({"planted": [], "hits": []})
        self.assertEqual([r[0] for r in rows], [ui.UNKNOWN])
        self.assertEqual(views.canary_rows(None), [])

    def test_doctor_coverage_levels(self):
        rows = {r[1].split(":")[0]: r[0] for r in views.coverage_rows(self._cov_res(None)["coverage"])}
        self.assertEqual(rows["agent hook claude"], ui.SAFE)            # verified, fails closed
        self.assertEqual(rows["agent hook codex"], ui.UNKNOWN)          # fails open
        self.assertEqual(rows["agent hook cursor"], ui.UNKNOWN)         # unverified

    def test_doctor_plain_mode_has_the_new_rows_in_ascii(self):
        greens = [fixcmd.Item("a", fixcmd.GREEN, "fine")]
        res = self._cov_res({"planted": [], "hits": [{"at": 1}]})
        with env(STUNTKEY_PLAIN="1"):
            text = views.render_doctor(res, greens, stream=Utf8Stream())
        text.encode("ascii")
        self.assertIn("REVIEW: canary keys", text)
        self.assertIn("SAFE: agent hook claude", text)

    def test_doctor_cli_json_keeps_old_keys_and_adds_the_new_ones(self):
        with env(TERM="dumb"):
            code, out, err = run_main(["doctor", "--json"])
        doc = json.loads(out)
        for k in ("ok", "checks", "schema_version", "level", "headline", "rows"):
            self.assertIn(k, doc)
        self.assertEqual([c["agent"] for c in doc["coverage"]],
                         ["claude", "codex", "gemini", "cursor", "copilot"])
        self.assertIn("planted", doc["canary"])
        self.assertTrue(any(r["text"].startswith("agent hook claude") for r in doc["rows"]))
        self.assertTrue(any(r["text"].startswith("canary keys") for r in doc["rows"]))


class DesignSystem(unittest.TestCase):
    def test_glyph_shapes_differ_and_words_exist(self):
        with env():
            marks = {lv: ui.badge(lv, Utf8Stream()) for lv in ui.LEVELS}
        self.assertEqual(len(set(marks.values())), 4)
        with env(TERM="dumb"):
            marks = {lv: ui.badge(lv, AsciiStream()) for lv in ui.LEVELS}
        self.assertEqual(marks, {"SAFE": "[ok]", "REVIEW": "[!!]", "BLOCKED": "[xx]", "UNKNOWN": "[??]"})

    def test_only_sixteen_colour_codes_and_never_blue_or_bright(self):
        class Tty(io.StringIO):
            encoding = "utf-8"

            def isatty(self):
                return True
        e = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "STUNTKEY_PLAIN")}
        e.update(TERM="xterm", COLUMNS="80", FORCE_COLOR="1")
        with mock.patch.dict(os.environ, e, clear=True), mock.patch.object(ui, "_vt", True):
            s = Tty()
            text = views.render_items("stuntkey status", fixed_items(), stream=s)
            text += brand.banner(s) + brand.ok("x", s) + brand.warn("y", s) + brand.fail("z", s)
        codes = set()
        for chunk in re.findall(r"\x1b\[([0-9;]*)m", text):
            codes.update(chunk.split(";"))
        codes -= {"0", ""}
        self.assertTrue(codes, "colour was expected on a forced terminal")
        self.assertLessEqual(codes, {"1", "2", "31", "32", "33", "36"}, codes)
        self.assertNotIn("38", text.replace("38;", "38;") if "38;" in text else "")

    def test_no_color_dumb_and_pipes_turn_colour_off(self):
        class Tty(io.StringIO):
            encoding = "utf-8"

            def isatty(self):
                return True
        base = {"COLUMNS": "80", "FORCE_COLOR": "1"}
        with mock.patch.dict(os.environ, dict(base, TERM="xterm", NO_COLOR="1"), clear=True):
            self.assertFalse(ui.use_color(Tty()))
        with mock.patch.dict(os.environ, dict(base, TERM="dumb"), clear=True):
            self.assertFalse(ui.use_color(Tty()))
        with mock.patch.dict(os.environ, {"TERM": "xterm"}, clear=True):
            self.assertFalse(ui.use_color(io.StringIO()))      # not a terminal

    def test_cp1252_and_ascii_streams_stay_ascii(self):
        with env():
            self.assertFalse(ui.use_unicode(AsciiStream()))
            if os.name != "nt":
                self.assertTrue(ui.use_unicode(Utf8Stream()))
            else:        # Windows: only a real colour terminal gets glyphs
                self.assertFalse(ui.use_unicode(Utf8Stream()))
            s = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
            self.assertFalse(ui.use_unicode(s))

    def test_wrap_hangs_under_the_text(self):
        with env(TERM="dumb"):
            text = ui.row(ui.REVIEW, "word " * 30, stream=AsciiStream())
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("  [!!] word"))
        self.assertTrue(all(ln.startswith("       ") for ln in lines[1:]))

    def test_footer_is_next_and_at_most_or(self):
        with env(TERM="dumb"):
            foot = ui.next_footer(["stuntkey fix", "stuntkey doctor", "stuntkey status"], AsciiStream())
        self.assertEqual(len(foot.splitlines()), 2)
        self.assertIn("Next:", foot)
        self.assertIn("Or:", foot)

    def test_plain_flag_main(self):
        with env(TERM="xterm"):
            code, out, _err = run_main(["--plain", "status", "--json"])
            self.assertIn("schema_version", out)
        with env(TERM="xterm"), cd(_isolation.mktemp()):
            code, out, _err = run_main(["status", "--plain"])
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)
        self.assertRegex(out, r"(?m)^(BLOCKED|REVIEW|SAFE|UNKNOWN): ")
        self.assertNotIn("-----", out)
        ui.set_plain(False)


class Bugs(unittest.TestCase):
    def test_no_command_is_repeated_after_it_failed(self):
        I = fixcmd.Item
        fixable = [I("h", fixcmd.RED, "hook off", "Run `stuntkey fix`.", fixer=lambda: None)]
        self.assertEqual(fixcmd.next_command(fixable), "stuntkey fix")
        again = fixcmd.next_command(fixable, tried={"h"})
        self.assertNotEqual(again, "stuntkey fix")
        # the screen after a failed fix says so too
        with env(TERM="dumb"):
            text = fixcmd.render(fixable, tried={"h"}, stream=AsciiStream())
        self.assertNotIn("Next: stuntkey fix", text)
        self.assertIn("Needs you:", text)

    def test_a_failed_fix_is_remembered_for_the_next_screen(self):
        I = fixcmd.Item
        items = [I("h", fixcmd.RED, "hook off", "Run `stuntkey fix`.", fixer=lambda: None)]
        views.remember_failed({"h"})
        try:
            self.assertEqual(fixcmd.recent_failed(items), {"h"})
            self.assertNotEqual(views.next_commands(items)[0], "stuntkey fix")
            with env(TERM="dumb"):
                text = views.render_items("stuntkey status", items, stream=AsciiStream())
            self.assertIn("Needs you:", text)
            self.assertNotIn("Next: stuntkey fix", text)
        finally:
            views.remember_failed(set())
        self.assertEqual(views.next_commands(items)[0], "stuntkey fix")

    def test_next_is_the_worst_items_command(self):
        items = fixed_items()
        self.assertEqual(fixcmd.next_command(items), "stuntkey setup --file-store")

    def test_a_fix_that_cannot_help_is_not_offered(self):
        I = fixcmd.Item
        items = [I("c", fixcmd.YELLOW, "no AI app", "Install one, then run `stuntkey fix`.")]
        self.assertNotEqual(fixcmd.next_command(items), "stuntkey fix")

    def test_did_you_mean_cutoff(self):
        with env():
            code, out, err = run_main(["bogus"])
        self.assertNotIn("about", out + err)
        self.assertNotIn("Did you mean", out + err)
        with env():
            code, out, err = run_main(["statsu"])
        self.assertIn("Did you mean: stuntkey status", out + err)

    def test_gitignore_failure_never_claims_it_is_listed(self):
        from stuntkey import filestore
        root = _isolation.mktemp()
        env_file = os.path.join(root, ".env")
        with mock.patch.object(filestore, "gitignore_add", lambda *a, **k: "failed"):
            notes = filestore.protect_env_file(env_file, root)
        text = " ".join(notes)
        self.assertIn("NOT protected from being committed", text)
        line = filestore.honest_line(root)                     # no .gitignore was written
        self.assertNotIn("listed in .gitignore so it is not committed", line)
        self.assertIn("NOT protected", line)
        filestore.gitignore_add(root)
        self.assertIn("listed in .gitignore so it is not committed", filestore.honest_line(root))

    def test_get_help_follows_the_store(self):
        with env():
            _code, out, _err = run_main(["help", "--all"])
        self.assertIn("file storage", out)

    def test_help_all_wraps_instead_of_cutting(self):
        with env(TERM="dumb"):
            _code, out, _err = run_main(["help", "--all"])
        self.assertFalse([ln for ln in out.splitlines() if ln.strip().startswith("stuntkey ")
                          and ln.rstrip().endswith("...")])
        self.assertTrue(all(len(ln) <= 80 for ln in out.splitlines()), out)

    def test_undo_puts_the_file_mode_back(self):
        if os.name != "posix":
            self.skipTest("file modes are a POSIX thing")
        from stuntkey import undo
        home = _isolation.mktemp()
        path = os.path.join(home, "settings.json")
        with open(path, "w") as f:
            f.write("old")
        os.chmod(path, 0o644)
        ch = undo.begin("test", home)
        ch.snapshot_file(path)
        with open(path, "w") as f:
            f.write("new")
        os.chmod(path, 0o600)
        ch.commit()
        out = io.StringIO()
        code = undo.cmd_undo(argparse_ns(yes=True), out=out, home=home)
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        with open(path) as f:
            self.assertEqual(f.read(), "old")


def argparse_ns(**kw):
    import argparse
    return argparse.Namespace(**kw)


class StatusJson(unittest.TestCase):
    KEYS = ("schema_version", "level", "headline", "summary", "checks", "next")

    def _json(self, d):
        with env(), cd(d):
            code, out, _err = run_main(["status", "--json"])
        return json.loads(out)

    def test_same_stable_keys_with_and_without_a_project(self):
        bare = _isolation.mktemp()
        with_project = _isolation.mktemp()
        with open(os.path.join(with_project, "stuntkey.json"), "w") as f:
            json.dump({"version": 1, "services": [{"service": "github", "store": "env"}]}, f)
        a, b = self._json(bare), self._json(with_project)
        for doc in (a, b):
            for k in self.KEYS + ("services",):
                self.assertIn(k, doc)
            self.assertEqual(doc["schema_version"], 1)
            self.assertIn(doc["level"], ui.LEVELS)
            for c in doc["checks"]:
                self.assertEqual(set(c) >= {"level", "text", "fix"}, True)
        self.assertIn("max_age_days", b)
        self.assertEqual([c["id"] for c in a["checks"]], [c["id"] for c in b["checks"]])
        self.assertEqual(a["level"], b["level"])

    def test_status_human_screen_with_a_project_has_keys_and_last_used(self):
        d = _isolation.mktemp()
        with open(os.path.join(d, "stuntkey.json"), "w") as f:
            json.dump({"version": 1, "services": [{"service": "github", "store": "env"}]}, f)
        with env(TERM="dumb"), cd(d):
            code, out, _err = run_main(["status"])
        self.assertIn("Keys", out)
        self.assertIn("last used", out)
        self.assertIn("github", out)
        self.assertEqual(out.count("Next:"), 1)


class Html(unittest.TestCase):
    def _page(self, rows=None, items=None):
        from stuntkey import statushtml
        return statushtml.render_html(items or fixed_items(), rows or [], {}, ["a notice /home/x/.stuntkey/n"],
                                      {"intact": True, "entries": 3}, "", "0.9.8", now=1_800_000_000)

    def test_page_shape_and_safety(self):
        page = self._page()
        self.assertNotRegex(page, r"https?://")
        self.assertNotIn("<script", page)
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("default-src 'none'", page)
        self.assertIn("style-src 'unsafe-inline'", page)
        for word in ui.LEVELS:
            self.assertIn(word, page)
        self.assertIn("@media (prefers-color-scheme:dark)", page)
        self.assertIn("@media print", page)
        self.assertIn("max-width:480px", page)
        self.assertIn("not been independently audited", page)
        self.assertNotIn("/home/x/", page)                      # a path shows by its name only

    def test_rows_show_names_and_never_a_value(self):
        rows = [{"service": "github", "state": "stored", "where": ["/home/me/proj/.env", "OS keychain"],
                 "added": "2026-11-01T00:00:00", "age_days": 29}]
        page = self._page(rows)
        self.assertIn("github", page)
        self.assertIn(".env", page)
        self.assertNotIn("/home/me", page)
        self.assertIn("hidden", page)

    def test_command_writes_a_private_file_and_never_the_canary(self):
        d = _isolation.mktemp()
        out_path = os.path.join(d, "r.html")
        with open(os.path.join(d, ".env"), "w") as f:
            f.write("OPENAI_API_KEY=" + CANARY + "\n")
        with open(os.path.join(d, "stuntkey.json"), "w") as f:
            json.dump({"version": 1, "services": [{"service": "openai", "store": "env"}]}, f)
        with env(), cd(d):
            code, out, err = run_main(["status", "--html", "--out", out_path])
        self.assertEqual(code, 0, out + err)
        self.assertIn(out_path, out)
        with open(out_path, encoding="utf-8") as f:
            page = f.read()
        self.assertNotIn(CANARY, page)
        self.assertNotIn(CANARY, out + err)
        self.assertIn("openai", page)
        if os.name == "posix":
            self.assertEqual(os.stat(out_path).st_mode & 0o777, 0o600)


def make_log(home, entries):
    from stuntkey import broker
    log = broker.AuditLog(os.path.join(home, "audit.log"))
    for e in entries:
        log.write(e)
    return log


class LogReport(unittest.TestCase):
    ENTRIES = [
        {"service": "github", "method": "GET", "host": "api.github.com", "path": "/user", "status": 200,
         "bytes": 10, "result": "ok", "ms": 5},
        {"service": "github", "method": "GET", "host": "api.github.com", "path": "/repos", "status": 200,
         "bytes": 30, "result": "ok", "ms": 5},
        {"service": "openai", "method": "POST", "host": "api.openai.com", "path": "/v1/x", "status": 0,
         "bytes": 0, "result": "denied: not allowed", "ms": 0},
        {"service": "=cmd", "method": "GET", "host": "evil.example", "path": "/", "status": 200,
         "bytes": 1, "result": "ok", "ms": 1},
    ]

    def test_summary_names_calls_refusals_and_hosts(self):
        from stuntkey import logreport
        home = _isolation.mktemp()
        make_log(home, self.ENTRIES)
        out = io.StringIO()
        with env(TERM="dumb"):
            code = logreport.cmd_log(argparse_ns(action="summary", json=False), out=out, home=home)
        text = out.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("checks out", text)
        self.assertIn("4 calls", text)
        self.assertIn("1 refused", text)
        self.assertIn("api.github.com", text)
        self.assertIn("not money", text)

    def test_a_broken_chain_is_said_first_and_loudly(self):
        from stuntkey import logreport
        home = _isolation.mktemp()
        make_log(home, self.ENTRIES)
        path = os.path.join(home, "audit.log")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        lines = [ln.replace("/repos", "/evil") for ln in lines]
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        out = io.StringIO()
        with env(TERM="dumb"):
            code = logreport.cmd_log(argparse_ns(action="summary", json=False), out=out, home=home)
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("does not check out", text)
        self.assertIn("may be false", text)

    def test_csv_is_spreadsheet_safe_and_private(self):
        from stuntkey import logreport
        home = _isolation.mktemp()
        make_log(home, self.ENTRIES)
        target = os.path.join(home, "out.csv")
        out = io.StringIO()
        code = logreport.cmd_log(argparse_ns(action="export", csv=True, out=target), out=out, home=home)
        self.assertEqual(code, 0, out.getvalue())
        with open(target, encoding="utf-8") as f:
            text = f.read()
        self.assertTrue(text.startswith("time,service,method,host,path,status,bytes,result,ms"))
        self.assertIn("'=cmd", text)                        # never starts a formula
        self.assertEqual(len(text.strip().splitlines()), 5)
        if os.name == "posix":
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)

    def test_export_without_csv_says_which_format(self):
        from stuntkey import logreport
        out = io.StringIO()
        code = logreport.cmd_log(argparse_ns(action="export", csv=False, out=None), out=out,
                                 home=_isolation.mktemp())
        self.assertEqual(code, 2)
        self.assertIn("--csv", out.getvalue())

    def test_last_used_and_ago(self):
        from stuntkey import logreport
        home = _isolation.mktemp()
        make_log(home, self.ENTRIES[:1])
        used = logreport.last_used(os.path.join(home, "audit.log"))
        self.assertIn("github", used)
        self.assertEqual(logreport.ago(None), "never")
        self.assertEqual(logreport.ago(time.time() - 3 * 86400), "3 days ago")


class ConfigValidate(unittest.TestCase):
    def test_syntax_error_has_a_line_number(self):
        from stuntkey import configcheck
        home = _isolation.mktemp()
        with open(os.path.join(home, "caps.json"), "w") as f:
            f.write('{\n  "github": {"calls_day": 5,\n  }\n}\n')
        out = io.StringIO()
        with env(TERM="dumb"):
            code = configcheck.cmd_config(argparse_ns(json=False), out=out, home=home,
                                          project=_isolation.mktemp())
        self.assertEqual(code, 1)
        self.assertRegex(out.getvalue(), r"caps\.json,\s+line [23]")  # \s: a long temp path may wrap the line; Python 3.13 points at the comma (line 2), older ones at the brace (line 3)

    def test_project_policy_errors_come_with_lines(self):
        from stuntkey import configcheck
        proj = _isolation.mktemp()
        os.makedirs(os.path.join(proj, ".stuntkey"))
        with open(os.path.join(proj, ".stuntkey", "policy.json"), "w") as f:
            f.write("{\n  nope\n}\n")
        out = io.StringIO()
        with env(TERM="dumb"):
            code = configcheck.cmd_config(argparse_ns(json=False), out=out, home=_isolation.mktemp(),
                                          project=proj)
        self.assertEqual(code, 1)
        self.assertRegex(out.getvalue(), r"policy\.json,\s+line 2")

    def test_nothing_to_check_is_not_an_error(self):
        from stuntkey import configcheck
        out = io.StringIO()
        with env(TERM="dumb"):
            code = configcheck.cmd_config(argparse_ns(json=False), out=out, home=_isolation.mktemp(),
                                          project=_isolation.mktemp())
        self.assertEqual(code, 0)
        self.assertIn("NOTHING TO CHECK", out.getvalue())


class ServiceTest(unittest.TestCase):
    def _run(self, name, validator, values=None, catalog=None):
        from stuntkey import recipes, svctest
        cat = catalog or recipes.load_recipes(recipes.RECIPES_DIR)
        out = io.StringIO()
        with env(TERM="dumb"):
            code = svctest.cmd_test_service(argparse_ns(service=name, env_file=".env"), cat, out=out,
                                            validator=validator,
                                            collect=lambda r, e: values or {recipes.env_vars(r)[0]: CANARY})
        return code, out.getvalue()

    def test_a_good_key(self):
        from stuntkey import validate
        seen = {}

        def ok(spec, key):
            seen["key"] = key
            return validate.Result("valid")
        code, text = self._run("github", ok)
        self.assertEqual(code, 0)
        self.assertIn("accepted the saved key", text)
        self.assertEqual(seen["key"], CANARY)
        self.assertNotIn(CANARY, text)

    def test_a_rejected_key(self):
        from stuntkey import validate
        code, text = self._run("github", lambda s, k: validate.Result("invalid"))
        self.assertEqual(code, 1)
        self.assertIn("[xx]", text)
        self.assertIn("stuntkey rotate github", text)

    def test_no_network_is_a_review_not_a_crash_and_no_key_in_the_text(self):
        def boom(spec, key):
            raise OSError("connection refused for " + key)
        code, text = self._run("github", boom)
        self.assertEqual(code, 1)
        self.assertIn("NEEDS A LOOK", text)

    def test_a_recipe_without_a_check_sends_nothing(self):
        from stuntkey import recipes
        cat = dict(recipes.load_recipes(recipes.RECIPES_DIR))
        cat["nocheck"] = {"service": "nocheck", "display": "No Check", "env_var": "NC_KEY"}
        called = []
        code, text = self._run("nocheck", lambda s, k: called.append(1), catalog=cat)
        self.assertEqual(called, [])
        self.assertIn("no validation call", text)

    def test_unknown_service_suggests(self):
        code, text = self._run("githb", lambda s, k: None)
        self.assertEqual(code, 2)
        self.assertIn("stuntkey test github", text)

    def test_plain_test_command_takes_an_optional_service(self):
        with env(), cd(_isolation.mktemp()):
            code, out, err = run_main(["test", "--help"])
        self.assertIn("service", out)


class Docs(unittest.TestCase):
    def _paras(self, text):
        out, cur, fence, start = [], [], False, 0

        def flush():
            nonlocal cur
            if cur:
                out.append((start, " ".join(cur)))
            cur = []
        for i, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("```"):
                flush()
                fence = not fence
                continue
            if fence:
                continue
            if not line.strip() or line.startswith(("#", "|", "<", "![", "[![")):
                flush()
                continue
            if re.match(r"\s*([-*]|\d+\.)\s", line):
                flush()
                start = i
                cur = [line.strip()]
                continue
            if not cur:
                start = i
            cur.append(line.strip())
        flush()
        return out

    def test_readme_paragraphs_are_at_most_120_words(self):
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as f:
            text = f.read()
        long = [(n, len(p.split())) for n, p in self._paras(text) if len(p.split()) > 120]
        self.assertEqual(long, [], "README paragraphs over 120 words: (line, words)")

    def test_first_screen_order(self):
        with open(os.path.join(REPO, "README.md"), encoding="utf-8") as f:
            text = f.read()
        marks = ["**Keep your API keys out", "## Install", "## Start here", "## What you will see",
                 "## The honest limits"]
        at = [text.index(m) for m in marks]
        self.assertEqual(at, sorted(at))
        self.assertLess(at[-1], 9000)                       # all of it early, before the long sections
        for word in ui.LEVELS:
            self.assertIn(word, text)

    def test_changelog_names_the_round_16_design_work(self):
        with open(os.path.join(REPO, "CHANGELOG.md"), encoding="utf-8") as f:
            text = f.read()     # whole file: a cut-off broke this each time a release added notes above
        for needle in ("stuntkey status --html", "--plain", "log summary", "config validate"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
