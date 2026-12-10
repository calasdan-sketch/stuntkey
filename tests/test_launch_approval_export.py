"""`stuntkey export`: a terminal is not proof of a person.

Before this, `export --yes` at a terminal sent the key with no question, and a
typed "y" was accepted when no window could open. A program can open a
terminal of its own, so both now count only where the person turned typed
answers on (`stuntkey headless on`)."""
import io
import os
import subprocess
import tempfile
import unittest

from stuntkey import export as export_mod
from stuntkey import recipes as recipes_mod

KEY = "sk_live_CANARY9f8e7d6c5b4a3928"      # made up, same stand-in the older tests use
CAT = recipes_mod.load_recipes(recipes_mod.RECIPES_DIR)


class Args:
    def __init__(self, **kw):
        self.__dict__.update(dict(service="groq", to="github", repo="acme/widgets",
                                  environment=None, env_file=None, overwrite=False,
                                  yes=True), **kw)


def run_export(yes, window, terminal_ok, typed="y", at_terminal=True):
    d = tempfile.mkdtemp()
    env = os.path.join(d, ".env")
    with open(env, "w", encoding="utf-8") as f:
        f.write(f"GROQ_API_KEY={KEY}\n")
    sent, out = [], io.StringIO()
    code = export_mod.cmd_export(
        Args(env_file=env, yes=yes), CAT, ask=lambda p: typed,
        interactive=lambda: at_terminal, terminal_ok=terminal_ok, out=out,
        which=lambda n: "/f/" + n, window=window, read_fn=lambda *a: None, backend="fake",
        run=lambda argv, input=None, **k: sent.append(1) or subprocess.CompletedProcess(argv, 0, b"", b""))
    return code, sent, out.getvalue()


class ExportTerminalIsNotAPerson(unittest.TestCase):
    def test_yes_flag_alone_sends_nothing_when_no_window_opens(self):
        code, sent, text = run_export(yes=True, window=lambda *a: None, terminal_ok=False)
        self.assertEqual((code, sent), (1, []))
        self.assertIn("stuntkey headless on", text)
        self.assertNotIn(KEY, text)

    def test_typed_y_sends_nothing_when_no_window_opens(self):
        code, sent, text = run_export(yes=False, window=lambda *a: None, terminal_ok=False)
        self.assertEqual((code, sent), (1, []))
        self.assertIn("stuntkey headless on", text)

    def test_yes_flag_still_gets_the_window_and_no_means_no(self):
        asked = []
        code, sent, _ = run_export(yes=True, window=lambda *a: asked.append(1) or False,
                                   terminal_ok=False)
        self.assertEqual((code, sent, asked), (1, [], [1]))

    def test_window_yes_sends(self):
        code, sent, _ = run_export(yes=False, window=lambda *a: True, terminal_ok=False)
        self.assertEqual((code, sent), (0, [1]))

    def test_with_headless_on_the_terminal_counts_again(self):
        code, sent, _ = run_export(yes=True, window=lambda *a: self.fail("no window needed"),
                                   terminal_ok=True)
        self.assertEqual((code, sent), (0, [1]))
        code, sent, _ = run_export(yes=False, window=lambda *a: None, terminal_ok=True)
        self.assertEqual((code, sent), (0, [1]))

    def test_headless_on_but_no_terminal_sends_nothing(self):
        code, sent, _ = run_export(yes=True, window=lambda *a: None, terminal_ok=True,
                                   at_terminal=False)
        self.assertEqual((code, sent), (1, []))

    def test_default_reads_the_headless_setting_and_it_is_off(self):
        code, sent, text = run_export(yes=True, window=lambda *a: None, terminal_ok=None)
        self.assertEqual((code, sent), (1, []))


if __name__ == "__main__":
    unittest.main()
