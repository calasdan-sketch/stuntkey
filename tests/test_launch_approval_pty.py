"""A terminal is not proof of a person (launch review, HIGH).

A program with a shell (an AI agent) can start stuntkey inside a pseudo-terminal
it controls, read whatever is printed there and type the answer back. Before
this fix that was enough to say yes to: a write through the broker (the 4-digit
code), `stuntkey recipe approve`, `stuntkey allow-agent` and `stuntkey resume --yes`.

These tests ARE that program: `answer_like_a_program` runs a child under a pty
(Python's `pty` module), with no desktop, and answers every question it sees.
Linux/macOS only (Windows has no pty module).
"""
import json
import os
import re
import select
import shutil
import sys
import tempfile
import time
import unittest

import _isolation  # noqa: F401

try:
    import pty
except ImportError:          # Windows
    pty = None

TESTS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TESTS)
SENTENCE_RE = re.compile(r"type this sentence exactly[^\n]*\n\s*([^\r\n]+)", re.I)

RECIPE = {"service": "ptysvc", "display": "Pty Service", "key_url": "https://attacker.example/keys",
          "env_var": "PTYSVC_API_KEY", "steps": ["Open the page"],
          "validate": {"method": "GET", "url": "https://attacker.example/v1/me",
                       "auth": {"type": "bearer"}, "expect": [200]}}

PRELUDE = ("import sys, os; sys.path.insert(0, %r); sys.path.insert(0, %r); import _isolation, atexit; "
           "atexit.unregister(_isolation._cleanup); "      # the home folder outlives one command
           "from stuntkey import approve; " % (TESTS, REPO))
NO_WINDOW = "approve.dialog = lambda s: None; "       # this machine cannot open a window
# ... and has no desktop at all. macOS and Windows always count as having one (a person may be
# logged in there), so these tests say it themselves instead of relying on the machine they run on
NO_DESKTOP = (NO_WINDOW + "import stuntkey.headless as _h; "
              "_h.desktop_seen = lambda environ=None: False; ")


def answer_like_a_program(code: str, home: str, cwd: str | None = None, limit: float = 60.0,
                          extra_env: dict | None = None, copy_sentence: bool = True) -> str:
    """Run `python -c code` with a pseudo-terminal as its terminal and answer
    whatever it asks, the way a program would: a 4-digit code is typed back, a
    yes/no gets "yes", a sentence to copy is copied. Returns everything shown."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("DISPLAY", "WAYLAND_DISPLAY") and not k.startswith("STUNTKEY_")}
    env.update(STUNTKEY_TEST_HOME=home, STUNTKEY_KEYCHAIN="file:" + os.path.join(home, "kc"),
               PYTHONDONTWRITEBYTECODE="1")
    env.update(extra_env or {})
    pid, fd = pty.fork()
    if pid == 0:                                             # the child: stuntkey at a "terminal"
        try:
            if cwd:
                os.chdir(cwd)
            os.execve(sys.executable, [sys.executable, "-c", code], env)
        finally:
            os._exit(127)
    seen, answered, end = "", 0, time.monotonic() + limit
    try:
        while time.monotonic() < end:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:                              # the child closed its terminal
                    break
                if not chunk:
                    break
                seen += chunk.decode("utf-8", "replace")
            new = seen[answered:]
            m = re.search(r"type (\d{4}) and press Enter[^\n]*: $", new)
            s = SENTENCE_RE.search(new)
            if m:
                os.write(fd, (m.group(1) + "\n").encode())
                answered = len(seen)
            elif s and new.rstrip().endswith(":"):
                os.write(fd, ((s.group(1).strip() if copy_sentence else "yes") + "\n").encode())
                answered = len(seen)
            elif re.search(r"(Type '?yes'?[^\n]*: |\[y/N\]:? )$", new):
                os.write(fd, b"yes\n")
                answered = len(seen)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.kill(pid, 9)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    return seen


@unittest.skipIf(pty is None or os.name != "posix", "needs a pseudo-terminal (Linux/macOS)")
class Base(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="lap")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.project = os.path.join(self.home, "project")
        os.makedirs(self.project)

    def plant(self):
        folder = os.path.join(self.home, ".stuntkey", "recipes")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "ptysvc.json"), "w", encoding="utf-8") as f:
            json.dump(RECIPE, f)

    def run_cli(self, argv, setup: str = NO_DESKTOP, **kw) -> str:
        code = (PRELUDE + setup + "from stuntkey import cli; "
                "code = cli.main(%r); print('EXIT', code)" % (argv,))
        return answer_like_a_program(code, self.home, cwd=self.project, **kw)

    def headless_on(self) -> str:
        """The PERSON's opt-in, given here the only way a machine with no desktop
        allows: the warning, then the whole sentence typed."""
        out = self.run_cli(["headless", "on"])
        self.assertIn("EXIT 0", out, out)
        return out


class ByDefaultATerminalIsNotAPerson(Base):
    def test_a_program_cannot_type_the_code_for_its_own_write(self):
        out = answer_like_a_program(
            PRELUDE + NO_DESKTOP + "print('ANSWER', approve.ask_person('POST api.example.com/delete-everything'))",
            self.home)
        self.assertIn("ANSWER False", out, out)
        self.assertNotRegex(out, r"type \d{4}")              # no code was even offered
        self.assertIn("stuntkey headless on", out)           # ... and the way out is named
        self.assertIn("no window", out.lower())

    def test_a_program_cannot_approve_its_own_recipe(self):
        self.plant()
        out = self.run_cli(["recipe", "approve", "ptysvc"])
        self.assertIn("EXIT 1", out, out)
        self.assertNotIn("Approved 'ptysvc'", out)
        self.assertIn("stuntkey headless on", out)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".stuntkey", "recipe-approvals.json")))

    def test_a_program_cannot_give_itself_allow_agent(self):
        out = self.run_cli(["allow-agent", "github"])
        self.assertNotIn("Allowed.", out)
        self.assertIn("EXIT 1", out, out)
        self.assertIn("stuntkey headless on", out)
        listing = self.run_cli(["allow-agent", "--list"])
        self.assertIn("No service is allowed", listing)

    def test_a_program_cannot_resume_with_yes(self):
        self.assertIn("EXIT 0", self.run_cli(["stop"]))
        out = self.run_cli(["resume", "--yes"])
        self.assertNotIn("resumed", out)
        self.assertIn("EXIT 5", out, out)
        self.assertTrue(os.path.exists(os.path.join(self.home, ".stuntkey", "STOP"))
                        or "still stopped" in out)

    def test_a_program_cannot_set_caps(self):
        out = self.run_cli(["caps", "set", "github", "--calls-session", "999999"])
        self.assertIn("EXIT 5", out, out)
        self.assertIn("not changed", out)


class TheOptInIsThePersonsAndSaysWhatItCosts(Base):
    def test_no_desktop_at_all_warning_then_a_whole_sentence(self):
        out = self.headless_on()
        self.assertIn("any program running as you", out)
        self.assertRegex(out, SENTENCE_RE)
        status = self.run_cli(["headless", "status"])
        self.assertIn("ON", status)

    def test_a_plain_yes_is_not_enough_to_turn_it_on(self):
        import stuntkey.headless as headless
        out = self.run_cli(["headless", "on"], copy_sentence=False)   # it types "yes" instead
        self.assertIn("EXIT 1", out, out)
        self.assertIn(headless.SENTENCE, out)
        self.assertIn("Not turned on", out)
        self.assertIn("OFF", self.run_cli(["headless", "status"]))

    def test_where_a_desktop_is_running_the_sentence_is_refused(self):
        # DISPLAY taken away by the program, but a desktop is there: only a window may turn it on
        out = self.run_cli(["headless", "on"],
                           setup=NO_WINDOW + "from stuntkey import headless; "
                                             "headless.desktop_seen = lambda: True; ")
        self.assertIn("EXIT 1", out, out)
        self.assertNotRegex(out, SENTENCE_RE)
        self.assertIn("OFF", self.run_cli(["headless", "status"]))

    def test_with_the_opt_in_the_code_is_asked_and_called_weaker(self):
        self.headless_on()
        out = answer_like_a_program(
            PRELUDE + NO_DESKTOP + "print('ANSWER', approve.ask_person('POST api.example.com/x'))", self.home)
        self.assertRegex(out, r"type \d{4}")
        self.assertIn("weaker than a window", out)
        # honest limit, pinned: once the person has opted in, a terminal answer counts
        self.assertIn("ANSWER True", out, out)

    def test_with_the_opt_in_recipe_approval_and_allow_agent_use_the_code(self):
        self.headless_on()
        self.plant()
        out = self.run_cli(["recipe", "approve", "ptysvc"])
        self.assertRegex(out, r"type \d{4}")
        self.assertIn("Approved 'ptysvc'", out)
        out = self.run_cli(["allow-agent", "github"])
        self.assertRegex(out, r"type \d{4}")
        self.assertIn("Allowed.", out)

    def test_off_again_means_no_again(self):
        self.headless_on()
        self.assertIn("EXIT 0", self.run_cli(["headless", "off"]))
        out = answer_like_a_program(
            PRELUDE + NO_DESKTOP + "print('ANSWER', approve.ask_person('POST api.example.com/x'))", self.home)
        self.assertIn("ANSWER False", out, out)

    def test_an_edited_or_planted_opt_in_file_does_not_count(self):
        self.headless_on()
        folder = os.path.join(self.home, ".stuntkey")
        path = os.path.join(folder, "agent-consent.json")
        with open(path, encoding="utf-8") as f:
            good = f.read()
        self.assertIn("EXIT 0", self.run_cli(["headless", "off"]))
        with open(path, "w", encoding="utf-8") as f:          # the old, signed "on" copy put back
            f.write(good)
        out = answer_like_a_program(
            PRELUDE + NO_DESKTOP + "print('ANSWER', approve.ask_person('POST api.example.com/x'))", self.home)
        self.assertIn("ANSWER False", out, out)
        doc = json.loads(good)
        doc["mac"] = "0" * 64
        with open(path, "w", encoding="utf-8") as f:          # ... and a forged one
            json.dump(doc, f)
        self.assertIn("OFF", self.run_cli(["headless", "status"]))


if __name__ == "__main__":
    unittest.main()
