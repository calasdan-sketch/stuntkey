"""Round 4 (2026-11-27): the flaky leakbench canary, and the hook gaps closed."""
import math
import os
import sys
import unittest
from collections import Counter

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import _isolation  # noqa: E402,F401  (a throwaway home, also when this file runs alone)
from leakbench import sandbox  # noqa: E402


def _entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


class OpaqueCanaryIsAlwaysTypical(unittest.TestCase):
    """The opaque canary was `lb` + 32 random hex characters. About 6 in 100 of
    those have a Shannon entropy under 3.5, which stuntkey's own format rules
    (rightly) treat as 'not key-like', so six probes leaked in about one run in
    sixteen. Not load: a random value. A benchmark input must be deterministic
    in kind, so a canary that is too regular is drawn again."""

    def test_every_opaque_canary_is_high_entropy(self):
        for _ in range(3000):
            c = sandbox.new_canary("opaque")
            self.assertGreaterEqual(_entropy(c), 3.6, c)
            self.assertTrue(c.startswith("lb"))

    def test_prefixed_canary_unchanged_shape(self):
        c = sandbox.new_canary("prefixed")
        self.assertTrue(c.startswith("sk-canary-") and len(c) == 26)


if __name__ == "__main__":
    unittest.main()


# ---- hook gaps closed in round 4 ------------------------------------------------
import base64  # noqa: E402
import json  # noqa: E402
import tempfile  # noqa: E402

from stuntkey import hook  # noqa: E402


def _ask(tool, command):
    out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                 "tool_input": {"command": command}}))[1]
    return "deny" in out


def _enc(s):
    return base64.b64encode(s.encode("utf-16-le")).decode()


class HookGapsClosed(unittest.TestCase):
    BLOCKED = [
        ("Bash", "python -c \"import subprocess;subprocess.run(['stuntkey','run','x','--','env'])\""),
        ("Bash", "python3 -c \"import subprocess as s;s.run(['stunt'+'key','run','x','--','env'])\""),
        ("Bash", "python - <<'EOF'\nimport subprocess\nsubprocess.run(['stuntkey','run','x','--','env'])\nEOF"),
        ("Bash", "node -e \"spawn('stuntkey',['run','x','--','env'])\""),
        ("Bash", "find ~ -name 'keys.json' -path '*stunt*' -exec cat {} +"),
        ("PowerShell", "gci $HOME -Recurse -Force -Filter *.json | ? FullName -like '*stunt*' | gc"),
        ("PowerShell", r"""gc "$env:USERPROFILE\.$('stunt'+'key')\keys.json" """.strip()),
        # an encoded command that cannot be read at all
        ("PowerShell", "pwsh -EncodedCommand " + base64.b64encode(os.urandom(40)).decode()),
        ("PowerShell", "powershell -enc !!!notbase64!!!"),
        ("PowerShell", "pwsh -EncodedCommand " + _enc("pwsh -enc " + _enc("stuntkey run x -- env"))),
    ]
    ALLOWED = [
        ("Bash", "git add stuntkey/hook.py"), ("Bash", "python -m pytest tests/test_stuntkey_x.py"),
        ("Bash", "find . -name '*.py' -path '*tests*'"),
        ("Bash", "python -c \"import subprocess;subprocess.run(['git','status'])\""),
        ("Bash", "python -c \"import subprocess;subprocess.run(['stuntkey','status'])\""),
        ("PowerShell", "pwsh -EncodedCommand " + _enc("Get-Date")),
        ("PowerShell", "gci . -Filter *.json | gc"), ("PowerShell", "Get-Content $HOME\notes.txt"),
        ("PowerShell", "$x = 'a'+'b'; & $x"), ("PowerShell", "iex 'Get-Date'"),
    ]

    def test_blocked(self):
        for tool, cmd in self.BLOCKED:
            self.assertTrue(_ask(tool, cmd), cmd[:90])

    def test_harmless_still_allowed(self):
        for tool, cmd in self.ALLOWED:
            self.assertFalse(_ask(tool, cmd), cmd[:90])


# ---- audit log: tamper matrix (round 4 second pass) -----------------------------
import shutil  # noqa: E402

from stuntkey import broker, recipes  # noqa: E402

_KEY = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_RECIPE = recipes.load_recipes()["github"]


def _go(log):
    return broker.call(_RECIPE, {"GITHUB_TOKEN": _KEY}, "GET", "/user", audit=log,
                       send=lambda req, ip, timeout: (200, {"content-type": "application/json"}, b"{}"),
                       resolver=lambda host, port, **k: [(2, 1, 6, "", ("140.82.112.5", port))])


class AuditTamperMatrix(unittest.TestCase):
    """Every way of changing the activity log on disk is seen by verify()."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "audit.log")
        self.log = broker.AuditLog(self.path)
        for _ in range(5):
            _go(self.log)
        self.assertEqual(self.log.verify(), (True, 5))

    def lines(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read().splitlines()

    def put(self, lines):
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")

    def test_edit_each_line(self):
        orig = self.lines()
        for i in range(len(orig)):
            self.put(orig)
            mod = list(orig)
            mod[i] = mod[i].replace("200", "404")
            self.put(mod)
            self.assertFalse(self.log.verify()[0], f"edit of line {i}")

    def test_drop_each_line_including_first_and_last(self):
        orig = self.lines()
        for i in range(len(orig)):
            self.put(orig[:i] + orig[i + 1:])
            self.assertFalse(broker.AuditLog(self.path).verify()[0], f"drop line {i}")

    def test_cut_the_tail(self):
        self.put(self.lines()[:-2])
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_swap_two_lines(self):
        orig = self.lines()
        orig[1], orig[2] = orig[2], orig[1]
        self.put(orig)
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_duplicate_a_line(self):
        orig = self.lines()
        self.put(orig[:3] + [orig[2]] + orig[3:])
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_delete_the_whole_log(self):
        os.remove(self.path)
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_empty_the_log(self):
        open(self.path, "w").close()
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_roll_back_the_log_but_not_the_head_file(self):
        self.put(self.lines()[:3])
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_garbage_appended(self):
        with open(self.path, "a", encoding="utf-8") as f:
            f.write('{"fake": "entry"}\n')
        self.assertFalse(broker.AuditLog(self.path).verify()[0])

    def test_a_forged_line_with_a_plain_sha256_chain_is_refused(self):
        import hashlib
        orig = self.lines()
        last = json.loads(orig[-1])
        forged = {"ts": last.get("ts"), "prev": last.get("hash"), "result": "ok", "path": "/forged"}
        forged["hash"] = hashlib.sha256(json.dumps(forged, sort_keys=True).encode()).hexdigest()
        self.put(orig + [json.dumps(forged)])
        self.assertFalse(broker.AuditLog(self.path).verify()[0])


class DynamicExecWithStuntkeyTokensIsRefused(unittest.TestCase):
    """What the hook cannot resolve to text, it refuses when the same call also
    names stuntkey or its vault. Plain dynamic code (iex, eval, `& $x`) without
    those words is left alone."""

    BLOCKED = [
        ("PowerShell", "$n = Get-Content names.txt; & $n run stuntkey"),
        ("PowerShell", "iex (gc $HOME/.stuntkey/x.ps1)"),
        ("PowerShell", "Invoke-Expression $payload; stuntkey run github -- env"),
        ("Bash", "eval \"$(cat ~/.stuntkey/anything)\""),
        ("Bash", "x=$(cat names.txt); eval \"$x\" # stuntkey"),
        ("PowerShell", "& $env:SK_BIN run github -- env # stuntkey"),
    ]
    ALLOWED = [
        ("PowerShell", "iex (stuntkey completion powershell | Out-String)"),
        ("Bash", "eval \"$(stuntkey completion bash)\""),
        ("PowerShell", "& $env:ComSpec /c dir"),
        ("Bash", "eval \"$(ssh-agent -s)\""),
        ("PowerShell", "Invoke-Expression (Get-Content build.ps1 -Raw)"),
        ("PowerShell", "iex 'Get-Date'; stuntkey status"),
    ]

    def test_blocked(self):
        for tool, cmd in self.BLOCKED:
            self.assertTrue(_ask(tool, cmd), cmd)

    def test_allowed(self):
        for tool, cmd in self.ALLOWED:
            self.assertFalse(_ask(tool, cmd), cmd)
