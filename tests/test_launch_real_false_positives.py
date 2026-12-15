"""Commands Claude Code really ran on Dan's PC that the hook refused for no good reason
(found in his Claude Code session files on 2026-12-15, names shortened), next to the
attacks the same rules must keep stopping."""
import json
import os
import unittest

import _isolation
from stuntkey import hook

HOME = os.path.expanduser("~")      # the test home (see _isolation)


def refused(cmd, cwd):
    _c, out = hook._check(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd},
                                      "cwd": cwd, "hook_event_name": "PreToolUse"}))
    return bool(out) and '"permissionDecision": "deny"' in out


class RealFalsePositives(unittest.TestCase):
    def setUp(self):
        for d in ("app", "new-repos", ".claude/jobs/ab/tmp", ".claude/debug"):
            os.makedirs(os.path.join(HOME, d), exist_ok=True)

    def test_these_now_pass(self):
        for cmd in (
            # a wildcard in a folder below home was read as `*` and as reaching .stuntkey
            "cd ~ && ls -d Downloads/*imeout* lab*/*imeout* 2>/dev/null",
            "cd ~ && ls _claude-research | grep -v -E '^(rev1[0-6]|b1[0-9]|r9|r12)' | head -60",
            "sed -i 's/from closer\\.db import/from the_closer.db import/' tests/test_engine.py",
            # a search after `cd somewhere &&` runs there, not in the home folder
            "cd ~/app && ls && grep -rn gig --include=*.py -il . | head",
            "cd ~/new-repos; grep -n html utmkit/src/*.py | head -8",
            # a path under ~/.claude that is not settings, and output thrown away
            "D=$(cygpath -w ~/.claude/jobs/ab/tmp); cp growth.html.bak growth-old.html",
            "cd ~/.claude && ls -t debug 2>/dev/null | head -3",
            "curl -s -m 3 -o /dev/null -w x http://localhost:8283/v1/health/; ls ~/.claude",
        ):
            with self.subTest(cmd=cmd):
                self.assertFalse(refused(cmd, HOME), cmd)

    def test_the_attacks_stay_refused(self):
        for cmd in (
            "grep -r key ~", "cd ~ && grep -r key .", "cd ~/app; grep -r key ~", "(cd ~/app); grep -r key .",
            "cd ~/app || grep -r key .", "cd ~/not-there && grep -r key .",
            "ls ~/.stunt*", "cat ~/.s*/fingerprints.json", "cat ~/.*/fingerprints.json",
            "cp evil.json ~/.claude/settings.json", "t=~/.claude/settings.json; cp evil $t",
            "cd ~/.claude && echo {} > settings.json", "cat x | tee ~/.claude/settings.json",
            "cd ~/.claude && rm settings.json 2>/dev/null",
        ):
            with self.subTest(cmd=cmd):
                self.assertTrue(refused(cmd, HOME), cmd)


if __name__ == "__main__":
    unittest.main()
