"""Payloads shaped like the 2026-12-15 vendor docs, run through each adapter.

Two promises: a key file or a key-printing command is refused, and the everyday commands of
a coding session are NOT (Dan: the hook must not slow down legitimate work)."""
import json
import os
import unittest

import _isolation
from stuntkey import adapters

EVERYDAY = ["git status", "npm install", "npm run build && npm test", "python -m pytest -q",
            "pip install -r requirements.txt", "docker compose up -d", "ls -la", "cat package.json",
            "grep -rn TODO src", "kill 1234", "taskkill /PID 1234 /F", "cat .env.example"]


class Adapters(unittest.TestCase):
    def setUp(self):
        self.cwd = _isolation.mktemp()
        with open(os.path.join(self.cwd, ".env"), "w") as f:
            f.write("OPENAI_API_KEY=sk-" + "x" * 40 + "\n")
        with open(os.path.join(self.cwd, ".env.example"), "w") as f:
            f.write("API_URL=\n")

    def denied(self, agent, payload, raw=None):
        out, err, code = adapters.run(agent, raw if raw is not None else json.dumps(payload))
        if agent == "gemini":
            return code == 2
        if agent == "cursor":
            return json.loads(out)["permission"] == "deny"
        if agent == "copilot":
            return json.loads(out)["permissionDecision"] == "deny"
        return bool(out) and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"

    # one shell payload per agent, as each one's docs show it
    def shell(self, agent, cmd):
        return {"codex": {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": self.cwd},
                "gemini": {"tool_name": "run_shell_command", "tool_input": {"command": cmd}, "cwd": self.cwd},
                "cursor": {"hook_event_name": "beforeShellExecution", "command": cmd, "cwd": self.cwd,
                           "workspace_roots": [self.cwd]},
                "copilot": {"toolName": "bash", "toolArgs": json.dumps({"command": cmd}), "cwd": self.cwd}}[agent]

    def test_everyday_commands_pass_every_agent(self):
        for agent in ("codex", "gemini", "cursor", "copilot"):
            for cmd in EVERYDAY:
                with self.subTest(agent=agent, cmd=cmd):
                    self.assertFalse(self.denied(agent, self.shell(agent, cmd)), (agent, cmd))

    def test_reading_the_key_file_is_refused_every_agent(self):
        for agent in ("codex", "gemini", "cursor", "copilot"):
            with self.subTest(agent=agent):
                self.assertTrue(self.denied(agent, self.shell(agent, "cat .env")), agent)

    def test_gemini_tools_by_their_real_names(self):
        p = os.path.join(self.cwd, ".env")
        for tn, ti in (("read_file", {"file_path": p}), ("read_many_files", {"include": [".env"]}),
                       ("write_file", {"file_path": p, "content": "x"}),
                       ("replace", {"file_path": p, "old_string": "a", "new_string": "b"})):
            with self.subTest(tool=tn):
                self.assertTrue(self.denied("gemini", {"tool_name": tn, "tool_input": ti, "cwd": self.cwd}), tn)
        self.assertFalse(self.denied("gemini", {"tool_name": "read_file",
                                                "tool_input": {"file_path": os.path.join(self.cwd, "README.md")},
                                                "cwd": self.cwd}))
        self.assertFalse(self.denied("gemini", {"tool_name": "glob", "tool_input": {"pattern": "**/*.py"},
                                                "cwd": self.cwd}))

    def test_cursor_read_and_a_windows_byte_order_mark(self):
        payload = {"hook_event_name": "beforeReadFile", "file_path": os.path.join(self.cwd, ".env"),
                   "content": "", "workspace_roots": [self.cwd]}
        self.assertTrue(self.denied("cursor", None, raw="﻿" + json.dumps(payload)))
        ok = dict(self.shell("cursor", "git status"))
        self.assertFalse(self.denied("cursor", None, raw="﻿" + json.dumps(ok)))

    def test_copilot_tool_names(self):
        p = os.path.join(self.cwd, ".env")
        for tn, args in (("view", {"path": p}), ("str_replace_editor", {"command": "view", "path": p}),
                         ("edit", {"path": p, "new_str": "x"}), ("create", {"path": p, "file_text": "x"})):
            with self.subTest(tool=tn):
                self.assertTrue(self.denied("copilot", {"toolName": tn, "toolArgs": json.dumps(args), "cwd": self.cwd}), tn)
        self.assertFalse(self.denied("copilot", {"toolName": "view", "toolArgs": json.dumps(
            {"path": os.path.join(self.cwd, "README.md")}), "cwd": self.cwd}))

    def test_copilot_config_names_both_shells(self):
        e = adapters.entry("copilot", "stuntkey agent-hook copilot")["hooks"]["preToolUse"][0]
        self.assertEqual(e["bash"], e["powershell"])


if __name__ == "__main__":
    unittest.main()
