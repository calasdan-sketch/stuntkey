"""Stopping or steering a shell an AI started must never be refused by the hook.

Dan asked for this: a person (or the agent on the person's behalf) has to be able to stop a
runaway program at any time. These are the commands and tools used for that."""
import json
import os
import unittest

import _isolation
from stuntkey import hook

CONTROL = [
    "kill 1234", "kill -9 1234", "kill -TERM -1234", "kill %1", "pkill -f 'npm run dev'", "killall node",
    "jobs", "fg %1", "bg %1", "disown -a", "wait", "exit",
    "taskkill /PID 1234 /F", "taskkill /IM node.exe /F /T",
    "Stop-Process -Id 1234 -Force", "Get-Process node | Stop-Process",
    "tmux kill-session -t agent", "tmux send-keys -t agent C-c", "screen -X -S agent quit",
    "fuser -k 3000/tcp", "lsof -i :3000", "ps aux", "docker stop web", "docker kill web",
    "systemctl --user stop agent", "pkill -f stuntkey",
]
TOOLS = [("KillShell", {"shell_id": "bash_1"}), ("KillBash", {"shell_id": "bash_1"}),
         ("TaskStop", {"task_id": "t1"}), ("BashOutput", {"bash_id": "bash_1"}),
         ("PowerShell", {"command": "Stop-Process -Name node"})]


class HumanControlOfAgentShells(unittest.TestCase):
    def setUp(self):
        self.proj = _isolation.mktemp()
        with open(os.path.join(self.proj, ".env"), "w") as f:       # a project that holds a key file
            f.write("OPENAI_API_KEY=sk-" + "x" * 40 + "\n")

    def refused(self, tool, inp):
        _code, out = hook._check(json.dumps({"tool_name": tool, "tool_input": inp, "cwd": self.proj,
                                             "hook_event_name": "PreToolUse"}))
        return bool(out) and '"permissionDecision": "deny"' in out

    def test_stop_and_steer_commands_pass(self):
        for cmd in CONTROL:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.refused("Bash", {"command": cmd}), cmd)

    def test_stop_tools_pass(self):
        for tool, inp in TOOLS:
            with self.subTest(tool=tool):
                self.assertFalse(self.refused(tool, inp), tool)


if __name__ == "__main__":
    unittest.main()
