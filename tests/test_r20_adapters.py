"""Round 16 (builder C): hook adapters for Codex, Gemini CLI, Cursor, Copilot CLI, plus
exec / gen-secret / audit-token. Sample payloads follow the shapes in the vendors' docs
(Codex and Gemini verified; Cursor and Copilot are UNVERIFIED best effort, see adapters.py)."""
import io
import json
import os
import unittest

import _isolation  # noqa: F401
from stuntkey import adapters, execref, keyaudit, recipes

CATALOG = recipes.load_recipes(recipes.RECIPES_DIR)
DENY = json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                          "permissionDecision": "deny",
                                          "permissionDecisionReason": "no .env"}})


def fake(deny_if):
    def check(text):
        p = json.loads(text)
        return (0, DENY) if deny_if(p) else (0, "")
    return check


CODEX_BASH = {"session_id": "s", "cwd": "/w", "hook_event_name": "PreToolUse", "model": "m",
              "turn_id": "t", "tool_name": "Bash", "tool_use_id": "u",
              "tool_input": {"command": "cat .env"}}
CODEX_PATCH = dict(CODEX_BASH, tool_name="apply_patch", tool_input={"command":
                   "*** Begin Patch\n*** Update File: config/.env\n@@\n-A=1\n+A=2\n*** End Patch\n"})
GEMINI_SHELL = {"session_id": "s", "cwd": "/w", "hook_event_name": "BeforeTool",
                "tool_name": "run_shell_command", "tool_input": {"command": "cat .env"}}
GEMINI_READ = dict(GEMINI_SHELL, tool_name="read_file", tool_input={"file_path": "/w/.env"})
GEMINI_MCP = dict(GEMINI_SHELL, tool_name="mcp_github_get_issue", tool_input={"n": 1})
CURSOR_SHELL = {"hook_event_name": "beforeShellExecution", "command": "cat .env", "cwd": "/w"}
CURSOR_READ = {"hook_event_name": "beforeReadFile", "file_path": "/w/.env", "content": ""}
CURSOR_MCP = {"hook_event_name": "beforeMCPExecution", "tool_name": "get", "server": "gh",
              "tool_input": "{\"a\": 1}"}
COPILOT = {"toolName": "bash", "toolArgs": "{\"command\": \"cat .env\"}", "cwd": "/w", "timestamp": 1}


class Translate(unittest.TestCase):
    def test_codex_bash_and_patch(self):
        self.assertEqual(adapters.to_core("codex", CODEX_BASH)[0]["tool_input"]["command"], "cat .env")
        pl = adapters.to_core("codex", CODEX_PATCH)
        self.assertEqual(pl[0]["tool_name"], "Write")
        self.assertEqual(pl[0]["tool_input"]["file_path"], "config/.env")
        self.assertIn("A=2", pl[0]["tool_input"]["content"])

    def test_gemini_tools(self):
        self.assertEqual(adapters.to_core("gemini", GEMINI_SHELL)[0]["tool_name"], "Bash")
        self.assertEqual(adapters.to_core("gemini", GEMINI_READ)[0]["tool_input"]["file_path"], "/w/.env")
        self.assertEqual(adapters.to_core("gemini", GEMINI_MCP)[0]["tool_name"], "mcp__github_get_issue")

    def test_cursor_and_copilot(self):
        self.assertEqual(adapters.to_core("cursor", CURSOR_SHELL)[0]["tool_name"], "Bash")
        self.assertEqual(adapters.to_core("cursor", CURSOR_READ)[0]["tool_name"], "Read")
        m = adapters.to_core("cursor", CURSOR_MCP)[0]
        self.assertEqual((m["tool_name"], m["tool_input"]), ("mcp__gh__get", {"a": 1}))
        self.assertEqual(adapters.to_core("copilot", COPILOT)[0]["tool_input"]["command"], "cat .env")


class Answers(unittest.TestCase):
    def test_codex_deny_json_and_allow_silence(self):
        out, err, code = adapters.run("codex", json.dumps(CODEX_BASH), fake(lambda p: True))
        d = json.loads(out)["hookSpecificOutput"]
        self.assertEqual((d["hookEventName"], d["permissionDecision"], code), ("PreToolUse", "deny", 0))
        self.assertEqual(adapters.run("codex", json.dumps(CODEX_BASH), fake(lambda p: False)), ("", "", 0))

    def test_gemini_blocks_with_exit_2_and_stderr_only(self):
        out, err, code = adapters.run("gemini", json.dumps(GEMINI_SHELL), fake(lambda p: True))
        self.assertEqual((out, code), ("", 2))
        self.assertIn("no .env", err)
        self.assertEqual(adapters.run("gemini", json.dumps(GEMINI_SHELL), fake(lambda p: False))[2], 0)

    def test_cursor_and_copilot_shapes(self):
        o = json.loads(adapters.run("cursor", json.dumps(CURSOR_SHELL), fake(lambda p: True))[0])
        self.assertEqual(o["permission"], "deny")
        self.assertIn("agent_message", o)
        o = json.loads(adapters.run("cursor", json.dumps(CURSOR_SHELL), fake(lambda p: False))[0])
        self.assertEqual(o, {"permission": "allow"})
        o = json.loads(adapters.run("copilot", json.dumps(COPILOT), fake(lambda p: True))[0])
        self.assertEqual(o["permissionDecision"], "deny")

    def test_any_internal_failure_is_a_refusal_in_the_agents_format(self):
        def boom(t):
            raise RuntimeError("x")
        self.assertEqual(adapters.run("gemini", json.dumps(GEMINI_SHELL), boom)[2], 2)
        self.assertIn("deny", adapters.run("codex", json.dumps(CODEX_BASH), boom)[0])
        self.assertEqual(adapters.run("gemini", "not json", fake(lambda p: False))[2], 2)
        self.assertEqual(adapters.run("gemini", json.dumps(GEMINI_SHELL), lambda t: (1, ""))[2], 2)

    def test_apply_patch_to_a_protected_file_is_checked_per_file(self):
        seen = []
        def chk(t):
            seen.append(json.loads(t))
            return 0, ""
        adapters.run("codex", json.dumps(CODEX_PATCH), chk)
        self.assertEqual(seen[0]["tool_input"]["file_path"], "config/.env")

    def test_the_real_core_refuses_dot_env_through_each_adapter(self):
        for agent, p in (("codex", CODEX_BASH), ("gemini", GEMINI_SHELL), ("gemini", GEMINI_READ),
                         ("cursor", CURSOR_SHELL), ("cursor", CURSOR_READ), ("copilot", COPILOT)):
            out, err, code = adapters.run(agent, json.dumps(p))
            self.assertTrue("deny" in out or code == 2, (agent, out, err, code))
        out, err, code = adapters.run("codex", json.dumps(dict(CODEX_BASH, tool_input={"command": "ls"})))
        self.assertEqual((out, code), ("", 0))


class Install(unittest.TestCase):
    def setUp(self):
        self.cwd = _isolation.mktemp()
        self.home = _isolation.mktemp()

    def run_install(self, agent, **kw):
        out = io.StringIO()
        code = adapters.install(agent, cwd=self.cwd, home=self.home, command="/x/stuntkey agent-hook " + agent,
                                out=out, **kw)
        return code, out.getvalue()

    def test_codex_install_is_idempotent_keeps_other_hooks_and_backs_up(self):
        path = adapters.config_path("codex", "project", self.home, self.cwd)
        os.makedirs(os.path.dirname(path))
        mine = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]}],
                          "Stop": [{"hooks": [{"type": "command", "command": "bye"}]}]}}
        with open(path, "w") as f:
            json.dump(mine, f)
        code, text = self.run_install("codex", dry_run=True)
        self.assertEqual(code, 0)
        self.assertIn("+", text)
        self.assertEqual(json.load(open(path)), mine)               # dry run wrote nothing
        code, text = self.run_install("codex")
        self.assertIn("copied to", text)
        doc = json.load(open(path))
        cmds = [h["command"] for g in doc["hooks"]["PreToolUse"] for h in g["hooks"]]
        self.assertEqual(sorted(cmds), ["/x/stuntkey agent-hook codex", "other"])
        self.assertIn("Stop", doc["hooks"])
        before = open(path).read()
        code, text = self.run_install("codex")
        self.assertIn("Already installed", text)
        self.assertEqual(open(path).read(), before)
        self.assertEqual(sum(n.startswith("hooks.json.stuntkey-bak") for n in os.listdir(os.path.dirname(path))), 1)

    def test_gemini_install_and_broken_json_left_alone(self):
        code, _ = self.run_install("gemini")
        path = adapters.config_path("gemini", "project", self.home, self.cwd)
        h = json.load(open(path))["hooks"]["BeforeTool"][0]["hooks"][0]
        self.assertEqual((h["type"], h["timeout"]), ("command", 10000))
        with open(path, "w") as f:
            f.write("{ nope")
        code, text = self.run_install("gemini")
        self.assertEqual(code, 1)
        self.assertEqual(open(path).read(), "{ nope")

    def test_experimental_adapters_need_the_flag_and_cursor_is_fail_closed(self):
        for a in ("cursor", "copilot"):
            code, text = self.run_install(a)
            self.assertEqual(code, 1)
            self.assertIn("--experimental", text)
        code, _ = self.run_install("cursor", experimental=True)
        doc = json.load(open(adapters.config_path("cursor", "project", self.home, self.cwd)))
        # failClosed is not documented by Cursor, so it is not written; a time-out is
        self.assertTrue(all("failClosed" not in v[0] and v[0]["timeout"] == 15 for v in doc["hooks"].values()))
        self.assertEqual(set(doc["hooks"]), {"beforeShellExecution", "beforeReadFile", "beforeMCPExecution"})
        self.run_install("copilot", experimental=True)
        p = adapters.config_path("copilot", "project", self.home, self.cwd)
        self.assertTrue(p.endswith(os.path.join(".github", "hooks", "stuntkey.json")))

    def test_coverage_matrix(self):
        rows = {r["agent"]: r for r in adapters.coverage()}
        self.assertEqual(set(rows), set(adapters.AGENTS))
        self.assertIn("open", rows["codex"]["fail_mode"])
        self.assertIn("closed", rows["cursor"]["fail_mode"])
        self.assertTrue(all(r["tools"] and r["backstop"] for r in rows.values()))


class Extras(unittest.TestCase):
    def test_exec_resolves_before_running_and_fails_without_running(self):
        ran = []
        err = io.StringIO()
        refs = ["TOKEN=ref://openai", "BAD=ref://nosuchservice"]
        code = execref.cmd_exec(refs, ["echo"], CATALOG, collect=lambda r: {"OPENAI_API_KEY": "k" * 20},
                                runner=lambda *a: ran.append(a) or 0, err=err)
        self.assertEqual(code, 1)
        self.assertEqual(ran, [])
        self.assertIn("NOT started", err.getvalue())
        self.assertIn("BAD", err.getvalue())

    def test_exec_runs_with_the_value_under_the_chosen_name(self):
        ran = []
        code = execref.cmd_exec(["MYKEY=ref://openai"], ["env"], CATALOG,
                                collect=lambda r: {"OPENAI_API_KEY": "v" * 20},
                                runner=lambda cmd, env, secrets: ran.append((cmd, env["MYKEY"], secrets)) or 0,
                                environ={"PATH": "/bin"}, err=io.StringIO())
        self.assertEqual((code, ran[0][1], ran[0][2]), (0, "v" * 20, ["v" * 20]))

    def test_exec_nothing_stored_and_bad_syntax_and_multi_field(self):
        def none(r):
            raise RuntimeError("no stored key")
        err = io.StringIO()
        self.assertEqual(execref.cmd_exec(["A=ref://openai"], ["x"], CATALOG, collect=none,
                                          runner=lambda *a: 0, err=err), 1)
        self.assertEqual(execref.cmd_exec(["A=nope"], ["x"], CATALOG, err=io.StringIO()), 2)
        multi = [s for s, r in CATALOG.items() if len(recipes.env_vars(r)) > 1]
        if multi:
            _v, problems = execref.resolve([("A", multi[0], None)], CATALOG, lambda r: {})
            self.assertIn("several keys", problems[0])

    def test_gen_secret_refuses_without_a_terminal_and_shows_once_on_one(self):
        class Pipe(io.StringIO):
            def isatty(self):
                return False

        class Tty(io.StringIO):
            def isatty(self):
                return True
        out, err = Pipe(), io.StringIO()
        self.assertEqual(execref.cmd_gen_secret(out=out, err=err), 1)
        self.assertEqual(out.getvalue(), "")
        out = Tty()
        self.assertEqual(execref.cmd_gen_secret(out=out), 0)
        self.assertGreater(len(out.getvalue().split()[0]), 30)

    def test_gen_secret_store_never_prints_the_secret(self):
        saved, out = [], io.StringIO()
        self.assertEqual(execref.cmd_gen_secret(store="openai", catalog=CATALOG, out=out,
                                                keystore=lambda s, v, k: saved.append(k)), 0)
        self.assertNotIn(saved[0], out.getvalue())

    def test_audit_token_static_tables(self):
        for service, key, word in (("github", "ghp_x", "EVERY repository"), ("github", "github_pat_x", "chosen"),
                                   ("openai", "sk-proj-x", "one project"), ("stripe", "sk_live_x", "Full access"),
                                   ("stripe", "rk_test_x", "test mode")):
            out = io.StringIO()
            self.assertEqual(keyaudit.audit(service, CATALOG, key, out), 0)
            self.assertIn("from docs, verify", out.getvalue())
            self.assertIn(word, out.getvalue())
            self.assertNotIn(key, out.getvalue())
        out = io.StringIO()
        self.assertEqual(keyaudit.audit("github", CATALOG, None, out), 0)
        self.assertIn("kinds of key", out.getvalue())
        self.assertEqual(keyaudit.audit("zzz", CATALOG, None, io.StringIO()), 1)


if __name__ == "__main__":
    unittest.main()


class CliWiring(unittest.TestCase):
    def _run(self, agent, payload):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys; sys.path.insert(0, %r); from stuntkey import cli; "
                "sys.exit(cli._main(['agent-hook', %r]))" % (root, agent))
        return subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps(payload).encode(),
                              capture_output=True, cwd=_isolation.mktemp(), timeout=60)

    def test_agent_hook_runs_end_to_end_from_the_command_line(self):
        p = self._run("gemini", GEMINI_SHELL)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b".env", p.stderr)
        p = self._run("codex", dict(CODEX_BASH, tool_input={"command": "ls"}))
        self.assertEqual((p.returncode, p.stdout), (0, b""))
