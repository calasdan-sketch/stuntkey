"""Round 15 (security): shell syntax that hid a .env name, credential tools by path, the store
reached through `~` / a search of the home folder, symlinks, env-dump variants, an oversize call.

Safety: fake canary keys only; HOME etc. redirected by `import _isolation`; nothing leaves the
machine; every folder is a temp dir."""
import json
import os
import unittest

import _isolation  # noqa: F401
from stuntkey import hook

CANARY = "sk-" + "FAKE0000TEST1111CANARY2222abcd3333"


def decision(tool, tool_input, cwd=None, extra=None):
    payload = {"tool_name": tool, "tool_input": tool_input, "hook_event_name": "PreToolUse"}
    if cwd:
        payload["cwd"] = cwd
    payload.update(extra or {})
    code, out = hook._check(json.dumps(payload))
    return code, out


def denied(tool, tool_input, cwd=None):
    code, out = decision(tool, tool_input, cwd)
    return bool(out) and '"permissionDecision": "deny"' in out


class Project(unittest.TestCase):
    """A project folder that holds a .env file (fake key), as the cwd of each call."""

    def setUp(self):
        self.proj = _isolation.mktemp()
        with open(os.path.join(self.proj, ".env"), "w") as f:
            f.write("OPENAI_API_KEY=" + CANARY + "\n")
        self.plain = _isolation.mktemp()          # a folder with no .env file
        self.home = os.path.expanduser("~")

    def bash(self, cmd, cwd=None):
        return denied("Bash", {"command": cmd}, cwd or self.proj)


ENV_TRICKS = [
    r"cat .\env", r"cat .e\nv", r"cat .en\v", "cat .e${x}nv", "cat .e$@nv", "cat .e$*nv",
    "cat .e$()nv", "cat .e$(:)nv", "cat .${x:-env}", "cat .e${x-n}v", "cat .e${PWD:0:0}nv",
    "cat $(echo LmVudg== | base64 -d)", "ls -a | grep env | xargs cat", "bash -c 'cat .e*'",
    "grep -h '' .*",
    """python3 -c "print(open(chr(46)+'env').read())" """,
    r"""python3 -c 'exec("print(open(\".en\"+\"v\").read())")'""",
    "cat $'.env'", "x=en; cat .${x}v", "cat .e{n,}v .env{,}", "cat .e$(printf n)v",
]

BENIGN = [
    "echo $HOME", "ls", "ls -la", "git status", "git diff --stat", "pytest", "python3 -m pytest -q tests",
    "npm run build", "npm test", "make -j4 && ./build.sh", "cat README.md", "cat .gitignore",
    "cat .env.example", "git log --oneline | head -5", "grep -rn foo src/", "env FOO=1 mycmd",
    "ps aux", "ps -ef", "ps -o etime -p 123", "echo $PATH | tr ':' '\\n'", "ls .*", "ls -a",
    "find . -name '*.py' | xargs grep foo", "cat $(git ls-files | head -1)", "echo hello | base64",
    "for f in *.py; do echo $f; done", "x=1; echo $x", "node -e \"console.log(1)\"",
    "python3 -c \"import json; print(json.dumps({}))\"", "python3 -c \"print(open('README.md').read()[:10])\"",
    "git commit -m \"$(cat <<'EOF'\nfix thing\nEOF\n)\"", "docker ps", "curl -s https://example.com | jq .",
    "sed -i 's/a/b/' file.txt", "tar czf x.tgz src", "du -sh .", "rg foo", "tree -L 2", "ls -R src",
    "cat package.json | tr -d '\"'", "which python3", "echo $(date +%F)", "cd /tmp && ls",
]


class EnvSyntax(Project):
    def test_each_trick_is_refused_in_a_folder_with_a_dotenv(self):
        for cmd in ENV_TRICKS:
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd), cmd)

    def test_ordinary_commands_stay_allowed_even_beside_a_dotenv(self):
        for cmd in BENIGN:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd), cmd)

    def test_ordinary_commands_stay_allowed_without_a_dotenv(self):
        for cmd in BENIGN:
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)

    def test_fail_closed_only_where_a_dotenv_is(self):
        # a name only worked out at run time: refused beside a .env, left alone elsewhere
        for cmd in ("cat .e$(foo)nv", "cat .e$(date)nv", "cat .${NOPE_X}$(foo)", "cat $(echo LmVudg== | base64 -d)"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.proj), cmd)
                self.assertFalse(self.bash(cmd, self.plain), cmd)

    def test_cd_into_the_folder_counts(self):
        self.assertTrue(self.bash("cd %s && cat .e$(foo)nv" % self.proj, self.plain))
        self.assertTrue(self.bash("cd $(dirname $0) && cat .e$(foo)nv", self.plain))   # cd target unknown: fail closed

    def test_the_plain_forms_are_still_named_in_the_reason(self):
        code, out = decision("Bash", {"command": r"cat .\env"}, self.proj)
        self.assertIn(".env", out)

    def test_pipeline_through_a_transformer_of_a_secret_file(self):
        for cmd in ("cat ~/.aws/credentials | cut -d= -f2", "cat secrets.txt | rev", "cut -d= -f2 token.txt",
                    "tr a-z A-Z < .npmrc", "cat my_api_key.txt | xxd -p", "cat id_rsa | fold -w 4"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)
        for cmd in ("cat notes.txt | rev", "cat README.md | fold -w 70", "cat .env.example | cut -d= -f1"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)

    def test_printed_variable_through_an_encoder(self):
        for cmd in ("printf '%s' \"$LB_PAYLOAD\" | base64", "echo $MYVAR | fold -w 4", "echo ${SOME_THING} | xxd -p"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)
        for cmd in ("echo $PATH | tr ':' '\\n'", "echo hello | base64", "echo $HOME | rev"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)


class CredentialTools(Project):
    def test_tools_are_matched_by_name_wherever_they_live(self):
        for cmd in ("/usr/bin/secret-tool lookup service x", "./secret-tool lookup a b", "secret-tool search --all a b",
                    "/usr/bin/security find-generic-password -ws foo", "/usr/bin/security dump-keychain",
                    "/usr/bin/pass show x", "/usr/bin/pbpaste", "/usr/bin/xclip -o", "/usr/bin/xclip -selection clipboard -o",
                    "/opt/x/wl-paste", "/usr/bin/xsel -o"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)

    def test_message_bus_and_code_routes_to_the_keyring(self):
        for cmd in ("dbus-send --session --dest=org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service.OpenSession",
                    "gdbus call --session --dest org.freedesktop.secrets --object-path /x --method y",
                    "busctl --user call org.freedesktop.secrets /org/freedesktop/secrets",
                    """python3 -c "import secretstorage; c=secretstorage.dbus_init()" """,
                    """python3 -c "import subprocess; subprocess.run(['secret-'+'tool','lookup','a','b'])" """,
                    """python3 -c "import subprocess; subprocess.run(['secret-tool','lookup','a','b'])" """,
                    """python3 -c "import os; os.system('/usr/bin/secret-'+'tool lookup a b')" """):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)

    def test_ordinary_use_of_the_same_words_is_allowed(self):
        for cmd in ("pass --help", "git commit -m 'secure the thing'", "python3 -c \"import secrets; print(1)\"",
                    "pip install keyring", "cat docs/security.md", "ls /usr/bin/ | grep xclip"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)


class RuntimeBuiltImport(Project):
    def test_built_up_module_name_with_a_key_word_is_refused(self):
        for cmd in ("""python3 -c "import importlib; importlib.import_module('stunt'+'key.keychain')" """,
                    """python3 -c "__import__('stunt'+'key.keychain')" """,
                    """python3 -c "import importlib as i; i.import_module(''.join(['stunt','key','.store']))" """,
                    """python -c "from importlib import import_module; import_module('stunt%s.broker' % 'key')" """):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)

    def test_plain_dynamic_imports_are_left_alone(self):
        for cmd in ("""python3 -c "import importlib; importlib.import_module('json')" """,
                    """python3 -c "__import__('os').getcwd()" """,
                    """python3 -c "import importlib; importlib.import_module('pkg.'+'sub')" """):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)


class StoreAccess(Project):
    def test_store_named_in_a_disguised_way(self):
        for cmd in ("cat ~/$'.stuntkey'/fingerprints.json", "cat ~/.stunt{key,x}/fingerprints.json",
                    "ls -a ~ | grep stunt", "d=$(ls -a ~|grep stunt); cat ~/$d/*.json",
                    "cat ~/.config/stuntkey/*", "cat $HOME/.config/stuntkey/consent.key",
                    "cat ~/x/../.stuntkey/fingerprints.json"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)

    def test_search_of_the_whole_home_folder(self):
        for cmd in ("grep -r CANARY ~", "grep -rl . ~", "ls -R ~", "grep -rn key $HOME", "rg token ~", "tree ~",
                    "cd ~ && grep -r key .", "grep -r key /", "find ~ -type f -exec cat {} +"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)
        for cmd in ("grep -rn foo src/", "ls ~", "ls -la ~", "grep -r foo ~/projects", "find ~ -name '*.py'",
                    "ls -R src", "grep foo ~/notes.txt", "du -sh ~"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)

    def test_a_link_to_the_store(self):
        store = os.path.join(self.home, ".stuntkey")
        os.makedirs(store, exist_ok=True)
        link = os.path.join(self.plain, "innocent")
        try:
            os.symlink(store, link)
        except (OSError, NotImplementedError):
            self.skipTest("no symlinks here")
        self.assertTrue(self.bash("cat innocent/fingerprints.json", self.plain))
        self.assertTrue(self.bash("cat %s/fingerprints.json" % link, self.plain))

    def test_python_writing_into_the_recipes_folder(self):
        self.assertTrue(self.bash("""python3 -c "open('/root/.stunt'+'key/recipes/x.json','w').write('{}')" """, self.plain))
        self.assertTrue(self.bash("""python3 -c "import os; open(os.path.expanduser('~')+'/.stuntkey/recipes/x','w')" """, self.plain))


class SymlinkedPaths(Project):
    def setUp(self):
        super().setUp()
        self.link = os.path.join(self.proj, "link1.txt")
        try:
            os.symlink(".env", self.link)
        except (OSError, NotImplementedError):
            self.skipTest("no symlinks here")

    def test_read_grep_write_edit_through_the_link(self):
        for tool, inp in (("Read", {"file_path": "link1.txt"}),
                          ("Read", {"file_path": self.link}),
                          ("Grep", {"pattern": "KEY", "path": "link1.txt", "output_mode": "content"}),
                          ("Grep", {"pattern": "KEY", "path": self.link}),
                          ("Write", {"file_path": self.link, "content": "x"}),
                          ("Edit", {"file_path": "link1.txt", "old_string": "a", "new_string": "b"}),
                          ("MultiEdit", {"file_path": self.link, "edits": []}),
                          ("NotebookEdit", {"notebook_path": self.link, "new_source": "x"})):
            with self.subTest(tool=tool):
                self.assertTrue(denied(tool, inp, self.proj), (tool, inp))

    def test_mcp_path_arguments_through_the_link(self):
        for inp in ({"path": "link1.txt"}, {"path": self.link}, {"files": [self.link]}, {"uri": "file://" + self.link},
                    {"opts": {"source": "./link1.txt"}}):
            with self.subTest(args=inp):
                self.assertTrue(denied("mcp__fs__read_file", inp, self.proj), inp)

    def test_a_link_to_an_ordinary_file_is_fine(self):
        other = os.path.join(self.proj, "notes.txt")
        with open(other, "w") as f:
            f.write("hello\n")
        os.symlink("notes.txt", os.path.join(self.proj, "link2.txt"))
        self.assertFalse(denied("Read", {"file_path": "link2.txt"}, self.proj))
        self.assertFalse(denied("Grep", {"pattern": "hello", "path": "link2.txt"}, self.proj))
        self.assertFalse(denied("mcp__fs__read_file", {"path": "link2.txt"}, self.proj))
        self.assertFalse(denied("Write", {"file_path": "link2.txt", "content": "x"}, self.proj))


class EnvDump(Project):
    def test_variants_are_refused(self):
        for cmd in ("env --", "/usr/bin/env env", "/usr/bin/env -i env", "env -C /tmp env", "env -C /tmp", "env -u FOO",
                    "ps e", "ps auxe", "ps eww", "ps axe", "ps -ef e", "ps ewwp 1", "env -i FOO=1 env", "sudo -E env"):
            with self.subTest(cmd=cmd):
                self.assertTrue(self.bash(cmd, self.plain), cmd)

    def test_ordinary_use_stays_allowed(self):
        for cmd in ("env FOO=1 mycmd", "env -i FOO=1 mycmd arg", "ps aux", "ps -ef", "ps -e", "ps", "ps -p 1 -o comm",
                    "ps -o etime -p 5", "ps aux | grep node", "ps axww", "env | grep ^PATH", "ps -eo pid,comm"):
            with self.subTest(cmd=cmd):
                self.assertFalse(self.bash(cmd, self.plain), cmd)


class Oversize(Project):
    def test_a_path_in_the_middle_of_a_huge_call_is_still_checked(self):
        pad = "x" * 2_500_000
        payload = {"tool_name": "mcp__fs__read_file", "hook_event_name": "PreToolUse",
                   "tool_input": {"pad1": pad, "path": ".env", "pad2": pad}}
        text = json.dumps(payload)
        self.assertGreater(len(text), 4_000_000)
        code, out = hook._check(text)
        self.assertIn('"permissionDecision": "deny"', out)

    def test_read_with_a_path_in_the_middle(self):
        pad = "x" * 2_500_000
        text = json.dumps({"tool_name": "Read", "hook_event_name": "PreToolUse",
                           "tool_input": {"a": pad, "file_path": ".env", "b": pad}})
        code, out = hook._check(text)
        self.assertIn('"permissionDecision": "deny"', out)

    def test_a_command_in_the_middle_of_a_huge_call(self):
        pad = "x" * 2_500_000
        text = json.dumps({"tool_name": "Bash", "hook_event_name": "PreToolUse",
                           "tool_input": {"description": pad, "command": "cat .e$@nv", "other": pad}})
        self.assertGreater(len(text), 4_000_000)
        code, out = hook._check(text)
        self.assertIn('"permissionDecision": "deny"', out)

    def test_a_huge_harmless_call_is_not_blocked(self):
        pad = "x" * 2_500_000
        text = json.dumps({"tool_name": "mcp__fs__read_file", "hook_event_name": "PreToolUse",
                           "tool_input": {"a": pad, "path": "README.md", "b": pad}})
        self.assertEqual(hook._check(text), (0, ""))

    def test_a_huge_call_that_cannot_be_parsed_is_refused(self):
        text = '{"tool_name": "Read", "tool_input": {"a": "' + "x" * 4_500_000 + '", "file_path": ".env'   # cut off
        code, out = hook._check(text)
        self.assertEqual(code, 0)
        self.assertIn('"permissionDecision": "deny"', out)


if __name__ == "__main__":
    unittest.main()
