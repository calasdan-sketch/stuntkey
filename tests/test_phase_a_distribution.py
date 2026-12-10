"""Phase A (2026-12-10): the stand-alone program and start-up speed.

The stand-alone program is stuntkey packed with its own Python (PyInstaller),
so `sys.executable` is stuntkey itself and nothing may be started as
`python -m stuntkey`. Also here: `status` asks the other `stuntkey` on PATH for
its version once a day, not on every run; `status` asks the keychain once per
run; and the network libraries load only when a call goes out.

Every test runs in a throwaway home with only made-up values.
"""
import importlib.util
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

import _isolation  # noqa: F401
import test_r14_ux as r14
from stuntkey import agentsetup, clients, fixcmd, hook

REPO = _isolation.REPO
EXE = os.path.abspath(os.path.join(os.sep, "opt", "stuntkey", "stuntkey"))


def _load_build():
    path = os.path.join(REPO, "packaging", "binary", "build.py")
    spec = importlib.util.spec_from_file_location("stuntkey_binary_build", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _frozen():
    return mock.patch.multiple(sys, frozen=True, executable=EXE, create=True)


class StandAloneProgramStartsItself(unittest.TestCase):
    def test_a_normal_install_is_not_frozen_and_keeps_its_python_flags(self):
        self.assertFalse(clients.frozen())
        self.assertEqual(clients.self_args()[0] in ("-m",) or clients.self_args()[0].endswith(".pyz"), True)
        self.assertIn(clients.python_flags(), (["-P"], ["-I"]))
        self.assertEqual(clients.python_exe(), sys.executable)

    def test_frozen_has_no_python_flags_and_no_dash_m(self):
        with _frozen():
            self.assertTrue(clients.frozen())
            self.assertEqual(clients.self_args(), [])
            self.assertEqual(clients.python_flags(), [])

    def test_frozen_app_entry_is_the_program_then_mcp(self):
        with _frozen():
            entry = clients.server_entry(keychain_ok=True)
            agent = agentsetup.server_entry("cursor", True)
        self.assertEqual(entry, {"command": EXE, "args": ["mcp", "--default-store", "keychain"]})
        self.assertEqual(agent["command"], EXE)
        self.assertEqual(agent["args"][0], "mcp")

    def test_frozen_hook_command_is_the_program_by_full_path(self):
        with _frozen(), mock.patch.object(hook.shutil, "which", lambda name: None):
            self.assertEqual(hook.hook_argv(), [EXE, "hook", "check"])

    def test_frozen_practice_programs_use_a_python_found_on_the_computer(self):
        with _frozen(), mock.patch("shutil.which", lambda name: "/usr/bin/" + name):
            self.assertEqual(clients.python_exe(), "/usr/bin/python3")
        with _frozen(), mock.patch("shutil.which", lambda name: None):
            self.assertEqual(clients.python_exe(), EXE)        # the caller's "could not start" path


class HookPathSurvivesAnUpgrade(unittest.TestCase):
    """A package manager keeps a link on PATH that points at the current version."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.real = os.path.join(self.tmp, "Cellar", "0.9.8", "stuntkey")
        os.makedirs(os.path.dirname(self.real))
        with open(self.real, "w") as f:
            f.write("x")
        self.link = os.path.join(self.tmp, "bin", "stuntkey")
        os.makedirs(os.path.dirname(self.link))

    def test_the_link_on_path_is_written_when_it_points_at_this_program(self):
        try:
            os.symlink(self.real, self.link)
        except (OSError, NotImplementedError):
            self.skipTest("this account cannot make links")
        with mock.patch.object(sys, "executable", self.real):
            self.assertEqual(hook._frozen_program(which=lambda n: self.link), self.link)

    def test_a_different_program_on_path_is_not_trusted(self):
        other = os.path.join(self.tmp, "bin", "other")
        with open(other, "w") as f:
            f.write("y")
        with mock.patch.object(sys, "executable", self.real):
            self.assertEqual(hook._frozen_program(which=lambda n: other), self.real)
            self.assertEqual(hook._frozen_program(which=lambda n: None), self.real)


class StatusRemembersTheOtherProgramsVersion(r14.Home):
    def _exe(self):
        path = os.path.join(self.home, "old-stuntkey.exe")
        with open(path, "w") as f:
            f.write("program")
        return path

    def test_what_it_said_is_remembered_for_a_day(self):
        exe = self._exe()
        self.assertIsNone(fixcmd._remembered_version(exe))
        fixcmd._remember_version(exe, "stuntkey 0.9.3", now=1000.0)
        self.assertEqual(fixcmd._remembered_version(exe, now=1000.0 + 3600), "stuntkey 0.9.3")
        self.assertIsNone(fixcmd._remembered_version(exe, now=1000.0 + fixcmd.STALE_CACHE_SECONDS + 1))
        self.assertIsNone(fixcmd._remembered_version(exe, now=999.0))      # a clock set back

    def test_a_changed_program_is_asked_again(self):
        exe = self._exe()
        fixcmd._remember_version(exe, "stuntkey 0.9.3", now=1000.0)
        with open(exe, "w") as f:
            f.write("a newer, longer program")
        self.assertIsNone(fixcmd._remembered_version(exe, now=1001.0))

    def test_a_damaged_note_means_ask_again_never_a_crash(self):
        exe = self._exe()
        os.makedirs(os.path.dirname(fixcmd._stale_cache_path()), exist_ok=True)
        with open(fixcmd._stale_cache_path(), "w") as f:
            f.write("{not json")
        self.assertIsNone(fixcmd._remembered_version(exe))
        fixcmd._remember_version(os.path.join(self.home, "missing.exe"), "x")   # no file: no crash

    def test_the_program_is_started_once_then_the_note_is_used(self):
        exe = self._exe()
        done = mock.Mock(stdout=b"stuntkey 0.0.1\n")
        with mock.patch.object(sys, "argv", ["something-else"]), \
                mock.patch("shutil.which", lambda name: exe), \
                mock.patch("subprocess.run", return_value=done) as run:
            first = fixcmd.stale_program_warning(practice=False)
            second = fixcmd.stale_program_warning(practice=False)
        self.assertIn("0.0.1", first)
        self.assertEqual(first, second)
        self.assertEqual(run.call_count, 1)


class StatusAsksTheKeychainOncePerRun(r14.Home):
    def test_one_look_per_catalog_inside_collect_and_a_fresh_look_outside(self):
        from stuntkey import recipes, remote
        catalog = recipes.load_recipes()
        real = remote.collect_values
        with mock.patch.object(remote, "collect_values", side_effect=real) as looked:
            fixcmd.collect(catalog)
            inside = looked.call_count
        self.assertIsNone(fixcmd._PLACES_MEMO)                 # switched off again afterwards
        with mock.patch.object(remote, "collect_values", side_effect=real) as looked:
            fixcmd.key_places_full(catalog)
            one_pass = looked.call_count
            fixcmd.key_places_full(catalog)
            self.assertEqual(looked.call_count, 2 * one_pass)  # no memory between separate calls
        self.assertLessEqual(inside, one_pass)

    def test_a_remembered_answer_is_a_copy(self):
        from stuntkey import recipes
        catalog = recipes.load_recipes()
        fixcmd._PLACES_MEMO = {}
        try:
            first = fixcmd.key_places_full(catalog)
            first["safe"].append("made-up")
            self.assertNotIn("made-up", fixcmd.key_places_full(catalog)["safe"])
        finally:
            fixcmd._PLACES_MEMO = None


class NetworkLibrariesLoadOnFirstUse(unittest.TestCase):
    def test_importing_the_broker_does_not_load_them(self):
        code = ("import sys, stuntkey.broker as b; "
                "print([m for m in ('ssl', 'http.client', 'urllib.request', 'stuntkey.validate') "
                "if m in sys.modules]); "
                "print(b._Pinned.__mro__[1].__name__, 'http.client' in sys.modules)")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, cwd=REPO,
                             env=dict(os.environ, PYTHONPATH=REPO), timeout=120)
        lines = out.stdout.decode().split("\n")
        self.assertEqual(lines[0].strip(), "[]", out.stderr.decode()[-400:])
        self.assertEqual(lines[1].strip(), "HTTPSConnection True")


class BuildNamesAndPacks(unittest.TestCase):
    def setUp(self):
        self.build = _load_build()

    def test_one_name_per_supported_computer(self):
        v = self.build.version()
        want = {("Windows", "AMD64"): f"stuntkey-{v}-windows-x64.zip",
                ("Darwin", "arm64"): f"stuntkey-{v}-macos-arm64.tar.gz",
                ("Darwin", "x86_64"): f"stuntkey-{v}-macos-x64.tar.gz",
                ("Linux", "x86_64"): f"stuntkey-{v}-linux-x64.tar.gz",
                ("Linux", "aarch64"): f"stuntkey-{v}-linux-arm64.tar.gz"}
        for (system, machine), name in want.items():
            self.assertEqual(self.build.asset_name(system, machine), name)
        with self.assertRaises(SystemExit):
            self.build.asset_name("Linux", "riscv64")

    def test_the_archive_holds_one_folder_named_stuntkey(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "built")
            os.makedirs(os.path.join(folder, "_internal"))
            for rel in ("stuntkey", os.path.join("_internal", "lib.bin")):
                with open(os.path.join(folder, rel), "w") as f:
                    f.write("x")
            z = os.path.join(tmp, "a.zip")
            t = os.path.join(tmp, "a.tar.gz")
            self.build.pack(folder, z)
            self.build.pack(folder, t)
            with zipfile.ZipFile(z) as zf:
                znames = {n.replace("\\", "/") for n in zf.namelist()}
            with tarfile.open(t) as tf:
                tnames = {m.name for m in tf.getmembers() if m.isfile()}
        self.assertEqual(znames, {"stuntkey/stuntkey", "stuntkey/_internal/lib.bin"})
        self.assertEqual(tnames, {"stuntkey/stuntkey", "stuntkey/_internal/lib.bin"})


class HomebrewAndScoopAreFilledFromTheRelease(unittest.TestCase):
    PLATFORMS = ("macos-arm64", "macos-x64", "linux-arm64", "linux-x64", "windows-x64")

    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "make_release_phase_a", os.path.join(REPO, "packaging", "make_release.py"))
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.version = _load_build().version()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def _sums(self, platforms):
        path = os.path.join(self.tmp, "SHA256SUMS")
        with open(path, "w", encoding="utf-8") as f:
            f.write("%s  stuntkey-%s.tar.gz\n" % ("f" * 64, self.version))      # the sdist: not ours
            for i, p in enumerate(platforms):
                ext = "zip" if p.startswith("windows") else "tar.gz"
                f.write("%s  stuntkey-%s-%s.%s\n" % (("%x" % (i + 1)) * 64, self.version, p, ext))
        return path

    def test_every_hash_and_the_version_are_filled(self):
        import json
        formula, scoop, *winget = self.mod.fill_package_managers(self._sums(self.PLATFORMS), self.tmp)
        installer = [p for p in winget if p.endswith("installer.yaml")][0]
        with open(installer, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("InstallerSha256: " + "5" * 64, text)
        self.assertIn("stuntkey-%s-windows-x64.zip" % self.version, text)
        self.assertIn("RelativeFilePath: stuntkey\\stuntkey.exe", text)   # winget refuses a .cmd
        with open(formula, encoding="utf-8") as f:
            ruby = f.read()
        with open(scoop, encoding="utf-8") as f:
            data = json.load(f)
        self.assertNotIn("REPLACE_", ruby.split("class Stuntkey")[1])
        self.assertIn('version "%s"' % self.version, ruby)
        for i, p in enumerate(self.PLATFORMS[:4]):
            self.assertIn('sha256 "%s"' % (("%x" % (i + 1)) * 64), ruby)
            self.assertIn("-%s.tar.gz" % p, ruby)
        self.assertEqual(data["version"], self.version)
        self.assertEqual(data["architecture"]["64bit"]["hash"], "5" * 64)
        self.assertTrue(data["architecture"]["64bit"]["url"].endswith(
            "/v%s/stuntkey-%s-windows-x64.zip" % (self.version, self.version)))

    def test_a_missing_file_stops_it(self):
        with self.assertRaises(ValueError):
            self.mod.fill_package_managers(self._sums(self.PLATFORMS[:3]), self.tmp)

    def test_the_templates_and_the_workflow_name_what_the_build_names(self):
        build = _load_build()
        with open(os.path.join(REPO, "packaging", "homebrew", "stuntkey.rb"), encoding="utf-8") as f:
            ruby = f.read()
        with open(os.path.join(REPO, "packaging", "scoop", "stuntkey.json"), encoding="utf-8") as f:
            scoop = f.read()
        v = self.version
        for system, machine in (("Darwin", "arm64"), ("Darwin", "x86_64"),
                                ("Linux", "aarch64"), ("Linux", "x86_64")):
            tail = build.asset_name(system, machine).replace(f"stuntkey-{v}", "")
            self.assertIn("stuntkey-#{version}" + tail, ruby)
        self.assertIn(build.asset_name("Windows", "AMD64").replace(v, "REPLACE_VERSION"), scoop)
        flows = os.path.join(REPO, ".github", "workflows")
        if not os.path.exists(os.path.join(flows, "binaries.yml")):
            self.skipTest("the sdist does not carry .github")
        wants = {"binaries.yml": ("packaging/binary/build.py", "workflow_call", "macos-15,",
                                  "macos-15-intel", "ubuntu-22.04-arm", "windows-latest"),
                 "release.yml": ("uses: ./.github/workflows/binaries.yml",
                                 "needs: [test, build, binaries]", "pattern: binary-*"),
                 "ci.yml": ("uses: ./.github/workflows/binaries.yml",)}
        for name, needles in wants.items():
            with open(os.path.join(flows, name), encoding="utf-8") as f:
                text = f.read()
            for needle in needles:
                self.assertIn(needle, text, name + ": " + needle)


if __name__ == "__main__":
    unittest.main()
