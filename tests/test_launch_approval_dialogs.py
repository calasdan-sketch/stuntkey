"""The Linux permission window must not answer Yes to a stray Enter (launch review, MEDIUM).

approve.py's zenity call had no --default-cancel and its kdialog call was --yesno
(default button: Yes). A person typing in another window when the pop-up appears
would approve with the next Enter or space. Now: zenity --default-cancel, and
kdialog --warningyesno (whose default button is No). Nothing real is run here.
"""
import io
import os
import subprocess
import sys
import unittest
from unittest import mock

import _isolation  # noqa: F401
from stuntkey import approve


class Recorder:
    def __init__(self, codes=(0,), stderr=b""):
        self.calls, self.codes, self.stderr = [], list(codes), stderr

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        code = self.codes.pop(0) if len(self.codes) > 1 else self.codes[0]
        return subprocess.CompletedProcess(cmd, code, b"", self.stderr if code not in (0, 1) else b"")


@unittest.skipUnless(sys.platform.startswith("linux"), "the Linux pop-up")
class LinuxWindow(unittest.TestCase):
    def ask(self, have, run, env=None):
        env = {"DISPLAY": ":0"} if env is None else env
        tool = lambda *paths: next((p for p in paths if os.path.basename(p) in have), None)  # noqa: E731
        with mock.patch.object(approve.subprocess, "run", run), \
                mock.patch.object(approve, "_tool", tool), \
                mock.patch.object(approve, "_too_many_windows", lambda: False), \
                mock.patch.dict(os.environ, env), mock.patch("sys.stderr", io.StringIO()):
            for name in ("DISPLAY", "WAYLAND_DISPLAY", "STUNTKEY_NO_WINDOW"):
                if name not in env:
                    os.environ.pop(name, None)
            return approve.dialog("POST api.example.com/x")

    def test_zenity_defaults_to_cancel(self):
        run = Recorder([0])
        self.assertIs(self.ask({"zenity"}, run), True)
        argv = run.calls[0][0]
        self.assertEqual(argv[0], "/usr/bin/zenity")
        self.assertIn("--question", argv)
        self.assertIn("--default-cancel", argv)
        self.assertIn("--no-markup", argv)

    def test_kdialog_uses_the_form_whose_default_button_is_no(self):
        run = Recorder([0])
        self.assertIs(self.ask({"kdialog"}, run), True)
        argv = run.calls[0][0]
        self.assertEqual(argv[0], "/usr/bin/kdialog")
        self.assertIn("--warningyesno", argv)
        self.assertNotIn("--yesno", argv)
        self.assertIn("&lt;", self.argv_for("<b>x</b>"))            # markup is still spelled out

    def argv_for(self, text):
        return dict(approve.linux_window_commands(text))["kdialog"][1]

    def test_every_linux_window_has_no_as_its_default(self):
        cmds = dict(approve.linux_window_commands("x"))
        self.assertEqual(set(cmds), {"zenity", "kdialog"})
        self.assertIn("--default-cancel", cmds["zenity"])
        self.assertEqual(cmds["kdialog"][0], "--warningyesno")

    def test_no_and_closed_are_no(self):
        self.assertIs(self.ask({"zenity"}, Recorder([1])), False)
        self.assertIs(self.ask({"kdialog"}, Recorder([1])), False)
        self.assertIs(self.ask({"kdialog"}, Recorder([2])), False)

    def test_a_very_old_zenity_is_asked_again_without_the_flag(self):
        run = Recorder([255, 0], stderr=b"Unknown option --default-cancel\n")
        self.assertIs(self.ask({"zenity"}, run), True)
        self.assertEqual(len(run.calls), 2)
        self.assertNotIn("--default-cancel", run.calls[1][0])
        self.assertIn("--no-markup", run.calls[1][0])
        other = Recorder([255], stderr=b"Gtk-WARNING: cannot open display\n")
        self.assertIs(self.ask({"zenity"}, other), False)             # any other failure: no, once
        self.assertEqual(len(other.calls), 1)

    def test_no_display_named_means_no_window_and_nothing_is_run(self):
        run = Recorder([0])
        self.assertIsNone(self.ask({"zenity", "kdialog"}, run, env={}))
        self.assertEqual(run.calls, [])
        self.assertIs(self.ask({"zenity"}, Recorder([0]), env={"WAYLAND_DISPLAY": "wayland-0"}), True)

    def test_no_window_program_means_no_window(self):
        self.assertIsNone(self.ask(set(), Recorder([0])))

    def test_the_helper_never_gets_the_callers_path(self):
        run = Recorder([0])
        self.ask({"zenity"}, run, env={"DISPLAY": ":0", "LD_PRELOAD": "/tmp/evil.so"})
        env = run.calls[0][1]["env"]
        self.assertNotIn("LD_PRELOAD", env)
        self.assertEqual(env["PATH"], "/usr/bin:/bin")


if __name__ == "__main__":
    unittest.main()
