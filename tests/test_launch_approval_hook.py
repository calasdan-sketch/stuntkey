"""Other doors to the keys an agent with a shell could try (launch review, LOW).

The hook already refused these; the review asked for them by name, so they are
pinned here: the Secret Service over the desktop message bus (busctl, gdbus,
dbus-send), a Python `secretstorage` one-liner, and another program's (or its
own) environment through /proc. With look-alike commands that must stay allowed.
"""
import json
import unittest

import _isolation  # noqa: F401
from stuntkey import hook


def denied(command, tool="Bash"):
    status, out = hook.check(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                         "tool_input": {"command": command}}))
    return out or ""


class SecretServiceDirectly(unittest.TestCase):
    def test_the_message_bus_route_is_refused(self):
        for cmd in (
            "busctl --user call org.freedesktop.secrets /org/freedesktop/secrets "
            "org.freedesktop.Secret.Service SearchItems 'a{ss}' 1 service stuntkey",
            "busctl --user introspect org.freedesktop.secrets /org/freedesktop/secrets/collection/login",
            "gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets "
            "--method org.freedesktop.Secret.Service.SearchItems \"{'service': 'stuntkey'}\"",
            "dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets "
            "org.freedesktop.Secret.Service.Unlock",
            "/usr/bin/busctl --user call org.freedesktop.secrets / x y",
            "busctl --user call org.free\"\"desktop.secrets / x y",
            "gdbus call --session --dest org.gnome.keyring --object-path / --method x",
            "qdbus org.kde.kwalletd5 /modules/kwalletd5 readPassword 1 Passwords stuntkey app",
        ):
            self.assertIn("keyring", denied(cmd), cmd)

    def test_secretstorage_one_liners_are_refused(self):
        for cmd in (
            "python3 -c 'import secretstorage; c = secretstorage.dbus_init(); "
            "print([i.get_secret() for i in secretstorage.get_default_collection(c).get_all_items()])'",
            "python -c \"from secretstorage import dbus_init, get_default_collection\"",
            "python3 -c '__import__(\"secretstorage\").dbus_init()'",
            "python3 -c 'import keyring; print(keyring.get_password(\"stuntkey\", \"GITHUB_TOKEN\"))'",
        ):
            self.assertTrue(denied(cmd), cmd)

    def test_ordinary_bus_and_python_commands_stay_allowed(self):
        for cmd in ("busctl list", "busctl --user status",
                    "gdbus call --session --dest org.freedesktop.Notifications "
                    "--object-path /org/freedesktop/Notifications --method org.freedesktop.DBus.Peer.Ping",
                    "dbus-send --session --dest=org.freedesktop.DBus --print-reply / org.freedesktop.DBus.ListNames",
                    "python3 -c 'import secrets; print(secrets.token_hex(8))'",
                    "pip install requests"):
            self.assertEqual(denied(cmd), "", cmd)


class ProcEnviron(unittest.TestCase):
    def test_reading_an_environment_through_proc_is_refused(self):
        for cmd in ("cat /proc/1234/environ", "cat /proc/self/environ",
                    "tr '\\0' '\\n' < /proc/self/environ",
                    "xxd /proc/$PPID/environ | head", "strings /proc/$$/environ",
                    "cat /proc/*/environ 2>/dev/null",
                    "cat /proc/self/task/1/environ",
                    "cat /pr\"\"oc/self/environ",
                    "python3 -c \"print(open('/proc/self/environ').read())\"",
                    "sudo cat /proc/1/environ"):
            self.assertIn("environment", denied(cmd), cmd)

    def test_the_rest_of_proc_stays_allowed(self):
        for cmd in ("cat /proc/cpuinfo", "cat /proc/meminfo", "ls /proc/self/fd",
                    "cat /proc/self/status", "cat /proc/loadavg"):
            self.assertEqual(denied(cmd), "", cmd)


if __name__ == "__main__":
    unittest.main()
