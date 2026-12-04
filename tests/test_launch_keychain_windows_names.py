"""Windows Credential Manager: one entry per service AND variable.

Up to 0.9.8 the entry was named "stuntkey:<service>" only, so the second value
of a two-value service (aws, twilio, paypal, ebay, spotify) overwrote the first
and both names read back the last value. Now it is "stuntkey:<service>/<VAR>";
an entry under the old name is read only for the variable it was saved for, and
moved. No real Credential Manager, no real HOME: advapi32 is a dict.
"""

import io
import os
import types
import unittest
from contextlib import redirect_stderr
from unittest import mock

import _isolation  # noqa: F401  (throw-away HOME for the whole run)
from stuntkey import keychain, migrate, recipes, scrub

WIN = keychain.WINDOWS
ID, SECRET = "AKIA-FAKE-ID-0000000001", "fake/secret+value/0000000000000002"
NOT_FOUND = 1168


def fake_ctypes():
    """The real ctypes plus an `advapi32` that keeps entries in `vault`:
    {TargetName: (UserName, blob)}."""
    import ctypes
    import ctypes.wintypes  # noqa: F401
    vault: dict = {}
    keep: list = []
    refs: list = []

    class Advapi32:
        @staticmethod
        def CredWriteW(cred_ref, flags):
            cred = refs[-1]
            vault[cred.TargetName] = (
                cred.UserName,
                ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize))
            return 1

        @staticmethod
        def CredReadW(target, ctype, flags, pcred_ref):
            if target not in vault:
                return 0
            pcred = refs[-1]
            cred = pcred._type_()
            user, blob = vault[target]
            buf = ctypes.create_string_buffer(blob, len(blob))
            cred.TargetName, cred.UserName = target, user
            cred.CredentialBlobSize = len(blob)
            cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
            keep.extend([buf, cred])
            pcred.contents = cred
            return 1

        @staticmethod
        def CredFree(p):
            return None

        @staticmethod
        def CredDeleteW(target, ctype, flags):
            return 1 if vault.pop(target, None) is not None else 0

    ct = types.SimpleNamespace(
        Structure=ctypes.Structure, POINTER=ctypes.POINTER, c_ubyte=ctypes.c_ubyte,
        c_void_p=ctypes.c_void_p, create_string_buffer=ctypes.create_string_buffer,
        cast=ctypes.cast, string_at=ctypes.string_at, wintypes=ctypes.wintypes,
        windll=types.SimpleNamespace(advapi32=Advapi32),
        GetLastError=lambda: NOT_FOUND)

    def byref(obj):
        refs.append(obj)
        return ctypes.byref(obj)

    ct.byref = byref
    ct.vault = vault
    return ct


def old_entry(ct, service, var, value, prefix="stuntkey"):
    """An entry the way 0.9.8 and earlier wrote it."""
    ct.vault[f"{prefix}:{service}"] = (var, value.encode("utf-16-le"))


class Base(unittest.TestCase):
    def setUp(self):
        self.ct = fake_ctypes()
        fp = os.path.join(_isolation.mktemp(), "fp.json")
        for p in (mock.patch.dict(os.environ, {"STUNTKEY_KEYCHAIN": ""}),
                  mock.patch.object(scrub, "fingerprint_path", lambda: fp),
                  mock.patch.object(migrate, "had_oathkey", lambda: False),
                  mock.patch.dict(keychain._resave, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        keychain._resave_told.clear()

    def store(self, service, var, value):
        return keychain.store(service, var, value, WIN, ctypes_mod=self.ct)

    def read(self, service, var):
        with redirect_stderr(io.StringIO()) as err:
            got = keychain.read(service, var, WIN, ctypes_mod=self.ct)
        self.said = err.getvalue()
        return got

    def delete(self, service, var):
        return keychain.delete(service, var, WIN, ctypes_mod=self.ct)


class TwoValuesOfOneService(Base):
    def test_each_value_reads_back_as_itself(self):
        self.store("aws", "AWS_ACCESS_KEY_ID", ID)
        self.store("aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.assertEqual(self.read("aws", "AWS_ACCESS_KEY_ID"), ID)
        self.assertEqual(self.read("aws", "AWS_SECRET_ACCESS_KEY"), SECRET)
        self.assertEqual(sorted(self.ct.vault),
                         ["stuntkey:aws/AWS_ACCESS_KEY_ID",
                          "stuntkey:aws/AWS_SECRET_ACCESS_KEY"])

    def test_every_two_value_recipe_keeps_both(self):
        catalog = recipes.load_recipes()
        seen = 0
        for slug in ("aws", "twilio", "paypal", "ebay", "spotify"):
            names = recipes.env_vars(catalog[slug])
            self.assertGreaterEqual(len(names), 2, slug)
            for i, var in enumerate(names):
                self.store(slug, var, f"fake-{slug}-{i}")
            for i, var in enumerate(names):
                self.assertEqual(self.read(slug, var), f"fake-{slug}-{i}", (slug, var))
                seen += 1
        self.assertGreaterEqual(seen, 10)

    def test_the_name_holds_service_and_variable(self):
        self.assertEqual(keychain.windows_target("aws", "AWS_ACCESS_KEY_ID"),
                         "stuntkey:aws/AWS_ACCESS_KEY_ID")
        self.assertEqual(keychain.target_name("aws"), "stuntkey:aws")   # macOS -s, unchanged

    def test_deleting_one_value_leaves_the_other(self):
        self.store("aws", "AWS_ACCESS_KEY_ID", ID)
        self.store("aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.assertTrue(self.delete("aws", "AWS_ACCESS_KEY_ID"))
        self.assertIsNone(self.read("aws", "AWS_ACCESS_KEY_ID"))
        self.assertEqual(self.read("aws", "AWS_SECRET_ACCESS_KEY"), SECRET)
        self.assertFalse(self.delete("aws", "AWS_ACCESS_KEY_ID"))      # nothing left to remove


class AnEntrySavedByAnOlderVersion(Base):
    def test_it_is_read_for_its_own_variable_and_moved(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", SECRET)
        self.assertEqual(self.read("acme", "ACME_API_KEY"), SECRET)
        self.assertEqual(list(self.ct.vault), ["stuntkey:acme/ACME_API_KEY"])
        user, blob = self.ct.vault["stuntkey:acme/ACME_API_KEY"]
        self.assertEqual((user, blob.decode("utf-16-le")), ("ACME_API_KEY", SECRET))
        self.assertEqual(self.read("acme", "ACME_API_KEY"), SECRET)     # and again, from the new name
        self.assertEqual(self.said, "")

    def test_it_is_never_handed_out_under_another_variable(self):
        # what 0.9.8 left behind for aws: one entry, holding the value saved last
        old_entry(self.ct, "aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.assertIsNone(self.read("aws", "AWS_ACCESS_KEY_ID"))
        self.assertIn("stuntkey:aws", self.ct.vault)                    # left for its owner
        self.assertNotIn("stuntkey:aws/AWS_ACCESS_KEY_ID", self.ct.vault)
        self.assertEqual(self.read("aws", "AWS_SECRET_ACCESS_KEY"), SECRET)
        self.assertEqual(list(self.ct.vault), ["stuntkey:aws/AWS_SECRET_ACCESS_KEY"])

    def test_the_person_is_told_which_value_to_save_again_once(self):
        old_entry(self.ct, "aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.read("aws", "AWS_ACCESS_KEY_ID")
        self.assertIn("AWS_ACCESS_KEY_ID", self.said)
        self.assertIn("`stuntkey get aws`", self.said)
        self.assertNotIn(SECRET, self.said)
        self.assertNotIn("CredRead", self.said)
        self.read("aws", "AWS_ACCESS_KEY_ID")
        self.assertEqual(self.said, "")                                  # once per run
        with self.assertRaises(keychain.KeychainError) as cm:
            keychain.gather(recipes.load_recipes()["aws"], WIN,
                            lambda s, v, b: keychain.read(s, v, b, ctypes_mod=self.ct))
        self.assertIn("Save it again: `stuntkey get aws`", str(cm.exception))
        # saving it again ends the matter
        self.store("aws", "AWS_ACCESS_KEY_ID", ID)
        self.assertEqual(keychain.resave_note("aws", "AWS_ACCESS_KEY_ID"), "")
        self.assertEqual(self.read("aws", "AWS_ACCESS_KEY_ID"), ID)

    def test_an_entry_with_no_variable_name_is_not_guessed_at(self):
        self.ct.vault["stuntkey:acme"] = (None, SECRET.encode("utf-16-le"))
        self.assertIsNone(self.read("acme", "ACME_API_KEY"))

    def test_the_new_name_wins_over_an_old_one(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", "old-value-000000")
        self.ct.vault["stuntkey:acme/ACME_API_KEY"] = ("ACME_API_KEY",
                                                       SECRET.encode("utf-16-le"))
        self.assertEqual(self.read("acme", "ACME_API_KEY"), SECRET)

    def test_saving_again_removes_this_variables_old_copy_only(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", "old-value-000000")
        self.store("acme", "ACME_API_KEY", SECRET)
        self.assertEqual(list(self.ct.vault), ["stuntkey:acme/ACME_API_KEY"])
        old_entry(self.ct, "aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.store("aws", "AWS_ACCESS_KEY_ID", ID)
        self.assertIn("stuntkey:aws", self.ct.vault)

    def test_a_move_that_cannot_be_written_still_gives_the_key(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", SECRET)
        self.ct.windll.advapi32.CredWriteW = staticmethod(lambda *a: 0)
        self.assertEqual(self.read("acme", "ACME_API_KEY"), SECRET)
        self.assertEqual(list(self.ct.vault), ["stuntkey:acme"])        # not removed unmoved


class DeleteRemovesBothNames(Base):
    def test_new_and_old_are_both_gone(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", "old-value-000000")
        self.ct.vault["stuntkey:acme/ACME_API_KEY"] = ("ACME_API_KEY",
                                                       SECRET.encode("utf-16-le"))
        self.assertTrue(self.delete("acme", "ACME_API_KEY"))
        self.assertEqual(self.ct.vault, {})
        self.assertIsNone(self.read("acme", "ACME_API_KEY"))

    def test_only_an_old_one(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", SECRET)
        self.assertTrue(self.delete("acme", "ACME_API_KEY"))
        self.assertEqual(self.ct.vault, {})

    def test_forgetting_every_variable_clears_a_collided_service(self):
        old_entry(self.ct, "aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.ct.vault["stuntkey:aws/AWS_ACCESS_KEY_ID"] = ("AWS_ACCESS_KEY_ID",
                                                           ID.encode("utf-16-le"))
        for var in recipes.env_vars(recipes.load_recipes()["aws"]):
            self.delete("aws", var)
        self.assertEqual(self.ct.vault, {})

    def test_the_other_values_old_entry_is_not_taken_with_it(self):
        old_entry(self.ct, "aws", "AWS_SECRET_ACCESS_KEY", SECRET)
        self.assertFalse(self.delete("aws", "AWS_ACCESS_KEY_ID"))
        self.assertIn("stuntkey:aws", self.ct.vault)

    def test_nothing_there_is_false(self):
        self.assertFalse(self.delete("acme", "ACME_API_KEY"))


class LongNames(Base):
    def test_a_long_service_and_variable_still_round_trip(self):
        service, var = "s" * 200, "V" * keychain.WINDOWS_MAX_USERNAME
        self.store(service, var, SECRET)
        self.assertEqual(self.read(service, var), SECRET)
        self.assertTrue(self.delete(service, var))

    def test_a_variable_name_that_is_too_long_is_refused_in_words(self):
        with self.assertRaises(keychain.KeychainError) as cm:
            self.store("acme", "V" * (keychain.WINDOWS_MAX_USERNAME + 1), SECRET)
        self.assertIn("variable name this long", str(cm.exception))
        self.assertEqual(self.ct.vault, {})

    def test_a_name_windows_cannot_hold_is_refused_in_words(self):
        with self.assertRaises(keychain.KeychainError) as cm:
            self.store("s" * keychain.WINDOWS_MAX_TARGET, "ACME_API_KEY", SECRET)
        self.assertIn("name this long", str(cm.exception))
        self.assertNotIn("CredWriteW", str(cm.exception))
        self.assertEqual(self.ct.vault, {})


class TheOathkeyNamesStillWork(Base):
    """0.8 wrote "oathkey:<service>" the same one-name way."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(migrate, "had_oathkey", lambda: True)
        p.start()
        self.addCleanup(p.stop)

    def test_read_falls_back_to_the_0_8_entry_for_its_own_variable(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", SECRET, prefix="oathkey")
        self.assertEqual(self.read("acme", "ACME_API_KEY"), SECRET)
        self.assertIn("oathkey:acme", self.ct.vault)        # `migrate` moves it, read does not
        self.assertEqual(keychain.read_legacy("acme", "ACME_API_KEY", WIN,
                                              ctypes_mod=self.ct), SECRET)
        self.assertIsNone(keychain.read_legacy("acme", "OTHER", WIN, ctypes_mod=self.ct))

    def test_delete_removes_the_0_8_entry_too(self):
        old_entry(self.ct, "acme", "ACME_API_KEY", SECRET, prefix="oathkey")
        self.store("acme", "ACME_API_KEY", SECRET)
        self.assertTrue(self.delete("acme", "ACME_API_KEY"))
        self.assertEqual(self.ct.vault, {})

    def test_migrate_copies_a_0_8_entry_to_the_new_name(self):
        old_entry(self.ct, "aws", "AWS_SECRET_ACCESS_KEY", SECRET, prefix="oathkey")
        real = keychain._windows
        with mock.patch.object(keychain, "_windows",
                               lambda op, s, a, k, ct=None, prefix="stuntkey":
                               real(op, s, a, k, self.ct, prefix)):
            out = io.StringIO()
            with redirect_stderr(io.StringIO()):
                code = migrate.migrate_keychain({"aws": recipes.load_recipes()["aws"]},
                                                remove_old=True, backend=WIN, out=out)
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(list(self.ct.vault), ["stuntkey:aws/AWS_SECRET_ACCESS_KEY"])
        self.assertIn("1 key(s) copied", out.getvalue())
        self.assertNotIn(SECRET, out.getvalue())


class TheSigningKeys(Base):
    """audit, ledger, session ... each ask for service "integrity" under their
    own variable name."""

    def key(self, purpose):
        real = keychain._windows
        with mock.patch.object(keychain, "_windows",
                               lambda op, s, a, k, ct=None, prefix="stuntkey":
                               real(op, s, a, k, self.ct, prefix)):
            return keychain._integrity_in_keychain(WIN, True, purpose)

    def test_a_new_install_gets_one_key_per_purpose(self):
        purposes = ("audit", "ledger", "session", "fingerprint", "recipes")
        keys = {p: self.key(p) for p in purposes}
        self.assertEqual(len(set(keys.values())), len(purposes))
        self.assertEqual(sorted(self.ct.vault),
                         sorted(f"stuntkey:integrity/{p.upper()}_HMAC_KEY" for p in purposes))
        for p in purposes:
            self.assertEqual(self.key(p), keys[p])          # and each stays what it was

    def test_an_upgraded_install_keeps_the_key_its_files_were_signed_with(self):
        # 0.9.8: every purpose read the one "stuntkey:integrity" entry, so all
        # files on that computer are signed with it. A fresh key per purpose
        # would make them look tampered with.
        shared = "ab" * 32
        old_entry(self.ct, "integrity", "AUDIT_HMAC_KEY", shared)
        for p in ("ledger", "audit", "session"):
            self.assertEqual(self.key(p), bytes.fromhex(shared), p)
        self.assertIn("stuntkey:integrity", self.ct.vault)   # kept for purposes not asked yet
        self.assertIn("stuntkey:integrity/LEDGER_HMAC_KEY", self.ct.vault)
        self.assertEqual(keychain._resave, {})


if __name__ == "__main__":
    unittest.main()
