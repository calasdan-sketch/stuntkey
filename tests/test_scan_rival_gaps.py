"""Found by running the open-source Pipelock scanner on the same made-up keys (2026-11-30): a Telegram bot token was not recognised.
Every key below is built from pieces so this file holds no key-shaped text."""

import unittest

import _isolation  # noqa: F401
from stuntkey import recipes as recipes_mod
from stuntkey import scan as scan_mod

CATALOG = recipes_mod.load_recipes(recipes_mod.RECIPES_DIR)
BODY = "H3kQ9xZ" + "w2Lm8Np1Qr4St7Uv0Wx3Yb5Dc6Ef"          # 34 chars after the "AA"
TG = "7123456789:" + "AA" + BODY[:33]


def found(text, name="x.env"):
    return scan_mod.scan_text(text, name, scan_mod.build_rules(CATALOG), CATALOG)


class TelegramBotToken(unittest.TestCase):
    def test_env_assignment_and_code(self):
        for text in (f"TELEGRAM_BOT_TOKEN={TG}\n", f'bot = telebot.TeleBot("{TG}")\n', f"token: {TG}\n"):
            f = found(text)
            self.assertEqual(len(f), 1, text)
            self.assertIn("Telegram", f[0].provider_name)
            self.assertEqual(f[0].confidence, "known")
            self.assertFalse(f[0].can_validate)
            self.assertNotIn(TG, f[0].redacted)

    def test_inside_a_bot_api_url(self):
        f = found(f"curl https://api.telegram.org/bot{TG}/getMe\n")
        self.assertEqual(len(f), 1)
        self.assertIn("Telegram", f[0].provider_name)

    def test_lookalikes_are_not_flagged(self):
        for text in ("12:34:56 AA the log line\n",                       # a time
                     "id = 7123456789:AAshort\n",                        # too short
                     f"x{TG}\n"):                                        # glued to a word
            self.assertFalse([f for f in found(text) if "Telegram" in f.provider_name], text)


if __name__ == "__main__":
    unittest.main()
