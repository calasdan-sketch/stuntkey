"""Round 21 accuracy: vendor key formats, BIP-39 phrases, WIF and xprv keys.
Every value is made by this file at run time from a seeded random generator;
none is a real key. Positives must be found (and never shown in full); decoys
(placeholders, wrong lengths, bad checksums, public test vectors) must not be.
Each case is its own test method, so a failure names the case."""
import hashlib
import random
import string
import unittest

import _isolation  # noqa: F401
from stuntkey import cryptokeys
from stuntkey import recipes as recipes_mod
from stuntkey import scan as scan_mod

CATALOG = recipes_mod.load_recipes(recipes_mod.RECIPES_DIR)
RULES = scan_mod.build_rules(CATALOG)
RNG = random.Random(20261201)
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
B64 = ALNUM + "+/"
URLSAFE = ALNUM + "-_"


def rnd(n, alphabet=ALNUM):
    return "".join(RNG.choice(alphabet) for _ in range(n))


def found(text, name="cfg.env"):
    return scan_mod.scan_text(text, name, RULES, CATALOG)


def b58check(payload: bytes) -> str:
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num = int.from_bytes(raw, "big")
    out = ""
    while num:
        num, r = divmod(num, 58)
        out = cryptokeys.B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def wif(compressed=True, version=0x80):
    body = bytes([version]) + bytes(RNG.getrandbits(8) for _ in range(32))
    return b58check(body + (b"\x01" if compressed else b""))


def xprv(version=b"\x04\x88\xad\xe4"):
    body = (version + b"\0" * 9 + bytes(RNG.getrandbits(8) for _ in range(32))
            + b"\0" + bytes(RNG.getrandbits(8) for _ in range(32)))
    assert len(body) == 78
    return b58check(body)


WORDS = sorted(cryptokeys.wordlist(), key=cryptokeys.wordlist().get)


def mnemonic(n):
    ent_bytes = (n * 11 - n // 3) // 8
    ent = bytes(RNG.getrandbits(8) for _ in range(ent_bytes))
    cs = n // 3
    bits = (int.from_bytes(ent, "big") << cs) | (hashlib.sha256(ent).digest()[0] >> (8 - cs))
    return " ".join(WORDS[(bits >> (11 * (n - 1 - i))) & 2047] for i in range(n))


def bad_mnemonic(n):
    while True:
        words = [RNG.choice(WORDS) for _ in range(n)]
        if not cryptokeys.phrase_is_valid(words):
            return " ".join(words)


# ------------------------------------------------------------------ the cases

# (id, line template with {k}, key maker, expected name fragment)
VENDOR_POSITIVE = [
    ("sentry_user", "SENTRY_AUTH_TOKEN={k}", lambda: "sntryu_" + rnd(64, HEX), "Sentry"),
    ("sentry_user_json", '{{"authToken": "{k}"}}', lambda: "sntryu_" + rnd(64, HEX), "Sentry"),
    ("sentry_org", "SENTRY_AUTH_TOKEN={k}", lambda: "sntrys_" + rnd(60, B64) + "_" + rnd(43, B64), "Sentry"),
    ("sentry_org_ini", "[auth]\ntoken={k}", lambda: "sntrys_" + rnd(100, B64) + "=_" + rnd(43, B64), "Sentry"),
    ("sentry_setup_code", "code {k}", lambda: "sntryc_" + rnd(40, B64) + "_" + rnd(43, B64), "Sentry"),
    ("cf_global", "CLOUDFLARE_API_KEY={k}", lambda: "cfk_" + rnd(40) + rnd(8), "Cloudflare"),
    ("cf_user", "CF_API_TOKEN={k}", lambda: "cfut_" + rnd(40) + rnd(8), "Cloudflare"),
    ("cf_account", "CF_API_TOKEN={k}", lambda: "cfat_" + rnd(40) + rnd(8), "Cloudflare"),
    ("cf_account_yaml", "token: {k}", lambda: "cfat_" + rnd(40) + rnd(6), "Cloudflare"),
    ("linear", "LINEAR_API_KEY={k}", lambda: "lin_api_" + rnd(40), "Linear"),
    ("linear_code", 'client = LinearClient("{k}")', lambda: "lin_api_" + rnd(40), "Linear"),
    ("do_pat", "DIGITALOCEAN_TOKEN={k}", lambda: "dop_v1_" + rnd(64, HEX), "DigitalOcean"),
    ("do_oauth", "token={k}", lambda: "doo_v1_" + rnd(64, HEX), "DigitalOcean"),
    ("do_refresh", "token={k}", lambda: "dor_v1_" + rnd(64, HEX), "DigitalOcean"),
    ("docker", "DOCKER_PASSWORD={k}", lambda: "dckr_pat_" + rnd(27, URLSAFE), "Docker"),
    ("docker_login", "docker login -u me -p {k}", lambda: "dckr_pat_" + rnd(30, URLSAFE), "Docker"),
    ("atlassian", "JIRA_API_TOKEN={k}", lambda: "ATATT3" + rnd(150, URLSAFE) + "=" + rnd(8, HEX).upper(), "Atlassian"),
    ("bitbucket", "BB_APP_PASSWORD={k}", lambda: "ATBB" + rnd(32, URLSAFE), "Bitbucket"),
    ("mailgun", "MAILGUN_API_KEY={k}", lambda: "key-" + rnd(32, HEX), "Mailgun"),
    ("sendgrid", "SENDGRID_API_KEY={k}", lambda: "SG." + rnd(22, URLSAFE) + "." + rnd(43, URLSAFE), "SendGrid"),
    ("hf", "HF_TOKEN={k}", lambda: "hf_" + rnd(34), "Hugging"),
    ("hf_code", 'login(token="{k}")', lambda: "hf_" + rnd(34), "Hugging"),
    ("npm", "//registry.npmjs.org/:_authToken={k}", lambda: "npm_" + rnd(36), "npm"),
    ("notion", "NOTION_TOKEN={k}", lambda: "ntn_" + rnd(46), "Notion"),
    ("supabase_secret", "SUPABASE_SECRET_KEY={k}", lambda: "sb_secret_" + rnd(30, URLSAFE), "Supabase"),
    ("supabase_pat", "SUPABASE_ACCESS_TOKEN={k}", lambda: "sbp_" + rnd(40, HEX), "Supabase"),
    ("vercel", "VERCEL_TOKEN={k}", lambda: "vcp_" + rnd(40, URLSAFE), "Vercel"),
]

VENDOR_DECOYS = [
    ("sentry_user_xs", "SENTRY_AUTH_TOKEN=sntryu_" + "x" * 64),
    ("sentry_user_short", "NOTE=sntryu_" + "a1b2c3d4" * 4),
    ("sentry_user_nonhex", "SENTRY_AUTH_TOKEN=sntryu_" + "g" * 32 + "h" * 32),
    ("sentry_org_placeholder", "token=sntrys_<your-org-token>_<padding>"),
    ("sentry_word", "# sntryu_ is the prefix of a personal token"),
    ("sentry_reserved_app", "id = sntrya_" + "ab12" * 16),
    ("cf_short", "CF=cfat_abc123"),
    ("cf_placeholder", "CF_API_TOKEN=cfat_" + "x" * 40),
    ("cf_your", "CF_API_TOKEN=cfut_YOUR_TOKEN_GOES_HERE_PLEASE_REPLACE_IT_NOW_OK"),
    ("cf_glued", "wordcfk_" + "Ab3" * 15),
    ("cf_ellipsis", "CF=cfk_..."),
    ("linear_short", "LINEAR_API_KEY=lin_api_abc"),
    ("linear_placeholder", "LINEAR_API_KEY=lin_api_" + "x" * 40),
    ("linear_example", "LINEAR_API_KEY=lin_api_example" + "0" * 20),
    ("do_xs", "DIGITALOCEAN_TOKEN=dop_v1_" + "0" * 64),
    ("do_short", "DIGITALOCEAN_TOKEN=dop_v1_abcdef"),
    ("do_nonhex", "DIGITALOCEAN_TOKEN=dop_v1_" + "z" * 64),
    ("docker_short", "DOCKER_PASSWORD=dckr_pat_short"),
    ("docker_placeholder", "DOCKER_PASSWORD=dckr_pat_<token>"),
    ("docker_x", "DOCKER_PASSWORD=dckr_pat_" + "x" * 27),
    ("atlassian_short", "JIRA_API_TOKEN=ATATT3short"),
    ("atlassian_placeholder", "JIRA_API_TOKEN=ATATT3" + "x" * 60),
    ("mailgun_xs", "MAILGUN_API_KEY=key-" + "0" * 32),
    ("mailgun_short", "MAILGUN_API_KEY=key-abc123"),
    ("mailgun_word", "see key-value pairs in the config file"),
    ("mailgun_nonhex", "x=key-" + "g" * 32),
    ("sendgrid_placeholder", "SENDGRID_API_KEY=SG.your-api-key-here"),
    ("hf_placeholder", "HF_TOKEN=hf_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
    ("hf_ellipsis", 'login(token="hf_...")'),
    ("hf_name", "from hf_transfer import download"),
    ("npm_placeholder", "NPM_TOKEN=npm_" + "x" * 36),
    ("npm_short", "NPM_TOKEN=npm_abc"),
    ("notion_example", "NOTION_TOKEN=ntn_your_integration_token_here_please"),
    ("supabase_placeholder", "SUPABASE_SECRET_KEY=sb_secret_<your-key>"),
    ("supabase_publishable", "NEXT_PUBLIC_KEY=sb_publishable_" + rnd(30, URLSAFE)),
    ("env_ref", "api_key = os.environ['SENTRY_AUTH_TOKEN']"),
    ("git_sha", "commit " + rnd(40, HEX)),
    ("sha256_hex", "sha256: " + rnd(64, HEX)),
    ("md5", "md5sum " + rnd(32, HEX)),
    ("uuid", "id = 123e4567-e89b-12d3-a456-426614174000"),
    ("version", "version = 1.2.3-rc.4+build.5678"),
    ("lorem", "The quick brown fox jumps over the lazy dog and keeps running."),
]

WIF_POSITIVE = [
    ("wif_compressed_env", "WIF={k}", lambda: wif(True)),
    ("wif_uncompressed_env", "WIF={k}", lambda: wif(False)),
    ("wif_testnet_compressed", "WIF={k}", lambda: wif(True, 0xEF)),
    ("wif_testnet_uncompressed", "WIF={k}", lambda: wif(False, 0xEF)),
    ("wif_json", '{{"privateKey": "{k}"}}', lambda: wif(True)),
    ("wif_python", 'key = "{k}"', lambda: wif(False)),
    ("wif_bare_line", "{k}", lambda: wif(True)),
    ("wif_comment", "# backup: {k}", lambda: wif(True)),
    ("wif_importprivkey", "bitcoin-cli importprivkey {k}", lambda: wif(True)),
    ("wif_yaml", "wallet:\n  key: {k}", lambda: wif(False)),
    ("xprv_main", "XPRV={k}", lambda: xprv()),
    ("xprv_test", "XPRV={k}", lambda: xprv(b"\x04\x35\x83\x94")),
    ("xprv_json", '{{"xprv": "{k}"}}', lambda: xprv()),
]

WIF_DECOYS = []


def _flip(s):
    i = len(s) // 2
    return s[:i] + ("2" if s[i] != "2" else "3") + s[i + 1:]


for n in range(6):
    WIF_DECOYS.append((f"wif_bad_checksum_{n}", "WIF=" + _flip(wif(n % 2 == 0))))
WIF_DECOYS += [
    ("wif_wrong_version", "WIF=" + b58check(b"\x05" + bytes(32) + b"\x01")),
    ("wif_short", "WIF=5" + rnd(30, cryptokeys.B58)),
    ("wif_doc_example_1", "WIF=5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"),
    ("wif_doc_example_2", "WIF=5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF"),
    ("base58_blob", "x=" + "K" + rnd(51, cryptokeys.B58)),
    ("xprv_bad_checksum", "XPRV=" + _flip(xprv())),
    ("xprv_glued", "wordxprv" + rnd(107, cryptokeys.B58)),
    ("btc_address", "addr = 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),
]

PHRASE_SIZES = (12, 15, 18, 21, 24)
CONTEXTS = [
    ("env_quoted", 'MNEMONIC="{k}"'),
    ("env_bare", "SEED_PHRASE={k}"),
    ("python_list", "words = [{q}]"),
    ("json", '{{"mnemonic": "{k}"}}'),
    ("line_alone", "{k}"),
    ("prose_label", "my recovery phrase is: {k}"),
]


def with_commas(k):
    return ", ".join(f'"{w}"' for w in k.split())


class Cases(unittest.TestCase):
    pass


def _add(name, fn):
    setattr(Cases, "test_" + name, fn)


def _positive(template, make, expect):
    def test(self):
        key = make()
        text = template.format(k=key) + "\n"
        hits = [f for f in found(text) if expect in f.provider_name]
        self.assertEqual(len(hits), 1, (text[:60], [f.provider_name for f in found(text)]))
        self.assertTrue(all(key not in f.redacted for f in hits))
        self.assertNotIn(key, scan_mod.render_text(scan_mod.ScanResult("x", 1, hits, [])))
    return test


def _decoy(text):
    def test(self):
        hits = found(text + "\n")
        self.assertEqual([(f.provider_name, f.line) for f in hits], [], text[:70])
    return test


for _id, _tpl, _make, _exp in VENDOR_POSITIVE:
    _add("vendor_pos_" + _id, _positive(_tpl, _make, _exp))
for _id, _text in VENDOR_DECOYS:
    _add("vendor_decoy_" + _id, _decoy(_text))
for _id, _tpl, _make in WIF_POSITIVE:
    _add("wallet_pos_" + _id, _positive(_tpl, _make, "Bitcoin"))
def _no_wallet(text):
    def test(self):
        self.assertEqual([f.provider_name for f in found(text + "\n") if "Bitcoin" in f.provider_name], [])
    return test


for _id, _text in WIF_DECOYS:
    _add("wallet_decoy_" + _id, _no_wallet(_text))

for _n in PHRASE_SIZES:
    for _cid, _tpl in CONTEXTS:
        def _mk(n=_n, tpl=_tpl):
            def test(self):
                k = mnemonic(n)
                text = (tpl.format(k=k, q=with_commas(k))) + "\n"
                hits = [f for f in found(text) if f.rule == "bip39-phrase"]
                self.assertEqual(len(hits), 1, text[:80])
                self.assertEqual(hits[0].redacted, f"({n}-word phrase)")
                self.assertFalse(hits[0].can_validate)
                shown = scan_mod.render_text(scan_mod.ScanResult("x", 1, hits, []))
                # the fixed heading ("... an AI agent can read ...") holds ordinary words, and a
                # random phrase can start with one of them (agent is a BIP-39 word): look at the rest
                shown = "\n".join(l for l in shown.splitlines()
                                  if "an AI agent can read" not in l and "stop an agent reading" not in l
                                  and not l.strip().startswith("stuntkey scan:"))
                for w in k.split()[:3]:
                    self.assertNotIn(w + " ", shown)
            return test
        _add(f"phrase_pos_{_n}_{_cid}", _mk())
    for _i in range(2):
        def _mkd(n=_n):
            def test(self):
                text = 'MNEMONIC="' + bad_mnemonic(n) + '"\n'
                self.assertEqual([f for f in found(text) if f.rule == "bip39-phrase"], [])
            return test
        _add(f"phrase_decoy_badsum_{_n}_{_i}", _mkd())

PUBLIC_VECTORS = sorted(cryptokeys._VECTOR_PHRASES)
for _i, _v in enumerate(PUBLIC_VECTORS):
    _add(f"phrase_decoy_public_vector_{_i}", _decoy('MNEMONIC="' + _v + '"'))
for _i, _t in enumerate([
        "The quick brown fox jumps over the lazy dog and then it runs far away from home today",
        "this is just a long sentence of ordinary english words that does not hold any phrase at all",
        "abandon ability able about above absent absorb abstract absurd abuse access accident accident",
        "one two three four five six seven eight nine ten eleven twelve thirteen",
        "word " * 14]):
    _add(f"phrase_decoy_prose_{_i}", _decoy(_t))


class Behaviour(unittest.TestCase):
    def test_wordlist_is_the_bip39_english_list(self):
        with open(cryptokeys.WORDLIST_PATH, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(digest, "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")
        self.assertEqual(len(cryptokeys.wordlist()), 2048)

    def test_known_answer_vectors_pass_the_checksum(self):
        for v in cryptokeys._VECTOR_PHRASES:
            self.assertTrue(cryptokeys.phrase_is_valid(v.split()), v)

    def test_one_word_changed_breaks_most_phrases(self):
        bad = 0
        for _ in range(40):
            words = mnemonic(12).split()
            words[3] = WORDS[(WORDS.index(words[3]) + 1) % 2048]
            bad += not cryptokeys.phrase_is_valid(words)
        self.assertGreater(bad, 30)

    def test_phrase_line_and_column(self):
        k = mnemonic(12)
        f = [x for x in found("a=1\n\nSEED: " + k + "\n") if x.rule == "bip39-phrase"]
        self.assertEqual((f[0].line, f[0].column), (3, 7))

    def test_a_phrase_inside_a_longer_run_is_found_once(self):
        k = mnemonic(12)
        text = "note " + k + " and then more words follow here\n"
        self.assertEqual(len([x for x in found(text) if x.rule == "bip39-phrase"]), 1)

    def test_wallet_finding_says_what_to_do(self):
        f = [x for x in found("WIF=" + wif() + "\n")][0]
        self.assertIn("new wallet", f.next_step)

    def test_wordlist_missing_means_nothing_found_not_a_crash(self):
        saved = cryptokeys._words_cache
        try:
            cryptokeys._words_cache = {}
            self.assertEqual(cryptokeys.find(mnemonic(12)), [])
        finally:
            cryptokeys._words_cache = saved

    def test_case_count(self):
        self.assertGreaterEqual(len([n for n in dir(Cases) if n.startswith("test_")]), 100)


if __name__ == "__main__":
    unittest.main()
