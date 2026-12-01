"""Crypto wallet secrets in text: BIP-39 recovery phrases and WIF / xprv keys.

Both have a built-in check, so a find is not a guess:
  * a BIP-39 phrase (12, 15, 18, 21 or 24 words of the English list) must pass
    the BIP-39 checksum (the last bits of the phrase are the start of
    SHA-256 of the rest). Random words, or prose, fail it 15 times in 16 at
    12 words and 255 in 256 at 24.
  * a WIF private key (Bitcoin, mainnet or testnet) and an extended private
    key (xprv / tprv) must be base58 with a valid double-SHA-256 checksum.

Stdlib only; the 2048-word list is read from data/bip39_english.txt the first
time a line looks like a phrase. The BIP-39 spec and list:
https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
(list sha256 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda)
"""

from __future__ import annotations

import hashlib
import os
import re

WORDLIST_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "data", "bip39_english.txt")
PHRASE_SIZES = (24, 21, 18, 15, 12)
MAX_STRETCH = 200                   # more listed words in a row than this is a word list
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(B58)}

# 12+ lowercase words (3 to 8 letters) in a row on one line, separated by
# spaces, tabs, commas or quotes
_RUN_RE = re.compile(r"(?<![A-Za-z])[a-z]{3,8}(?:[ \t,;\"'`]{1,4}[a-z]{3,8}){11,}(?![A-Za-z])")
_WORD_RE = re.compile(r"[a-z]{3,8}")
_WIF_RE = re.compile(r"(?<![A-Za-z0-9])[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}(?![A-Za-z0-9])")
_XPRV_RE = re.compile(r"(?<![A-Za-z0-9])[xt]prv[1-9A-HJ-NP-Za-km-z]{107}(?![A-Za-z0-9])")

# Published test vectors and documentation examples: public, never a secret.
_VECTOR_PHRASES = frozenset({
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    "test test test test test test test test test test test junk",
})
# Bitcoin wiki's WIF examples (en.bitcoin.it/wiki/Wallet_import_format)
_DOC_WIF = frozenset({
    "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
    "5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF",
})

_words_cache: dict | None = None


def wordlist() -> dict:
    """{word: index}; empty if the data file is missing (nothing is found then)."""
    global _words_cache
    if _words_cache is None:
        try:
            with open(WORDLIST_PATH, encoding="ascii") as f:
                words = f.read().split()
        except (OSError, UnicodeDecodeError):
            words = []
        _words_cache = {w: i for i, w in enumerate(words)} if len(words) == 2048 else {}
    return _words_cache


def phrase_is_valid(words: list[str]) -> bool:
    """BIP-39 checksum of a list of words (all must be on the list)."""
    index = wordlist()
    n = len(words)
    if n not in PHRASE_SIZES or not index:
        return False
    try:
        bits = 0
        for w in words:
            bits = (bits << 11) | index[w]
    except KeyError:
        return False
    cs_len = n // 3                     # checksum bits = entropy bits / 32 = n*11/33
    ent_len = n * 11 - cs_len
    entropy = (bits >> cs_len).to_bytes(ent_len // 8, "big")
    want = hashlib.sha256(entropy).digest()[0] >> (8 - cs_len)
    return (bits & ((1 << cs_len) - 1)) == want


def b58check_decode(text: str) -> bytes | None:
    """The payload of a base58check string (checksum removed), or None."""
    num = 0
    for ch in text:
        v = _B58_INDEX.get(ch)
        if v is None:
            return None
        num = num * 58 + v
    pad = len(text) - len(text.lstrip("1"))
    raw = b"\0" * pad + (num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b"")
    if len(raw) < 5:
        return None
    body, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != check:
        return None
    return body


def wif_is_valid(text: str) -> bool:
    body = b58check_decode(text)
    if body is None or body[0] not in (0x80, 0xEF):
        return False
    return len(body) == 33 or (len(body) == 34 and body[-1] == 0x01)


def xprv_is_valid(text: str) -> bool:
    body = b58check_decode(text)
    return (body is not None and len(body) == 78
            and body[:4] in (b"\x04\x88\xad\xe4", b"\x04\x35\x83\x94") and body[45] == 0)


def _phrases_in_run(run: str, start: int):
    """(offset, word count) of valid phrases inside one run of words: the
    longest valid window at each place, no overlap."""
    index = wordlist()
    spans = [(m.group(0), m.start()) for m in _WORD_RE.finditer(run)]
    i = 0
    while i < len(spans):
        if spans[i][0] not in index:
            i += 1
            continue
        j = i
        while j < len(spans) and spans[j][0] in index:
            j += 1
        if j - i > MAX_STRETCH:     # a dictionary or a word list, not a phrase
            i = j
            continue
        k = i                       # a stretch of listed words: spans[i:j]
        if j - i in PHRASE_SIZES:
            # exactly the length of a phrase: it is that phrase or it is not one.
            # A window inside it that happens to pass is chance (1 in 16 at 12 words).
            words = [w for w, _ in spans[i:j]]
            if (phrase_is_valid(words) and len(set(words)) >= (j - i) // 2
                    and " ".join(words) not in _VECTOR_PHRASES):
                yield start + spans[i][1], j - i
            i = j
            continue
        while j - k >= 12:
            for size in PHRASE_SIZES:
                if k + size <= j:
                    words = [w for w, _ in spans[k:k + size]]
                    if (phrase_is_valid(words) and len(set(words)) >= size // 2
                            and " ".join(words) not in _VECTOR_PHRASES):
                        yield start + spans[k][1], size
                        k += size - 1
                        break
            k += 1
        i = j


def find(text: str, max_hits: int = 100) -> list[tuple[int, int, str, str, str]]:
    """[(line, column, rule, display name, redacted)] for every checksum-valid
    wallet secret in `text` (line and column from 1). Never returns a value."""
    out: list[tuple[int, int, str, str, str]] = []
    if not text:
        return out

    def where(pos: int) -> tuple[int, int]:
        line = text.count("\n", 0, pos) + 1
        return line, pos - (text.rfind("\n", 0, pos) + 1) + 1

    if " " in text or "," in text or "\t" in text:
        for m in _RUN_RE.finditer(text):
            if not wordlist():
                break
            for pos, size in _phrases_in_run(m.group(0), m.start()):
                line, col = where(pos)
                out.append((line, col, "bip39-phrase",
                            "Crypto wallet recovery phrase", f"({size}-word phrase)"))
                if len(out) >= max_hits:        # text made only of list words: stop early
                    return out
    for m in _WIF_RE.finditer(text):
        v = m.group(0)
        if v not in _DOC_WIF and wif_is_valid(v):
            line, col = where(m.start())
            out.append((line, col, "wif-key", "Bitcoin wallet private key (WIF)",
                        v[:4] + "..." + v[-2:]))
    if "prv" in text:
        for m in _XPRV_RE.finditer(text):
            if xprv_is_valid(m.group(0)):
                line, col = where(m.start())
                out.append((line, col, "xprv-key", "Bitcoin extended private key (xprv)",
                            m.group(0)[:4] + "..." + m.group(0)[-2:]))
    return out


WALLET_FIX = ("Anyone who has this can take the funds. Move them to a new wallet made "
              "from a NEW phrase or key, then stop using this one; deleting the line "
              "does not undo a leak.")
