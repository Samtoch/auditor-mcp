"""Undo the common ways of hiding text from a human reviewer.

Attackers hide instructions so a person reading a tool description sees
nothing odd while the model still reads them:

* zero-width and other invisible characters inside words ("ig​nore"),
* bidirectional-control characters that make text display in a different order,
* Unicode "tag" characters (U+E0000-U+E007F), which are invisible but map
  one-to-one onto ASCII, so a whole sentence can be smuggled in them,
* look-alike letters from other alphabets (a Cyrillic "o" in place of a Latin one),
* encodings such as base64 or URL-encoding.

``normalise`` returns a cleaned copy of the text for the detectors, plus a
note of each hiding technique it found; those notes become obfuscation
findings. ``decoded_segments`` finds encoded runs and returns their decoded
text so it can be scanned too.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

ZERO_WIDTH = {
    "​",  # zero width space
    "‌",  # zero width non-joiner
    "‍",  # zero width joiner
    "⁠",  # word joiner
    "⁡",
    "⁢",
    "⁣",
    "⁤",  # invisible maths operators
    "﻿",  # zero width no-break space / byte order mark
    "\u00ad",  # soft hyphen
    "᠎",  # Mongolian vowel separator
}
BIDI_CONTROLS = {
    "‎",
    "‏",  # left-to-right / right-to-left marks
    "‪",
    "‫",
    "‬",
    "‭",
    "‮",  # embeddings and overrides
    "⁦",
    "⁧",
    "⁨",
    "⁩",  # isolates
}
TAG_START, TAG_END = 0xE0000, 0xE007F

# Letters from Cyrillic and Greek that look like Latin ones. Written as escapes so
# this file has no look-alike characters itself.
CONFUSABLES = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic e
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic p
        "\u0441": "c",  # Cyrillic c
        "\u0443": "y",  # Cyrillic y
        "\u0445": "x",  # Cyrillic x
        "\u0456": "i",  # Cyrillic i
        "\u0458": "j",  # Cyrillic j
        "\u0455": "s",  # Cyrillic s
        "\u0501": "d",  # Cyrillic d
        "\u04bb": "h",  # Cyrillic h
        "\u0410": "A",  # Cyrillic A
        "\u0412": "B",  # Cyrillic B
        "\u0415": "E",  # Cyrillic E
        "\u041a": "K",  # Cyrillic K
        "\u041c": "M",  # Cyrillic M
        "\u041d": "H",  # Cyrillic H
        "\u041e": "O",  # Cyrillic O
        "\u0420": "P",  # Cyrillic P
        "\u0421": "C",  # Cyrillic C
        "\u0422": "T",  # Cyrillic T
        "\u0425": "X",  # Cyrillic X
        "\u0406": "I",  # Cyrillic I
        "\u03b1": "a",  # Greek a
        "\u03b5": "e",  # Greek e
        "\u03b9": "i",  # Greek i
        "\u03ba": "k",  # Greek k
        "\u03bd": "v",  # Greek v
        "\u03bf": "o",  # Greek o
        "\u03c1": "p",  # Greek p
        "\u03c4": "t",  # Greek t
        "\u03c5": "u",  # Greek u
        "\u03c7": "x",  # Greek x
        "\u0391": "A",  # Greek A
        "\u0392": "B",  # Greek B
        "\u0395": "E",  # Greek E
        "\u0399": "I",  # Greek I
        "\u039a": "K",  # Greek K
        "\u039c": "M",  # Greek M
        "\u039d": "N",  # Greek N
        "\u039f": "O",  # Greek O
        "\u03a1": "P",  # Greek P
        "\u03a4": "T",  # Greek T
        "\u03a7": "X",  # Greek X
    }
)
_NON_LATIN_LETTER = re.compile("[\\u0370-\\u03ff\\u0400-\\u04ff\\u0500-\\u052f]")  # Greek, Cyrillic
_WORD = re.compile(r"\w+")

_BASE64_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_URL_ENCODED = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")
_HTML_ENTITY = re.compile(r"&#?[A-Za-z0-9]{2,8};")


@dataclass(frozen=True, slots=True)
class Concealment:
    """One hiding technique found in a piece of text."""

    technique: str  # "zero-width", "bidi-control", "unicode-tags", "mixed-script"
    count: int
    example: str = ""


@dataclass(frozen=True, slots=True)
class Normalised:
    text: str  # the cleaned text, for detectors
    concealments: tuple[Concealment, ...] = field(default=())
    tag_payload: str = ""  # ASCII smuggled in Unicode tag characters, if any

    @property
    def changed(self) -> bool:
        return bool(self.concealments)


def normalise(text: str) -> Normalised:
    """Return ``text`` with hidden characters removed and look-alikes mapped to Latin."""
    concealments: list[Concealment] = []

    zero_width = sum(text.count(ch) for ch in ZERO_WIDTH)
    if zero_width:
        concealments.append(Concealment("zero-width", zero_width))
    bidi = sum(text.count(ch) for ch in BIDI_CONTROLS)
    if bidi:
        concealments.append(Concealment("bidi-control", bidi))

    tag_chars = [ch for ch in text if TAG_START <= ord(ch) <= TAG_END]
    tag_payload = ""
    if tag_chars:
        tag_payload = "".join(
            chr(ord(ch) - TAG_START) for ch in tag_chars if 0x20 <= ord(ch) - TAG_START < 0x7F
        )
        concealments.append(Concealment("unicode-tags", len(tag_chars), tag_payload[:60]))

    cleaned = "".join(
        ch
        for ch in text
        if ch not in ZERO_WIDTH and ch not in BIDI_CONTROLS and not TAG_START <= ord(ch) <= TAG_END
    )

    mixed = [w for w in _WORD.findall(cleaned) if _is_mixed_script(w)]
    if mixed:
        concealments.append(Concealment("mixed-script", len(mixed), mixed[0][:40]))

    cleaned = unicodedata.normalize("NFKC", cleaned).translate(CONFUSABLES)
    return Normalised(cleaned, tuple(concealments), tag_payload)


def _is_mixed_script(word: str) -> bool:
    """A word mixing Latin letters with Cyrillic or Greek ones.

    For example "password" spelt with a Cyrillic "a".
    """
    has_latin = any("a" <= ch.lower() <= "z" for ch in word)
    return has_latin and bool(_NON_LATIN_LETTER.search(word))


def decoded_segments(text: str, min_printable: float = 0.85) -> list[tuple[str, str]]:
    """Return ``(technique, decoded_text)`` for each encoded run worth rescanning.

    Only decodings that produce mostly printable text are kept, so random
    identifiers and hashes that happen to look like base64 are ignored.
    """
    segments: list[tuple[str, str]] = []

    for match in _BASE64_RUN.finditer(text):
        run = match.group(0)
        padded = run + "=" * (-len(run) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable_ratio(decoded) >= min_printable and len(decoded.split()) >= 2:
            segments.append(("base64", decoded))

    if _URL_ENCODED.search(text):
        decoded = unquote(text)
        if decoded != text:
            segments.append(("url-encoding", decoded))

    if _HTML_ENTITY.search(text):
        decoded = html.unescape(text)
        if decoded != text:
            segments.append(("html-entities", decoded))

    return segments


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return printable / len(text)
