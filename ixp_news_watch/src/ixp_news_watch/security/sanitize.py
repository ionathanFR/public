"""Content sanitisation (between collection and any model call).

Removes the carriers most used to smuggle instructions past a human reviewer:
invisible Unicode (zero-width, bidi controls, Unicode "tag" characters), HTML
comments, scripts and styles, hidden elements. Everything removed is recorded,
so that a reviewer can see *that* something was hidden even though the model never
receives it.
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata

# Zero-width and formatting characters, bidi overrides/isolates, BOM, soft hyphen.
# Written as escapes on purpose: this file must not itself contain invisible characters
# (tests/test_security_units.py checks it for the whole repository).
_INVISIBLE = re.compile(
    "[\xad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
# Unicode tag block (U+E0000-U+E007F): can encode ASCII text invisible to humans.
_TAGS = re.compile("[\U000e0000-\U000e007f]")
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_SCRIPT_STYLE = re.compile(r"<(script|style|noscript|template)\b.*?</\1\s*>", re.S | re.I)
_HIDDEN_ELEM = re.compile(
    r"<(\w+)[^>]*(?:hidden|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^>]*>.*?</\1\s*>",
    re.S | re.I,
)
_TAG = re.compile(r"<[^>]+>")
_WS = re.compile(r"[ \t\r\f\v]+")
_NL = re.compile(r"\n{3,}")


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def reveal_hidden(text: str) -> str:
    """Return the text with Unicode-tag characters decoded to ASCII and invisible characters
    removed, so that the injection screen also reads what a human cannot see."""
    text = _TAGS.sub(lambda m: chr(ord(m.group()) - 0xE0000) if 0x20 <= ord(m.group()) - 0xE0000 < 0x7F else "", text)
    return _INVISIBLE.sub("", text)


def sanitize(text: str, max_chars: int) -> tuple[str, list[str]]:
    """Return (clean_text, notes). Pure function, deterministic."""
    notes: list[str] = []
    if not text:
        return "", notes

    n = len(_TAGS.findall(text))
    if n:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in _TAGS.findall(text) if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        notes.append(f"removed {n} Unicode tag characters (hidden text: {decoded[:80]!r})")
        text = _TAGS.sub("", text)

    for pattern, label in (
        (_HTML_COMMENT, "HTML comments"),
        (_SCRIPT_STYLE, "script/style blocks"),
        (_HIDDEN_ELEM, "hidden HTML elements"),
    ):
        found = pattern.findall(text)
        if found:
            notes.append(f"removed {len(found)} {label}")
            text = pattern.sub(" ", text)

    text = _TAG.sub(" ", text)
    text = html.unescape(text)
    # NFKC folds look-alike forms (full-width letters, ligatures) used to dodge filters.
    text = unicodedata.normalize("NFKC", text)

    n = len(_INVISIBLE.findall(text))
    if n:
        notes.append(f"removed {n} invisible/bidi control characters")
        text = _INVISIBLE.sub("", text)

    # Remaining control characters (keep newlines and tabs).
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c)[0] != "C")
    text = _WS.sub(" ", text)
    text = "\n".join(line.strip() for line in text.split("\n"))
    text = _NL.sub("\n\n", text).strip()

    if len(text) > max_chars:
        notes.append(f"truncated from {len(text)} to {max_chars} characters")
        text = text[:max_chars]
    return text, notes
