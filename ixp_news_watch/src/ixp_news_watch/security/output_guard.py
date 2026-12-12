"""Output guard: model output is validated before anything downstream trusts it.

Controls:
- strict schema validation (types, enums, ranges, no extra keys), independently of
  the API's own structured-output guarantee (defence in depth);
- the model may only refer to item ids it was given (no invented items);
- the model never supplies URLs: the report takes them from the collector;
- the evidence quote must appear verbatim in the sanitised source (grounding);
- a "fait" (fact) requires a primary-source category, otherwise it is downgraded;
- free text written by the model is neutralised before rendering (no links, images,
  HTML or Markdown control sequences), so a compromised output cannot turn the report
  into an exfiltration or phishing vector.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any


class GuardError(ValueError):
    pass


def validate(obj: Any, schema: dict[str, Any], path: str = "$") -> None:
    """Minimal JSON Schema subset validator: object, array, string, integer, boolean, enum."""
    t = schema.get("type")
    if t == "object":
        if not isinstance(obj, dict):
            raise GuardError(f"{path}: expected object")
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in obj:
                raise GuardError(f"{path}: missing key {key!r}")
        if schema.get("additionalProperties") is False:
            extra = set(obj) - set(props)
            if extra:
                raise GuardError(f"{path}: unexpected keys {sorted(extra)}")
        for key, sub in props.items():
            if key in obj:
                validate(obj[key], sub, f"{path}.{key}")
    elif t == "array":
        if not isinstance(obj, list):
            raise GuardError(f"{path}: expected array")
        if "maxItems" in schema and len(obj) > schema["maxItems"]:
            raise GuardError(f"{path}: too many items")
        for i, v in enumerate(obj):
            validate(v, schema["items"], f"{path}[{i}]")
    elif t == "string":
        if not isinstance(obj, str):
            raise GuardError(f"{path}: expected string")
        if "maxLength" in schema and len(obj) > schema["maxLength"]:
            raise GuardError(f"{path}: string too long")
    elif t == "integer":
        if not isinstance(obj, int) or isinstance(obj, bool):
            raise GuardError(f"{path}: expected integer")
        if "minimum" in schema and obj < schema["minimum"]:
            raise GuardError(f"{path}: below minimum")
        if "maximum" in schema and obj > schema["maximum"]:
            raise GuardError(f"{path}: above maximum")
    elif t == "boolean":
        if not isinstance(obj, bool):
            raise GuardError(f"{path}: expected boolean")
    if "enum" in schema and obj not in schema["enum"]:
        raise GuardError(f"{path}: {obj!r} not in {schema['enum']}")


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower()
    s = re.sub(r"[‘’“”«»\"'`]", "", s)
    return re.sub(r"\s+", " ", s).strip()


def quote_is_grounded(quote: str, source_text: str, min_len: int = 20) -> bool:
    """True if `quote` (normalised) occurs in the source text. Short quotes are rejected:
    a 3-word quote proves nothing."""
    q = _norm(quote)
    return len(q) >= min_len and q in _norm(source_text)


_URL = re.compile(r"(?:https?|ftp|file|javascript|data):\S*|www\.\S+", re.I)
_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_HTML = re.compile(r"<[^>]*>")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|!])")


def contains_url(text: str) -> bool:
    return bool(_URL.search(text) or _MD_LINK.search(text))


def neutralise(text: str, max_len: int = 1200) -> str:
    """Make model-written text inert in Markdown/HTML: drop links/images/URLs/tags,
    escape control characters, flatten to one paragraph."""
    text = _MD_LINK.sub(r"\1", text)
    text = _HTML.sub("", text)
    text = _URL.sub("[lien retiré]", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = _MD_SPECIAL.sub(r"\\\1", text)
    return text[:max_len]


def enforce_nature(nature: str, category: str, fact_categories: set[str]) -> tuple[str, str | None]:
    """Hierarchy of evidence: a fact needs a primary-source category (C1-C6)."""
    if nature == "fait" and category not in fact_categories:
        downgraded = {"C11": "signal", "C13": "annonce"}.get(category, "analyse")
        return downgraded, f"nature 'fait' downgraded to '{downgraded}': {category} is not a primary source"
    return nature, None
