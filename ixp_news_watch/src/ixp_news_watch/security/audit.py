"""Audit trail (JSON Lines).

Each pipeline decision is logged with hashes of what the model saw and returned,
so a report can be traced back to its inputs without storing article text twice.
The file is only ever appended to by this code; nothing here makes it tamper-evident
(no chaining, no signature): protect it with the file system or ship it elsewhere.
Secrets are not logged: values under a credential-like key, and strings shaped like
common API keys, are redacted.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

# A key is sensitive when its last word names a credential ("api_key", "accessToken",
# "x-api-key"), not when it merely contains such a word: "keyword_hits" and "input_tokens"
# are counts and must stay readable in the trail.
_SENSITIVE_WORDS = {"key", "apikey", "token", "secret", "password", "passwd", "authorization",
                    "credential", "credentials", "cookie"}
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _is_sensitive(key: str) -> bool:
    words = [w for w in re.split(r"[^a-z0-9]+", _CAMEL.sub("_", str(key)).lower()) if w]
    return bool(words) and words[-1] in _SENSITIVE_WORDS


# Common API-key shapes across providers and clouds (not exhaustive): "sk-..." style keys,
# Google API keys, GitHub tokens, AWS access key ids, bearer tokens.
_SECRET_VALUE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
    r"|(?i:bearer\s+)[A-Za-z0-9._\-]{16,}")


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("[redacted]" if _is_sensitive(k) else _redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    if isinstance(obj, str):
        return _SECRET_VALUE.sub("[redacted]", obj)
    return obj


class AuditLog:
    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.events: list[dict[str, Any]] = []
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, stage: str, event: str, **data: Any) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "stage": stage, "event": event}
        rec.update(_redact(data))
        self.events.append(rec)
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def count(self, event: str) -> int:
        return sum(1 for e in self.events if e["event"] == event)
