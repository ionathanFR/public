"""Append-only audit trail (JSON Lines).

Each pipeline decision is logged with hashes of what the model saw and returned,
so a report can be traced back to its inputs without storing article text twice.
Secrets are never logged: values whose key looks sensitive are redacted.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

_SENSITIVE_KEY = re.compile(r"(key|token|secret|password|authorization)", re.I)
# Common API-key shapes across providers and clouds (not exhaustive): "sk-..." style keys,
# Google API keys, GitHub tokens, AWS access key ids, bearer tokens.
_SECRET_VALUE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z_\-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
    r"|(?i:bearer\s+)[A-Za-z0-9._\-]{16,}")


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("[redacted]" if _SENSITIVE_KEY.search(k) else _redact(v)) for k, v in obj.items()}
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
