"""Stage 1 — deterministic collection (no model involved).

Fetches the RSS/Atom feeds of config/sources.yaml under the URL policy, parses them
with a hardened XML parser, keeps the items of the period, and applies a keyword
pre-filter. "Script before model": only items that mention the IXP vocabulary ever
reach a model, which cuts cost and the attack surface at once.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request
import urllib.robotparser
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Iterable

from defusedxml import ElementTree as SafeET  # blocks entity-expansion and external-entity attacks

from .models import RawItem, SourceConfig
from .security.urls import URLPolicy, URLPolicyError, host_of

ATOM = "{http://www.w3.org/2005/Atom}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}"


class _PolicyRedirect(urllib.request.HTTPRedirectHandler):
    """Re-check every redirect hop against the URL policy (a feed must not bounce us
    to an internal or blocked host)."""

    def __init__(self, policy: URLPolicy, max_redirects: int) -> None:
        self.policy = policy
        self.max_redirections = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        self.policy.check(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Fetcher:
    def __init__(self, policy: URLPolicy, net: dict) -> None:
        self.policy = policy
        self.net = net
        self.opener = urllib.request.build_opener(_PolicyRedirect(policy, net["max_redirects"]))
        self._robots: dict[str, urllib.robotparser.RobotFileParser | None] = {}

    def _load_robots(self, host: str) -> urllib.robotparser.RobotFileParser | None:
        """Fetch robots.txt with our own User-Agent (some sites refuse the default Python one,
        which robotparser would read as "disallow all"). Also honours the `Content-Signal`
        directive: `ai-input=no` means the site refuses that its content be given to an AI model.
        Fails closed: when the file cannot be read for a reason other than "it does not exist",
        the host is not fetched during this run."""
        rp = urllib.robotparser.RobotFileParser(f"https://{host}/robots.txt")
        req = urllib.request.Request(rp.url, headers={"User-Agent": self.net["user_agent"]})
        try:
            with self.opener.open(req, timeout=self.net["timeout_s"]) as resp:
                lines = resp.read(200_000).decode("utf-8", "replace").splitlines()
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500 and e.code not in (401, 403, 429):
                return None  # robots.txt "unavailable" (RFC 9309, 2.3.1.3): no rule to apply
            # 5xx: robots.txt is "unreachable" (RFC 9309, 2.3.1.4), assume complete disallow.
            # 401/403 (same convention as robotparser) and 429 are treated the same way, by
            # choice: a refusal or a rate limit is not a permission.
            rp.disallow_all = True
            return rp
        except (urllib.error.URLError, OSError, URLPolicyError):
            rp.disallow_all = True  # network error or refused redirect: unreachable, same rule
            return rp
        rp.parse(lines)
        rp.ai_input_refused = any(  # type: ignore[attr-defined]
            re.search(r"\bai-input\s*=\s*no\b", line, re.I)
            for line in lines if line.strip().lower().startswith("content-signal:"))
        return rp

    def _robots_allow(self, url: str) -> bool:
        if not self.net.get("respect_robots_txt", True):
            return True
        host = host_of(url)
        if host not in self._robots:
            self._robots[host] = self._load_robots(host)
        rp = self._robots[host]
        if rp is None:
            return True
        if getattr(rp, "ai_input_refused", False):
            raise URLPolicyError("robots.txt Content-Signal refuses ai-input")
        return rp.can_fetch(self.net["user_agent"], url)

    def get(self, url: str) -> bytes:
        self.policy.check(url)
        if not self._robots_allow(url):
            raise URLPolicyError("disallowed by robots.txt")
        req = urllib.request.Request(url, headers={"User-Agent": self.net["user_agent"]})
        with self.opener.open(req, timeout=self.net["timeout_s"]) as resp:
            data = resp.read(self.net["max_bytes"] + 1)
        if len(data) > self.net["max_bytes"]:
            raise URLPolicyError(f"response larger than {self.net['max_bytes']} bytes")
        return data


def _text(el) -> str:
    return "".join(el.itertext()).strip() if el is not None else ""


def _date(s: str) -> datetime | None:
    s = (s or "").strip()
    if not s:
        return None
    try:
        d = parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def parse_feed(data: bytes) -> list[dict]:
    root = SafeET.fromstring(data)
    out = []
    for it in root.iter("item"):  # RSS 2.0
        body = _text(it.find(f"{CONTENT}encoded")) or _text(it.find("description"))
        out.append({"title": _text(it.find("title")), "url": _text(it.find("link")),
                    "published": _text(it.find("pubDate")), "text": body})
    for it in root.iter(f"{ATOM}entry"):  # Atom
        link = it.find(f"{ATOM}link[@rel='alternate']")
        if link is None:
            link = it.find(f"{ATOM}link")
        body = _text(it.find(f"{ATOM}content")) or _text(it.find(f"{ATOM}summary"))
        out.append({"title": _text(it.find(f"{ATOM}title")),
                    "url": link.get("href", "") if link is not None else "",
                    "published": _text(it.find(f"{ATOM}updated")) or _text(it.find(f"{ATOM}published")),
                    "text": body})
    return out


def _item_id(url: str, title: str) -> str:
    return hashlib.sha256(f"{url}\n{title}".encode()).hexdigest()[:10]


def collect_live(sources: Iterable[SourceConfig], fetcher: Fetcher, days: int, now: datetime,
                 journal: list[dict]) -> list[RawItem]:
    since = now - timedelta(days=days)
    items: list[RawItem] = []
    for s in sources:
        try:
            entries = parse_feed(fetcher.get(s.url))
        except (URLPolicyError, urllib.error.URLError, OSError, SafeET.ParseError, ValueError) as e:
            journal.append({"source": s.id, "status": "error", "detail": f"{type(e).__name__}: {e}"})
            continue
        kept = refused = 0
        for e in entries:
            d = _date(e["published"])
            if d is None or d < since or d > now + timedelta(days=1):
                continue
            if not fetcher.policy.is_citable(e["url"]):
                refused += 1  # article links to a host outside the policy: not citable
                continue
            items.append(RawItem(_item_id(e["url"], e["title"]), s.id, s.name, s.category, s.perimeter,
                                 e["url"], e["title"], d.date().isoformat(), e["text"]))
            kept += 1
        journal.append({"source": s.id, "status": "ok", "entries": len(entries), "in_period": kept,
                        "refused_links": refused})
    return items


def collect_fixtures(path: Path) -> list[RawItem]:
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    return [RawItem(**{**d, "synthetic": True}) for d in data["items"]]


def keyword_hits(text: str, keywords: list[str]) -> list[str]:
    hits = []
    for kw in keywords:
        # Short all-caps acronyms (IXP, BGP, BIRD) match case-sensitively, the rest case-insensitively.
        flags = 0 if (kw.isupper() and len(kw) <= 6) else re.I
        if re.search(rf"(?<![\w-]){re.escape(kw)}(?![\w-])", text, flags):
            hits.append(kw)
    return hits
