"""URL and domain policy (collection stage).

Threats addressed: server-side request forgery (a feed pointing to an internal host),
fetching from domains known to carry manipulative content, protocol downgrade.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


class URLPolicyError(ValueError):
    pass


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def _bare(host: str) -> str:
    host = host.lower()
    return host[4:] if host.startswith("www.") else host


def _matches(host: str, domain: str) -> bool:
    domain = domain.lower().lstrip(".")
    return host == domain or host.endswith("." + domain)


class URLPolicy:
    def __init__(
        self,
        allowed_hosts: set[str],
        blocked_domains: list[str],
        https_only: bool = True,
        demo_suffixes: list[str] | None = None,
        demo_mode: bool = False,
    ) -> None:
        # "www." is treated as the same host (feeds often link to the www variant).
        self.allowed_hosts = {_bare(h) for h in allowed_hosts}
        self.blocked_domains = blocked_domains
        self.https_only = https_only
        self.demo_suffixes = demo_suffixes or []
        self.demo_mode = demo_mode

    def check(self, url: str) -> str:
        """Return the host if the URL may be fetched or cited, else raise URLPolicyError."""
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http"):
            raise URLPolicyError(f"scheme not allowed: {parts.scheme!r}")
        if self.https_only and parts.scheme != "https":
            raise URLPolicyError("plain http refused (https_only)")
        if parts.username or parts.password:
            raise URLPolicyError("credentials in URL refused")
        host = host_of(url)
        if not host:
            raise URLPolicyError("no host")
        try:
            ipaddress.ip_address(host)
            raise URLPolicyError("literal IP address refused")
        except ValueError:
            pass  # not an IP: fine
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal") or "." not in host:
            raise URLPolicyError("local or single-label host refused")
        for d in self.blocked_domains:
            if _matches(host, d):
                raise URLPolicyError(f"blocked domain: {d}")
        if self.demo_mode and any(host.endswith(s) for s in self.demo_suffixes):
            return host
        if _bare(host) not in self.allowed_hosts:
            raise URLPolicyError(f"host not in allowlist: {host}")
        return host

    def is_citable(self, url: str) -> bool:
        """Citable = not blocked and well formed (articles may live on the feed's host only)."""
        try:
            self.check(url)
            return True
        except URLPolicyError:
            return False
