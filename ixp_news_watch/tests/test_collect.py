"""Collection policy tests: robots.txt handling, without any network access."""

import io
import urllib.error

import pytest

from ixp_news_watch.collect import Fetcher
from ixp_news_watch.security.urls import URLPolicy, URLPolicyError

NET = {"max_redirects": 3, "user_agent": "ixp-news-watch/test", "timeout_s": 5, "max_bytes": 10_000,
       "respect_robots_txt": True}
FEED = "https://feeds.example.org/rss"


class FakeOpener:
    """Answers robots.txt with a scripted outcome, and any other URL with a small body."""

    def __init__(self, robots):
        self.robots = robots
        self.fetched = []

    def open(self, req, timeout=None):
        url = req.full_url
        self.fetched.append(url)
        if url.endswith("/robots.txt"):
            if isinstance(self.robots, Exception):
                raise self.robots
            return io.BytesIO(self.robots.encode())
        return io.BytesIO(b"<rss/>")


def fetcher(robots):
    f = Fetcher(URLPolicy({"feeds.example.org"}, []), NET)
    f.opener = FakeOpener(robots)
    return f


def http_error(code):
    return urllib.error.HTTPError("https://feeds.example.org/robots.txt", code, "x", None, None)


@pytest.mark.parametrize("failure", [
    http_error(500), http_error(503), http_error(429), http_error(401), http_error(403),
    urllib.error.URLError("connection reset"), TimeoutError("timed out"),
])
def test_robots_unreachable_means_disallow(failure):
    """RFC 9309, 2.3.1.4: rules that cannot be read are not rules that allow."""
    f = fetcher(failure)
    with pytest.raises(URLPolicyError, match="robots.txt"):
        f.get(FEED)
    assert FEED not in f.opener.fetched  # the feed itself was never requested


@pytest.mark.parametrize("code", [404, 410])
def test_robots_missing_means_no_rule(code):
    """RFC 9309, 2.3.1.3: a site without robots.txt sets no rule."""
    assert fetcher(http_error(code)).get(FEED) == b"<rss/>"


def test_robots_rules_and_content_signal():
    assert fetcher("User-agent: *\nDisallow: /private\n").get(FEED) == b"<rss/>"
    with pytest.raises(URLPolicyError, match="disallowed by robots.txt"):
        fetcher("User-agent: *\nDisallow: /\n").get(FEED)
    with pytest.raises(URLPolicyError, match="ai-input"):
        fetcher("User-agent: *\nContent-Signal: ai-input=no\nAllow: /\n").get(FEED)


def test_robots_is_read_once_per_host():
    f = fetcher("User-agent: *\nAllow: /\n")
    f.get(FEED)
    f.get(FEED)
    assert sum(u.endswith("/robots.txt") for u in f.opener.fetched) == 1
