"""The Anthropic adapter, tested against a fake SDK (skipped if the SDK is not installed)."""

import json
from types import SimpleNamespace as NS

import pytest

from ixp_news_watch.llm import LLMError, LLMRefusal

pytest.importorskip("anthropic")
from ixp_news_watch.providers.anthropic_api import AnthropicClient, api_schema  # noqa: E402
from ixp_news_watch.security.budget import Budget


class FakeMessages:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def make_client(monkeypatch, response, fallback=True):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    c = AnthropicClient("model-a", Budget(10, 10**6, 10**6), effort="medium", refusal_fallback=fallback)
    fake = FakeMessages(response)
    c._client = NS(messages=fake, beta=NS(messages=fake))
    return c, fake


def resp(stop_reason="end_turn", text='{"supported": true, "reason": "ok"}', category=None):
    return NS(stop_reason=stop_reason, stop_details=NS(category=category),
              content=[NS(type="text", text=text)], usage=NS(input_tokens=100, output_tokens=20),
              model="model-a")


SCHEMA = {"type": "object", "additionalProperties": False, "required": ["supported", "reason"],
          "properties": {"supported": {"type": "boolean"}, "reason": {"type": "string", "maxLength": 10}}}


def test_request_shape(monkeypatch):
    c, fake = make_client(monkeypatch, resp())
    out = c.complete_json("verify", "sys", "user", SCHEMA, 4000)
    kw = fake.calls[0]
    assert "tools" not in kw  # least privilege: no tools at all
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert "maxLength" not in json.dumps(kw["output_config"]["format"]["schema"])
    assert kw["fallbacks"] == "default" and kw["betas"] == ["server-side-fallback-2026-07-01"]
    assert out.data == {"supported": True, "reason": "ok"}
    assert c.budget.calls == 1 and c.budget.input_tokens == 100


def test_refusal_raises(monkeypatch):
    c, _ = make_client(monkeypatch, resp(stop_reason="refusal", text="", category="cyber"))
    with pytest.raises(LLMRefusal):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_truncation_raises(monkeypatch):
    c, _ = make_client(monkeypatch, resp(stop_reason="max_tokens", text='{"supp'))
    with pytest.raises(LLMError):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_plain_request_without_fallback(monkeypatch):
    c, fake = make_client(monkeypatch, resp(), fallback=False)
    c.complete_json("verify", "s", "u", SCHEMA, 4000)
    assert "fallbacks" not in fake.calls[0] and "betas" not in fake.calls[0]


def test_api_schema_keeps_enums():
    s = {"type": "string", "enum": ["R1"], "maxLength": 3}
    assert api_schema(s) == {"type": "string", "enum": ["R1"]}
