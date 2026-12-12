"""The OpenAI adapter, tested against a fake SDK (skipped if the SDK is not installed)."""

import json
from types import SimpleNamespace as NS

import pytest

from ixp_news_watch.llm import LLMError, LLMRefusal

pytest.importorskip("openai")
from ixp_news_watch.providers.openai_api import OpenAIClient  # noqa: E402
from ixp_news_watch.security.budget import Budget  # noqa: E402

SCHEMA = {"type": "object", "additionalProperties": False, "required": ["supported", "reason"],
          "properties": {"supported": {"type": "boolean"}, "reason": {"type": "string", "maxLength": 10}}}


class FakeResponses:
    def __init__(self, response):
        self.response, self.calls = response, []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def resp(text='{"supported": true, "reason": "ok"}', status="completed", reason=None, refusal=False):
    part = NS(type="refusal", refusal="no") if refusal else NS(type="output_text", text=text)
    return NS(error=None, status=status, incomplete_details=NS(reason=reason) if reason else None,
              output=[NS(type="message", content=[part])], output_text="" if refusal else text,
              usage=NS(input_tokens=100, output_tokens=20), model="model-o")


def make_client(monkeypatch, response):
    monkeypatch.setenv("OPENAI_API_KEY", "test-not-a-real-key")
    c = OpenAIClient("model-o", Budget(10, 10**6, 10**6), reasoning_effort="low")
    fake = FakeResponses(response)
    c._client = NS(responses=fake)
    return c, fake


def test_request_shape(monkeypatch):
    c, fake = make_client(monkeypatch, resp())
    out = c.complete_json("verify", "sys", "user", SCHEMA, 4000)
    kw = fake.calls[0]
    assert "tools" not in kw  # least privilege: no tools at all
    assert kw["store"] is False  # prompts and answers not kept by the provider
    fmt = kw["text"]["format"]
    assert fmt["type"] == "json_schema" and fmt["strict"] is True
    assert "maxLength" not in json.dumps(fmt["schema"])
    assert kw["reasoning"] == {"effort": "low"} and kw["instructions"] == "sys"
    assert out.data == {"supported": True, "reason": "ok"}
    assert c.budget.calls == 1 and c.budget.input_tokens == 100


def test_refusal_raises(monkeypatch):
    c, _ = make_client(monkeypatch, resp(refusal=True))
    with pytest.raises(LLMRefusal):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_content_filter_is_a_refusal(monkeypatch):
    c, _ = make_client(monkeypatch, resp(status="incomplete", reason="content_filter"))
    with pytest.raises(LLMRefusal):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_truncation_raises(monkeypatch):
    c, _ = make_client(monkeypatch, resp(status="incomplete", reason="max_output_tokens"))
    with pytest.raises(LLMError):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_invalid_json_raises(monkeypatch):
    c, _ = make_client(monkeypatch, resp(text="not json"))
    with pytest.raises(LLMError):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)
