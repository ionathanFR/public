"""The Mistral adapter, tested against a fake SDK (skipped if the SDK is not installed)."""

import json
from types import SimpleNamespace as NS

import pytest

from ixp_news_watch.llm import LLMError

pytest.importorskip("mistralai")
from ixp_news_watch.providers.mistral_api import MistralClient  # noqa: E402
from ixp_news_watch.security.budget import Budget  # noqa: E402

SCHEMA = {"type": "object", "additionalProperties": False, "required": ["supported", "reason"],
          "properties": {"supported": {"type": "boolean"}, "reason": {"type": "string", "maxLength": 10}}}


class FakeChat:
    def __init__(self, response):
        self.response, self.calls = response, []

    def complete(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def resp(content='{"supported": true, "reason": "ok"}', finish="stop"):
    return NS(choices=[NS(finish_reason=finish, message=NS(content=content))],
              usage=NS(prompt_tokens=100, completion_tokens=20), model="model-m")


def make_client(monkeypatch, response):
    monkeypatch.setenv("MISTRAL_API_KEY", "test-not-a-real-key")
    c = MistralClient("model-m", Budget(10, 10**6, 10**6))
    fake = FakeChat(response)
    c._client = NS(chat=fake)
    return c, fake


def test_request_shape(monkeypatch):
    c, fake = make_client(monkeypatch, resp())
    out = c.complete_json("verify", "sys", "user", SCHEMA, 4000)
    kw = fake.calls[0]
    assert "tools" not in kw  # least privilege: no tools at all
    rf = kw["response_format"]
    assert rf.type == "json_schema" and rf.json_schema.strict is True
    assert "maxLength" not in json.dumps(rf.json_schema.schema_definition)
    assert kw["messages"][0] == {"role": "system", "content": "sys"}
    assert out.data == {"supported": True, "reason": "ok"}
    assert c.budget.input_tokens == 100


def test_chunked_content(monkeypatch):
    c, _ = make_client(monkeypatch, resp(content=[NS(text='{"supported": false,'), NS(text=' "reason": "x"}')]))
    assert c.complete_json("verify", "s", "u", SCHEMA, 4000).data == {"supported": False, "reason": "x"}


@pytest.mark.parametrize("finish", ["length", "model_length", "error"])
def test_bad_finish_raises(monkeypatch, finish):
    c, _ = make_client(monkeypatch, resp(finish=finish))
    with pytest.raises(LLMError):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_missing_key_fails_closed(monkeypatch):
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    with pytest.raises(LLMError):
        MistralClient("model-m", Budget(10, 10**6, 10**6))
