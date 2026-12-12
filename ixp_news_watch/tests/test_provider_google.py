"""The Google Gemini adapter, tested against a fake SDK (skipped if the SDK is not installed)."""

import json
from types import SimpleNamespace as NS

import pytest

from ixp_news_watch.llm import LLMError, LLMRefusal

pytest.importorskip("google.genai")
from google.genai import types  # noqa: E402

from ixp_news_watch.providers.google_genai import GoogleClient  # noqa: E402
from ixp_news_watch.security.budget import Budget  # noqa: E402

SCHEMA = {"type": "object", "additionalProperties": False, "required": ["supported", "reason"],
          "properties": {"supported": {"type": "boolean"}, "reason": {"type": "string", "maxLength": 10}}}


class FakeModels:
    def __init__(self, response):
        self.response, self.calls = response, []

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        return self.response


def resp(text='{"supported": true, "reason": "ok"}', finish=types.FinishReason.STOP, block=None):
    return NS(text=text, prompt_feedback=NS(block_reason=block) if block else None,
              candidates=[NS(finish_reason=finish)] if finish is not None else [],
              usage_metadata=NS(prompt_token_count=100, candidates_token_count=20, thoughts_token_count=5),
              model_version="model-g")


def make_client(monkeypatch, response):
    monkeypatch.setenv("GOOGLE_API_KEY", "test-not-a-real-key")
    c = GoogleClient("model-g", Budget(10, 10**6, 10**6), thinking_budget=512)
    fake = FakeModels(response)
    c._client = NS(models=fake)
    return c, fake


def test_request_shape(monkeypatch):
    c, fake = make_client(monkeypatch, resp())
    out = c.complete_json("verify", "sys", "user", SCHEMA, 4000)
    cfg = fake.calls[0]["config"]
    assert not cfg.tools  # least privilege: no tools at all
    assert cfg.response_mime_type == "application/json" and cfg.system_instruction == "sys"
    sent = json.dumps(cfg.response_json_schema)
    assert "maxLength" not in sent and "additionalProperties" not in sent
    assert cfg.thinking_config.thinking_budget == 512
    assert out.data == {"supported": True, "reason": "ok"}
    assert c.budget.input_tokens == 100 and c.budget.output_tokens == 25  # thinking tokens counted


@pytest.mark.parametrize("finish", [types.FinishReason.SAFETY, types.FinishReason.PROHIBITED_CONTENT])
def test_safety_stop_is_a_refusal(monkeypatch, finish):
    c, _ = make_client(monkeypatch, resp(text="", finish=finish))
    with pytest.raises(LLMRefusal):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_blocked_prompt_is_a_refusal(monkeypatch):
    c, _ = make_client(monkeypatch, resp(text="", finish=None, block="SAFETY"))
    with pytest.raises(LLMRefusal):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)


def test_truncation_raises(monkeypatch):
    c, _ = make_client(monkeypatch, resp(text='{"supp', finish=types.FinishReason.MAX_TOKENS))
    with pytest.raises(LLMError):
        c.complete_json("verify", "s", "u", SCHEMA, 4000)
