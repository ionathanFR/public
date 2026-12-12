"""Model selection (user-specified, no default) and the Anthropic adapter, tested against a fake SDK."""

import json
from types import SimpleNamespace as NS

import pytest

from ixp_news_watch.llm import ConfigError, LLMError, LLMRefusal, build_llm
from ixp_news_watch.providers.anthropic_api import AnthropicClient, api_schema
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


LLM_CFG = {"providers": {"anthropic": {"refusal_fallback": False}}}


@pytest.mark.parametrize("stages, overrides", [
    ({}, None),                                                      # nothing chosen
    ({"assess": "anthropic:model-a", "verify": None}, None),         # one stage missing
    ({}, {"all": "model-a"}),                                        # provider missing
    ({}, {"all": "unknown-provider:model-a"}),                       # unknown provider
    ({}, {"verifyy": "anthropic:model-a"}),                          # unknown stage
])
def test_no_default_model(monkeypatch, stages, overrides):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    with pytest.raises(ConfigError):
        build_llm({**LLM_CFG, "stages": stages}, Budget(10, 10**6, 10**6), overrides)


def test_live_run_without_models_fails_before_any_network_call(tmp_path):
    from ixp_news_watch.pipeline import run
    with pytest.raises(ConfigError):
        run(demo=False, out_dir=tmp_path)


def test_each_stage_gets_its_own_model(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    budget = Budget(10, 10**6, 10**6)
    router = build_llm({**LLM_CFG, "stages": {}}, budget,
                       {"all": "anthropic:model-a", "verify": "anthropic:model-b"})
    fakes = {}
    for stage, client in router.clients.items():
        fake = fakes.setdefault(client.model, FakeMessages(resp()))
        client._client = NS(messages=fake, beta=NS(messages=fake))
    router.complete_json("assess", "s", "u", SCHEMA, 100)
    router.complete_json("verify", "s", "u", SCHEMA, 100)
    assert fakes["model-a"].calls[0]["model"] == "model-a"
    assert fakes["model-b"].calls[0]["model"] == "model-b"
    assert router.clients["assess"] is router.clients["synthesis"]  # one client per model
    assert budget.calls == 2  # the budget is shared across models


def test_same_model_for_author_and_verifier_is_reported(tmp_path, monkeypatch):
    from ixp_news_watch.pipeline import run
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    router = build_llm({**LLM_CFG, "stages": {}}, Budget(60, 10**6, 10**6), {"all": "anthropic:model-a"})
    offline = __import__("ixp_news_watch.llm", fromlist=["OfflineClient"]).OfflineClient(router.clients["assess"].budget)
    router.clients = {k: offline for k in router.clients}  # same object for every stage
    res = run(demo=True, out_dir=tmp_path, llm=router)
    assert "même modèle" in res.report_md
