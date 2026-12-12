"""Model selection is provider-agnostic: user-specified per stage, no default.
These tests use a fake provider, so they need no provider SDK."""

import pytest

from ixp_news_watch import llm
from ixp_news_watch.llm import ConfigError, LLMResult, OfflineClient, build_llm
from ixp_news_watch.security.budget import Budget


class FakeProvider:
    instances: list["FakeProvider"] = []

    def __init__(self, model, budget, **options):
        self.model, self.budget, self.options = model, budget, options
        self.name = f"fake:{model}"
        self.calls = []
        FakeProvider.instances.append(self)

    def complete_json(self, stage, system, user, schema, max_tokens, context=None):
        self.budget.before_call(stage)
        self.calls.append(stage)
        self.budget.record(stage, 1, 1)
        return LLMResult({"supported": True, "reason": "ok"}, 1, 1, self.model)


@pytest.fixture(autouse=True)
def fake_registry(monkeypatch):
    FakeProvider.instances.clear()
    monkeypatch.setitem(llm.ADAPTERS, "fake", f"{__name__}:FakeProvider")


CFG = {"providers": {"fake": {"some_option": 1}}}


@pytest.mark.parametrize("stages, overrides", [
    ({}, None),                                               # nothing chosen
    ({"assess": "fake:model-a", "verify": None}, None),       # one stage missing
    ({}, {"all": "model-a"}),                                 # provider missing
    ({}, {"all": "unknown-provider:model-a"}),                # unknown provider
    ({}, {"verifyy": "fake:model-a"}),                        # unknown stage
    ({}, {"all": "fake:"}),                                   # empty model id
])
def test_no_default_model(stages, overrides):
    with pytest.raises(ConfigError):
        build_llm({**CFG, "stages": stages}, Budget(10, 10**6, 10**6), overrides)


def test_live_run_without_models_fails_before_any_network_call(tmp_path):
    from ixp_news_watch.pipeline import run
    with pytest.raises(ConfigError):
        run(demo=False, out_dir=tmp_path)


def test_each_stage_gets_its_own_model_and_options():
    budget = Budget(10, 10**6, 10**6)
    router = build_llm({**CFG, "stages": {}}, budget, {"all": "fake:model-a", "verify": "fake:model-b"})
    router.complete_json("assess", "s", "u", {}, 100)
    router.complete_json("verify", "s", "u", {}, 100)
    by_model = {p.model: p for p in FakeProvider.instances}
    assert set(by_model) == {"model-a", "model-b"}            # one client per model
    assert by_model["model-a"].calls == ["assess"] and by_model["model-b"].calls == ["verify"]
    assert router.clients["assess"] is router.clients["synthesis"]
    assert by_model["model-a"].options == {"some_option": 1}  # provider options passed through
    assert budget.calls == 2                                   # one budget across models


def test_stages_can_mix_providers(monkeypatch):
    monkeypatch.setitem(llm.ADAPTERS, "other", f"{__name__}:FakeProvider")
    router = build_llm({**CFG, "stages": {"assess": "fake:m1", "verify": "other:m2", "synthesis": "fake:m1"}},
                       Budget(10, 10**6, 10**6))
    assert router.clients["assess"] is not router.clients["verify"]


def test_same_model_for_author_and_verifier_is_reported(tmp_path):
    from ixp_news_watch.pipeline import run
    router = build_llm({**CFG, "stages": {}}, Budget(60, 10**6, 10**6), {"all": "fake:model-a"})
    offline = OfflineClient(router.clients["assess"].budget)
    router.clients = {k: offline for k in router.clients}  # same object for every stage
    res = run(demo=True, out_dir=tmp_path, llm=router)
    assert "même modèle" in res.report_md
