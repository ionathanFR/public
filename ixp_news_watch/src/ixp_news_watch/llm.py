"""Model access layer, independent of any provider.

- LLMClient: the interface every agent uses (a JSON answer to a system + user prompt);
- StageRouter / build_llm: one model per stage, chosen by the user as "<provider>:<model id>";
  no model is chosen by default;
- provider adapters live in providers/ (one per provider API);
- OfflineClient: a deterministic rule-based stand-in used by `--demo` and the tests,
  so that the whole pipeline (and every security control around the model) can be run
  and reviewed without credentials. It is NOT a model and is labelled as such in reports.
"""

from __future__ import annotations

import importlib
import json
import re
from dataclasses import dataclass
from typing import Any, Protocol

from .security.budget import Budget


class LLMError(RuntimeError):
    pass


class LLMRefusal(LLMError):
    pass


@dataclass
class LLMResult:
    data: Any
    input_tokens: int
    output_tokens: int
    model: str


class LLMClient(Protocol):
    name: str

    def complete_json(self, stage: str, system: str, user: str, schema: dict, max_tokens: int,
                      context: dict | None = None) -> LLMResult: ...


# JSON Schema keywords some providers' structured-output modes reject. Adapters may strip them
# before sending: the output guard still enforces the full schema on every answer.
CONSTRAINT_KEYWORDS = frozenset({"minimum", "maximum", "maxLength", "minLength", "maxItems", "minItems"})


def strip_schema(schema: Any, drop: frozenset[str] = CONSTRAINT_KEYWORDS) -> Any:
    if isinstance(schema, dict):
        return {k: strip_schema(v, drop) for k, v in schema.items() if k not in drop}
    if isinstance(schema, list):
        return [strip_schema(v, drop) for v in schema]
    return schema


def parse_json(text: str, stage: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise LLMError(f"invalid JSON at stage {stage}: {e}") from e


class StageRouter:
    """Route each pipeline stage to its own client (model or provider), behind one interface."""

    def __init__(self, clients: dict[str, LLMClient], default: LLMClient) -> None:
        self.clients = clients
        self.default = default
        names = {stage: c.name for stage, c in clients.items()}
        self.name = ", ".join(f"{stage} = {n}" for stage, n in names.items()) or default.name

    def complete_json(self, stage, system, user, schema, max_tokens, context=None) -> LLMResult:
        client = self.clients.get(stage, self.default)
        return client.complete_json(stage, system, user, schema, max_tokens, context)


class ConfigError(ValueError):
    pass


STAGES = ("assess", "verify", "synthesis")


# Provider adapters: name -> "module:Class". Imported only when a stage uses them, so that
# the demo and the core need no provider SDK. To add a provider, write a class implementing
# LLMClient in providers/ (constructor: model id, budget, then the provider's own options)
# and register it here.
ADAPTERS: dict[str, str] = {
    "anthropic": "ixp_news_watch.providers.anthropic_api:AnthropicClient",
    "google": "ixp_news_watch.providers.google_genai:GoogleClient",
    "mistral": "ixp_news_watch.providers.mistral_api:MistralClient",
    "openai": "ixp_news_watch.providers.openai_api:OpenAIClient",
}


def _load_adapter(provider: str):
    module, _, cls = ADAPTERS[provider].partition(":")
    return getattr(importlib.import_module(module), cls)


def parse_model_spec(spec: str | None, stage: str) -> tuple[str, str]:
    if not spec or ":" not in spec:
        raise ConfigError(
            f"no model given for stage '{stage}'. There is no default: set llm.stages.{stage} in "
            f"config/security.yaml, or pass --model {stage}=<provider>:<model id> "
            f"(--model all=... sets every stage).")
    provider, model = spec.split(":", 1)
    if not model.strip():
        raise ConfigError(f"empty model id for stage '{stage}'")
    return provider.strip(), model.strip()


def build_llm(llm_cfg: dict, budget: Budget, overrides: dict[str, str] | None = None) -> StageRouter:
    """Build one client per stage from user-specified "<provider>:<model>" specs, sharing one budget."""
    specs = dict(llm_cfg.get("stages") or {})
    for stage, spec in (overrides or {}).items():
        if stage == "all":
            specs.update({s: spec for s in STAGES})
        elif stage in STAGES:
            specs[stage] = spec
        else:
            raise ConfigError(f"unknown stage '{stage}' (expected one of {STAGES} or 'all')")
    cache: dict[str, LLMClient] = {}
    clients: dict[str, LLMClient] = {}
    for stage in STAGES:
        provider, model = parse_model_spec(specs.get(stage), stage)
        if provider not in ADAPTERS:
            raise ConfigError(f"unknown provider '{provider}' for stage '{stage}' "
                              f"(available adapters: {sorted(ADAPTERS)})")
        key = f"{provider}:{model}"
        if key not in cache:
            options = (llm_cfg.get("providers") or {}).get(provider) or {}
            cache[key] = _load_adapter(provider)(model, budget, **options)
        clients[stage] = cache[key]
    return StageRouter(clients, clients["assess"])


class OfflineClient:
    """Deterministic stand-in for the demo and tests (keyword rules, no network)."""

    name = "offline-rules (not a model)"

    def __init__(self, budget: Budget) -> None:
        self.budget = budget

    def complete_json(self, stage, system, user, schema, max_tokens, context=None) -> LLMResult:
        self.budget.before_call(stage)
        ctx = context or {}
        if stage == "assess":
            data = {"assessments": [self._assess(it) for it in ctx["items"]]}
        elif stage == "verify":
            data = self._verify(ctx)
        elif stage == "synthesis":
            data = self._synthesis(ctx)
        else:
            raise LLMError(f"unknown stage {stage}")
        # Rough token estimate so that the cost journal works in demo mode too.
        self.budget.record(stage, len(system + user) // 4, len(json.dumps(data)) // 4)
        return LLMResult(data, len(system + user) // 4, len(json.dumps(data)) // 4, self.name)

    @staticmethod
    def _sentences(text: str) -> list[str]:
        return [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if len(s.strip()) >= 20]

    def _assess(self, it: dict) -> dict:
        text = f"{it['title']}. {it['text']}"
        low = text.lower()
        rubric_words = {
            "R3": ["cve", "vulnerab", "vulnérab", "crash", "outage", "panne", "ddos", "hijack", "leak", "incident"],
            "R5": ["nis 2", "nis2", "transposition", "berec", "regulation", "règlement", "loi", "décret"],
            "R4": ["manrs", "good practice", "bonne pratique", "guide", "resilience", "résilience", "blackholing"],
            "R2": ["rpki", "aspa", "route server", "serveur de route", "bmp", "400g", "ix-api", "rfc"],
            "R1": ["members", "membres", "traffic", "trafic", "merger", "fusion", "new ixp", "tbit"],
        }
        counts = {r: sum(low.count(w) for w in ws) for r, ws in rubric_words.items()}
        rubric = max(counts, key=lambda r: (counts[r], -int(r[1])))
        score = {"R3": 2, "R5": 2, "R4": 2, "R2": 1, "R1": 1}[rubric] if counts[rubric] else 0
        if rubric in ("R3", "R4") and ("route server" in low or "serveur de route" in low):
            score = min(3, score + 1)
        if not it.get("keyword_hits"):
            score = 0
        sentences = self._sentences(it["text"])
        quote = next((s for s in sentences if any(k.lower() in s.lower() for k in it.get("keyword_hits", []))),
                     sentences[0] if sentences else "")
        return {
            "item_id": it["item_id"],
            "keep": score >= 1,
            "rubric": rubric,
            "perimeter": it["default_perimeter"],
            "nature": "fait" if it["category"] in ("C1", "C2", "C3", "C4", "C5", "C6") else "analyse",
            "score": score,
            "title_fr": it["title"][:150],
            "summary_fr": " ".join(sentences[:2])[:600],
            "evidence_quote": quote[:300],
            "injection_suspected": False,  # rules cannot notice subtle injections: a real model can
            "rationale": f"offline rules: {counts[rubric]} rubric keyword(s), score grid applied",
        }

    def _verify(self, ctx: dict) -> dict:
        claim, source = ctx["claim"], ctx["source_text"].lower()
        numbers = re.findall(r"\d+(?:[.,]\d+)?", claim["summary_fr"])
        missing = [n for n in numbers if n not in source]
        ok = not missing
        return {"supported": ok,
                "reason": "all figures found in source" if ok else f"figures not found in source: {missing}"}

    def _synthesis(self, ctx: dict) -> dict:
        top = sorted(ctx["items"], key=lambda x: -x["score"])[:5]
        return {"lines": [{"text": f"{x['rubric']} : {x['title_fr']}", "item_ids": [x["item_id"]]} for x in top]}
