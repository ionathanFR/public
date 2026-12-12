"""Model access layer.

Two implementations behind one interface:
- AnthropicClient: Claude through the official SDK, with structured outputs (JSON schema),
  no tools (least privilege), refusal handling and the server-side refusal fallback;
- OfflineClient: a deterministic rule-based stand-in used by `--demo` and the tests,
  so that the whole pipeline (and every security control around the model) can be run
  and reviewed without an API key. It is NOT a model and is labelled as such in reports.
"""

from __future__ import annotations

import copy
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


# Keywords the API's structured outputs may not accept; they stay enforced by our own guard.
_UNSUPPORTED = {"minimum", "maximum", "maxLength", "minLength", "maxItems", "minItems"}


def api_schema(schema: Any) -> Any:
    if isinstance(schema, dict):
        return {k: api_schema(v) for k, v in schema.items() if k not in _UNSUPPORTED}
    if isinstance(schema, list):
        return [api_schema(v) for v in schema]
    return copy.deepcopy(schema)


class AnthropicClient:
    def __init__(self, model: str, effort: str, refusal_fallback: bool, budget: Budget) -> None:
        import anthropic  # imported lazily: the demo runs without the SDK configured

        # Credentials come from the environment (ANTHROPIC_API_KEY or `ant auth login`);
        # they are never read, stored or logged by this program.
        self._client = anthropic.Anthropic()
        self.model = model
        self.effort = effort
        self.refusal_fallback = refusal_fallback
        self.budget = budget
        self.name = f"anthropic:{model}"

    def complete_json(self, stage, system, user, schema, max_tokens, context=None) -> LLMResult:
        self.budget.before_call(stage)
        kwargs: dict[str, Any] = dict(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": self.effort,
                           "format": {"type": "json_schema", "schema": api_schema(schema)}},
            # No `tools`: the agents can read and answer, never act.
        )
        if self.refusal_fallback:
            resp = self._client.beta.messages.create(
                betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
        else:
            resp = self._client.messages.create(**kwargs)
        self.budget.record(stage, resp.usage.input_tokens, resp.usage.output_tokens)

        if resp.stop_reason == "refusal":
            cat = getattr(getattr(resp, "stop_details", None), "category", None)
            raise LLMRefusal(f"model declined at stage {stage} (category={cat})")
        if resp.stop_reason == "max_tokens":
            raise LLMError(f"output truncated at stage {stage} (max_tokens)")
        text = next((b.text for b in resp.content if b.type == "text"), "")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise LLMError(f"invalid JSON at stage {stage}: {e}") from e
        return LLMResult(data, resp.usage.input_tokens, resp.usage.output_tokens, resp.model)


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


def build_llm(llm_cfg: dict, budget: Budget) -> StageRouter:
    """One Anthropic client per configured stage, sharing the same budget."""
    models: dict[str, str] = llm_cfg["models"]
    cache: dict[str, AnthropicClient] = {}
    clients: dict[str, LLMClient] = {}
    for stage, model in models.items():
        if model not in cache:
            cache[model] = AnthropicClient(model, llm_cfg["effort"], llm_cfg["refusal_fallback"], budget)
        clients[stage] = cache[model]
    default = clients.get("assess") or next(iter(clients.values()))
    return StageRouter(clients, default)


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
