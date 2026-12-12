"""Adapter for the Anthropic Messages API.

Structured outputs (JSON schema), no tools (least privilege), refusal and truncation
handling. The model id is always given by the user.

Options (config: llm.providers.anthropic):
  effort            optional reasoning effort, for models that support it
  refusal_fallback  optional server-side refusal fallback (beta), default false
Credentials are resolved by the provider's SDK from the environment.
"""

from __future__ import annotations

from typing import Any

from ..llm import LLMError, LLMRefusal, LLMResult, parse_json, strip_schema
from ..security.budget import Budget


def api_schema(schema: Any) -> Any:
    return strip_schema(schema)


class AnthropicClient:
    def __init__(self, model: str, budget: Budget, effort: str | None = None,
                 refusal_fallback: bool = False) -> None:
        import anthropic  # imported lazily: the demo runs without the SDK configured

        # Credentials are resolved by the SDK from the environment;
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
            output_config={"format": {"type": "json_schema", "schema": api_schema(schema)}},
            # No `tools`: the agents can read and answer, never act.
        )
        if self.effort:
            kwargs["output_config"]["effort"] = self.effort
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
        data = parse_json(text, stage)
        return LLMResult(data, resp.usage.input_tokens, resp.usage.output_tokens, resp.model)


