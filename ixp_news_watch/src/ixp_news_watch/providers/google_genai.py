"""Adapter for Google's Gemini API (Google Gen AI SDK).

JSON output constrained by a JSON schema, no tools (least privilege), blocked-prompt,
safety-stop and truncation handling. The model id is always given by the user.

Options (config: llm.providers.google):
  thinking_budget   optional thinking budget in tokens, for models that support it
Credentials are resolved by the provider's SDK from the environment
(GOOGLE_API_KEY or GEMINI_API_KEY, or Vertex AI settings).
"""

from __future__ import annotations

from typing import Any

from ..llm import CONSTRAINT_KEYWORDS, LLMError, LLMRefusal, LLMResult, parse_json, strip_schema
from ..security.budget import Budget

# Gemini's schema mode accepts a subset of JSON Schema: constraints that may be rejected are
# stripped here and enforced by the output guard instead.
_DROP = CONSTRAINT_KEYWORDS | {"additionalProperties"}
_REFUSAL_REASONS = {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION"}


class GoogleClient:
    def __init__(self, model: str, budget: Budget, thinking_budget: int | None = None) -> None:
        from google import genai  # imported lazily: only needed when a stage uses this provider

        self._client = genai.Client()
        self.model = model
        self.thinking_budget = thinking_budget
        self.budget = budget
        self.name = f"google:{model}"

    def complete_json(self, stage, system, user, schema, max_tokens, context=None) -> LLMResult:
        from google.genai import types

        self.budget.before_call(stage)
        config: dict[str, Any] = dict(
            system_instruction=system,
            response_mime_type="application/json",
            response_json_schema=strip_schema(schema, _DROP),
            max_output_tokens=max_tokens,
            # No `tools`: the agents can read and answer, never act.
        )
        if self.thinking_budget is not None:
            config["thinking_config"] = types.ThinkingConfig(thinking_budget=self.thinking_budget)
        resp = self._client.models.generate_content(
            model=self.model, contents=user, config=types.GenerateContentConfig(**config))
        um = resp.usage_metadata
        n_in = (um.prompt_token_count or 0) if um else 0
        n_out = ((um.candidates_token_count or 0) + (um.thoughts_token_count or 0)) if um else 0
        self.budget.record(stage, n_in, n_out)

        feedback = resp.prompt_feedback
        if feedback is not None and feedback.block_reason:
            raise LLMRefusal(f"prompt blocked at stage {stage} ({feedback.block_reason})")
        if not resp.candidates:
            raise LLMRefusal(f"no answer at stage {stage}")
        reason = getattr(resp.candidates[0].finish_reason, "name", str(resp.candidates[0].finish_reason))
        if reason == "MAX_TOKENS":
            raise LLMError(f"output truncated at stage {stage} (max tokens)")
        if reason in _REFUSAL_REASONS:
            raise LLMRefusal(f"model declined at stage {stage} ({reason})")
        if reason not in ("STOP", "FINISH_REASON_UNSPECIFIED", "None"):
            raise LLMError(f"unexpected finish at stage {stage} ({reason})")
        return LLMResult(parse_json(resp.text or "", stage), n_in, n_out, resp.model_version or self.model)
