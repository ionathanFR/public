"""Adapter for the OpenAI Responses API.

Structured outputs (strict JSON schema), no tools (least privilege), refusal and truncation
handling, and `store=False` so that prompts and answers are not kept by the provider for
later retrieval. The model id is always given by the user.

Options (config: llm.providers.openai):
  reasoning_effort  optional reasoning effort, for models that support it
Credentials are resolved by the provider's SDK from the environment.
"""

from __future__ import annotations

from typing import Any

from ..llm import LLMError, LLMRefusal, LLMResult, parse_json, strip_schema
from ..security.budget import Budget


class OpenAIClient:
    def __init__(self, model: str, budget: Budget, reasoning_effort: str | None = None) -> None:
        import openai  # imported lazily: only needed when a stage uses this provider

        self._client = openai.OpenAI()
        self.model = model
        self.reasoning_effort = reasoning_effort
        self.budget = budget
        self.name = f"openai:{model}"

    def complete_json(self, stage, system, user, schema, max_tokens, context=None) -> LLMResult:
        self.budget.before_call(stage)
        kwargs: dict[str, Any] = dict(
            model=self.model,
            instructions=system,
            input=user,
            max_output_tokens=max_tokens,
            text={"format": {"type": "json_schema", "name": f"{stage}_output", "strict": True,
                             "schema": strip_schema(schema)}},
            store=False,
            # No `tools`: the agents can read and answer, never act.
        )
        if self.reasoning_effort:
            kwargs["reasoning"] = {"effort": self.reasoning_effort}
        resp = self._client.responses.create(**kwargs)
        usage = resp.usage
        n_in, n_out = (usage.input_tokens, usage.output_tokens) if usage else (0, 0)
        self.budget.record(stage, n_in, n_out)

        if resp.error:
            raise LLMError(f"provider error at stage {stage}: {resp.error}")
        if resp.status == "incomplete":
            reason = getattr(resp.incomplete_details, "reason", None)
            if reason == "content_filter":
                raise LLMRefusal(f"model output filtered at stage {stage}")
            raise LLMError(f"output incomplete at stage {stage} ({reason})")
        for item in resp.output or []:
            for part in getattr(item, "content", None) or []:
                if getattr(part, "type", None) == "refusal":
                    raise LLMRefusal(f"model declined at stage {stage}")
        return LLMResult(parse_json(resp.output_text, stage), n_in, n_out, resp.model or self.model)
