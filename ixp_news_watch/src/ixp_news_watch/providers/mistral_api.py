"""Adapter for the Mistral AI chat completions API.

Structured outputs (strict JSON schema), no tools (least privilege), truncation and error
handling. The model id is always given by the user.

Options (config: llm.providers.mistral): none.
Credentials: the adapter reads the MISTRAL_API_KEY environment variable and passes it to the
SDK explicitly, so that a missing key fails here with a clear error before any call (the SDK
can also read that variable by itself). The key is never stored or logged.
"""

from __future__ import annotations

import os

from ..llm import LLMError, LLMResult, parse_json, strip_schema
from ..security.budget import Budget


class MistralClient:
    def __init__(self, model: str, budget: Budget) -> None:
        from mistralai.client import Mistral  # imported lazily: only needed when a stage uses it

        key = os.environ.get("MISTRAL_API_KEY")
        if not key:
            raise LLMError("MISTRAL_API_KEY is not set in the environment")
        self._client = Mistral(api_key=key)
        self.model = model
        self.budget = budget
        self.name = f"mistral:{model}"

    def complete_json(self, stage, system, user, schema, max_tokens, context=None) -> LLMResult:
        from mistralai.client import models

        self.budget.before_call(stage)
        resp = self._client.chat.complete(
            model=self.model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            max_tokens=max_tokens,
            response_format=models.ResponseFormat(
                type="json_schema",
                json_schema=models.JSONSchema(name=f"{stage}_output", schema_definition=strip_schema(schema),
                                              strict=True)),
            # No `tools`: the agents can read and answer, never act.
        )
        usage = resp.usage
        n_in, n_out = (usage.prompt_tokens or 0, usage.completion_tokens or 0) if usage else (0, 0)
        self.budget.record(stage, n_in, n_out)

        if not resp.choices:
            raise LLMError(f"no answer at stage {stage}")
        choice = resp.choices[0]
        if choice.finish_reason in ("length", "model_length"):
            raise LLMError(f"output truncated at stage {stage} ({choice.finish_reason})")
        if choice.finish_reason not in ("stop", None):
            raise LLMError(f"unexpected finish at stage {stage} ({choice.finish_reason})")
        content = choice.message.content
        if not isinstance(content, str):  # list of chunks: keep the text ones
            content = "".join(getattr(c, "text", "") or "" for c in (content or []))
        return LLMResult(parse_json(content, stage), n_in, n_out, resp.model or self.model)
