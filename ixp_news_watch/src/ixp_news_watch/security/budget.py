"""Hard budget on model usage (unbounded consumption is a security risk too:
cost, denial of wallet, runaway loops). The budget is checked *before* each call."""

from __future__ import annotations

from dataclasses import dataclass, field


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class Budget:
    max_calls: int
    max_input_tokens: int
    max_output_tokens: int
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    per_stage: dict[str, dict[str, int]] = field(default_factory=dict)

    def before_call(self, stage: str) -> None:
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"max_llm_calls reached ({self.max_calls}) before stage {stage}")
        if self.input_tokens >= self.max_input_tokens or self.output_tokens >= self.max_output_tokens:
            raise BudgetExceeded(f"token budget exhausted before stage {stage}")

    def record(self, stage: str, input_tokens: int, output_tokens: int) -> None:
        self.calls += 1
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        s = self.per_stage.setdefault(stage, {"calls": 0, "input_tokens": 0, "output_tokens": 0})
        s["calls"] += 1
        s["input_tokens"] += input_tokens
        s["output_tokens"] += output_tokens
