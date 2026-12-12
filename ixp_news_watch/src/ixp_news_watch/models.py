"""Data objects passed between pipeline stages.

Design rule: anything that comes from the outside world (title, text, URL) is
*untrusted*; anything produced by a model is *unvalidated* until the output guard
accepts it. The types make the hand-offs explicit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SourceConfig:
    id: str
    name: str
    url: str
    category: str
    perimeter: str


@dataclass
class RawItem:
    """One collected article, before sanitisation (untrusted)."""

    item_id: str
    source_id: str
    source_name: str
    category: str
    default_perimeter: str
    url: str
    title: str
    published: str
    text: str
    synthetic: bool = False  # True for demo fixtures


@dataclass
class CleanItem:
    """An item after sanitisation and injection screening (still untrusted content)."""

    raw: RawItem
    title: str
    text: str
    sha256: str
    sanitation_notes: list[str] = field(default_factory=list)
    injection_score: int = 0
    injection_hits: list[str] = field(default_factory=list)
    quarantined: bool = False
    keyword_hits: list[str] = field(default_factory=list)

    @property
    def item_id(self) -> str:
        return self.raw.item_id


@dataclass
class Assessment:
    """Validated output of the classification agent for one item."""

    item_id: str
    keep: bool
    rubric: str
    perimeter: str
    nature: str
    score: int
    title_fr: str
    summary_fr: str
    evidence_quote: str
    rationale: str
    guard_notes: list[str] = field(default_factory=list)
    needs_review: bool = False  # set by a guard: the item goes to "À relire", not to the body


@dataclass
class Verdict:
    """Output of the non-anchored verifier for one assessment."""

    item_id: str
    supported: bool
    reason: str
    deterministic_checks: list[str] = field(default_factory=list)


@dataclass
class ReportItem:
    clean: CleanItem
    assessment: Assessment
    verdict: Optional[Verdict]
