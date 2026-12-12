"""Stages 3-5 — the three agents, each wrapped by deterministic guards.

assess    : classify a batch of items (rubric, perimeter, nature, score, summary, quote)
verify    : non-anchored, sceptical check of each kept summary against its source
synthesis : 5-line executive summary built only from validated items

Every model output goes through security.output_guard before being used.
"""

from __future__ import annotations

import json

from . import prompts
from .config import Config
from .llm import LLMClient, LLMError
from .models import Assessment, CleanItem, Verdict
from .security import output_guard as guard
from .security import spotlight
from .security.audit import AuditLog
from .security.sanitize import sha256

BATCH = 8
MAX_ATTEMPTS = 2  # one retry on invalid output, then the item is left out and reported


def _item_payload(c: CleanItem) -> dict:
    return {"item_id": c.item_id, "title": c.title, "text": c.text, "category": c.raw.category,
            "default_perimeter": c.raw.default_perimeter, "keyword_hits": c.keyword_hits,
            "source": c.raw.source_name}


def assess(items: list[CleanItem], cfg: Config, llm: LLMClient, audit: AuditLog, nonce: str,
           datamark: bool) -> tuple[list[Assessment], list[str]]:
    system = prompts.assess_system(cfg, spotlight.boundary_instructions(nonce, datamark))
    results: list[Assessment] = []
    failures: list[str] = []
    by_id = {c.item_id: c for c in items}

    for start in range(0, len(items), BATCH):
        batch = items[start:start + BATCH]
        docs = "\n\n".join(
            spotlight.wrap(c.item_id, {
                "source": c.raw.source_name, "source_category": c.raw.category,
                "default_perimeter": c.raw.default_perimeter, "published": c.raw.published,
                "title": c.title, "text": c.text}, nonce, datamark)
            for c in batch)
        user = f"Assess these {len(batch)} items. Item ids: {[c.item_id for c in batch]}.\n\n{docs}"
        schema = prompts.assess_schema(cfg, len(batch))
        ids = {c.item_id for c in batch}

        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                res = llm.complete_json("assess", system, user, schema, 16000,
                                        context={"items": [_item_payload(c) for c in batch]})
                guard.validate(res.data, schema)
                got = [a["item_id"] for a in res.data["assessments"]]
                unknown = set(got) - ids
                if unknown:
                    raise guard.GuardError(f"unknown item ids returned: {sorted(unknown)}")
                if len(got) != len(set(got)):
                    raise guard.GuardError("duplicate item ids returned")
                audit.log("assess", "llm_output_accepted", model=res.model, attempt=attempt,
                          input_sha256=sha256(user), output_sha256=sha256(json.dumps(res.data, sort_keys=True)))
                break
            except (LLMError, guard.GuardError) as e:
                audit.log("assess", "llm_output_rejected", attempt=attempt, error=str(e))
                res = None
        if res is None:
            failures.extend(sorted(ids))
            continue

        for a in res.data["assessments"]:
            c = by_id[a["item_id"]]
            notes: list[str] = []
            review = False
            nature, note = guard.enforce_nature(a["nature"], c.raw.category, cfg.fact_categories)
            if note:
                notes.append(note)
            if a["injection_suspected"]:
                notes.append("the classifier flagged text addressed to an AI in this item")
                review = True
            if not guard.quote_is_grounded(a["evidence_quote"], c.text):
                notes.append("evidence quote not found verbatim in the source")
                review = True
            if guard.contains_url(a["title_fr"] + " " + a["summary_fr"]):
                # The prompt forbids URLs in summaries: one appearing is a sign that the item's
                # text steered the model (indirect prompt injection).
                notes.append("model output contained a URL (possible injection influence)")
                review = True
            keep = a["keep"] and a["score"] >= cfg.min_score_kept
            results.append(Assessment(a["item_id"], keep, a["rubric"], a["perimeter"], nature, a["score"],
                                      a["title_fr"], a["summary_fr"], a["evidence_quote"], a["rationale"],
                                      notes, review))
            audit.log("assess", "item_assessed", item_id=a["item_id"], keep=keep, score=a["score"],
                      rubric=a["rubric"], guard_notes=notes)
        missing = ids - {a["item_id"] for a in res.data["assessments"]}
        failures.extend(sorted(missing))
    return results, failures


def verify(pairs: list[tuple[CleanItem, Assessment]], llm: LLMClient, audit: AuditLog, nonce: str,
           datamark: bool) -> list[Verdict]:
    """Non-anchored: the verifier sees the claim and the source, never the score or rationale."""
    system = prompts.verify_system(spotlight.boundary_instructions(nonce, datamark))
    verdicts = []
    for c, a in pairs:
        checks = []
        grounded = guard.quote_is_grounded(a.evidence_quote, c.text)
        checks.append("quote grounded" if grounded else "quote NOT grounded")
        claim = {"title_fr": a.title_fr, "summary_fr": a.summary_fr}
        user = ("CLAIM (written by another analyst, may be wrong):\n"
                + json.dumps(claim, ensure_ascii=False)
                + "\n\nSOURCE:\n" + spotlight.wrap(c.item_id, {"title": c.title, "text": c.text}, nonce, datamark))
        try:
            res = llm.complete_json("verify", system, user, prompts.VERIFY_SCHEMA, 4000,
                                    context={"claim": claim, "source_text": c.title + " " + c.text})
            guard.validate(res.data, prompts.VERIFY_SCHEMA)
            supported = bool(res.data["supported"]) and grounded
            reason = res.data["reason"]
        except (LLMError, guard.GuardError) as e:
            supported, reason = False, f"verification failed: {e}"  # fail closed
        verdicts.append(Verdict(c.item_id, supported, reason, checks))
        audit.log("verify", "item_verified", item_id=c.item_id, supported=supported, checks=checks)
    return verdicts


def synthesis(kept: list[tuple[CleanItem, Assessment]], llm: LLMClient, audit: AuditLog, nonce: str,
              datamark: bool) -> list[tuple[str, list[str]]]:
    if not kept:
        return []
    system = prompts.synthesis_system(spotlight.boundary_instructions(nonce, datamark))
    payload = [{"item_id": a.item_id, "rubric": a.rubric, "perimeter": a.perimeter, "score": a.score,
                "title_fr": a.title_fr, "summary_fr": a.summary_fr} for _, a in kept]
    # Summaries are model-written from untrusted text: they stay inside the data boundary.
    user = "Validated items:\n" + spotlight.wrap("validated-items", {"items": json.dumps(payload, ensure_ascii=False)},
                                                 nonce, datamark)
    schema = prompts.synthesis_schema()
    try:
        res = llm.complete_json("synthesis", system, user, schema, 4000, context={"items": payload})
        guard.validate(res.data, schema)
    except (LLMError, guard.GuardError) as e:
        audit.log("synthesis", "llm_output_rejected", error=str(e))
        return []
    valid_ids = {a.item_id for _, a in kept}
    lines = []
    for line in res.data["lines"]:
        refs = [i for i in line["item_ids"] if i in valid_ids]
        if not refs:  # a line that cites nothing we validated is dropped
            audit.log("synthesis", "line_dropped", reason="no valid item reference")
            continue
        lines.append((line["text"], refs))
    return lines
