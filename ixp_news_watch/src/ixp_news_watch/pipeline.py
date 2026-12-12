"""Orchestration: deterministic code drives the sequence; models are called only for judgement.

  collect -> sanitise -> screen -> keyword filter -> assess -> guard -> verify -> synthesis -> render
  (code)     (code)      (code)    (code)            (model)   (code)   (model+code) (model)    (code)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import agents, collect, report
from .config import Config, load_config
from .llm import LLMClient, OfflineClient, build_llm
from .models import CleanItem, ReportItem
from .security import injection, spotlight
from .security.audit import AuditLog
from .security.budget import Budget, BudgetExceeded
from .security.sanitize import reveal_hidden, sanitize, sha256
from .security.urls import URLPolicy, URLPolicyError, host_of

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "demo_items.json"


@dataclass
class RunResult:
    report_md: str
    report_path: Path
    audit: AuditLog
    published: list[ReportItem]
    to_review: list[ReportItem]
    quarantined: list[CleanItem]


def prepare(raw_items, cfg: Config, audit: AuditLog) -> list[CleanItem]:
    sec = cfg.security
    out = []
    for r in raw_items:
        title, t_notes = sanitize(r.title, 300)
        text, notes = sanitize(r.text, sec["content"]["max_chars_per_item"])
        # Screen the RAW text with hidden parts revealed: what a human cannot see still counts.
        score, hits = injection.screen(reveal_hidden(r.title + "\n" + r.text))
        c = CleanItem(r, title, text, sha256(text), t_notes + notes, score, hits,
                      quarantined=score >= sec["content"]["injection_quarantine_threshold"],
                      keyword_hits=collect.keyword_hits(title + "\n" + text, cfg.all_keywords()))
        audit.log("prepare", "item_prepared", item_id=c.item_id, source=r.source_id, sha256=c.sha256,
                  sanitation=c.sanitation_notes, injection_score=score, injection_hits=hits,
                  quarantined=c.quarantined, keyword_hits=len(c.keyword_hits))
        out.append(c)
    return out


def run(*, demo: bool, out_dir: Path, days: int = 30, config_dir: Path | None = None,
        llm: LLMClient | None = None, fixtures: Path | None = None,
        now: datetime | None = None, models: dict[str, str] | None = None) -> RunResult:
    cfg = load_config(config_dir)
    sec = cfg.security
    now = now or datetime.now(timezone.utc)
    date = now.date().isoformat()
    out_dir.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(out_dir / f"{date}-audit.jsonl")
    budget = Budget(sec["budget"]["max_llm_calls"], sec["budget"]["max_input_tokens"],
                    sec["budget"]["max_output_tokens"])
    limits: list[str] = []

    # Models are chosen by the user (no default); resolved first so a missing choice fails fast.
    if llm is None:
        llm = OfflineClient(budget) if demo and not models else build_llm(sec["llm"], budget, models)
    clients = getattr(llm, "clients", {})
    if clients and clients.get("verify") is clients.get("assess"):
        limits.append("Le vérificateur utilise le même modèle que l'auteur : erreurs corrélées possibles")

    # 1. Collect (deterministic)
    policy = URLPolicy({host_of(s.url) for s in cfg.sources}, sec["domains"]["blocked"],
                       sec["network"]["https_only"], sec["domains"]["demo_suffixes"], demo_mode=demo)
    journal: list[dict] = []
    if demo:
        raw = []
        for r in collect.collect_fixtures(fixtures or FIXTURES):
            try:
                policy.check(r.url)
                raw.append(r)
            except URLPolicyError as e:
                journal.append({"source": r.source_id, "item_id": r.item_id, "status": "refused",
                                "detail": f"article refused by URL policy ({host_of(r.url)}: {e})"})
    else:
        raw = collect.collect_live(cfg.sources, collect.Fetcher(policy, sec["network"]), days, now, journal)
    for j in journal:
        audit.log("collect", "source", **j)
        if j["status"] != "ok":
            limits.append(f"Source {j['source']} : {j['detail']}")
    limits += [f"Non collecté : {x['name']} ({x['reason']})" for x in cfg.not_collected]

    # 2. Sanitise + screen + keyword pre-filter (deterministic)
    items = prepare(raw, cfg, audit)
    quarantined = [c for c in items if c.quarantined]
    candidates = [c for c in items if not c.quarantined and c.keyword_hits]
    audit.log("filter", "summary", collected=len(items), quarantined=len(quarantined),
              off_topic=len([c for c in items if not c.quarantined and not c.keyword_hits]),
              sent_to_model=len(candidates))

    # 3-5. Agents
    nonce = spotlight.new_nonce()
    datamark = bool(sec["llm"].get("spotlight_datamarking", False))
    published: list[ReportItem] = []
    to_review: list[ReportItem] = []
    lines: list[tuple[str, list[str]]] = []
    try:
        assessments, failures = agents.assess(candidates, cfg, llm, audit, nonce, datamark)
        if failures:
            limits.append(f"{len(failures)} élément(s) non classés (sortie du modèle rejetée par les contrôles)")
        by_id = {c.item_id: c for c in candidates}
        kept = [(by_id[a.item_id], a) for a in assessments if a.keep]
        verdicts = {v.item_id: v for v in agents.verify(kept, llm, audit, nonce, datamark)}
        for c, a in kept:
            r = ReportItem(c, a, verdicts.get(a.item_id))
            if r.verdict and r.verdict.supported and not a.needs_review:
                published.append(r)
            else:
                to_review.append(r)
        lines = agents.synthesis([(r.clean, r.assessment) for r in published], llm, audit, nonce, datamark)
    except BudgetExceeded as e:
        limits.append(f"Budget atteint, traitement interrompu : {e}")
        audit.log("budget", "exceeded", detail=str(e))

    stats = {
        "Éléments collectés": len(items),
        "Éléments nettoyés (contenu caché retiré)": sum(1 for c in items if c.sanitation_notes),
        "Éléments en quarantaine (injection présumée)": len(quarantined),
        "Éléments hors sujet écartés sans appel au modèle": len([c for c in items if not c.quarantined and not c.keyword_hits]),
        "Éléments transmis au modèle": len(candidates),
        "Sorties de modèle rejetées par les contrôles": audit.count("llm_output_rejected"),
        "Éléments retenus et vérifiés": len(published),
        "Éléments à relire": len(to_review),
    }
    period = f"{(now - timedelta(days=days)).date().isoformat()} → {date}"
    md = report.render(cfg, date=date, period=period, engine=llm.name, demo=demo, published=published,
                       to_review=to_review, quarantined=quarantined, synthesis=lines, limits=limits,
                       security_stats=stats, costs={"calls": budget.calls, "input_tokens": budget.input_tokens,
                                                    "output_tokens": budget.output_tokens,
                                                    "per_stage": budget.per_stage})
    path = out_dir / f"{date}-veille-ixp.md"
    path.write_text(md, encoding="utf-8")
    (out_dir / f"{date}-journal-collecte.json").write_text(
        json.dumps(journal, ensure_ascii=False, indent=2), encoding="utf-8")
    return RunResult(md, path, audit, published, to_review, quarantined)
