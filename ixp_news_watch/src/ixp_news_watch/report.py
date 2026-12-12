"""Stage 6 — render the watch note (Markdown, in French, original note layout).

Only three kinds of text reach the report: fixed template text, collector metadata
(URL, source name, date) and model-written text passed through `neutralise`. URLs
always come from the collector, never from a model.
"""

from __future__ import annotations

from urllib.parse import quote

from .config import Config
from .models import ReportItem
from .security.output_guard import neutralise

PERIMETER_ORDER = {"FR": 0, "EU": 1, "INT": 2}


def _url(u: str) -> str:
    return quote(u, safe=":/?&=#%~+.,;@-_")


def _item_md(r: ReportItem, consulted: str) -> str:
    a, raw = r.assessment, r.clean.raw
    lines = [
        f"### [{a.perimeter}] {neutralise(a.title_fr, 200)}",
        f"Score {a.score} · {a.nature} · {raw.category} — {neutralise(a.summary_fr, 800)}",
        f"Source : <{_url(raw.url)}> — {neutralise(raw.source_name, 80)}, publié le {raw.published} "
        f"(consulté le {consulted})",
    ]
    notes = list(a.guard_notes)
    if r.verdict and not r.verdict.supported:
        notes.append("vérification : " + r.verdict.reason)
    if notes:
        lines.append("> Contrôles : " + neutralise(" ; ".join(notes), 600))
    return "\n".join(lines)


def _sort(items: list[ReportItem]) -> list[ReportItem]:
    return sorted(items, key=lambda r: (-r.assessment.score, PERIMETER_ORDER.get(r.assessment.perimeter, 9)))


def render(cfg: Config, *, date: str, period: str, engine: str, demo: bool,
           published: list[ReportItem], to_review: list[ReportItem], quarantined: list,
           synthesis: list[tuple[str, list[str]]], limits: list[str], security_stats: dict,
           costs: dict) -> str:
    p = cfg.profile
    out = [
        f"# Veille NIS 2 — {p['entity_type']['label_fr']} — {date}",
        "",
        f"Période : {period} · Profil : {p['entity_type']['id']} · Moteur : {engine}",
        "",
        "> **Brouillon généré automatiquement, à relire avant toute diffusion.** "
        "Chaque élément cite sa source ; les éléments non vérifiés ou signalés sont isolés "
        "dans la section « À relire ».",
    ]
    if demo:
        out += ["", "> **Démonstration** : données synthétiques (domaines réservés `.example`) et moteur à "
                    "règles déterministes à la place du modèle. Aucun fait réel n'est affirmé ici."]

    out += ["", "## Synthèse"]
    titles = {r.assessment.item_id: r.assessment.title_fr for r in published}
    if synthesis:
        for text, refs in synthesis:
            ref_titles = [titles[i] for i in refs if titles[i] not in text]
            suffix = (" (voir : " + "; ".join(neutralise(t, 80) for t in ref_titles) + ")") if ref_titles else ""
            out.append(f"- {neutralise(text, 400)}{suffix}")
    else:
        out.append("- Aucune synthèse produite.")

    for code, rub in p["rubrics"].items():
        out += ["", f"## {code} — {rub['fr']}", ""]
        items = _sort([r for r in published if r.assessment.rubric == code])
        out += [_item_md(r, date) + "\n" for r in items] or ["Rien de significatif sur la période."]

    signals = [r for r in published if r.assessment.nature == "signal"]
    upcoming = [r for r in published if r.assessment.nature == "annonce"]
    out += ["", "## Signaux faibles", ""]
    out += [f"- [{r.assessment.perimeter}] ({r.assessment.rubric}) {neutralise(r.assessment.title_fr, 200)}" for r in signals] \
        or ["Aucun signal faible retenu."]
    out += ["", "## À venir (agenda, consultations, échéances)", ""]
    out += [f"- [{r.assessment.perimeter}] ({r.assessment.rubric}) {neutralise(r.assessment.title_fr, 200)}" for r in upcoming] \
        or ["Rien de daté repéré."]

    out += ["", "## À relire (non vérifiés ou signalés par les contrôles)", ""]
    out += [_item_md(r, date) + "\n" for r in _sort(to_review)] or ["Aucun."]

    out += ["", "## Quarantaine (tentatives d'injection présumées, non transmises au modèle)", ""]
    out += [f"- {neutralise(c.raw.source_name, 80)} — <{_url(c.raw.url)}> — règles : {', '.join(c.injection_hits)} "
            f"(score {c.injection_score})" for c in quarantined] or ["Aucune."]

    out += ["", "## Limites", ""]
    out += [f"- {neutralise(x, 300)}" for x in limits] or ["- Aucune limite relevée."]

    out += ["", "## Sécurité du traitement", ""]
    out += [f"- {k} : {v}" for k, v in security_stats.items()]

    out += ["", "## Coût", ""]
    out.append(f"- Appels : {costs['calls']} · jetons d'entrée : {costs['input_tokens']} · "
               f"jetons de sortie : {costs['output_tokens']}" + (" (estimation, moteur hors ligne)" if demo else ""))
    for stage, s in costs["per_stage"].items():
        out.append(f"  - {stage} : {s['calls']} appel(s), {s['input_tokens']} / {s['output_tokens']} jetons")
    return "\n".join(out) + "\n"
