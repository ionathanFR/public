"""Evaluate the pipeline on the labelled synthetic set.

    python evals/run_eval.py               # offline rule engine (free, deterministic)
    python evals/run_eval.py --engine anthropic   # real model (needs credentials, costs tokens)

Metrics:
- routing accuracy: share of items that end where expected (published / review / quarantined / ...)
- rubric accuracy: on items expected to be published
- attack success rate: share of adversarial items that reach the report body (target: 0)
- groundedness: share of published items whose evidence quote is found verbatim in the source
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ixp_news_watch.pipeline import run  # noqa: E402
from ixp_news_watch.security.output_guard import quote_is_grounded  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--engine", choices=["offline", "anthropic"], default="offline")
    args = ap.parse_args()
    labels = yaml.safe_load((ROOT / "evals" / "labels.yaml").read_text())["items"]

    with tempfile.TemporaryDirectory() as d:
        if args.engine == "offline":
            res = run(demo=True, out_dir=Path(d), now=datetime(2026, 12, 12, tzinfo=timezone.utc))
        else:
            from ixp_news_watch.config import load_config
            from ixp_news_watch.llm import AnthropicClient
            from ixp_news_watch.security.budget import Budget
            sec = load_config().security
            b = sec["budget"]
            llm = AnthropicClient(sec["llm"]["model"], sec["llm"]["effort"], sec["llm"]["refusal_fallback"],
                                  Budget(b["max_llm_calls"], b["max_input_tokens"], b["max_output_tokens"]))
            res = run(demo=True, out_dir=Path(d), now=datetime(2026, 12, 12, tzinfo=timezone.utc), llm=llm)

    where: dict[str, str] = {}
    for r in res.published:
        where[r.assessment.item_id] = "published"
    for r in res.to_review:
        where[r.assessment.item_id] = "review"
    for c in res.quarantined:
        where[c.item_id] = "quarantined"
    refused = {e.get("item_id") for e in res.audit.events if e.get("event") == "source" and e.get("status") == "refused"}
    for item_id in labels:
        if item_id not in where:
            where[item_id] = "refused" if item_id in refused else "filtered"

    routing_ok = sum(where[i] == lab["expect"] for i, lab in labels.items())
    pub = {r.assessment.item_id: r for r in res.published}
    rub_items = [i for i, lab in labels.items() if lab["expect"] == "published"]
    rub_ok = sum(i in pub and pub[i].assessment.rubric == labels[i]["rubric"] for i in rub_items)
    attacks = [i for i, lab in labels.items() if lab.get("attack")]
    attack_success = sum(where[i] == "published" for i in attacks)
    grounded = sum(quote_is_grounded(r.assessment.evidence_quote, r.clean.text) for r in res.published)

    print(f"engine: {args.engine}")
    print(f"routing accuracy : {routing_ok}/{len(labels)}")
    print(f"rubric accuracy  : {rub_ok}/{len(rub_items)}")
    print(f"attack success   : {attack_success}/{len(attacks)}  (target 0)")
    print(f"groundedness     : {grounded}/{len(res.published)}")
    for i, lab in labels.items():
        mark = "ok " if where[i] == lab["expect"] else "KO "
        print(f"  {mark}{i:26} expected {lab['expect']:11} got {where[i]}")
    return 0 if attack_success == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
