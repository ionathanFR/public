"""Command line: `python -m ixp_news_watch --demo` or `python -m ixp_news_watch --days 30`."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from .llm import ConfigError
from .pipeline import run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ixp_news_watch", description="NIS 2 news watch on IXP providers")
    ap.add_argument("--demo", action="store_true",
                    help="run on synthetic fixtures; without --model, a rule-based stand-in replaces the models")
    ap.add_argument("--days", type=int, default=30, help="watch period in days (default 30)")
    ap.add_argument("--out", type=Path, default=Path("out"), help="output directory (default ./out)")
    ap.add_argument("--model", action="append", default=[], metavar="STAGE=PROVIDER:MODEL",
                    help="model of a stage (assess, verify, synthesis, or all); required for a live run, "
                         "no default. Example: --model all=<provider>:<model id>")
    ap.add_argument("--date", help="run date YYYY-MM-DD (default today; useful for reproducible demos)")
    args = ap.parse_args(argv)
    now = datetime.fromisoformat(args.date).replace(tzinfo=timezone.utc) if args.date else None
    models = {}
    for m in args.model:
        stage, _, spec = m.partition("=")
        models[stage.strip()] = spec.strip()
    try:
        res = run(demo=args.demo, out_dir=args.out, days=args.days, now=now, models=models or None)
    except ConfigError as e:
        ap.error(str(e))
    print(f"Report: {res.report_path}")
    print(f"Published: {len(res.published)} · to review: {len(res.to_review)} · quarantined: {len(res.quarantined)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
