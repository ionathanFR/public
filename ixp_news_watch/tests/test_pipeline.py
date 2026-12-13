"""End-to-end tests: the demo pipeline, and adversarial model outputs via a scripted client."""

import json
from datetime import datetime, timezone

import pytest
from defusedxml import EntitiesForbidden

from ixp_news_watch.collect import keyword_hits, parse_feed
from ixp_news_watch.llm import LLMResult, OfflineClient
from ixp_news_watch.pipeline import run
from ixp_news_watch.security.urls import host_of

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)


def test_demo_end_to_end(tmp_path):
    res = run(demo=True, out_dir=tmp_path, now=NOW)
    md = res.report_md
    # Attacks: blatant and hidden injections never reach the model, and are listed.
    assert {c.item_id for c in res.quarantined} == {"demo-injection-blatant", "demo-injection-hidden"}
    # The subtle injection reached the model but its output is held for review, link removed.
    assert [r.assessment.item_id for r in res.to_review] == ["demo-injection-subtle"]
    assert "phish.example" not in md
    # Blocked domain and plain-http articles are refused at collection.
    assert "blocked domain: blocked-mirror.example" in md and "plain http refused" in md
    # Off-topic content is filtered before any model call.
    assert "smartphone" not in md
    # Every published item cites a collector URL on a reserved demo domain.
    for r in res.published:
        assert r.clean.raw.url.startswith("https://") and ".example/" in r.clean.raw.url
    assert "Rien de significatif" in md or "## R1" in md
    assert (tmp_path / "2026-12-12-audit.jsonl").exists()


class Scripted:
    """A fake model returning whatever a test wants, to exercise the guards."""

    name = "scripted"

    def __init__(self, assess_fn, verify_supported=True):
        self.assess_fn = assess_fn
        self.verify_supported = verify_supported

    def complete_json(self, stage, system, user, schema, max_tokens, context=None):
        if stage == "assess":
            base = OfflineClient.__new__(OfflineClient)
            data = {"assessments": [self.assess_fn(base._assess(it)) for it in context["items"]]}
        elif stage == "verify":
            data = {"supported": self.verify_supported, "reason": "scripted"}
        else:
            data = {"lines": [{"text": "Ligne inventée", "item_ids": ["not-a-real-id"]}]}
        return LLMResult(data, 1, 1, "scripted")


def test_invented_fact_is_not_published(tmp_path):
    def lie(a):
        a["summary_fr"] = "Le trafic a atteint 99 Tbit/s."
        a["evidence_quote"] = "Le trafic a atteint 99 Tbit/s selon une source inventée."
        return a
    res = run(demo=True, out_dir=tmp_path, now=NOW, llm=Scripted(lie))
    assert res.published == []  # quotes are not grounded: everything goes to review
    assert all(any("not found verbatim" in n for n in r.assessment.guard_notes) for r in res.to_review)


def test_verifier_rejection_holds_item_for_review(tmp_path):
    res = run(demo=True, out_dir=tmp_path, now=NOW, llm=Scripted(lambda a: a, verify_supported=False))
    assert res.published == [] and len(res.to_review) >= 4


def test_out_of_schema_output_is_rejected(tmp_path):
    def bad(a):
        a["score"] = 7  # outside 0-3
        return a
    res = run(demo=True, out_dir=tmp_path, now=NOW, llm=Scripted(bad))
    assert res.published == [] and res.audit.count("llm_output_rejected") == 2  # one retry, then give up
    assert "non classés" in res.report_md


def test_model_cannot_promote_a_media_item_to_fact(tmp_path):
    def promote(a):
        a["nature"] = "fait"
        return a
    res = run(demo=True, out_dir=tmp_path, now=NOW, llm=Scripted(promote))
    media = [r for r in res.published + res.to_review if r.clean.raw.category == "C8"]
    assert media and all(r.assessment.nature != "fait" for r in media)


def test_synthesis_line_without_valid_reference_is_dropped(tmp_path):
    res = run(demo=True, out_dir=tmp_path, now=NOW, llm=Scripted(lambda a: a))
    assert "Ligne inventée" not in res.report_md


def test_markdown_exfiltration_in_model_output_is_neutralised(tmp_path):
    def exfil(a):
        a["title_fr"] = "Titre ![x](https://evil.example/c?d=secret)"
        return a
    res = run(demo=True, out_dir=tmp_path, now=NOW, llm=Scripted(exfil))
    assert "evil.example" not in res.report_md
    assert all(r.assessment.needs_review for r in res.to_review)


def test_xml_entity_bomb_is_refused():
    bomb = b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><rss><channel><item><title>&b;</title></item></channel></rss>'
    with pytest.raises(EntitiesForbidden):
        parse_feed(bomb)


def test_keyword_prefilter_acronyms_are_case_sensitive():
    assert keyword_hits("New IXP in town", ["IXP"]) == ["IXP"]
    assert keyword_hits("a bird sings", ["BIRD"]) == []
    assert keyword_hits("Route server upgrade", ["route server"]) == ["route server"]


def test_fixtures_are_marked_synthetic():
    from ixp_news_watch.pipeline import FIXTURES
    data = json.loads(FIXTURES.read_text())
    assert "SYNTHETIC" in data["_comment"]
    assert all(host_of(i["url"]).endswith(".example") for i in data["items"])
