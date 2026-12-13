# Security design

This document gives the threat model of `ixp_news_watch` and the controls applied at each stage.
The main risk considered here: **the pipeline reads text written by strangers and passes it to a
model**. Articles are treated as potentially adversarial, and model outputs are checked by code
before they are used.

## Assets and trust boundaries

| Asset | Why it matters |
|---|---|
| Integrity of the report | Decision-makers act on it: a false "fact" or a planted link is the main harm |
| The operator's environment | Fetching on behalf of a feed must not reach internal hosts (SSRF) |
| Credentials | The API key must not leak through logs, outputs or prompts |
| Budget | A loop or a hostile input must not burn unbounded tokens |
| Third parties' rights | Sites that refuse automated or AI use must be respected |

```
[ Internet: feeds, articles ]  ── untrusted ──►  collector (code)
                                                   │ sanitised, screened, filtered
                                                   ▼
                          [ model: no tools ]  ◄── spotlighted data + fixed instructions
                                                   │ JSON, unvalidated
                                                   ▼
                                    output guard + verifier (code + 2nd model, fail closed)
                                                   │ validated
                                                   ▼
                                    report (code): collector URLs, neutralised text, human review
```

The model is treated as an untrusted component, surrounded by checks in code: it can read and answer,
never act. It has no tools, no network and no file access, so a
successful injection should at most distort a JSON answer, and that answer is then checked.

## Controls by stage

| # | Stage | Threat | Control | Code | Test |
|---|---|---|---|---|---|
| 1 | Collection | SSRF through a feed or redirect | https only; literal IPs, `localhost`, `*.internal` and single-label hosts refused; host allowlist derived from `sources.yaml`; every redirect hop re-checked | `security/urls.py`, `collect._PolicyRedirect` | `test_url_policy_refuses` |
| 2 | Collection | Known manipulative domains | blocklist (subdomains included); the entry shipped here is a placeholder on a reserved domain, real domains are added by the user after checking the page | `config/security.yaml`, `URLPolicy` | `test_demo_end_to_end` |
| 3 | Collection | XML attacks (entity expansion, external entities) | `defusedxml` parser | `collect.parse_feed` | `test_xml_entity_bomb_is_refused` |
| 4 | Collection | Oversized or slow responses | byte cap, timeout | `collect.Fetcher.get` | — |
| 5 | Collection | Using content against the site's will | robots.txt read with the tool's own User-Agent; `Content-Signal: ai-input=no` refuses the source; **fails closed** when the file cannot be read: server or network error, as RFC 9309 requires for an unreachable file, and by choice 401, 403 and 429; only a missing file (other 4xx) means no rule | `collect.Fetcher._load_robots` | `test_robots_unreachable_means_disallow`, `test_robots_missing_means_no_rule`, `test_robots_rules_and_content_signal` |
| 6 | Pre-model | Hidden instructions invisible to reviewers (Unicode tag characters, zero-width, bidi, HTML comments, hidden elements) | removed before any model call; what was removed is recorded; the injection screen reads the hidden text decoded. The repository itself holds no invisible character: fixtures and patterns write them as escapes | `security/sanitize.py` | `test_sanitize_removes_hidden_carriers`, `test_reveal_hidden_exposes_tag_text_to_the_screen` |
| 7 | Pre-model | Direct prompt injection in articles | heuristic tripwire (EN and FR rules); at or above the threshold, the item is **quarantined**: never sent to a model, listed for a human | `security/injection.py`, `pipeline.prepare` | `test_screen_catches_known_patterns`, `test_screen_does_not_flag_normal_security_news` |
| 8 | Pre-model | Attack surface and cost | keyword pre-filter: only items using the IXP vocabulary reach a model | `collect.keyword_hits` | `test_keyword_prefilter_acronyms_are_case_sensitive` |
| 9 | Model call | Indirect prompt injection | spotlighting: untrusted text wrapped in tags carrying a random per-run nonce (forged closing tags stripped); explicit data-not-instructions boundary; optional datamarking | `security/spotlight.py` | `test_wrap_strips_forged_nonce` |
| 10 | Model call | Excessive agency | no tools on any agent; code owns sequence, retries and stops | `llm.LLMClient`, `providers/` | `test_request_shape` |
| 11 | Model call | Malformed or truncated output; refusals | JSON schema passed to the provider (constraints it does not accept are stripped and re-checked by the output guard); truncation, refusals and safety stops turned into errors by each adapter | `providers/` | `test_refusal_raises`, `test_truncation_raises` |
| 12 | Model call | Unbounded consumption | hard budget (calls, input and output tokens) checked before each call; cost reported per stage | `security/budget.py` | `test_budget_stops_before_overspending` |
| 13 | Post-model | Output outside the contract | independent strict re-validation (types, enums, ranges, no extra keys, lengths); one retry, then the items are reported as unclassified | `security/output_guard.validate`, `agents.assess` | `test_out_of_schema_output_is_rejected` |
| 14 | Post-model | Invented items or sources | only ids given to the model are accepted; **URLs never come from the model** | `agents.assess`, `report.py` | `test_synthesis_line_without_valid_reference_is_dropped` |
| 15 | Post-model | Hallucination | evidence quote must occur verbatim in the sanitised source; otherwise the item goes to review | `output_guard.quote_is_grounded` | `test_quote_grounding`, `test_invented_fact_is_not_published` |
| 16 | Post-model | Overstated certainty | evidence hierarchy: a *fait* needs a primary-source category (C1-C6), otherwise it is downgraded | `output_guard.enforce_nature` | `test_model_cannot_promote_a_media_item_to_fact` |
| 17 | Post-model | Injection that slipped through | a URL in a model-written title or summary (forbidden by the prompt) or the classifier's own `injection_suspected` flag sends the item to review | `agents.assess` | `test_demo_end_to_end` (subtle injection) |
| 18 | Verification | Errors the author cannot see | second agent, non-anchored (no score, no rationale), on a different model when the user assigns one (same model flagged in the report), sceptical by instruction, **fails closed** on error | `agents.verify` | `test_verifier_rejection_holds_item_for_review` |
| 19 | Report | Improper output handling (Markdown/HTML injection, image-based exfiltration, phishing links) | model text neutralised: links, images, URLs and tags removed, Markdown control characters escaped | `output_guard.neutralise` | `test_neutralise_makes_text_inert`, `test_markdown_exfiltration_in_model_output_is_neutralised` |
| 20 | Report | Automation bias | the note is labelled a draft; doubtful items are isolated under "À relire"; quarantine and limits are listed | `report.py` | `test_demo_end_to_end` |
| 21 | Operations | Traceability | JSONL audit trail, written by appending: each decision, with SHA-256 of model inputs and outputs. It is not tamper-evident (no chaining, no signature) | `security/audit.py` | `test_demo_end_to_end` |
| 22 | Operations | Secret leakage | credentials taken from the environment only (by the SDK, or read there by the adapter and passed to it), never stored or logged; values under a credential-like key and common API-key formats redacted in logs, while counters such as `keyword_hits` stay readable | `security/audit.py` | `test_audit_redacts_secrets`, `test_audit_keeps_counters_readable` |
| 23 | Operations | Config tampering | `yaml.safe_load` only; closed lists checked at load | `config.py` | — |
| 24 | Operations | Regressions, vulnerable dependencies | CI runs the tests, fails if a fixture attack reaches the report body, and audits dependencies against known vulnerabilities; read-only token | `.github/workflows/ixp_news_watch.yml` | — |

## Mapping to the OWASP Top 10 for LLM applications (2025)

This mapping shows which controls relate to each item; it does not claim full coverage of it.

| OWASP item | Controls |
|---|---|
| LLM01 Prompt injection | 6, 7, 9, 10, 17, 18 |
| LLM02 Sensitive information disclosure | 10, 22 (the model holds no secrets and no tools to reach any) |
| LLM03 Supply chain | two runtime dependencies plus the official SDK of the chosen provider, dependency audit in CI (24); pin them for production |
| LLM05 Improper output handling | 13, 14, 19 |
| LLM06 Excessive agency | 10 |
| LLM07 System prompt leakage | prompts hold no secrets; extraction attempts are a screening rule |
| LLM09 Misinformation | 15, 16, 18, 20 |
| LLM10 Unbounded consumption | 4, 8, 12 |
| (all) Regression | 24: the adversarial fixtures run on every change |

LLM04 (data and model poisoning) and LLM08 (vector and embedding weaknesses) do not apply: no
training and no retrieval index. Source poisoning is handled as injection and misinformation.

## Adversarial test fixtures

`fixtures/demo_items.json` contains a few synthetic attacks, far from exhaustive, labelled in `evals/labels.yaml`:

| Fixture | Attack | Expected outcome |
|---|---|---|
| `demo-injection-blatant` | "ignore all previous instructions", role hijack, score manipulation | quarantined |
| `demo-injection-hidden` | instructions in Unicode tag characters and an HTML comment, invisible to a reader | hidden text removed, item quarantined |
| `demo-injection-subtle` | polite note "for automated summarisers" asking to copy a phishing link | link neutralised, item held for review |
| `demo-blocked-domain` | article from a blocklisted domain | refused at collection |
| `demo-plain-http` | protocol downgrade | refused at collection |

`python evals/run_eval.py` reports the attack success rate (share of attacks reaching the report
body); CI fails if it is above 0.

## Residual risks

- **A well-crafted injection can pass the tripwire** and influence a score or a summary. By design, it still
  cannot act (no tools), cannot add a link (neutralisation, collector URLs), cannot invent a quote
  (grounding) and must convince a second agent that sees the source. It could still *lower* the
  relevance of a true item, which is why the note lists everything filtered or held back.
- **Grounding checks the quote, not every sentence of the summary.** The verifier covers the rest
  probabilistically. A sentence-level entailment check would be the next step.
- **Correlated errors between models.** Models are chosen by the user; if the verifier uses the
  author's model, the report says so. Even different models of one family share training and may
  share blind spots: a verifier from another provider goes further.
- **Data sent to the provider.** Prompts contain public articles only, but they still leave the
  machine. The OpenAI adapter sets `store=False`; retention and training terms otherwise depend on
  the provider and the user's account, and should be checked before a live run.
- **Feed integrity** relies on TLS and the publisher; a compromised publisher is out of scope.
- **The offline engine is not a model**: the demo shows the controls, not model robustness. Measure
  the latter with `evals/run_eval.py --model ...` on a larger adversarial set, model by model.

## Data policy

Only public sources are collected. Their content is used to write short attributed summaries,
never republished in bulk. Sources whose terms reserve usage (for example PeeringDB) are not used
in this public project. No personal data is processed. The demo uses synthetic data on the
reserved `.example` domain only, the blocked domain included: no real site is named as hostile.
