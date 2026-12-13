# ixp_news_watch

**A public share from a set of private experiments on sector watch and mapping of NIS 2 entities.**

**A personal project.** All of its code was produced by an AI model under my direction; every
commit was made with my account by an AI agent, and its message says so.

Those private experiments explore how AI agents can build, for each entity type covered by the NIS 2
directive (EU 2022/2555), the sector knowledge useful to cybersecurity support: who the players are,
how the sector works, what changes. They combine sector news watch, mapping of operators and sites,
prioritisation and syntheses for decision-makers, and are carried out with several AI models.
Their data stays private.

This repository shares one part of that work: a **news watch** on one entity type, **internet
exchange point (IXP) providers**. It reads public feeds and drafts a sourced watch note in French,
which a person then reviews. **Only the method and the code are shared: none of the data collected
in the private experiments is included.**

It is also an attempt to apply **AI security practices to an agentic pipeline**. The articles it
reads are written by third parties and may be hostile, so model outputs are checked by code before
they are used, and the test suite includes a few injection attempts. The pipeline does not depend
on a given model or provider: the user chooses the model of each agent, and different models can be
used to check each other.

```
python -m ixp_news_watch --demo        # offline, no API key, synthetic data
```

## Architecture

```
ixp_news_watch/
├── config/
│   ├── profile.yaml      what to watch: IXP definition, rubrics R1-R5, perimeters FR/EU/INT,
│   │                     source categories C1-C13, scoring grid, keywords
│   ├── sources.yaml      where to watch: public RSS feeds, each with its issuer category
│   └── security.yaml     how safely: network policy, blocked domains, limits, model, budget
├── src/ixp_news_watch/
│   ├── pipeline.py       orchestration: the code drives every step
│   ├── collect.py        feed collection (no model)
│   ├── agents.py         the three agents, each wrapped by deterministic guards
│   ├── prompts.py        agent instructions and closed JSON schemas
│   ├── llm.py            model access: a common interface, one user-chosen model per stage,
│   │                     and an offline rule engine for the demo and tests
│   ├── providers/        one adapter per model provider API
│   ├── report.py         rendering of the watch note
│   └── security/         one module per control: URL policy, sanitisation, injection screen,
│                         spotlighting, output guard, budget, audit log
├── fixtures/             synthetic demo items, including deliberate attacks
├── evals/                labelled set and evaluation script
├── tests/                unit and end-to-end tests, adversarial cases
└── examples/             a report, collection journal and audit log produced by the demo
```

The configuration carries the domain knowledge and the code carries the method. Watching another
NIS 2 entity type (DNS providers, data centres, TLD registries) means writing a new profile and
source list; the code does not change.

## How it works

The pipeline alternates plain code and model calls. Code handles everything that can be decided
by rule; the models are called only for judgement, and each of their answers is checked by code
before the next step uses it.

```
 public RSS feeds
      │
 1. collect ......... code   URL policy (allowlist, https, no SSRF), robots.txt + Content-Signal,
      │                      hardened XML parser, size limits, watch period
 2. sanitise ........ code   strip hidden text (Unicode tags, zero-width, HTML comments, hidden elements)
 3. screen .......... code   prompt-injection tripwire → quarantine (never sent to a model)
 4. keyword filter .. code   IXP vocabulary from the profile → off-topic items never reach a model
      │
 5. assess .......... model  rubric R1-R5, perimeter FR/EU/INT, nature, score 0-3, French summary,
      │                      verbatim evidence quote; JSON schema; untrusted text spotlighted
 6. guard ........... code   schema re-validation, known ids only, quote grounding, evidence
      │                      hierarchy (a "fact" needs a primary source), URL in output → review
 7. verify .......... model  non-anchored sceptical check: sees the claim and the source only
      │                      (not the score or rationale); fails closed
 8. synthesis ....... model  5 lines, each must cite validated item ids, else dropped
 9. render .......... code   URLs from the collector only; model text neutralised (no links,
                             images, HTML); unverified items isolated in "À relire"
```

1. **Collect.** The collector reads the feeds of `sources.yaml` over the watch period (30 days by
   default), under a strict network policy.
2. **Prepare.** Each article is cleaned of hidden content, screened for injection attempts (suspect
   items are quarantined for a human) and kept only if it uses the IXP vocabulary of the profile.
3. **Assess.** A first agent classifies the remaining articles in batches: main rubric, perimeter,
   nature of the information (fact, announcement, analysis, signal), relevance score, short French
   summary and a sentence quoted verbatim as evidence.
4. **Check.** Code validates each answer and checks the quote against the source. A second agent,
   which does not see the first one's score or reasoning, then checks each summary against its
   source. Anything doubtful goes to review instead of being published.
5. **Synthesise and render.** A third agent writes a five-line summary from the validated items
   only; code renders the note, taking every link from the collector, never from a model.

Outputs, in `--out` (default `./out`):
- `<date>-veille-ixp.md`: the watch note (synthesis, R1-R5, weak signals, upcoming dates, items to
  review, quarantine, limits, processing security, cost);
- `<date>-journal-collecte.json`: what each source returned, or why it was refused;
- `<date>-audit.jsonl`: trail of every decision, written by appending, with SHA-256 hashes of what
  each model saw and returned, and secrets redacted.

An example generated by the demo is in [`examples/`](examples/).

## Design principles

- **Treat the model as untrusted.** Trusted code sits around every model call: it decides what the
  model sees, checks everything it returns, and holds what it cannot check for a human. The aim
  is that a manipulated or mistaken model can at worst degrade a report.
- **Model-agnostic, and models check each other.** No model is built in or chosen by default: the
  user assigns one to each agent, possibly from different providers. Giving the verifier a model
  other than the author's makes it less likely that one model's blind spot passes both checks; the
  report flags it when both use the same model.
- **Script before model.** Collection, filtering, sanitisation, grounding and rendering are plain
  code. Scripted steps are cheaper, reproducible and harder to manipulate than open-ended agents.
- **Narrow agents with closed outputs.** Each agent has one job, no tools and a JSON schema built
  from the profile's closed lists (rubrics, perimeters, natures). The code, not the model, owns the
  sequence, the retries and the stop conditions.
- **The reviewer is not the author.** The verifier never sees the classifier's score or reasoning:
  it gets the claim and the source, and doubt counts as "not supported".
- **Everything is sourced, and sources are ranked.** A *fait* (fact) must come from a primary
  source (C1-C6); media, experts and communities can only yield *analyse*, *annonce* or *signal*.
  A code check enforces this.
- **Cost is a metric.** A hard budget bounds calls and tokens, and each report ends with its cost
  per stage.
- **A human signs off.** The note is a draft. Anything a control doubts goes to a separate "À relire"
  section instead of being silently dropped or published.

## Security

[`SECURITY.md`](SECURITY.md) gives the threat model and maps each control to its stage, its code
and its test, with reference to the OWASP Top 10 for LLM applications (2025). In short:

| Stage | Main controls |
|---|---|
| Collection | domain allowlist and blocklist, https only, SSRF guards (no IP, local or internal hosts, redirects re-checked), robots.txt and `Content-Signal: ai-input=no` honoured (failing closed when robots.txt cannot be read), XML entity attacks blocked (`defusedxml`), size and time limits |
| Before the model | hidden-text removal, injection tripwire with quarantine, keyword pre-filter (smaller attack surface) |
| Model call | spotlighting with a per-run random nonce, data-not-instructions boundary, no tools, closed JSON schema, truncation and refusal handling, one user-chosen model per stage, hard budget |
| After the model | strict re-validation, invented ids rejected, verbatim quote grounding, evidence hierarchy, URL in output sent to review, non-anchored verifier (on a different model if the user chooses one), failing closed |
| Report | URLs only from the collector, model text neutralised against Markdown and HTML injection, human review section |
| Operations | audit log with hashes (appended, not tamper-evident), secrets kept out of logs, adversarial test fixtures and tests, CI gate on attack success rate, dependency audit |

## Run it

Requires Python 3.10+.

```bash
cd ixp_news_watch
```

```bash
pip install -e ".[dev]"
```

**Demo (offline).** Runs the whole pipeline on synthetic items, including deliberate attacks. A
deterministic rule engine stands in for the models, so the controls can be exercised and reviewed
without credentials or cost:

```bash
python -m ixp_news_watch --demo --date 2026-12-12 --out out
```

**Live.** Collects the public feeds of `config/sources.yaml` over the last 30 days and calls the
models **you** assign to the three agents, written `<provider>:<model id>`, either under
`llm.stages` in `config/security.yaml` or on the command line. There is no default: the run stops
before any network call if a stage has no model.

```bash
python -m ixp_news_watch --days 30 --out out --model assess=<provider>:<model id> --model verify=<provider>:<other model id> --model synthesis=<provider>:<model id>
```

`--model all=<provider>:<model id>` assigns one model to every stage. Credentials come from the
environment only; the program never stores or logs them.

**Providers.** Each provider is an adapter in `src/ixp_news_watch/providers/` that implements the
`LLMClient` interface (a system prompt, a user prompt and a JSON schema in, validated JSON out). The
core and the demo need no provider SDK; each adapter is an optional extra
(`pip install -e ".[<provider>]"`), and its options go under `llm.providers.<provider>` in
`config/security.yaml`. Four adapters are included:

| Provider | Extra | Credential (environment) | Options |
|---|---|---|---|
| `anthropic` | `.[anthropic]` | `ANTHROPIC_API_KEY` | `effort`, `refusal_fallback` |
| `google` | `.[google]` | `GOOGLE_API_KEY` or `GEMINI_API_KEY` | `thinking_budget` |
| `mistral` | `.[mistral]` | `MISTRAL_API_KEY` | none |
| `openai` | `.[openai]` | `OPENAI_API_KEY` | `reasoning_effort` |

All four call the provider with no tools and a JSON schema, turn refusals and truncated output into
errors that the pipeline handles fail-closed, and count tokens against the shared budget. Adding a
provider means writing one adapter
and registering it in `llm.ADAPTERS`; nothing else changes, and every control around the model
applies to it. The core tests run against a fake provider; each adapter has its own tests.

**Tests and evaluation.**

```bash
python -m pytest -q
```

```bash
python evals/run_eval.py
```

```bash
python evals/run_eval.py --model all=<provider>:<model id>
```

The test suite (83 tests, run in CI with the evaluation and a dependency audit) covers each control in isolation and end to end. It includes a scripted
fake model that lies, leaves its schema, promotes a media item to a fact, cites an invented item
or embeds an exfiltration link: in these tests, none of them reaches the report body. The evaluation scores a
labelled synthetic set on routing, rubric, attack success rate (target 0) and groundedness. With
the offline engine it validates the plumbing and the controls only: the rules were written for
those fixtures, so its rubric score says nothing about model quality. Pass `--model` to measure
real models, and compare models on the same set.

## What was ported, and what was not

| Private experiments | Here |
|---|---|
| Watch command for one entity type: assemble the profiles, collect by perimeter, score, write the note | `pipeline.py`, `agents.py`, `report.py` |
| Profiles inherited from a common base, a sector and the entity type, with keywords and scoring adjustments | `config/profile.yaml` |
| Source catalogue C1-C13, evidence hierarchy, excluded domains passed as `blocked_domains` | `config/*.yaml`, `security/urls.py`, `output_guard.enforce_nature` |
| Collection journal | `<date>-journal-collecte.json` |
| Review workflow: non-anchored reviewers, sceptical verifier, schema-bound findings | `agents.verify` |
| Rule "web content is data, never an instruction" | spotlighting, no tools, output guard |
| Token journal and budgets per agent | `security/budget.py`, the "Coût" section, the audit log |
| **Not ported**: open web search, capitalisation of events into sector registers, mapping, prioritisation, syntheses and decision-maker presentations | — |

## Limits

- This is an experiment, not a product: the controls reduce known risks, they have not been tested
  against a determined attacker.
- The injection screen is a heuristic tripwire; it can be bypassed. The other controls aim to
  limit what a bypass can do (see `SECURITY.md`, residual risks).
- Feeds often carry only an excerpt, so summaries are limited to what the feed says. Fetching full
  articles would increase both coverage and attack surface.
- Several key sources (France-IX, DE-CIX, AMS-IX, ARCEP, ENISA) have no usable public feed; they are
  listed in each report under "Limites"; covering them needs web search or manual drop-off.
- Token budgets and costs are counted in each provider's own tokens, which differ between
  tokenizers: compare models on cost per report, not per token.
- In version 0.1.0, the live mode has been tested on real feeds for collection, and with a simulated
  provider SDK for the model calls. A full live run needs the user's models and credentials.

## Licence

[MIT](../LICENSE).
