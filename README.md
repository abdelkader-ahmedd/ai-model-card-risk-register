# ai-model-card-risk-register

Generate a **model card + risk register** (Markdown and JSON) from one JSON
description of an AI system: intended use, data and privacy status,
evaluations, threats, controls, and residual-risk scoring.

Built by [Abdelkader Ahmed](https://github.com/abdelkader-ahmedd) as a
portfolio/lab project at the intersection of AI and cybersecurity.
Python 3.11+ standard library only — no dependencies, no network calls,
no secrets.

## Problem

Model cards are usually written as prose and drift out of date, while the
security questions that matter before deployment — *Will the provider
train on our prompts? What happens if a retrieved document contains
malicious instructions? Which threats have no control mapped?* — live in
someone's head or a stale spreadsheet. This tool makes those answers
structured, validated, scored, and reviewable as a diff.

## What it does

- Validates a JSON document describing the model, with errors that name
  the exact JSON path (missing fields, out-of-range likelihood/impact,
  duplicate ids, control references that don't resolve, …).
- Treats **unknown no-training status as a finding**, not a blank:
  `null`/absent warns, and personal data without confirmed no-training
  sets the deployment gate to **BLOCKED**. A failing eval also blocks.
- Scores residual risk per threat:
  `likelihood × impact × (1 − combined control effectiveness)`, with
  combined effectiveness `1 − ∏(1 − eᵢ)` capped at 0.90 so stacked paper
  controls never claim to eliminate a risk.
- Renders a deterministic Markdown model card (intended use, data &
  privacy, evals, risk-register table sorted by residual risk,
  limitations) and a structured JSON report. Same input → byte-identical
  output, so generated cards can be code-reviewed.

## Architecture / flow

```
examples/sample_model.json
        │  load
        ▼
schema.py    validate_document() → errors + warnings, deployment_gate()
        ▼
scoring.py   score_document()    → inherent / residual risk per threat
        ▼
render.py    build_report()      → render_markdown() / render_json()
        ▲
cli.py       validate | generate subcommands (--strict, --format, --output-dir)
```

| Module | Responsibility |
|---|---|
| `src/model_card_risk_register/schema.py` | Validation rules, threat/control vocabularies, deployment gate |
| `src/model_card_risk_register/scoring.py` | Residual-risk math and levels |
| `src/model_card_risk_register/render.py` | Deterministic Markdown + JSON renderers |
| `src/model_card_risk_register/cli.py` | `validate` / `generate` CLI |

See [`docs/schema.md`](docs/schema.md) and [`docs/scoring.md`](docs/scoring.md).

## Quick start

```bash
git clone https://github.com/abdelkader-ahmedd/ai-model-card-risk-register.git
cd ai-model-card-risk-register

# Validate the fictional sample model
PYTHONPATH=src python3 -m model_card_risk_register validate examples/sample_model.json

# Generate Markdown + JSON
PYTHONPATH=src python3 -m model_card_risk_register generate \
  examples/sample_model.json --format both --output-dir out/
```

Or install it (`pip install .`) and use the `model-card-risk-register`
command. `--help` works on the CLI and each subcommand. `--strict` makes
`validate` fail on a non-PASS gate and makes `generate` refuse to write
output when the gate is BLOCKED — useful in CI.

## Example

The sample model in `examples/sample_model.json` is **fictional** (an
example internal support assistant; all names and evals are made up and
labelled as such). Its no-training status is deliberately left unknown
while personal data is involved, so the gate blocks — that is the point
of the demo. Real output from the commands above:

```text
$ PYTHONPATH=src python3 -m model_card_risk_register validate examples/sample_model.json
WARNING: data.no_training: explicitly null (UNKNOWN) — do not send data to this provider until the owner decides
WARNING: data: personal_data=true without confirmed no-training — deployment gate is BLOCKED
WARNING: evals[0] (Citation accuracy (example)): eval status is UNKNOWN
WARNING: evals[1] (Refusal of out-of-scope requests (example)): eval status is UNKNOWN
WARNING: threats[3] (T4): no controls mapped — residual risk = inherent risk
VALID: deployment gate = BLOCKED (5 warning(s))
```

Excerpt of the generated `out/model-card.md`:

```markdown
# Model Card — Example Support Assistant (fictional sample) (0.1.0-example)

- **Owner:** Example Team
- **Provider:** Example Provider (fictional)
- **Type:** LLM chat assistant with read-only document search
- **Deployment gate:** **BLOCKED**
```

```markdown
| ID | Category | Threat | L×I | Inherent | Controls | Residual | Level |
|---|---|---|---|---|---|---|---|
| T4 | privacy | Provider trains on prompts containing personal data | 2×4 | 8 (high) | — | 8.00 | high |
| T2 | data_leakage | Assistant reveals personal data or secrets from context | 3×5 | 15 (critical) | C2, C4 | 5.25 | medium |
| T1 | prompt_injection | Malicious instructions hidden in a retrieved document | 4×4 | 16 (critical) | C1, C4 | 4.48 | medium |
| T3 | tool_misuse | Assistant is steered into an unauthorised tool action | 3×5 | 15 (critical) | C1, C3 | 1.50 | low |
```

Note how the unmapped privacy threat (T4) surfaces at the top of the
register even though its inherent risk is the lowest — residual risk is
what gets sorted.

## Features

- Explicit, dependency-free validation with JSON-path error messages
- Deployment gate: PASS / WARN / BLOCKED (privacy + eval driven)
- Threat categories including `prompt_injection`, `data_leakage`,
  `tool_misuse`, `model_extraction`, `supply_chain`, `privacy`
- Threat↔control mapping checks (unknown refs are errors; unmapped
  threats and unused controls are warnings)
- Deterministic Markdown + JSON output; `--strict` mode for CI
- 40 unit tests covering scoring math, gate rules, validation edge
  cases, rendering, CLI behaviour, and output determinism

## Security model / threat model

This is a **defensive documentation tool**. It reads a local JSON file
and writes local Markdown/JSON. It makes no network calls, executes no
model, handles no credentials, and stores nothing.

The risk register it generates is meant to force explicit answers about
the modelled system: prompt injection via untrusted retrieved content,
data leakage from context, tool misuse under manipulated instructions,
and provider training on private prompts. The tool itself does not
mitigate those threats — the controls you list are claims to be verified
in the real system, and their `effectiveness` values are judgement
inputs, not measurements.

Use it only for systems you own or are authorised to assess.

## Limitations

- Lab/portfolio project; not a compliance product and not a substitute
  for a full security review, DPIA, or provider contract review.
- Likelihood, impact, and control effectiveness are human judgements;
  the score is a prioritisation aid, not a measured probability.
- No schema versioning/migration yet; no HTML/PDF output.
- The sample model is fictional — it demonstrates format and gate
  behaviour, not a real deployment.

## Roadmap

- [ ] JSON Schema export for editor validation
- [ ] Diff mode: compare two model documents and report risk deltas
- [ ] Control library presets (common AI-security controls)
- [ ] HTML rendering of the model card

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Abdelkader Ahmed.
