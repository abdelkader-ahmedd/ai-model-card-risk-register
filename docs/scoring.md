# Risk scoring

- **Inherent risk** = likelihood (1–5) × impact (1–5), range 1–25.
- **Combined effectiveness** of mapped controls = `1 − ∏(1 − eᵢ)`,
  capped at **0.90** so stacked paper controls never claim to eliminate
  a risk.
- **Residual risk** = inherent × (1 − combined effectiveness), rounded
  to 2 decimal places.
- **Levels:** `< 3` low · `< 8` medium · `< 15` high · otherwise critical.
- The register is sorted by residual risk descending, then threat id —
  fully deterministic, no timestamps.

## Deployment gate

- **BLOCKED** — personal data without confirmed no-training, or any
  failing eval.
- **WARN** — valid, but warnings exist (unknown no-training, unmapped
  threats/controls, unknown evals, missing limitations, …).
- **PASS** — valid with no warnings.

The gate is a documentation check, not a security certification.
Effectiveness and likelihood/impact are human judgement inputs.
