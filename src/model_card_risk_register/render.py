"""Deterministic Markdown + JSON renderers.

No timestamps, no random ordering: the same input always produces
byte-identical output, so generated cards can be diffed in review.
"""
from __future__ import annotations

import json

from .schema import deployment_gate, validate_document
from .scoring import score_document


def _no_training_label(value) -> str:
    if value is True:
        return "confirmed — provider must not train on inputs"
    if value is False:
        return "NOT guaranteed — provider may train on inputs"
    return "UNKNOWN — not decided/confirmed; treat as not safe for private data"


def build_report(doc: dict) -> dict:
    """Build the structured report dict (also the JSON output shape)."""
    result = validate_document(doc)
    result.raise_if_invalid()
    scores = score_document(doc)
    threats_by_id = {t["id"]: t for t in doc["threats"]}
    controls_by_id = {c["id"]: c for c in doc["controls"]}

    register = []
    for s in scores:
        t = threats_by_id[s.threat_id]
        register.append({
            "id": t["id"],
            "category": t["category"],
            "title": t["title"],
            "description": t["description"],
            "likelihood": t["likelihood"],
            "impact": t["impact"],
            "inherent_risk": s.inherent,
            "inherent_level": s.inherent_level,
            "controls": [
                {"id": cid, "title": controls_by_id[cid]["title"],
                 "type": controls_by_id[cid]["type"],
                 "effectiveness": controls_by_id[cid]["effectiveness"]}
                for cid in t.get("controls", [])
            ],
            "combined_effectiveness": s.combined_effectiveness,
            "residual_risk": s.residual,
            "residual_level": s.residual_level,
        })

    counts: dict[str, int] = {}
    for row in register:
        counts[row["residual_level"]] = counts.get(row["residual_level"], 0) + 1

    return {
        "model": doc["model"],
        "intended_use": doc["intended_use"],
        "data": {**doc["data"], "no_training_label": _no_training_label(doc["data"].get("no_training"))},
        "evals": doc["evals"],
        "limitations": doc.get("limitations", []),
        "risk_register": register,
        "summary": {
            "deployment_gate": deployment_gate(doc, result),
            "warnings": result.warnings,
            "threat_count": len(register),
            "control_count": len(doc["controls"]),
            "residual_level_counts": dict(sorted(counts.items())),
            "max_residual_risk": max((r["residual_risk"] for r in register), default=0),
        },
    }


def render_json(doc: dict) -> str:
    return json.dumps(build_report(doc), indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def _esc(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(doc: dict) -> str:
    report = build_report(doc)
    m, use, data, summary = report["model"], report["intended_use"], report["data"], report["summary"]
    lines: list[str] = []
    add = lines.append

    add(f"# Model Card — {_esc(m['name'])} ({_esc(m['version'])})")
    add("")
    add(f"- **Owner:** {_esc(m['owner'])}")
    add(f"- **Provider:** {_esc(m['provider'])}")
    add(f"- **Type:** {_esc(m['type'])}")
    add(f"- **Deployment gate:** **{summary['deployment_gate']}**")
    add("")
    if summary["warnings"]:
        add("## Warnings")
        add("")
        for w in summary["warnings"]:
            add(f"- ⚠️ {_esc(w)}")
        add("")

    add("## Intended use")
    add("")
    add(_esc(use["summary"]))
    add("")
    add("**Allowed:**")
    for item in use["allowed"]:
        add(f"- {_esc(item)}")
    add("")
    add("**Out of scope:**")
    for item in use["out_of_scope"]:
        add(f"- {_esc(item)}")
    add("")

    add("## Data & privacy")
    add("")
    add(f"- **Sources:** {', '.join(_esc(s) for s in data['sources'])}")
    add(f"- **Personal data:** {'yes' if data['personal_data'] else 'no'}")
    add(f"- **Retention:** {_esc(data['retention'])}")
    add(f"- **No-training status:** {_esc(data['no_training_label'])}")
    if data.get("privacy_notes"):
        add(f"- **Notes:** {_esc(data['privacy_notes'])}")
    add("")

    add("## Evaluations")
    add("")
    add("| Eval | Metric | Result | Threshold | Status |")
    add("|---|---|---|---|---|")
    for ev in report["evals"]:
        add(f"| {_esc(ev['name'])} | {_esc(ev['metric'])} | {_esc(ev.get('result', '—'))} "
            f"| {_esc(ev.get('threshold', '—'))} | {ev['status']} |")
    add("")

    add("## Risk register")
    add("")
    add("Residual risk = likelihood × impact × (1 − combined control effectiveness), "
        "combined effectiveness capped at 0.90. Sorted by residual risk, highest first.")
    add("")
    add("| ID | Category | Threat | L×I | Inherent | Controls | Residual | Level |")
    add("|---|---|---|---|---|---|---|---|")
    for row in report["risk_register"]:
        controls = ", ".join(c["id"] for c in row["controls"]) or "—"
        add(f"| {row['id']} | {row['category']} | {_esc(row['title'])} "
            f"| {row['likelihood']}×{row['impact']} | {row['inherent_risk']:.0f} ({row['inherent_level']}) "
            f"| {controls} | {row['residual_risk']:.2f} | {row['residual_level']} |")
    add("")
    for row in report["risk_register"]:
        add(f"### {row['id']} — {_esc(row['title'])}")
        add("")
        add(_esc(row["description"]))
        add("")
        if row["controls"]:
            for c in row["controls"]:
                add(f"- **{c['id']}** ({c['type']}, effectiveness {c['effectiveness']}): {_esc(c['title'])}")
        else:
            add("- No controls mapped.")
        add("")

    if report["limitations"]:
        add("## Limitations")
        add("")
        for item in report["limitations"]:
            add(f"- {_esc(item)}")
        add("")

    add("---")
    add("")
    add(f"Threats: {summary['threat_count']} · Controls: {summary['control_count']} · "
        f"Max residual risk: {summary['max_residual_risk']} · "
        f"Residual levels: {summary['residual_level_counts']}")
    add("")
    return "\n".join(lines)
