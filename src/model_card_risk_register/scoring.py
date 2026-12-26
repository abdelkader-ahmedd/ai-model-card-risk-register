"""Residual-risk scoring.

Inherent risk  = likelihood (1-5) x impact (1-5)          -> 1..25
Combined control effectiveness uses the standard independent-controls
combination  1 - prod(1 - e_i), capped at 0.90 so a stack of paper
controls can never claim to eliminate a risk entirely.
Residual risk  = inherent x (1 - combined effectiveness), rounded to 2dp.
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_COMBINED_EFFECTIVENESS = 0.90


@dataclass(frozen=True)
class RiskScore:
    threat_id: str
    inherent: float
    combined_effectiveness: float
    residual: float
    inherent_level: str
    residual_level: str


def level_for(score: float) -> str:
    if score < 3:
        return "low"
    if score < 8:
        return "medium"
    if score < 15:
        return "high"
    return "critical"


def combined_effectiveness(effectiveness_values: list[float]) -> float:
    remaining = 1.0
    for e in effectiveness_values:
        if not (0.0 <= e <= 1.0):
            raise ValueError(f"effectiveness out of [0, 1]: {e!r}")
        remaining *= (1.0 - e)
    return min(1.0 - remaining, MAX_COMBINED_EFFECTIVENESS)


def score_threat(threat: dict, controls_by_id: dict[str, dict]) -> RiskScore:
    inherent = float(threat["likelihood"] * threat["impact"])
    effs = [float(controls_by_id[cid]["effectiveness"]) for cid in threat.get("controls", [])]
    combined = combined_effectiveness(effs)
    residual = round(inherent * (1.0 - combined), 2)
    return RiskScore(
        threat_id=threat["id"],
        inherent=inherent,
        combined_effectiveness=round(combined, 4),
        residual=residual,
        inherent_level=level_for(inherent),
        residual_level=level_for(residual),
    )


def score_document(doc: dict) -> list[RiskScore]:
    """Score every threat, sorted by residual desc then threat id (deterministic)."""
    controls_by_id = {c["id"]: c for c in doc.get("controls", [])}
    scores = [score_threat(t, controls_by_id) for t in doc.get("threats", [])]
    return sorted(scores, key=lambda s: (-s.residual, s.threat_id))
