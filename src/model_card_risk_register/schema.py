"""Schema validation for model-card input documents.

Validation is deliberately explicit and dependency-free: every rule is
visible here, errors name the exact JSON path, and nothing is silently
coerced. Unknown ``no_training`` status is treated as a first-class
finding, not a missing optional field.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

THREAT_CATEGORIES = frozenset({
    "prompt_injection",
    "data_leakage",
    "tool_misuse",
    "model_extraction",
    "supply_chain",
    "bias_and_harm",
    "availability",
    "privacy",
    "other",
})
CONTROL_TYPES = frozenset({"preventive", "detective", "corrective"})
EVAL_STATUSES = frozenset({"pass", "fail", "unknown"})


class ValidationError(ValueError):
    """Raised when a document cannot be rendered because it is invalid."""


@dataclass
class ValidationResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def raise_if_invalid(self) -> None:
        if self.errors:
            joined = "\n".join(f"- {e}" for e in self.errors)
            raise ValidationError(f"invalid model document:\n{joined}")


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _require_str(obj: dict, key: str, path: str, r: ValidationResult) -> None:
    v = obj.get(key)
    if not isinstance(v, str) or not v.strip():
        r.errors.append(f"{path}.{key}: required non-empty string")


def _require_str_list(obj: dict, key: str, path: str, r: ValidationResult,
                      *, allow_empty: bool = False) -> None:
    v = obj.get(key)
    if not isinstance(v, list) or (not allow_empty and not v):
        r.errors.append(f"{path}.{key}: required {'list' if allow_empty else 'non-empty list'} of strings")
        return
    for i, item in enumerate(v):
        if not isinstance(item, str) or not item.strip():
            r.errors.append(f"{path}.{key}[{i}]: required non-empty string")


def _require_section(doc: dict, key: str, r: ValidationResult) -> dict:
    v = doc.get(key)
    if not isinstance(v, dict):
        r.errors.append(f"{key}: required object")
        return {}
    return v


def validate_document(doc: Any) -> ValidationResult:
    """Validate a parsed JSON document. Returns errors + warnings."""
    r = ValidationResult()
    if not isinstance(doc, dict):
        r.errors.append("$: document must be a JSON object")
        return r

    # --- model -----------------------------------------------------------
    model = _require_section(doc, "model", r)
    if model:
        for key in ("name", "version", "owner", "provider", "type"):
            _require_str(model, key, "model", r)

    # --- intended use ----------------------------------------------------
    use = _require_section(doc, "intended_use", r)
    if use:
        _require_str(use, "summary", "intended_use", r)
        _require_str_list(use, "allowed", "intended_use", r)
        _require_str_list(use, "out_of_scope", "intended_use", r)

    # --- data / privacy --------------------------------------------------
    data = _require_section(doc, "data", r)
    if data:
        _require_str_list(data, "sources", "data", r)
        _require_str(data, "retention", "data", r)
        if not isinstance(data.get("personal_data"), bool):
            r.errors.append("data.personal_data: required boolean")
        if "no_training" not in data:
            r.warnings.append(
                "data.no_training: not stated — treated as UNKNOWN; "
                "do not send data to this provider until the owner decides"
            )
        elif data["no_training"] is None:
            r.warnings.append(
                "data.no_training: explicitly null (UNKNOWN) — "
                "do not send data to this provider until the owner decides"
            )
        elif not isinstance(data["no_training"], bool):
            r.errors.append("data.no_training: must be true, false, or null (unknown)")
        elif data["no_training"] is False:
            r.warnings.append(
                "data.no_training: false — provider may train on inputs; "
                "keep personal/confidential data out of prompts"
            )
        if data.get("personal_data") is True and data.get("no_training") is not True:
            r.warnings.append(
                "data: personal_data=true without confirmed no-training — "
                "deployment gate is BLOCKED"
            )

    # --- evals -----------------------------------------------------------
    evals = doc.get("evals")
    if not isinstance(evals, list) or not evals:
        r.errors.append("evals: required non-empty list")
        evals = []
    for i, ev in enumerate(evals):
        p = f"evals[{i}]"
        if not isinstance(ev, dict):
            r.errors.append(f"{p}: must be an object")
            continue
        for key in ("name", "metric"):
            _require_str(ev, key, p, r)
        if ev.get("status") not in EVAL_STATUSES:
            r.errors.append(f"{p}.status: must be one of {sorted(EVAL_STATUSES)}")
        if ev.get("status") == "fail":
            r.warnings.append(f"{p} ({ev.get('name', '?')}): eval status is FAIL")
        if ev.get("status") == "unknown":
            r.warnings.append(f"{p} ({ev.get('name', '?')}): eval status is UNKNOWN")

    # --- controls (validated before threats so references can resolve) ---
    controls = doc.get("controls")
    if not isinstance(controls, list) or not controls:
        r.errors.append("controls: required non-empty list")
        controls = []
    control_ids: set[str] = set()
    for i, c in enumerate(controls):
        p = f"controls[{i}]"
        if not isinstance(c, dict):
            r.errors.append(f"{p}: must be an object")
            continue
        _require_str(c, "id", p, r)
        _require_str(c, "title", p, r)
        _require_str(c, "description", p, r)
        if c.get("type") not in CONTROL_TYPES:
            r.errors.append(f"{p}.type: must be one of {sorted(CONTROL_TYPES)}")
        eff = c.get("effectiveness")
        if not _is_number(eff) or not (0.0 <= float(eff) <= 1.0):
            r.errors.append(f"{p}.effectiveness: required number in [0, 1]")
        cid = c.get("id")
        if isinstance(cid, str):
            if cid in control_ids:
                r.errors.append(f"{p}.id: duplicate control id {cid!r}")
            control_ids.add(cid)

    # --- threats ---------------------------------------------------------
    threats = doc.get("threats")
    if not isinstance(threats, list) or not threats:
        r.errors.append("threats: required non-empty list")
        threats = []
    threat_ids: set[str] = set()
    used_controls: set[str] = set()
    for i, t in enumerate(threats):
        p = f"threats[{i}]"
        if not isinstance(t, dict):
            r.errors.append(f"{p}: must be an object")
            continue
        _require_str(t, "id", p, r)
        _require_str(t, "title", p, r)
        _require_str(t, "description", p, r)
        if t.get("category") not in THREAT_CATEGORIES:
            r.errors.append(f"{p}.category: must be one of {sorted(THREAT_CATEGORIES)}")
        for key in ("likelihood", "impact"):
            v = t.get(key)
            if not isinstance(v, int) or isinstance(v, bool) or not (1 <= v <= 5):
                r.errors.append(f"{p}.{key}: required integer in [1, 5]")
        refs = t.get("controls")
        if not isinstance(refs, list):
            r.errors.append(f"{p}.controls: required list of control ids (may be empty)")
        else:
            if not refs:
                r.warnings.append(f"{p} ({t.get('id', '?')}): no controls mapped — residual risk = inherent risk")
            for ref in refs:
                if ref not in control_ids:
                    r.errors.append(f"{p}.controls: unknown control id {ref!r}")
                else:
                    used_controls.add(ref)
            if len(refs) != len(set(refs)):
                r.errors.append(f"{p}.controls: duplicate control references")
        tid = t.get("id")
        if isinstance(tid, str):
            if tid in threat_ids:
                r.errors.append(f"{p}.id: duplicate threat id {tid!r}")
            threat_ids.add(tid)

    for cid in sorted(control_ids - used_controls):
        r.warnings.append(f"controls: {cid!r} is not mapped to any threat")

    # --- limitations -----------------------------------------------------
    if "limitations" in doc:
        _require_str_list(doc, "limitations", "$", r, allow_empty=True)
    else:
        r.warnings.append("limitations: not stated — a model card should name known limitations")

    return r


def deployment_gate(doc: dict, result: ValidationResult) -> str:
    """Return PASS / WARN / BLOCKED from privacy + eval + warning state."""
    data = doc.get("data", {}) if isinstance(doc, dict) else {}
    if data.get("personal_data") is True and data.get("no_training") is not True:
        return "BLOCKED"
    evals = doc.get("evals", []) if isinstance(doc, dict) else []
    if any(isinstance(e, dict) and e.get("status") == "fail" for e in evals):
        return "BLOCKED"
    if result.warnings:
        return "WARN"
    return "PASS"
