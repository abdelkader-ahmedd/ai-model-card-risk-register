"""Model card + risk register generator (standard library only)."""

from .schema import ValidationError, ValidationResult, validate_document
from .scoring import RiskScore, score_document, score_threat
from .render import build_report, render_json, render_markdown

__all__ = [
    "ValidationError",
    "ValidationResult",
    "validate_document",
    "RiskScore",
    "score_document",
    "score_threat",
    "build_report",
    "render_json",
    "render_markdown",
]
__version__ = "0.1.0"
