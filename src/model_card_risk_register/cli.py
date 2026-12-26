"""Command-line interface: validate a document, or generate outputs."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .render import render_json, render_markdown
from .schema import ValidationError, deployment_gate, validate_document


def _load(path: str) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"error: {path} is not valid JSON: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="model-card-risk-register",
        description="Generate a model card + risk register (Markdown/JSON) from a JSON description.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="Validate a model JSON document and print the deployment gate.")
    v.add_argument("input", help="Path to the model JSON file.")
    v.add_argument("--strict", action="store_true",
                   help="Exit non-zero also on warnings / a non-PASS gate.")

    g = sub.add_parser("generate", help="Generate Markdown and/or JSON output.")
    g.add_argument("input", help="Path to the model JSON file.")
    g.add_argument("--format", choices=["markdown", "json", "both"], default="both",
                   help="Output format (default: both).")
    g.add_argument("--output-dir", default=None,
                   help="Directory for model-card.md / model-card.json. "
                        "Without it, a single format prints to stdout.")
    g.add_argument("--strict", action="store_true",
                   help="Refuse to generate when the deployment gate is BLOCKED.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    doc = _load(args.input)
    result = validate_document(doc)

    if args.command == "validate":
        for e in result.errors:
            print(f"ERROR: {e}", file=sys.stderr)
        for w in result.warnings:
            print(f"WARNING: {w}")
        if result.errors:
            print(f"INVALID: {len(result.errors)} error(s)")
            return 2
        gate = deployment_gate(doc, result)
        print(f"VALID: deployment gate = {gate} ({len(result.warnings)} warning(s))")
        return 2 if (args.strict and gate != "PASS") else 0

    # generate
    try:
        outputs: dict[str, str] = {}
        if args.format in ("markdown", "both"):
            outputs["model-card.md"] = render_markdown(doc)
        if args.format in ("json", "both"):
            outputs["model-card.json"] = render_json(doc)
    except ValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    gate = deployment_gate(doc, result)
    for w in result.warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    if args.strict and gate == "BLOCKED":
        print("error: deployment gate is BLOCKED (--strict); nothing written", file=sys.stderr)
        return 2

    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for name, content in outputs.items():
            (out / name).write_text(content, encoding="utf-8")
            print(f"wrote {out / name}")
        print(f"deployment gate = {gate}")
    else:
        if len(outputs) > 1:
            print("error: --format both needs --output-dir (or pick one format for stdout)",
                  file=sys.stderr)
            return 2
        sys.stdout.write(next(iter(outputs.values())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
