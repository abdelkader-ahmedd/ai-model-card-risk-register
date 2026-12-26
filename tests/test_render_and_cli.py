import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from helpers import mutated, valid_doc
from model_card_risk_register.cli import main
from model_card_risk_register.render import build_report, render_json, render_markdown
from model_card_risk_register.schema import ValidationError

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample_model.json"


class TestRender(unittest.TestCase):
    def test_markdown_contains_all_sections(self):
        md = render_markdown(valid_doc())
        for needle in ("# Model Card — M", "## Intended use", "## Data & privacy",
                       "## Evaluations", "## Risk register", "## Limitations",
                       "Deployment gate:** **PASS**", "| T1 | prompt_injection |"):
            self.assertIn(needle, md)

    def test_markdown_escapes_pipes(self):
        doc = mutated(lambda d: d["threats"][0].update(title="a | b"))
        self.assertIn("a \\| b", render_markdown(doc))

    def test_json_structure_and_mapping(self):
        report = json.loads(render_json(valid_doc()))
        row = report["risk_register"][0]
        self.assertEqual([c["id"] for c in row["controls"]], ["C1", "C2"])
        self.assertEqual(row["residual_risk"], 5.0)
        self.assertEqual(report["summary"]["deployment_gate"], "PASS")
        self.assertEqual(report["summary"]["residual_level_counts"], {"medium": 1})

    def test_deterministic_output(self):
        doc = json.loads(SAMPLE.read_text(encoding="utf-8"))
        self.assertEqual(render_markdown(doc), render_markdown(doc))
        self.assertEqual(render_json(doc), render_json(doc))

    def test_invalid_doc_raises_with_paths(self):
        with self.assertRaises(ValidationError) as ctx:
            build_report(mutated(lambda d: d.pop("threats")))
        self.assertIn("threats", str(ctx.exception))

    def test_sample_is_fictional_and_blocked(self):
        doc = json.loads(SAMPLE.read_text(encoding="utf-8"))
        report = build_report(doc)
        self.assertIn("fictional", doc["model"]["name"])
        # personal data + unknown no-training -> BLOCKED, by design
        self.assertEqual(report["summary"]["deployment_gate"], "BLOCKED")
        self.assertEqual(report["summary"]["threat_count"], 4)
        cats = {r["category"] for r in report["risk_register"]}
        self.assertTrue({"prompt_injection", "data_leakage", "tool_misuse"} <= cats)
        residuals = [r["residual_risk"] for r in report["risk_register"]]
        self.assertEqual(residuals, sorted(residuals, reverse=True))


class TestCli(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_validate_sample(self):
        code, out, _ = self.run_cli(["validate", str(SAMPLE)])
        self.assertEqual(code, 0)
        self.assertIn("deployment gate = BLOCKED", out)

    def test_validate_strict_fails_on_blocked(self):
        code, _, _ = self.run_cli(["validate", str(SAMPLE), "--strict"])
        self.assertEqual(code, 2)

    def test_generate_both_to_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = self.run_cli(
                ["generate", str(SAMPLE), "--format", "both", "--output-dir", tmp])
            self.assertEqual(code, 0, err)
            self.assertTrue((Path(tmp) / "model-card.md").exists())
            data = json.loads((Path(tmp) / "model-card.json").read_text())
            self.assertEqual(data["summary"]["threat_count"], 4)
            self.assertIn("deployment gate = BLOCKED", out)

    def test_generate_markdown_stdout(self):
        code, out, _ = self.run_cli(["generate", str(SAMPLE), "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("# Model Card"))

    def test_generate_both_without_dir_errors(self):
        code, _, err = self.run_cli(["generate", str(SAMPLE), "--format", "both"])
        self.assertEqual(code, 2)
        self.assertIn("--output-dir", err)

    def test_generate_strict_refuses_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = self.run_cli(
                ["generate", str(SAMPLE), "--output-dir", tmp, "--strict"])
            self.assertEqual(code, 2)
            self.assertIn("BLOCKED", err)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_invalid_input_file_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"model": {}}', encoding="utf-8")
            code, _, err = self.run_cli(["generate", str(bad), "--format", "json"])
            self.assertEqual(code, 2)
            self.assertIn("intended_use", err)
            code, out, _ = self.run_cli(["validate", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("INVALID", out)


if __name__ == "__main__":
    unittest.main()
