import unittest

from helpers import mutated, valid_doc
from model_card_risk_register.schema import deployment_gate, validate_document


class TestValidation(unittest.TestCase):
    def test_valid_doc_passes_clean(self):
        r = validate_document(valid_doc())
        self.assertTrue(r.ok, r.errors)
        self.assertEqual(r.warnings, [])
        self.assertEqual(deployment_gate(valid_doc(), r), "PASS")

    def test_non_object_document(self):
        self.assertFalse(validate_document([1, 2]).ok)

    def test_missing_required_sections(self):
        for key in ("model", "intended_use", "data", "evals", "controls", "threats"):
            doc = mutated(lambda d, k=key: d.pop(k))
            r = validate_document(doc)
            self.assertFalse(r.ok, key)
            self.assertTrue(any(key in e for e in r.errors), (key, r.errors))

    def test_missing_model_field_names_path(self):
        doc = mutated(lambda d: d["model"].pop("owner"))
        self.assertIn("model.owner: required non-empty string",
                      validate_document(doc).errors)

    def test_blank_string_rejected(self):
        doc = mutated(lambda d: d["model"].update(name="   "))
        self.assertFalse(validate_document(doc).ok)

    def test_likelihood_impact_range_and_type(self):
        for bad in (0, 6, 2.5, "3", True):
            doc = mutated(lambda d, b=bad: d["threats"][0].update(likelihood=b))
            self.assertFalse(validate_document(doc).ok, bad)

    def test_effectiveness_range(self):
        for bad in (-0.1, 1.1, "high", None):
            doc = mutated(lambda d, b=bad: d["controls"][0].update(effectiveness=b))
            self.assertFalse(validate_document(doc).ok, bad)

    def test_unknown_category_and_control_type_and_eval_status(self):
        self.assertFalse(validate_document(
            mutated(lambda d: d["threats"][0].update(category="magic"))).ok)
        self.assertFalse(validate_document(
            mutated(lambda d: d["controls"][0].update(type="magic"))).ok)
        self.assertFalse(validate_document(
            mutated(lambda d: d["evals"][0].update(status="great"))).ok)

    def test_duplicate_ids_rejected(self):
        doc = mutated(lambda d: d["controls"].append(dict(d["controls"][0])))
        self.assertTrue(any("duplicate control id" in e
                            for e in validate_document(doc).errors))
        doc = mutated(lambda d: d["threats"].append(dict(d["threats"][0])))
        self.assertTrue(any("duplicate threat id" in e
                            for e in validate_document(doc).errors))

    def test_unknown_control_reference_rejected(self):
        doc = mutated(lambda d: d["threats"][0].update(controls=["C9"]))
        r = validate_document(doc)
        self.assertTrue(any("unknown control id 'C9'" in e for e in r.errors))

    def test_duplicate_control_reference_rejected(self):
        doc = mutated(lambda d: d["threats"][0].update(controls=["C1", "C1"]))
        self.assertFalse(validate_document(doc).ok)

    def test_unmapped_threat_and_unused_control_warn(self):
        doc = mutated(lambda d: d["threats"][0].update(controls=["C1"]))
        r = validate_document(doc)
        self.assertTrue(r.ok)
        self.assertTrue(any("'C2' is not mapped" in w for w in r.warnings))
        doc = mutated(lambda d: d["threats"][0].update(controls=[]))
        self.assertTrue(any("no controls mapped" in w
                            for w in validate_document(doc).warnings))


class TestNoTrainingGate(unittest.TestCase):
    def test_unknown_no_training_warns(self):
        for mutate in (lambda d: d["data"].update(no_training=None),
                       lambda d: d["data"].pop("no_training")):
            doc = mutated(mutate)
            r = validate_document(doc)
            self.assertTrue(r.ok)
            self.assertTrue(any("no_training" in w and "UNKNOWN" in w
                                for w in r.warnings), r.warnings)
            self.assertEqual(deployment_gate(doc, r), "WARN")

    def test_unknown_no_training_with_personal_data_blocks(self):
        doc = mutated(lambda d: d["data"].update(no_training=None, personal_data=True))
        r = validate_document(doc)
        self.assertEqual(deployment_gate(doc, r), "BLOCKED")

    def test_no_training_false_with_personal_data_blocks(self):
        doc = mutated(lambda d: d["data"].update(no_training=False, personal_data=True))
        self.assertEqual(deployment_gate(doc, validate_document(doc)), "BLOCKED")

    def test_confirmed_no_training_with_personal_data_passes(self):
        doc = mutated(lambda d: d["data"].update(no_training=True, personal_data=True))
        r = validate_document(doc)
        self.assertEqual(deployment_gate(doc, r), "PASS")

    def test_no_training_wrong_type_is_error(self):
        doc = mutated(lambda d: d["data"].update(no_training="yes"))
        self.assertFalse(validate_document(doc).ok)

    def test_failing_eval_blocks_unknown_eval_warns(self):
        doc = mutated(lambda d: d["evals"][0].update(status="fail"))
        self.assertEqual(deployment_gate(doc, validate_document(doc)), "BLOCKED")
        doc = mutated(lambda d: d["evals"][0].update(status="unknown"))
        self.assertEqual(deployment_gate(doc, validate_document(doc)), "WARN")


if __name__ == "__main__":
    unittest.main()
