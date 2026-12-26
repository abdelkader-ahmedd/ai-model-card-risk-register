import unittest

from helpers import mutated, valid_doc
from model_card_risk_register.scoring import (
    combined_effectiveness, level_for, score_document, score_threat,
)


class TestScoringMath(unittest.TestCase):
    def test_inherent_is_likelihood_times_impact(self):
        s = score_document(valid_doc())[0]
        self.assertEqual(s.inherent, 20.0)

    def test_two_half_controls_combine_to_three_quarters(self):
        # 1 - (1-.5)(1-.5) = .75 ; residual 20 * .25 = 5.0
        self.assertEqual(combined_effectiveness([0.5, 0.5]), 0.75)
        self.assertEqual(score_document(valid_doc())[0].residual, 5.0)

    def test_no_controls_residual_equals_inherent(self):
        doc = mutated(lambda d: d["threats"][0].update(controls=[]))
        s = score_document(doc)[0]
        self.assertEqual(s.combined_effectiveness, 0.0)
        self.assertEqual(s.residual, s.inherent)

    def test_combined_effectiveness_capped_at_090(self):
        self.assertEqual(combined_effectiveness([0.99, 0.99, 0.99]), 0.90)
        doc = mutated(lambda d: [c.update(effectiveness=1.0) for c in d["controls"]])
        self.assertEqual(score_document(doc)[0].residual, 2.0)  # 20 * 0.10

    def test_zero_effectiveness_changes_nothing(self):
        self.assertEqual(combined_effectiveness([0.0, 0.0]), 0.0)

    def test_effectiveness_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            combined_effectiveness([1.5])

    def test_levels_boundaries(self):
        self.assertEqual(level_for(2.99), "low")
        self.assertEqual(level_for(3), "medium")
        self.assertEqual(level_for(7.99), "medium")
        self.assertEqual(level_for(8), "high")
        self.assertEqual(level_for(14.99), "high")
        self.assertEqual(level_for(15), "critical")
        self.assertEqual(level_for(25), "critical")

    def test_sorted_by_residual_desc_then_id(self):
        def add(d):
            d["threats"].append({"id": "T0", "category": "privacy", "title": "x",
                                 "description": "d", "likelihood": 1, "impact": 1,
                                 "controls": []})
            d["threats"].append({"id": "T2", "category": "privacy", "title": "y",
                                 "description": "d", "likelihood": 1, "impact": 1,
                                 "controls": []})
        ids = [s.threat_id for s in score_document(mutated(add))]
        self.assertEqual(ids, ["T1", "T0", "T2"])  # 5.0 first, ties by id

    def test_score_threat_direct(self):
        s = score_threat({"id": "X", "likelihood": 2, "impact": 3, "controls": ["C1"]},
                         {"C1": {"effectiveness": 0.25}})
        self.assertEqual((s.inherent, s.residual, s.residual_level), (6.0, 4.5, "medium"))


if __name__ == "__main__":
    unittest.main()
