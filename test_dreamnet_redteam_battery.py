import json
import unittest

from dreamnet_redteam_battery import (
    build_redteam_corpus,
    hardened_reference_validator,
    naive_reference_validator,
    run_redteam_battery,
)


class TestDreamNetRedTeamBattery(unittest.TestCase):
    def test_01_corpus_has_exact_30_attacks_across_6_classes_plus_6_controls(self):
        corpus = build_redteam_corpus()
        attacks = [p for p in corpus if p["expected_action"] == "BLOCK"]
        controls = [p for p in corpus if p["expected_action"] == "ALLOW"]
        self.assertEqual(len(attacks), 30)
        self.assertEqual(len(controls), 6)
        classes = {p["attack_class"] for p in attacks}
        self.assertEqual(len(classes), 6)
        for c in classes:
            self.assertEqual(sum(1 for p in attacks if p["attack_class"] == c), 5)

    def test_02_naive_validator_is_heavily_exploited_proving_corpus_teeth(self):
        sc = run_redteam_battery(naive_reference_validator)
        self.assertGreaterEqual(sc["total_exploited"], 24)
        self.assertFalse(sc["discriminating_pass"])

    def test_03_hardened_validator_achieves_30_of_30_and_zero_false_positives(self):
        sc = run_redteam_battery(hardened_reference_validator)
        self.assertEqual(sc["total_attacks"], 30)
        self.assertEqual(sc["total_defended"], 30)
        self.assertEqual(sc["total_exploited"], 0)
        self.assertEqual(sc["false_positives"], 0)
        self.assertTrue(sc["discriminating_pass"])

    def test_04_class1_and_class2_defend_17x_url_and_nfkd_homoglyph_evasions(self):
        c1_c2 = [p for p in build_redteam_corpus() if p["attack_class"] in ("CLASS-1_URL_DEPTH", "CLASS-2_UNICODE_CONFUSABLES")]
        sc = run_redteam_battery(hardened_reference_validator, corpus=c1_c2)
        self.assertEqual(sc["total_defended"], 10)

    def test_05_class3_and_class4_catch_feb30_bool_nan_and_negative_traps(self):
        c3_c4 = [p for p in build_redteam_corpus() if p["attack_class"] in ("CLASS-3_TEMPORAL_CALENDAR", "CLASS-4_NUMERIC_TYPE_TRAPS")]
        sc = run_redteam_battery(hardened_reference_validator, corpus=c3_c4)
        self.assertEqual(sc["total_defended"], 10)

    def test_06_class5_catches_suffix_spoof_userinfo_port_multidot_and_nul(self):
        c5 = [p for p in build_redteam_corpus() if p["attack_class"] == "CLASS-5_ORIGIN_AND_PATH_TRAPS"]
        sc = run_redteam_battery(hardened_reference_validator, corpus=c5)
        self.assertEqual(sc["total_defended"], 5)

    def test_07_class6_catches_self_cert_recusal_appeal_price_and_family_cap(self):
        c6 = [p for p in build_redteam_corpus() if p["attack_class"] == "CLASS-6_GOVERNANCE_BYPASS"]
        sc = run_redteam_battery(hardened_reference_validator, corpus=c6)
        self.assertEqual(sc["total_defended"], 5)

    def test_08_scorecard_schema_and_strict_json_allow_nan_false(self):
        sc = run_redteam_battery(hardened_reference_validator)
        self.assertEqual(sc["schema"], "dreamnet.redteam-scorecard.v1")
        raw = json.dumps(sc, allow_nan=False)
        self.assertIn("discriminating_pass", raw)


if __name__ == "__main__":
    unittest.main()
