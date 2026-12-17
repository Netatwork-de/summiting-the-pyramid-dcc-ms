import unittest
from pathlib import Path

from analytic_compat import extract_microsoft_rules
from coveragecalculator import extract_analytic_rules, scoring_context_matches


ROOT = Path(__file__).resolve().parents[1]
MICROSOFT_RULES = ROOT / "test_analytics" / "microsoft"


class MicrosoftAnalyticReaderTests(unittest.TestCase):
    def test_reads_sentinel_arm_json_rule(self) -> None:
        rule = extract_microsoft_rules(MICROSOFT_RULES / "Imminent Ransomware.json")[0]

        self.assertEqual(rule["rule_title"], "(HUB) Imminent Ransomware")
        self.assertEqual(rule["detection_source_format"], "Microsoft Sentinel analytics rule")
        self.assertIn("CommandLine", rule["detection_fields"])
        self.assertEqual(rule["rule_logsource_service"], "")
        self.assertTrue(
            scoring_context_matches(
                rule,
                {
                    "Sigma Category": "process_creation",
                    "Sigma Service": "security",
                    "Sigma Product": "windows",
                },
            )
        )
        self.assertIn("T1562", rule["attack_technique_ids"])
        self.assertIn("Set-MpPreference", rule["detection_query"])

    def test_reads_defender_bicep_custom_detection(self) -> None:
        rule = extract_microsoft_rules(MICROSOFT_RULES / "NightmareEclipse LegacyHive.bicep")[0]

        self.assertEqual(rule["detection_source_format"], "Microsoft Defender custom detection")
        self.assertEqual(rule["detection_status"], "enabled")
        self.assertIn("ProcessCommandLine", rule["detection_fields"])
        self.assertIn("FileName", rule["detection_fields"])
        self.assertNotIn("on", rule["detection_fields"])
        self.assertIn("T1548.002", rule["attack_technique_ids"])
        self.assertIn("T1547.001", rule["attack_technique_ids"])

    def test_dispatch_preserves_sigma_reader(self) -> None:
        rule = extract_analytic_rules(
            ROOT / "test_analytics" / "sigma" / "proc_access_win_lsass_memdump.yml"
        )[0]

        self.assertIn("TargetImage", rule["detection_fields"])
        self.assertIn("T1003.001", rule["attack_technique_ids"])


if __name__ == "__main__":
    unittest.main()
