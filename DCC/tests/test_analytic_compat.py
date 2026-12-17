import unittest
from pathlib import Path

from analytic_compat import extract_kql_predicate_fields, extract_kql_tables, extract_microsoft_rules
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
        rule = extract_microsoft_rules(
            MICROSOFT_RULES / "CVE-2026-124194 - Outlook forced NTLM authentication.bicep"
        )[0]

        self.assertEqual(rule["detection_source_format"], "Microsoft Defender custom detection")
        self.assertEqual(rule["detection_status"], "enabled")
        self.assertIn("CveId", rule["detection_fields"])
        self.assertIn("SourceNodeName", rule["detection_fields"])
        self.assertIn("EdgeProperties.rawData.ntlmHash.ntlmHash", rule["detection_fields"])
        self.assertIn("InitiatingProcessFileName", rule["detection_fields"])
        self.assertNotIn("VulnerableEP", rule["detection_fields"])
        self.assertEqual(
            rule["detection_tables"],
            [
                "DeviceTvmSoftwareVulnerabilities",
                "ExposureGraphEdges",
                "DeviceNetworkEvents",
            ],
        )
        self.assertIn("T1187", rule["attack_technique_ids"])
        self.assertIn("T1566.001", rule["attack_technique_ids"])

    def test_dispatch_preserves_sigma_reader(self) -> None:
        rule = extract_analytic_rules(
            ROOT / "test_analytics" / "sigma" / "proc_access_win_lsass_memdump.yml"
        )[0]

        self.assertIn("TargetImage", rule["detection_fields"])
        self.assertIn("T1003.001", rule["attack_technique_ids"])

    def test_extracts_fields_and_tables_from_standard_xdr_and_sentinel_queries(self) -> None:
        query = """
        SigninLogs
        | where UserPrincipalName has "admin@example.com"
        | join kind=inner (
            AuditLogs
            | where ActivityDisplayName contains "Update"
        ) on CorrelationId
        """

        self.assertEqual(extract_kql_tables(query), ["SigninLogs", "AuditLogs"])
        self.assertEqual(
            extract_kql_tables("union isfuzzy=true SigninLogs, AuditLogs"),
            ["SigninLogs", "AuditLogs"],
        )
        self.assertEqual(
            extract_kql_tables(
                "union DeviceProcessEvents, EmailEvents, IdentityLogonEvents, UrlClickEvents"
            ),
            ["DeviceProcessEvents", "EmailEvents", "IdentityLogonEvents", "UrlClickEvents"],
        )
        self.assertEqual(
            extract_kql_predicate_fields(query),
            ["UserPrincipalName", "ActivityDisplayName", "CorrelationId"],
        )

    def test_expands_predicate_aliases_to_underlying_defender_fields(self) -> None:
        query = """
        DeviceProcessEvents
        | extend IsInteresting = iff(ProcessCommandLine has "example", true, false)
        | where IsInteresting
        """

        self.assertEqual(extract_kql_tables(query), ["DeviceProcessEvents"])
        self.assertEqual(extract_kql_predicate_fields(query), ["ProcessCommandLine"])


if __name__ == "__main__":
    unittest.main()
