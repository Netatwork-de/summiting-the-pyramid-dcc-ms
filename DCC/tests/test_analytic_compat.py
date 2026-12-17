import unittest
from pathlib import Path

from openpyxl import load_workbook

from analytic_compat import (
    _DEFENDER_XDR_TABLES,
    extract_kql_predicate_fields,
    extract_kql_tables,
    extract_microsoft_rules,
)
from coveragecalculator import (
    build_field_score_rows,
    extract_analytic_rules,
    scoring_context_matches,
)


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
        self.assertFalse(
            scoring_context_matches(rule, {"Defender Table": "DeviceProcessEvents"})
        )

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

    def test_defender_scores_use_table_specific_sigma_equivalents(self) -> None:
        rule = {
            "analytic_file": "process.bicep",
            "rule_title": "Process activity",
            "rule_logsource_category": "",
            "rule_logsource_service": "",
            "rule_logsource_product": "",
            "detection_tables": ["DeviceProcessEvents"],
            "detection_fields": [
                "ProcessCommandLine",
                "InitiatingProcessFileName",
                "FileName",
                "UnmappedExactField",
            ],
            "detection_filters": [],
            "detection_values": {},
        }
        scoring_rows = [
            {
                "Defender Table": "DeviceProcessEvents",
                "Normalized Field Name": "ProcessCommandLine",
                "Equivalent Sigma Field": "CommandLine",
                "Robustness Score": 2,
                "Precision Score": 2,
            },
            {
                "Defender Table": "DeviceProcessEvents",
                "Normalized Field Name": "InitiatingProcessFileName",
                "Equivalent Sigma Field": "ParentImage",
                "Robustness Score": 1,
                "Precision Score": 1,
            },
            {
                "Defender Table": "DeviceProcessEvents",
                "Normalized Field Name": "FileName",
                "Equivalent Sigma Field": "Image",
                "Robustness Score": 1,
                "Precision Score": 1,
            },
            {
                "Defender Table": "DeviceFileEvents",
                "Normalized Field Name": "FileName",
                "Equivalent Sigma Field": "TargetFilename",
                "Robustness Score": 3,
                "Precision Score": 3,
            },
            {
                "Normalized Field Name": "ProcessCommandLine",
                "Robustness Score": 3,
                "Precision Score": 3,
            },
            {
                "Normalized Field Name": "UnmappedExactField",
                "Robustness Score": 3,
                "Precision Score": 3,
            },
        ]

        score_rows = build_field_score_rows(rule, scoring_rows)
        mapped = {row["Analytic Field"]: row for row in score_rows}

        self.assertEqual(mapped["ProcessCommandLine"]["Matched"], "yes")
        self.assertEqual(mapped["ProcessCommandLine"]["Equivalent Sigma Field"], "CommandLine")
        self.assertEqual(
            mapped["ProcessCommandLine"]["Matched Defender Table"],
            "DeviceProcessEvents",
        )
        self.assertEqual(mapped["FileName"]["Equivalent Sigma Field"], "Image")
        self.assertEqual(mapped["FileName"]["Robustness Score"], 1)
        self.assertEqual(mapped["UnmappedExactField"]["Matched"], "no")

    def test_ambiguous_defender_field_mapping_is_not_scored(self) -> None:
        rule = {
            "analytic_file": "union.bicep",
            "rule_title": "File activity",
            "rule_logsource_category": "",
            "rule_logsource_service": "",
            "rule_logsource_product": "",
            "detection_tables": ["DeviceProcessEvents", "DeviceFileEvents"],
            "detection_fields": ["FileName"],
            "detection_filters": [],
            "detection_values": {},
        }
        scoring_rows = [
            {
                "Defender Table": "DeviceProcessEvents",
                "Normalized Field Name": "FileName",
                "Equivalent Sigma Field": "Image",
                "Robustness Score": 1,
                "Precision Score": 1,
            },
            {
                "Defender Table": "DeviceFileEvents",
                "Normalized Field Name": "FileName",
                "Equivalent Sigma Field": "TargetFilename",
                "Robustness Score": 3,
                "Precision Score": 3,
            },
        ]

        score = build_field_score_rows(rule, scoring_rows)[0]

        self.assertEqual(score["Matched"], "no")

    def test_scoring_dictionary_covers_the_defender_xdr_inventory(self) -> None:
        workbook = load_workbook(ROOT / "scoring_dictionary.xlsx", read_only=True, data_only=True)
        try:
            worksheet = workbook["New Scores"]
            rows = list(worksheet.iter_rows(values_only=True))
        finally:
            workbook.close()

        headers = [str(value or "").strip() for value in rows[0]]
        indexes = {header: index for index, header in enumerate(headers)}
        defender_rows = [
            row
            for row in rows[1:]
            if indexes.get("Defender Table") is not None
            and row[indexes["Defender Table"]]
        ]
        covered_tables = {str(row[indexes["Defender Table"]]) for row in defender_rows}
        sigma_mappings = {
            (
                str(row[indexes["Normalized Field Name"]]).casefold(),
                row[indexes["Robustness Score"]],
                row[indexes["Precision Score"]],
                row[indexes["OCSF Schema Mapping"]],
            )
            for row in rows[1:]
            if not row[indexes["Defender Table"]] and row[indexes["Normalized Field Name"]]
        }
        defender_mapping_keys = [
            (
                str(row[indexes["Defender Table"]]).casefold(),
                str(row[indexes["Normalized Field Name"]]).casefold(),
            )
            for row in defender_rows
            if row[indexes["Normalized Field Name"]]
        ]

        self.assertEqual(covered_tables, set(_DEFENDER_XDR_TABLES))
        self.assertEqual(len(defender_mapping_keys), len(set(defender_mapping_keys)))
        for row in defender_rows:
            defender_field = row[indexes["Normalized Field Name"]]
            if defender_field:
                self.assertTrue(row[indexes["Equivalent Sigma Field"]])
                self.assertIsNotNone(row[indexes["Robustness Score"]])
                self.assertIsNotNone(row[indexes["Precision Score"]])
                self.assertTrue(row[indexes["Mapping Basis"]])
                self.assertIn(
                    (
                        str(row[indexes["Equivalent Sigma Field"]]).casefold(),
                        row[indexes["Robustness Score"]],
                        row[indexes["Precision Score"]],
                        row[indexes["OCSF Schema Mapping"]],
                    ),
                    sigma_mappings,
                )


if __name__ == "__main__":
    unittest.main()
