import unittest
from pathlib import Path

from analytic_compat import extract_microsoft_rules


ROOT = Path(__file__).resolve().parents[1]
BENCHMARK_DIR = ROOT / "test_analytics" / "microsoft"

BENCHMARKS = {
    "email_internal_spearphishing": {
        "tables": {"EmailEvents", "UrlClickEvents"},
        "fields": {"EmailDirection", "ThreatTypes", "IsClickedThrough", "NetworkMessageId"},
        "techniques": {"T1534"},
    },
    "local_registry_modification": {
        "tables": {"DeviceRegistryEvents"},
        "fields": {"ActionType", "RegistryKey"},
        "techniques": {"T1112"},
    },
    "cloud_storage_upload": {
        "tables": {"DeviceNetworkEvents"},
        "fields": {"RemoteUrl", "InitiatingProcessFileName"},
        "techniques": {"T1567.002"},
    },
    "wmi_remote_task_creation": {
        "tables": {"DeviceProcessEvents"},
        "fields": {"InitiatingProcessFileName", "FileName", "ProcessCommandLine"},
        "techniques": {"T1047", "T1053.005"},
    },
    "ldap_domain_group_enumeration": {
        "tables": {"IdentityQueryEvents"},
        "fields": {"Protocol", "QueryType", "Query", "QueryTarget"},
        "techniques": {"T1069.002"},
    },
}


class MicrosoftAnalyticBenchmarkTests(unittest.TestCase):
    def test_sentinel_and_defender_files_match_each_benchmark(self) -> None:
        for slug, expected in BENCHMARKS.items():
            with self.subTest(benchmark=slug, format="sentinel"):
                sentinel = extract_microsoft_rules(
                    BENCHMARK_DIR / f"benchmark_{slug}_sentinel.json"
                )[0]
                self.assertEqual(
                    sentinel["detection_source_format"],
                    "Microsoft Sentinel analytics rule",
                )
                self.assertTrue(expected["tables"].issubset(set(sentinel["detection_tables"])))
                self.assertTrue(expected["fields"].issubset(set(sentinel["detection_fields"])))
                self.assertTrue(
                    expected["techniques"].issubset(set(sentinel["attack_technique_ids"]))
                )

            with self.subTest(benchmark=slug, format="defender"):
                defender = extract_microsoft_rules(
                    BENCHMARK_DIR / f"benchmark_{slug}_cdr.bicep"
                )[0]
                self.assertEqual(
                    defender["detection_source_format"],
                    "Microsoft Defender custom detection",
                )
                self.assertTrue(expected["tables"].issubset(set(defender["detection_tables"])))
                self.assertTrue(expected["fields"].issubset(set(defender["detection_fields"])))
                self.assertTrue(
                    expected["techniques"].issubset(set(defender["attack_technique_ids"]))
                )


if __name__ == "__main__":
    unittest.main()
