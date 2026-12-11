import csv
from pathlib import Path
import sys
import unittest


BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))

from script.task1.loader import load_network
from script.task3.mapper import Catalogues, cve_coverage, mapping_row, read_json, tactic_counts


def output_rows(name):
    with (BASE / "output" / "task3" / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


class MapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.network = load_network()["network"]
        cls.rows = output_rows("Attack_Library_Mapping.csv")

    def test_inventory_and_snapshot_coverage(self):
        inventory = {
            (host["id"], item[key])
            for host in self.network["hosts"]
            for field, key in (("vulnerabilities", "cve"), ("misconfigurations", "id"))
            for item in host.get(field, [])
        }
        snapshot = read_json(BASE / "data" / "task3" / "nvd_weaknesses.json")
        self.assertEqual(len(self.rows), len(inventory))
        self.assertEqual({(row["host"], row["finding_id"]) for row in self.rows}, inventory)
        coverage = cve_coverage(self.rows)
        self.assertEqual({item["cve"]["id"] for item in snapshot["vulnerabilities"]},
                         {row["cve"] for row in coverage})
        expected_coverage = [{key: str(value) for key, value in row.items()} for row in coverage]
        self.assertEqual(output_rows("CVE_Coverage.csv"), expected_coverage)
        self.assertEqual(len(coverage), 22)
        self.assertEqual(sum(row["status"] == "mapped" for row in coverage), 18)
        self.assertTrue(all(row["reason"] for row in self.rows))
        self.assertTrue(all(row["stride"] and row["tactics"] for row in self.rows if row["technique_id"]))

    def test_candidate_remains_visible_without_approved_mapping(self):
        catalogues = Catalogues(
            weaknesses={"CWE-287": "Improper Authentication"},
            patterns={"CAPEC-115": ("Authentication Bypass", {"T1548"})},
            patterns_by_cwe={"CWE-287": {"CAPEC-115"}},
            techniques={"T1548": {}}, tactics={}, stix={},
        )
        finding = "CVE-2012-2122"
        host = next(h for h in self.network["hosts"] if h["id"] == "H20")
        service = next(s for s in host["services"] if s["name"] == "mysql")
        nvd = {finding: {"weaknesses": [
            {"source": "nvd", "type": "Primary", "description": [{"lang": "en", "value": "CWE-287"}]}
        ]}}
        row = mapping_row(self.network, host, service, finding, "CVE", nvd, {}, catalogues)
        self.assertIn("CAPEC-115 -> T1548", row["catalogue_candidates"])
        self.assertEqual(row["status"], "unmapped")
        self.assertEqual(row["technique_id"], "")

    def test_public_mapping_requires_firewall_permission(self):
        finding = "CVE-2021-41773"
        host = next(h for h in self.network["hosts"] if h["id"] == "H01")
        service = next(s for s in host["services"] if s["name"] == "https")
        network = dict(self.network, firewall_rules=[
            rule for rule in self.network["firewall_rules"] if rule["src_zone"] != "internet"
        ])
        catalogues = Catalogues({}, {}, {}, {}, {}, {})
        row = mapping_row(network, host, service, finding, "CVE", {finding: {"id": finding}},
                          {"technique": "T1190", "scope": "public"}, catalogues)
        self.assertEqual(row["status"], "unmapped")
        self.assertEqual(row["policy_scope"], "internal")
        self.assertIn("requires public", row["reason"])

    def test_tactics_count_distinct_techniques(self):
        exported = output_rows("ATTACK_Tactics.csv")
        tactics = {row["tactic_id"]: (row["tactic_id"], row["tactic"]) for row in exported}
        counts = tactic_counts(self.rows, Catalogues({}, {}, {}, {}, tactics, {}))
        self.assertEqual(exported, [{key: str(value) for key, value in row.items()} for row in counts])
        self.assertEqual(len(counts), 15)
        self.assertEqual((counts[0]["tactic"], counts[-1]["tactic"]), ("Reconnaissance", "Impact"))
        lateral = next(row for row in counts if row["tactic"] == "Lateral Movement")
        self.assertEqual(lateral["cve_count"], 1)
        self.assertEqual(lateral["cve_techniques"], "T1210")


if __name__ == "__main__":
    unittest.main()
