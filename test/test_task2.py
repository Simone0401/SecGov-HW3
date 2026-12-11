from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from script.task1.loader import load_network, system_graph
from script.task1.dfd_model import level1
from script.task2.stride import CATEGORIES, enumerate_threats


class StrideTests(unittest.TestCase):
    def setUp(self):
        self.network = load_network()["network"]

    def test_findings_cover_the_dfd_and_all_stride_categories(self):
        findings, coverage = enumerate_threats(system_graph(self.network), self.network)
        dfd = level1(self.network)
        self.assertEqual({row["element"] for row in coverage},
                         set(dfd["nodes"]) | {flow["id"] for flow in dfd["flows"]})
        self.assertEqual(len({row["id"] for row in findings}), len(findings))
        self.assertEqual(len({row["stride_category"] for row in findings}), 6)
        ids = {row["id"] for row in findings}
        self.assertTrue({"ST-H20-I", "ST-H04-E", "ST-F2-T", "ST-H01-F1-D", "ST-F8-I"} <= ids)
        for row in coverage:
            for letter in CATEGORIES:
                self.assertIn(row[letter], {"X", "?", "—"})
                self.assertTrue(row[letter+"_basis"])
                examples = [t for t in findings if (t["element_key"], t["letter"]) == (row["element"], letter)]
                self.assertEqual(bool(examples), row[letter] == "X")
                for example in examples:
                    self.assertIn(example["id"], row["# Checks"])
                    self.assertIn(example["description"], row["# Checks"])

    def test_unconfirmed_ssh_is_reported_as_a_gap(self):
        findings, coverage = enumerate_threats(system_graph(self.network), self.network)
        affected = {row["element"] for row in coverage if "service absent" in row["basis"]}
        self.assertEqual(affected, {"F5", "F6", "F7"})
        self.assertTrue(affected.isdisjoint(row["element_key"] for row in findings))
        self.assertTrue(all(row["T"] == row["I"] == "?" for row in coverage if row["element"] in affected))

    def test_rule_direction_gates_the_http_flow_threat(self):
        changed = deepcopy(self.network)
        rule = changed["firewall_rules"][6]
        rule["src_zone"], rule["dst_zone"] = rule["dst_zone"], rule["src_zone"]
        rule["src_host"], rule["dst_host"] = rule["dst_host"], rule["src_host"]
        findings, coverage = enumerate_threats(system_graph(changed), changed)
        self.assertNotIn("ST-F2-T", {row["id"] for row in findings})
        f2 = next(row for row in coverage if row["element"] == "F2")
        self.assertIn("No matching allow rule", f2["basis"])
