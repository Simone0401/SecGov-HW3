import copy
from html.parser import HTMLParser
from pathlib import Path
import sys
import unittest
from xml.etree import ElementTree

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "script" / "task1"))

from loader import ModelError, load_network, system_graph, validate
from reachability import generate


class MatrixCells(HTMLParser):
    def __init__(self):
        super().__init__()
        self.entries = {}

    def handle_starttag(self, tag, attrs):
        if tag == "td":
            data = dict(attrs)
            self.entries[data["data-src"], data["data-dst"]] = data


class SystemModelTests(unittest.TestCase):
    def setUp(self):
        self.data = load_network()

    def test_graph_covers_inventory_and_has_no_dangling_edges(self):
        graph = system_graph(self.data["network"])
        ids = {node["id"] for node in graph["nodes"]}
        self.assertEqual(len(ids), len(graph["nodes"]))
        self.assertEqual(sum(node["kind"] == "host" for node in graph["nodes"]), 27)
        self.assertEqual(sum(edge["kind"] == "data-flow" for edge in graph["edges"]), 10)
        self.assertTrue(all(edge["src"] in ids and edge["dst"] in ids for edge in graph["edges"]))

    def test_bad_inventory_and_firewall_references(self):
        for key, update, message in (
            ("hosts", {"zone": "nowhere"}, "network.hosts[0].zone"),
            ("data_flows", {"dst": "H99"}, "network.data_flows[0].dst"),
            ("firewall_rules", {"ports": [65536]}, "network.firewall_rules[0].ports"),
            ("firewall_rules", {"dst_host": "H17"}, "network.firewall_rules[0].dst_host"),
            ("hosts", {"id": "H02"}, "network.hosts[1].id"),
        ):
            with self.subTest(key=key, update=update):
                bad = copy.deepcopy(self.data)
                bad["network"][key][0].update(update)
                with self.assertRaises(ModelError) as error:
                    validate(bad)
                self.assertIn(message, str(error.exception))

    def test_matrix_preserves_direction_and_port_source(self):
        matrix = MatrixCells()
        matrix.feed(generate(self.data["network"]))
        cells = matrix.entries
        self.assertEqual(len(cells), 28 * 28)
        self.assertIn("R07", cells["H01", "H17"]["data-detail"])
        self.assertIn("Port 8080", cells["H01", "H17"]["data-detail"])
        self.assertIn("No allow rule", cells["H17", "H01"]["data-detail"])
        self.assertIn("Port 22", cells["H18", "H20"]["data-detail"])
        self.assertIn("Same host", cells["H20", "H20"]["data-detail"])
        self.assertIn("No allow rule", cells["H01", "H02"]["data-detail"])

    def test_dfd_has_all_flows_and_only_l1_has_firewall_symbols(self):
        for level in (0, 1):
            with self.subTest(level=level):
                drawing = ElementTree.parse(BASE / "output" / "task1" / f"DFD_Level_{level}.drawio")
                cells = {cell.get("id"): cell for cell in drawing.findall(".//mxCell")}
                for flow in self.data["network"]["data_flows"]:
                    edge = cells[flow["id"]]
                    self.assertEqual((edge.get("source"), edge.get("target")), (flow["src"], flow["dst"]))
                    self.assertIn(flow["data"], edge.get("value"))
                    self.assertIn(flow["protocol"], edge.get("value"))
                self.assertEqual(sum(cell.get("value") == "Firewall" for cell in cells.values()), level * 4)


if __name__ == "__main__":
    unittest.main()
