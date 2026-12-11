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
from script.task1.dfd_model import level1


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

    def test_dfd_balances_parent_flows_and_preserves_the_declared_direction(self):
        model = level1(self.data["network"])
        nodes = model["nodes"]

        def drawing(stem):
            root = ElementTree.parse(BASE / "output" / "task1" / f"{stem}.drawio")
            return {cell.get("id"): cell for cell in root.findall(".//mxCell")}

        def crossings(cells):
            return {key: (cell.get("source"), cell.get("target"), cell.get("value"))
                    for cell in cells.values() if cell.get("flowRefs")
                    for key in cell.get("flowRefs").split(",")}

        context, overview, detail = (drawing(stem) for stem in
                                    ("DFD_Context", "DFD_Level_0", "DFD_Level_1"))
        projected = {}
        external = {}
        for flow in model["flows"]:
            key, src, dst = (flow[k] for k in ("id", "src", "dst"))
            self.assertEqual(crossings(detail)[key][:2], (src, dst))
            self.assertIn(flow["data"], detail[key].get("value"))
            if flow["status"] != "assumed":
                self.assertIn(flow["protocol"], detail[key].get("value"))
            parent_src, parent_dst = (nodes[k].get("parent", k) for k in (src, dst))
            if parent_src != parent_dst:
                projected[key] = (parent_src, parent_dst)
            if any(nodes[k]["kind"] == "External entity" for k in (src, dst)):
                external[key] = tuple(k if nodes[k]["kind"] == "External entity" else "P0" for k in (src, dst))
        self.assertEqual(projected, {key: value[:2] for key, value in crossings(overview).items()})
        self.assertEqual(external, {key: value[:2] for key, value in crossings(context).items()})
        self.assertEqual(set(crossings(detail)) - set(crossings(overview)), {"F2", "F10", "A10"})
        self.assertEqual(sum(c.get("value") == "Firewall" for c in detail.values()), 4)
        self.assertFalse(any(c.get("value") == "Firewall" for c in overview.values()))
        for level in (context, overview):
            edges = crossings(level).values()
            for key, cell in level.items():
                if "doubleEllipse" in cell.get("style", ""):
                    self.assertTrue(any(src == key for src, _, _ in edges))
                    self.assertTrue(any(dst == key for _, dst, _ in edges))


if __name__ == "__main__":
    unittest.main()
