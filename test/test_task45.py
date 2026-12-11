from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from script.task1.loader import load_network
from script.task4.ag import DATA, analyse, goal_reached, read_json
from script.task5.mitigate import compare, critical_items, evaluate, prepare


class RiskAndMitigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load_network()
        cls.policy = read_json(DATA / "control_assumptions.json")
        cls.scores = read_json(DATA / "nvd_cvss31.json")["records"]
        cls.zones, cls.edges, cls.review, cls.paths, cls.measurements = analyse(cls.data, cls.policy, cls.scores)
        cls.actions = prepare(cls.data["mitigations"], cls.paths, cls.edges, cls.zones)
        cls.goals = [goal["id"] for goal in cls.data["goals"]]

    def test_baseline_and_goal_qualification(self):
        self.assertEqual(len(self.paths), 23)
        self.assertEqual([row["path_count"] for row in self.measurements], [0, 1, 4, 0, 6, 12])
        self.assertFalse(goal_reached(("H20", "read"), self.data["goals"][0]))
        self.assertTrue(goal_reached(("H21", "read"), self.data["goals"][2]))
        for path in self.paths:
            self.assertEqual(len(path.states), len(set(path.states)))
            goal = next(goal for goal in self.data["goals"] if goal["id"] == path.goal)
            self.assertTrue(goal_reached(path.states[-1], goal))
            for a, b, edge_id in zip(path.states, path.states[1:], path.edges):
                self.assertEqual((a,b), (self.edges[edge_id].source, self.edges[edge_id].target))

    def test_detect_only_and_time_scale_have_distinct_effects(self):
        baseline = evaluate(self.paths, self.goals, [], 1.0)
        edr = evaluate(self.paths, self.goals, [self.actions["M14"]], 1.0)
        ids = evaluate(self.paths, self.goals, [self.actions["M18"]], 1.0)
        self.assertEqual(edr.surviving, baseline.surviving)
        self.assertLess(edr.objective, baseline.objective)
        self.assertEqual(ids.risk, baseline.risk)
        self.assertEqual(ids.surviving, baseline.surviving)

    def test_both_budgets_and_critical_finding(self):
        for budget in (74010,148020):
            greedy, exact, _, _, _, _ = compare(self.paths,self.goals,self.actions,1.0,budget)
            self.assertLessEqual(exact.objective, greedy.objective)
            self.assertEqual(exact.cost, 8500)
            self.assertEqual(exact.ids, ("M06","M07","M17"))
            self.assertEqual(exact.surviving, (0,0,0))
        critical = critical_items(self.paths,self.edges)[0]
        self.assertEqual(critical["paths_broken"], 19)
        self.assertTrue(critical["item"].startswith("H13/"))
