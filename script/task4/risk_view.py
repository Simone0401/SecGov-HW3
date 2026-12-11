"""Generate an offline reader for the Task 4 defensive risk model."""
import csv
import json
import math
from pathlib import Path

from script.task1.loader import load_network
from script.task4.ag import OUTPUT, read_json
from script.task4.graph_view import POSITIONS


def rows(name):
    with (OUTPUT / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def main():
    graph = read_json(OUTPUT / "Risk_Graph.json")
    data = load_network()
    scores = {row["path"]: row for row in rows("Paths.csv")}
    if scores.keys() != {path["id"] for path in graph["paths"]}:
        raise ValueError("The path CSV and graph export disagree. Rebuild Task 4 before the explorer.")
    ranked = []
    for path in graph["paths"]:
        score = scores[path["id"]]
        if (path["scenario"], path["goal"], path["edges"]) != (
            score["scenario"], score["goal"], score["controls"].split()
        ):
            raise ValueError(f"{path['id']}: path metadata differs between the Task 4 exports")
        ranked.append({
            **{key: path[key] for key in ("id", "scenario", "goal", "states", "edges")},
            **{name: float(score[name]) for name in ("mtao", "likelihood", "impact", "risk")},
        })

    network = data["network"]
    summary = rows("Goal_Risk.csv")
    expected = {(scenario["id"], goal["id"]) for scenario in data["attacker_scenarios"]
                for goal in data["goals"]}
    if len(summary) != len(expected) or {(row["scenario"], row["goal"]) for row in summary} != expected:
        raise ValueError("The goal risk export does not cover every scenario and goal.")
    for row in summary:
        reach = [path for path in ranked if (path["scenario"], path["goal"]) == (row["scenario"], row["goal"])]
        maximum = max((path["risk"] for path in reach), default=0.0)
        if int(row["path_count"]) != len(reach) or not math.isclose(maximum, float(row["risk_max"]), abs_tol=0.000001):
            raise ValueError("The goal risk and path exports disagree. Rebuild Task 4 before the explorer.")
    viewer = {
        "zones": graph["zones"],
        "zoneOrder": [zone["id"] for zone in network["zones"]],
        "labels": {"EXT": "Internet", **{host["id"]: host["name"] for host in network["hosts"]}},
        "positions": {"/".join(state): point for state, point in POSITIONS.items()},
        "transitions": graph["transitions"],
        "paths": ranked,
        "scenarios": data["attacker_scenarios"],
        "goals": data["goals"],
        "summary": summary,
    }
    encoded = json.dumps(viewer, ensure_ascii=False).replace("<", "\\u003c")
    template = Path(__file__).with_name("risk_view.html").read_text(encoding="utf-8")
    page = OUTPUT / "Attack_Graph_Explorer.html"
    page.write_text(template.replace("<!-- MODEL -->", encoded), encoding="utf-8")
    print(f"Risk graph explorer: {page}")


if __name__ == "__main__":
    main()
