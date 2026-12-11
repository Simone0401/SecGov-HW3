"""Convert the measured HW3 results to table rows for the final PDF."""

import argparse
import csv
from pathlib import Path
import re

from script.task1.loader import BASE


def rows(location):
    with (BASE / "output" / location).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def results(results_base=None):
    scenarios = {"S1": "Internet", "S2": "HR workstation"}
    goals = {"G1": "Customer data", "G2": "Domain integrity", "G3": "Finance data"}
    goal_rows = []
    for row in rows("task4/Goal_Risk.csv"):
        scenario, goal = row["scenario"], row["goal"]
        goal_rows.append(
            f"{scenario} {scenarios[scenario]} & {goal} {goals[goal]} & {row['path_count']} & "
            f"{float(row['risk_max']):.3f} & {float(row['enumeration_ms']):.3f}"
        )

    budget_rows = []
    for row in rows("task5/Budget_Comparison.csv"):
        method = row["method"].capitalize().replace("%", r"\%")
        measures = ", ".join(row["mitigations"].split())
        costs = r"\texteuro" + f"{int(row['spent']):,}"
        scores = " & ".join(f"{float(row[goal+'_risk']):.3f}" for goal in goals)
        counts = " / ".join(row[goal+"_paths"] for goal in goals)
        budget_rows.append(f"{method} & {measures} & {costs} & {scores} & {counts}")

    separator = r" \\" + "\n"
    tables = {"GoalRows": goal_rows, "BudgetRows": budget_rows}
    settings = f"\\newcommand{{\\ResultsBase}}{{{results_base or './'}}}\n"
    return settings + "".join(f"\\newcommand{{\\{key}}}{{%\n" + separator.join(value) + separator + "}\n"
                              for key, value in tables.items())


def https_base(value):
    """Accept an HTTPS directory that can be used as a TeX hyperlink prefix."""
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~/-]*)?", value):
        raise argparse.ArgumentTypeError("use an HTTPS directory URL, without a query or fragment")
    return value.rstrip("/") + "/"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--results-base", type=https_base, help="published HTTPS directory containing index.html")
    args = cli.parse_args()
    args.output.write_text(results(args.results_base), encoding="utf-8")
