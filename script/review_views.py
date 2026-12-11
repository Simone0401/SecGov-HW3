"""Render offline review pages from the generated HW3 tables."""

import csv
from html import escape
from pathlib import Path
from string import Template
from urllib.parse import urlsplit

from script.task1.loader import BASE

OUTPUT = BASE / "output"
TEMPLATE = Template(Path(__file__).with_name("review_template.html").read_text(encoding="utf-8"))


def rows(location):
    with (OUTPUT / location).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def link(url, label):
    return f'<a href="{escape(url, quote=True)}">{escape(label)}</a>'


def external_reference(url):
    parsed = urlsplit(url)
    return link(url, url) if parsed.scheme in {"http", "https"} and parsed.netloc else escape(url)


def details(label, items):
    fields = "".join(f"<dt>{escape(name)}</dt><dd>{value}</dd>" for name, value in items if value)
    return f"<details><summary>{escape(label)}</summary><dl>{fields}</dl></details>"


def table(headings, records, *, numeric=(), categories=None):
    columns = "".join(
        f'<th scope="col" class="{("number" if index in numeric else "")}">{escape(heading)}</th>'
        for index, heading in enumerate(headings)
    )
    body = []
    for index, record in enumerate(records):
        key = f' data-category="{escape(categories[index], quote=True)}"' if categories is not None else ""
        cells = [f'<th scope="row">{record[0]}</th>']
        cells += [f'<td class="{("number" if col in numeric else "")}">{value}</td>'
                  for col, value in enumerate(record[1:], 1)]
        body.append(f"<tr{key}>{''.join(cells)}</tr>")
    return (
        '<div class="table" tabindex="0" role="region" aria-label="Scrollable table">'
        f'<table><thead><tr>{columns}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'
    )


def filters(prompt, groups=(), label="Category"):
    picker = ""
    if groups:
        options = "".join(f'<option value="{escape(group, quote=True)}">{escape(group)}</option>'
                          for group in groups)
        picker = (
            f'<label>{escape(label)}<select aria-label="{escape(label, quote=True)}">'
            f'<option value="">All</option>{options}</select></label>'
        )
    return (
        f'<div class="filter"><label>{escape(prompt)}<input type="search" autocomplete="off"></label>'
        f'{picker}<p class="status" role="status"></p></div>'
    )


def section(id_, title, content):
    return f'<section id="{id_}"><h2>{escape(title)}</h2>{content}</section>'


def references(*items):
    return '<p class="links">' + " · ".join(link(path, label) for path, label in items) + "</p>"


def render(location, title, body, navigation=()):
    page = OUTPUT / location
    nav = "<nav aria-label=\"Review pages\">" + "".join(link(path, label) for path, label in navigation) + "</nav>"
    page.write_text(TEMPLATE.substitute(title=escape(title), navigation=nav, body=body), encoding="utf-8")


def mapping_review():
    source = rows("task3/Attack_Library_Mapping.csv")
    coverage = rows("task3/CVE_Coverage.csv")
    mapped = sum(row["status"] == "mapped" for row in coverage)
    total = sum(int(row["occurrences"]) for row in coverage)
    occurrences = sum(int(row["mapped_occurrences"]) for row in coverage)
    overview = f"<p>{mapped} of {len(coverage)} CVEs mapped, covering {occurrences} of {total} host–CVE occurrences.</p>"

    decisions = []
    for row in source:
        technique = (f'{row["technique_id"]} · {row["technique"]}' if row["technique_id"] else "Unmapped")
        supporting = [(label, escape(row[key])) for key, label in (
            ("policy_scope", "Policy scope"), ("firewall_rules", "Allow rules"), ("weakness_evidence", "CWE evidence"),
            ("related_capec", "Related CAPEC"), ("catalogue_candidates", "Catalogue candidates"),
            ("capec_id", "Selected CAPEC"), ("attack_procedure", "ATT&CK procedure"),
        )]
        sources = "<br>".join(external_reference(url) for url in row["sources"].split("; ") if url)
        supporting.append(("Sources", sources))
        decisions.append([
            escape(row["finding_id"]),
            escape(f'{row["host"]} · {row["service"]}/{row["port"]}'),
            escape(technique), escape(row["tactics"]), escape(row["stride"]),
            escape(row["reason"]) + details(row["mapping_basis"] or "Evidence and sources", supporting),
        ])

    cves = sorted(coverage, key=lambda row: (row["status"] == "mapped", row["cve"]))
    cve_table = table(("CVE", "Host(s)", "Mapped occurrences", "Technique(s)", "Open reason"), [
        [escape(row["cve"]), escape(row["hosts"]), f'{int(row["mapped_occurrences"])} / {int(row["occurrences"])}',
         escape(row["technique_ids"]), escape(row["unmapped_reason"])]
        for row in cves], numeric=(2,), categories=[row["status"].capitalize() for row in cves])
    body = (
        overview
        + section("decisions", "Mapping decisions",
                  filters("Find a CVE, host or technique", ("Mapped", "Unmapped"), "Decision")
                  + table(("Finding", "Asset", "Technique", "Tactic", "STRIDE", "Reason"),
                          decisions, categories=[row["status"].capitalize() for row in source])
                  + references(("Attack_Library_Mapping.csv", "Mapping CSV")))
        + section("coverage", "CVE coverage",
                  filters("Find a CVE or host", ("Mapped", "Unmapped"), "Coverage")
                  + cve_table
                  + references(("CVE_Coverage.csv", "Coverage CSV"),
                               ("ATTACK_Tactic_Heatmap.png", "ATT&CK tactic heatmap"),
                               ("ATTACK_Tactics.csv", "Tactic counts CSV")))
    )
    render("task3/Attack_Library_Review.html", "Attack-library mapping", body,
           (("../index.html", "All results"), ("#decisions", "Mapping decisions"), ("#coverage", "CVE coverage")))


def euros(value):
    return f"€{int(value):,}" if value else ""


def score(value):
    return f"{float(value):.3f}"


def mitigation_comparison():
    goals = ("G1", "G2", "G3")
    budgets = rows("task5/Budget_Comparison.csv")
    summary = table(("Method", "Budget", "Spent", "Measures", "Total risk", *goals, "Paths (G1 / G2 / G3)"), [
        [escape(row["method"].capitalize()), euros(row["budget"]), euros(row["spent"]),
         escape(", ".join(row["mitigations"].split())), score(row["total_risk"]),
         *(score(row[goal+"_risk"]) for goal in goals),
         " / ".join(str(int(row[goal+"_paths"])) for goal in goals)]
        for row in budgets
    ], numeric=(1, 2, 4, 5, 6, 7, 8))
    by_scenario = rows("task5/Budget_By_Scenario.csv")
    scenario_table = table(("Method", "Scenario", "Goal", "Paths", "Maximum risk"), [
        [escape(row["method"].capitalize()), escape(row["scenario"]), escape(row["goal"]),
         str(int(row["path_count"])), score(row["max_risk"])]
        for row in by_scenario
    ], numeric=(3, 4), categories=[row["scenario"] for row in by_scenario])

    controls = rows("task5/Critical_Controls.csv")
    edges = [row for row in controls if row["kind"] == "edge"]
    findings = [row for row in controls if row["kind"] == "finding"]
    leading = []
    for group in (edges, findings):
        cutoff = int(group[min(2, len(group)-1)]["paths_broken"]) if group else 0
        leading.extend(row for row in group if int(row["paths_broken"]) >= cutoff)
    critical = table(("Reference", "Type", "Paths broken"), [
        [escape(row["item"]), escape(row["kind"].capitalize()), str(int(row["paths_broken"]))]
        for row in leading
    ], numeric=(2,))

    probes = rows("task5/Sensitivity.csv")
    sensitivity = table(("Assumption", "Method", "Total risk", "Surviving paths", "G1 risk", "G1 paths"), [
        [escape(row["assumption"]), escape(row["method"].capitalize()), score(row["total_risk"]),
         str(int(row["surviving_paths"])), score(row["G1_risk"]), str(int(row["G1_paths"]))]
        for row in probes
    ], numeric=(2, 3, 4, 5))
    body = (
        section("budgets", "Before and after", "<p>Risk is the worst path score for each goal across the two scenarios. "
                "Total risk adds the three goal scores.</p>" + summary
                + references(("Budget_Comparison.csv", "Budget comparison CSV")))
        + section("scenarios", "Results by scenario", filters("Find a method or goal", ("S1", "S2"), "Scenario")
                  + scenario_table + references(("Budget_By_Scenario.csv", "Scenario results CSV")))
        + section("critical", "Which removals break the most paths?",
                  "<p>Leading individual edges and host findings, including ties.</p>" + critical
                  + references(("Critical_Controls.csv", "All criticality counts CSV"),
                               ("Single_Mitigation_Effects.csv", "Individual mitigation effects CSV"),
                               ("Search_Time.csv", "Search timing CSV")))
        + section("sensitivity", "Sensitivity to assumptions", sensitivity
                  + references(("Sensitivity.csv", "Sensitivity CSV")))
    )
    render("task5/Mitigation_Comparison.html", "Mitigation comparison", body,
           (("../index.html", "All results"), ("#budgets", "Budgets"), ("#scenarios", "Scenarios"),
            ("#critical", "Critical findings"), ("#sensitivity", "Sensitivity"), ("Residual_STRIDE.html", "Residual risk")))


def residual_review():
    threats = rows("task5/Residual_STRIDE.csv")
    treatments = table(("Threat", "Portfolio coverage", "Treatment", "Proposed response", "Owner role"), [
        [escape(row["threat"]) + details("Scenario", [("Element", escape(row["element"])),
                                                       ("STRIDE", escape(row["category"])),
                                                       ("Example", escape(row["scenario"]))]),
         escape(row["portfolio_coverage"]), escape(row["treatment"]),
         escape(row["proposed_response"]) + details("Verification evidence",
                                                    [("What to check", escape(row["validation_evidence"]))]),
         escape(row["owner_role"])]
        for row in threats
    ], categories=[row["category"] for row in threats])

    compatibility = table(("Measure", "Declared flows blocked", "Flows to retest", "Before deployment"), [
        [escape(row[key]) for key in ("mitigation", "declared_flows_blocked", "declared_flows_to_retest", "validation")]
        for row in rows("task5/Flow_Compatibility.csv")
    ])
    body = (
        section("threats", "Treatment by threat",
                "<p>These are the STRIDE scenarios reviewed after evaluating the selected portfolio. "
                "Each row records the proposed action and the evidence to look for.</p>"
                + filters("Find a threat, asset or action", sorted({row["category"] for row in threats}), "STRIDE")
                + treatments + references(("Residual_STRIDE.csv", "Residual review CSV")))
        + section("compatibility", "Service continuity",
                  compatibility + references(("Flow_Compatibility.csv", "Compatibility CSV")))
    )
    render("task5/Residual_STRIDE.html", "Residual STRIDE review", body,
           (("../index.html", "All results"), ("#threats", "Threat treatments"), ("#compatibility", "Service continuity"),
            ("Mitigation_Comparison.html", "Mitigation comparison")))


def index():
    pages = (
        ("HW3_ACME_Retail.pdf", "Report PDF", "Scope, five tasks, findings and decisions."),
        ("task1/Reachability_Matrix.html", "Firewall reachability", "Hover over a cell or use the keyboard to read its rules and ports."),
        ("task2/STRIDE_DFD.html", "STRIDE DFD", "Hover over an element to read the assessment and examples. Click to keep it selected."),
        ("task3/Attack_Library_Review.html", "Attack-library mapping", "Search decisions by asset or finding and read why a CVE was left open."),
        ("task4/Attack_Graph_Explorer.html", "Risk graph", "Select a scenario and goal to inspect paths and scores."),
        ("task5/Mitigation_Comparison.html", "Mitigation comparison", "Compare the two budgets, critical controls and sensitivity runs."),
        ("task5/Residual_STRIDE.html", "Residual risk", "Read the proposed treatment and verification evidence for each threat."),
    )
    entries = "".join(f"<dt>{link(path, title)}</dt><dd>{escape(description)}</dd>" for path, title, description in pages)
    render("index.html", "HW3 results", "<p>Open any result below in your browser. The pages work offline.</p>"
           f"<dl>{entries}</dl>")


if __name__ == "__main__":
    mapping_review()
    mitigation_comparison()
    residual_review()
    index()
