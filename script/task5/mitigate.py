"""Compare mitigation portfolios on the frozen ACME defensive risk model."""
import argparse
import csv
from dataclasses import dataclass
import itertools
import json
import math
import time

from script.task1.dfd_model import flow_evidence
from script.task1.loader import BASE, load_network
from script.task4.ag import DATA, Transition, RiskPath, analyse, read_json, write_csv

OUTPUT = BASE / "output" / "task5"


@dataclass(frozen=True)
class Action:
    id: str
    cost: int
    blocked: int
    factor: float


@dataclass(frozen=True)
class Portfolio:
    ids: tuple
    cost: int
    risk: tuple
    surviving: tuple

    @property
    def objective(self):
        return math.fsum(self.risk)


def edge_blocked(edge: Transition, mitigation, zones):
    kind = mitigation["type"]
    if kind == "patch":
        return edge.kind == "finding" and any(edge.reference == f"{host}/{finding}"
                                               for host, finding in mitigation["targets"])
    if kind == "fix_misconfig":
        return edge.kind == "configuration" and edge.reference in mitigation["targets"]
    if kind == "remove_trust":
        return edge.kind == "trust" and edge.reference in mitigation["trusts"]
    if kind == "block_flow":
        source, target = edge.source[0], edge.target[0]
        return any(a in (source, zones[source]) and b in (target, zones[target]) and port == edge.port
                   for a, b, port in mitigation["flows"])
    if kind in {"scale_time", "detect_only"}:
        return False
    raise ValueError(f"{mitigation['id']}: unsupported mitigation type {kind}")


def prepare(mitigations, paths, transitions, zones):
    result = {}
    for item in mitigations:
        removed = {key for key, edge in transitions.items() if edge_blocked(edge, item, zones)}
        mask = sum(1 << i for i, path in enumerate(paths) if removed.intersection(path.edges))
        factor = 1.0
        if item["type"] == "scale_time":
            if item["scope"] != "all-hosts":
                raise ValueError("This scenario models EDR over all host vulnerability transitions.")
            factor = item["factor"]
        result[item["id"]] = Action(item["id"], item["cost"], mask, factor)
    return result


def evaluate(paths: list[RiskPath], goals, actions, floor):
    block = 0
    factor = 1.0
    cost = sum(a.cost for a in actions)
    for item in actions:
        block |= item.blocked
        factor *= item.factor
    risks = dict.fromkeys(goals, 0.0)
    counts = dict.fromkeys(goals, 0)
    for i, path in enumerate(paths):
        if block & (1 << i):
            continue
        risk = path.metrics(floor, factor)[-1]
        risks[path.goal] = max(risks[path.goal], risk)
        counts[path.goal] += 1
    return Portfolio(tuple(sorted(a.id for a in actions)), cost,
                     tuple(risks.values()), tuple(counts.values()))


def compare(paths, goals, catalogue, floor, budget):
    def objective(result):
        return (round(result.objective, 12), result.cost, sum(result.surviving), result.ids)

    start = time.perf_counter()
    chosen = []
    current = evaluate(paths, goals, chosen, floor)
    while True:
        candidates = []
        for candidate in catalogue.values():
            if candidate in chosen or current.cost + candidate.cost > budget:
                continue
            trial = evaluate(paths, goals, chosen+[candidate], floor)
            gain = current.objective-trial.objective
            if gain > 1e-12:
                candidates.append((-gain/candidate.cost, -gain, candidate.id, candidate, trial))
        if not candidates:
            break
        _, _, _, action, current = min(candidates)
        chosen.append(action)
    greedy_ms = (time.perf_counter()-start)*1000

    # A positive-cost action without any goal-path or scoring effect cannot improve the objective.
    relevant = [a for a in catalogue.values() if a.blocked or a.factor != 1.0]
    start = time.perf_counter()
    best = evaluate(paths, goals, [], floor)
    feasible = 0
    for length in range(len(relevant)+1):
        for subset in itertools.combinations(relevant, length):
            if sum(a.cost for a in subset) > budget:
                continue
            feasible += 1
            trial = evaluate(paths, goals, subset, floor)
            if objective(trial) < objective(best):
                best = trial
    exact_ms = (time.perf_counter()-start)*1000
    return current, best, greedy_ms, exact_ms, feasible, len(relevant)


def critical_items(paths, transitions):
    by_edge = {key: set() for key in transitions}
    by_control = {(edge.kind, edge.reference): set() for edge in transitions.values()}
    for path in paths:
        for key in path.edges:
            edge = transitions[key]
            by_edge[key].add(path.id)
            by_control[edge.kind, edge.reference].add(path.id)
    rows = [{"kind": "edge", "item": key, "paths_broken": len(paths)}
            for key, paths in by_edge.items()]
    rows += [{"kind": kind, "item": key, "paths_broken": len(paths)}
             for (kind,key), paths in by_control.items()]
    return sorted(rows, key=lambda row: (-row["paths_broken"], row["kind"], row["item"]))


def flow_compatibility(data, zones):
    """Review policy removals against declared business traffic before deployment."""
    network = data["network"]
    hosts = {host["id"]: host for host in network["hosts"]}
    notes = {
        "M04": ("F8", "Retire FTP after partners can authenticate, transfer a file and receive a receipt on SFTP."),
        "M06": ("F2", "Verify portal-to-application order processing after the application patch."),
        "M07": ("", "Verify secure-channel compatibility of approved domain clients before completing enforcement."),
        "M10": ("F2, F3", "The removed H01-to-H20 rule is outside F1–F10. Verify the supported application route."),
        "M11": ("", "Confirm dependencies of corp-lan users on affected server ports before segmenting."),
        "M13": ("F9", "Verify each VPN role can still reach its approved destinations after the downstream policy change."),
        "M14": ("", "The structured scope is all-hosts. Confirm intended host coverage against the server-only wording."),
        "M17": ("", "Confirm approved jump-host operators can still authenticate using the retained method."),
    }
    permitted = []
    for flow in network["data_flows"]:
        status, _ = flow_evidence(flow, hosts, network["firewall_rules"])
        if status != "confirmed":
            continue
        service = flow["protocol"].lower()
        service = "postgres" if service == "postgresql" else service
        port = next(s["port"] for s in hosts[flow["dst"]]["services"] if s["name"] == service)
        permitted.append((flow["id"], flow["src"], flow["dst"], port))

    results = []
    for action in data["mitigations"]:
        ident = action["id"]
        blocked = [key for key, src, dst, port in permitted
                   if any(a in (src, zones.get(src, "internet")) and b in (dst, zones[dst]) and p == port
                          for a, b, p in action.get("flows", []))]
        context, validation = notes.get(ident, ("", "Check service continuity and the stated control objective."))
        results.append({"mitigation": ident, "declared_flows_blocked": ", ".join(blocked),
                        "declared_flows_to_retest": context, "validation": validation})
    return results


def residual_review(threats, reviewed):
    expected = {row["id"] for row in threats}
    supplied = {row["threat"] for row in reviewed}
    if expected != supplied or len(supplied) != len(reviewed):
        raise ValueError(f"Residual review coverage differs from STRIDE: {sorted(expected ^ supplied)}")
    by_id = {row["threat"]: row for row in reviewed}
    return [{**by_id[row["id"]], "element": row["element_key"], "category": row["stride_category"],
             "scenario": row["description"]} for row in threats]


def run():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--portfolio", nargs="*", help="evaluate any subset of the input mitigation IDs")
    args = cli.parse_args()
    data = load_network()
    policy = read_json(DATA / "control_assumptions.json")
    scores = read_json(DATA / "nvd_cvss31.json")["records"]
    zones, edges, _, paths, _ = analyse(data, policy, scores)
    goals = [goal["id"] for goal in data["goals"]]
    floor = policy["min_effort"]
    catalogue = prepare(data["mitigations"], paths, edges, zones)
    if args.portfolio is not None:
        if unknown := set(args.portfolio)-catalogue.keys():
            cli.error(f"unknown mitigation IDs: {', '.join(sorted(unknown))}")
        chosen = [catalogue[id_] for id_ in dict.fromkeys(args.portfolio)]
        result = evaluate(paths, goals, chosen, floor)
        print(json.dumps({"ids": result.ids, "cost": result.cost,
                          "risk": dict(zip(goals,result.risk)), "surviving": dict(zip(goals,result.surviving))},
                         indent=2))
        return
    total_cost = sum(a.cost for a in catalogue.values())
    if total_cost != data["total_mitigation_cost"]:
        raise ValueError("Mitigation costs do not match the dataset total.")
    baseline = evaluate(paths, goals, [], floor)
    rows = []
    trials = []
    sensitivity = []
    cases = []
    scenario_filters = {
        scenario["id"]: Action("scope", 0, sum(1 << i for i, path in enumerate(paths)
                                             if path.scenario != scenario["id"]), 1.0)
        for scenario in data["attacker_scenarios"]
    }

    def record(label, budget, result):
        rows.append({"method": label, "budget": budget, "spent": result.cost,
                     "mitigations": " ".join(result.ids), "total_risk": result.objective,
                     **{goal+"_risk": risk for goal, risk in zip(goals, result.risk)},
                     **{goal+"_paths": count for goal, count in zip(goals,result.surviving)}})
        selected = [catalogue[key] for key in result.ids]
        for scenario, scope in scenario_filters.items():
            result_for_scenario = evaluate(paths, goals, [*selected, scope], floor)
            for goal, risk, count in zip(goals, result_for_scenario.risk, result_for_scenario.surviving):
                cases.append({"method": label, "scenario": scenario, "goal": goal,
                              "path_count": count, "max_risk": risk})

    record("baseline", "", baseline)
    for fraction in (30,60):
        name = f"{fraction}%"
        budget = total_cost*fraction//100
        greedy, best, greedy_ms, exact_ms, feasible, relevant = compare(paths, goals, catalogue, floor, budget)
        record("greedy "+name, budget, greedy)
        record("exact "+name, budget, best)
        trials.append({"budget": budget, "greedy_ms": greedy_ms, "exact_ms": exact_ms,
                       "feasible_subsets": feasible, "effectful_actions": relevant})
        # Test robustness by omitting the conditional Exchange service relay, keeping the portfolio fixed.
        relay_edges = {key for key, edge in edges.items() if edge.target[1] == "relay"}
        restricted_mask = sum(1 << i for i, path in enumerate(paths) if relay_edges.intersection(path.edges))
        restriction = Action("sensitivity",0,restricted_mask,1.0)
        records = [("baseline", [])] if fraction==30 else []
        records.append(("exact "+name, [catalogue[k] for k in best.ids]))
        for label, chosen in records:
            result = evaluate(paths, goals, chosen+[restriction], floor)
            sensitivity.append({"method": label, "assumption": "Exchange relay disabled",
                                "total_risk": result.objective, "surviving_paths": sum(result.surviving),
                                "G1_risk": result.risk[0], "G1_paths": result.surviving[0]})

    # Test the business concern represented by G1 if data-level reading is sufficient.
    lower_threshold = data | {"goals": [goal | {"privilege": "user"} if goal["id"] == "G1" else goal
                                       for goal in data["goals"]]}
    probe_zones, probe_edges, _, probe_paths, _ = analyse(lower_threshold, policy, scores)
    probe_actions = prepare(data["mitigations"], probe_paths, probe_edges, probe_zones)
    for row in (rows[0], rows[2], rows[4]):
        selected = [probe_actions[id_] for id_ in row["mitigations"].split()]
        result = evaluate(probe_paths, goals, selected, floor)
        sensitivity.append({"method": row["method"], "assumption": "G1 tested at data-read threshold",
                            "total_risk": result.objective, "surviving_paths": sum(result.surviving),
                            "G1_risk": result.risk[0], "G1_paths": result.surviving[0]})

    OUTPUT.mkdir(parents=True, exist_ok=True)
    residual = BASE / "data" / "task5" / "residual_review.csv"
    with residual.open(encoding="utf-8", newline="") as stream:
        reviewed = list(csv.DictReader(stream))
    with (BASE / "output" / "task2" / "STRIDE_Threats.csv").open(encoding="utf-8", newline="") as stream:
        threats = list(csv.DictReader(stream))
    write_csv(OUTPUT / "Residual_STRIDE.csv", residual_review(threats, reviewed))
    write_csv(OUTPUT / "Flow_Compatibility.csv", flow_compatibility(data, zones))
    write_csv(OUTPUT / "Budget_By_Scenario.csv", cases)
    write_csv(OUTPUT / "Budget_Comparison.csv", rows)
    write_csv(OUTPUT / "Search_Time.csv", trials)
    write_csv(OUTPUT / "Critical_Controls.csv", critical_items(paths, edges))
    write_csv(OUTPUT / "Sensitivity.csv", sensitivity)
    single = []
    for action in catalogue.values():
        effect = evaluate(paths, goals, [action], floor)
        single.append({"mitigation": action.id, "cost": action.cost,
                       "paths_removed": sum(baseline.surviving)-sum(effect.surviving),
                       "risk_reduction": baseline.objective-effect.objective})
    write_csv(OUTPUT / "Single_Mitigation_Effects.csv", single)
    print(f"Compared both methods over {len(catalogue)} mitigations. Results: {OUTPUT}")


if __name__ == "__main__":
    run()
