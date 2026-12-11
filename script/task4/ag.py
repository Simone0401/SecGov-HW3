"""Offline risk model for the fictional ACME inventory."""
import csv
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import time

from script.task1.loader import BASE, load_network, matching_rules

DATA = BASE / "data" / "task4"
OUTPUT = BASE / "output" / "task4"
OUTSIDE = ("EXT", "outside")
PRIVILEGE = {"user": 1, "root": 2}
IMPACT = {"NONE": 0.0, "LOW": 0.22, "HIGH": 0.56}


@dataclass(frozen=True)
class Transition:
    id: str
    source: tuple
    target: tuple
    kind: str
    reference: str
    rate: float
    impact: float
    port: int = 0


@dataclass(frozen=True)
class RiskPath:
    id: str
    scenario: str
    goal: str
    states: tuple
    edges: tuple
    score_times: tuple
    impact: float

    def metrics(self, effort_floor, time_factor=1.0):
        mt = sum(duration * (time_factor if adjustable else 1.0)
                 for duration, adjustable in self.score_times)
        likelihood = -20.0 * math.log1p(-effort_floor / mt) / math.log(10.0)
        return mt, likelihood, self.impact, likelihood * self.impact


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_csv(path, rows, fields=None):
    if fields is None:
        fields = rows[0].keys()
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def precondition(state, source_host, minimum):
    """Apply the privilege threshold in the current capability state."""
    host, held = state
    return host == source_host and PRIVILEGE.get(held, 0) >= PRIVILEGE[minimum]


def postcondition(host, granted):
    """Record the resulting capability without converting a read into a host session."""
    return host, granted


def build_model(network, policy, scores):
    hosts = {host["id"]: host for host in network["hosts"]}
    zones = {"EXT": "internet"} | {key: host["zone"] for key, host in hosts.items()}
    service_ports = {key: {s["port"] for s in host["services"] if s["port"]}
                     for key, host in hosts.items()}
    states = [OUTSIDE] + [(host, access) for host in hosts for access in ("user", "root")]
    states += [(key, "relay") for key, (outcome, _) in policy["remote_outcomes"].items()
               if outcome == "relay"]
    by_source = defaultdict(list)
    transitions = {}
    reviewed = []

    def allowed(source, target, port):
        pair = ((zones[source], source), (zones[target], target))
        return any(port in rule["ports"]
                   for _, rule in matching_rules(network["firewall_rules"], *pair))

    def eligible_origins(target, port, restricted=False):
        return [s for s in states if s[0] != target and (not restricted or s != OUTSIDE)
                and allowed(s[0], target, port)]

    def new_edge(source, target, kind, reference, rate, impact, port):
        # A step at the same privilege or lower contributes no new state.
        if source[0] == target[0] and PRIVILEGE.get(source[1], 0) >= PRIVILEGE.get(target[1], 0):
            return
        identifier = f"B{len(transitions)+1:03}"
        edge = Transition(identifier, source, target, kind, reference, rate, impact, port)
        transitions[identifier] = edge
        by_source[source].append(edge)

    def document(host, reference, outcome, reason, before):
        reviewed.append({"host": host, "reference": reference, "outcome": outcome,
                         "included_edges": len(transitions)-before, "basis": reason})

    fallback_impact, control_rate = policy["fallback_goal_impact"], policy["control_rate"]
    for key, host in hosts.items():
        by_name = {s["name"]: s["port"] for s in host["services"]}
        for item in host["vulnerabilities"]:
            code = item["cve"]
            port = by_name[item["service"]]
            ref = f"{key}/{code}"
            metric = scores.get(code)
            rate = metric["exploitability_score"]/8.22 if metric else control_rate
            impact = sum(IMPACT[value] for value in metric["cia"]) if metric else fallback_impact
            before = len(transitions)
            if port == 0:
                outcome = "root"
                reason = "Local privilege-increase hypothesis requires an existing host session."
                origins = [s for s in states if precondition(s, key, "user")]
            else:
                outcome, reason = policy["remote_outcomes"][key]
                origins = [] if outcome == "excluded" else eligible_origins(key, port)
            if not metric:
                reason += " CVSS 3.1 unavailable. Uses the documented control-rate and impact defaults."
            for source in origins:
                new_edge(source, postcondition(key, outcome), "finding", ref, rate, impact, port)
            document(key, code, outcome, reason, before)

        for item in host.get("misconfigurations", []):
            before = len(transitions)
            port = by_name[item["service"]]
            for source in eligible_origins(key, port, restricted=True):
                new_edge(source, postcondition(key, item["grants"]), "configuration",
                         item["id"], control_rate, fallback_impact, port)
            document(key, item["id"], item["grants"],
                     "Conditional on an allowed connection and ineffective account controls.", before)

    for trust in network["trust_relations"]:
        key, source, target = (trust[field] for field in ("id", "from_host", "to_host"))
        port, outcome = policy["trust_channels"][key]
        minimum = trust.get("requires", "user on source").split()[0]
        before = len(transitions)
        if port in service_ports[target] and allowed(source, target, port):
            for state in states:
                if precondition(state, source, minimum):
                    new_edge(state, postcondition(target, outcome), "trust", key,
                             policy["trust_rate"], fallback_impact, port)
            reason = "Declared reliance, inventoried service and directional permission agree."
        else:
            reason = "Destination service or directional policy is unconfirmed for the assumed channel."
        document(target, key, outcome, reason, before)

    for case in policy["data_access_cases"]:
        key, source, target, port = (case[field] for field in ("id", "source", "target", "port"))
        before = len(transitions)
        if port in service_ports[target] and allowed(source, target, port):
            for state in states:
                if precondition(state, source, case["starting_access"]):
                    new_edge(state, postcondition(target, "read"), "authorization", key,
                             control_rate, fallback_impact, port)
        document(target, key, "read", case["evidence"], before)
    return zones, by_source, transitions, reviewed


def goal_reached(state, goal):
    if state[0] != goal["host"]:
        return False
    if state[1] == "read":
        return goal["privilege"] == "user" and goal["property"] == "confidentiality"
    return PRIVILEGE.get(state[1], 0) >= PRIVILEGE[goal["privilege"]]


def enumerate_paths(data, by_source, edges):
    reverse = defaultdict(set)
    for edge in edges.values():
        reverse[edge.target].add(edge.source)
    all_states = set(reverse) | set(by_source)
    paths = []
    measurements = []
    for scenario in data["attacker_scenarios"]:
        start = ((scenario["entry_host"], scenario["initial_privilege"])
                 if "entry_host" in scenario else OUTSIDE)
        for goal in data["goals"]:
            started = time.perf_counter()
            possible = {state for state in all_states if goal_reached(state, goal)}
            work = deque(sorted(possible))
            while work:
                predecessors = reverse[work.popleft()] - possible
                possible.update(predecessors)
                work.extend(sorted(predecessors))

            before = len(paths)

            def visit(route, steps):
                state = route[-1]
                if goal_reached(state, goal):
                    if steps:
                        path = RiskPath(f"P{len(paths)+1:03}", scenario["id"], goal["id"], route,
                                        tuple(edge.id for edge in steps),
                                        tuple((1/edge.rate, edge.kind == "finding") for edge in steps),
                                        steps[-1].impact)
                        paths.append(path)
                    return
                for edge in by_source.get(state, ()):
                    if edge.target in possible and edge.target not in route:
                        visit(route + (edge.target,), steps + (edge,))

            if start in possible:
                visit((start,), ())
            measurements.append({"scenario": scenario["id"], "goal": goal["id"],
                                 "path_count": len(paths)-before,
                                 "enumeration_ms": (time.perf_counter()-started)*1000})
    return paths, measurements


def analyse(data, policy, scores):
    zones, adjacency, edges, reviewed = build_model(data["network"], policy, scores)
    paths, measurements = enumerate_paths(data, adjacency, edges)
    return zones, edges, reviewed, paths, measurements


def ranked_paths(paths, effort_floor):
    return sorted(paths, key=lambda p: (-p.metrics(effort_floor)[-1], p.id))


def path_row(path, effort_floor):
    mt, likelihood, impact, risk = path.metrics(effort_floor)
    return {"path": path.id, "scenario": path.scenario, "goal": path.goal,
            "states": " → ".join(f"{host}/{level}" for host, level in path.states),
            "controls": " ".join(path.edges), "mtao": f"{mt:.6f}",
            "likelihood": f"{likelihood:.6f}", "impact": f"{impact:.6f}", "risk": f"{risk:.6f}"}


def run():
    data = load_network()
    policy = read_json(DATA / "control_assumptions.json")
    scores = read_json(DATA / "nvd_cvss31.json")["records"]
    zones, edges, reviewed, paths, measurements = analyse(data, policy, scores)
    floor = policy["min_effort"]
    paths = ranked_paths(paths, floor)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    write_csv(OUTPUT / "Paths.csv", [path_row(path, floor) for path in paths],
              fields=("path","scenario","goal","states","controls","mtao","likelihood","impact","risk"))
    for entry in measurements:
        entry["risk_max"] = max((path.metrics(floor)[-1] for path in paths
                                 if (path.scenario, path.goal) == (entry["scenario"], entry["goal"])), default=0.0)
    write_csv(OUTPUT / "Goal_Risk.csv", measurements)
    write_csv(OUTPUT / "Model_Assumptions.csv", reviewed)
    (OUTPUT / "Risk_Graph.json").write_text(json.dumps({
        "zones": zones, "transitions": [asdict(edge) for edge in edges.values()],
        "paths": [asdict(path) for path in paths], "effort_floor": floor
    }, indent=2)+"\n", encoding="utf-8")
    from script.task4.graph_view import draw
    draw(paths, edges, floor, OUTPUT / "Attack_Graph.png")
    draw(paths, edges, floor, OUTPUT / "Full_Control_Graph.png", zones=zones)
    print(f"{len(edges)} transitions. {len(paths)} goal paths.")


if __name__ == "__main__":
    run()
