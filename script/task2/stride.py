"""Generate defensive STRIDE findings from the Task 1 DFD and firewall policy."""
import csv
import json

from script.task1.loader import BASE, ModelError, load_network, matching_rules, system_graph

from script.task2.stride_examples import EXAMPLES

CATEGORIES = {
    "S": ("Spoofing", "Authenticity"),
    "T": ("Tampering", "Integrity"),
    "R": ("Repudiation", "Accountability / non-repudiation"),
    "I": ("Information disclosure", "Confidentiality"),
    "D": ("Denial of service", "Availability"),
    "E": ("Elevation of privilege", "Authorization"),
}
FIELDS = ("id", "element", "element_type", "stride_category", "violated_property",
          "description", "trust_boundary", "evidence", "precondition")
OUTPUT = BASE / "output" / "task2"
MODEL = BASE / "output" / "task1" / "System_Model.json"


def enumerate_threats(model, network):
    nodes = {node["id"]: node for node in model["nodes"]}
    flows = [edge for edge in model["edges"] if edge["kind"] == "data-flow"]
    endpoints = {flow[side] for flow in flows for side in ("src", "dst")}
    rules = network["firewall_rules"]
    ports_by_service = {
        (edge["src"], nodes[edge["dst"]]["name"]): nodes[edge["dst"]]["port"]
        for edge in model["edges"] if edge["kind"] == "hosts-service"
    }
    findings = []
    coverage = []

    def add(ident, element, kind, category, description, boundary, evidence, precondition):
        label, security_property = CATEGORIES[category]
        threat_id = f"ST-{ident}-{category}"
        example = EXAMPLES.get(threat_id, description)
        findings.append(dict(zip(FIELDS, (threat_id, element, kind, label,
                            security_property, example, boundary, evidence, precondition))))

    def applicable(source, destination, port):
        pair = tuple((nodes[host]["zone"], host) for host in (source, destination))
        return [f"R{number:02}" for number, rule in matching_rules(rules, *pair)
                if port in rule["ports"]]

    def review(element, kind, reason):
        coverage.append({"element": element, "element_type": kind, "basis": reason})

    viable = []
    for flow in flows:
        ident, source, destination = (flow[k] for k in ("id", "src", "dst"))
        protocol = flow["protocol"].lower()
        service = {"postgresql": "postgres"}.get(protocol, protocol)
        port = ports_by_service.get((destination, service))
        matched = applicable(source, destination, port) if port and port > 0 else []
        if not matched:
            reason = ("Destination service absent from inventory"
                      if port is None else "No matching allow rule for the listed service")
            review(ident, "Data flow", reason + ". Transport threats excluded pending verification.")
            continue

        src_zone, dst_zone = (nodes[host]["zone"] for host in (source, destination))
        boundary = f"{src_zone} → {dst_zone}" if src_zone != dst_zone else "Within zone"
        evidence = f"{ident} {source} → {destination} ({flow['protocol']}/{port}), {', '.join(matched)}"
        viable.append((flow, boundary, evidence))
        if protocol in {"http", "ftp"}:
            review(ident, "Data flow", "Declared flow, destination service and allow rule agree.")
            transport = "The stated protocol is used without a separate protected channel"
            add(ident, ident, "Data flow", "T", f"Alter {flow['data']} in transit.", boundary,
                evidence, transport + " and an unauthorized party can modify traffic on the route.")
            add(ident, ident, "Data flow", "I", f"Read {flow['data']} in transit.", boundary,
                evidence, transport + " and an unauthorized party can observe traffic on the route.")
        else:
            review(ident, "Data flow", "Service and allow rule agree. Evaluate endpoint threats separately. "
                   "The transport rule for cleartext HTTP and FTP does not apply.")

    for ident in sorted(endpoints):
        node = nodes[ident]
        incoming = [(flow, boundary, evidence) for flow, boundary, evidence in viable if flow["dst"] == ident]
        if node["kind"] == "external-entity":
            actor_id = node["name"].split()[0]
            review(actor_id, "External entity", "Identity of the sender on a declared external flow.")
            for flow, boundary, evidence in viable:
                if flow["src"] == ident:
                    add(f"{actor_id}-{flow['id']}", actor_id, "External entity", "S",
                        f"Impersonate the sender of {flow['data']}.", boundary, evidence,
                        "The receiver accepts a stolen, shared or insufficiently verified identity.")
            continue

        name = f"{ident} {node['name']}"
        assets = ", ".join(node["data_assets"])
        kind = "Data store" if node["zone"] == "db-zone" else "Process"
        review(ident, kind, "Host is an endpoint in the DFD. Review its function and inventory.")
        for flow, boundary, evidence in incoming:
            if nodes[flow["src"]]["kind"] == "external-entity":
                add(f"{ident}-{flow['id']}", name, kind, "D",
                    f"Disrupt {node['role'].lower()} by exhausting service capacity.",
                    boundary, evidence, "Inbound load exceeds the capacity and any traffic limits.")
            if flow["data"] in {"orders", "order-requests", "partner-files"}:
                add(f"{ident}-{flow['id']}", name, kind, "R",
                    f"Dispute who submitted or changed {flow['data']}.", boundary, evidence,
                    "The receiving process lacks a durable link between the action and an authenticated identity.")

        if kind == "Data store":
            # Use explicit connections to an inventoried service, including managed access outside F1–F10.
            db_service = next((service for (host, service) in ports_by_service
                               if host == ident and service in {"mysql", "postgres"}), None)
            if db_service:
                port = ports_by_service[ident, db_service]
                matches = [(number, rule) for number, rule in rules_to_store(rules, node, port)]
                if matches:
                    sources = list(dict.fromkeys(rule["src_zone"] for _, rule in matches))
                    boundaries = ", ".join(f"{zone} → {node['zone']}" for zone in sources)
                    evidence = f"{db_service}/{port}, " + ", ".join(f"R{number:02}" for number, _ in matches)
                    add(ident, name, kind, "I", f"Read protected records ({assets}).", boundaries,
                        evidence, "A session on a permitted connection has excessive read access.")
                    add(ident, name, kind, "T", f"Change protected records ({assets}).", boundaries,
                        evidence, "A session on a permitted connection has excessive write access.")

        if "vpn-credentials" in node["data_assets"] and incoming:
            _, boundary, evidence = incoming[0]
            corp_access = [number for number, rule in enumerate(rules, 1)
                           if rule["src_host"] == ident and rule["dst_zone"] == "corp-lan"]
            if corp_access:
                evidence += ", " + ", ".join(f"R{i:02}" for i in corp_access)
                add(ident, name, kind, "E", "A VPN session receives access beyond the user's assigned scope.",
                    f"{boundary}, {node['zone']} → corp-lan", evidence,
                    "VPN authorization and internal controls fail to enforce the user's allowed destinations.")

        if "audit-logs" in node["data_assets"]:
            add(ident, name, kind, "R", "Dispute an action after its audit record becomes unavailable.",
                "Within the logging process", f"{ident} inventory lists audit-logs",
                "The relevant records are missing, mutable or retained for too short a period.")
        if "db-backups" in node["data_assets"]:
            add(ident, name, kind, "I", "Read database backups held by the backup server.",
                "Within the backup process", f"{ident} inventory lists db-backups",
                "An account with access to the server has excessive read access to existing backup copies.")

    return findings, coverage


def rules_to_store(rules, node, port):
    for number, rule in enumerate(rules, 1):
        if (rule["dst_zone"] == node["zone"] and rule["dst_host"] in ("*", node["id"])
            and port in rule["ports"]):
            yield number, rule


def write_csv(path, rows, fields):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main():
    try:
        network = load_network()["network"]
        model = json.loads(MODEL.read_text(encoding="utf-8"))
        if model != system_graph(network):
            raise ModelError("The Task 1 system model is stale. Rerun script/task1/loader.py.")
        findings, coverage = enumerate_threats(model, network)
        OUTPUT.mkdir(parents=True, exist_ok=True)
        write_csv(OUTPUT / "STRIDE_Threats.csv", findings, FIELDS)
        write_csv(OUTPUT / "DFD_Coverage.csv", coverage, ("element", "element_type", "basis"))
        print(f"{len(findings)} threats. {len(coverage)} DFD elements assessed.")
    except (OSError, ModelError, json.JSONDecodeError) as error:
        raise SystemExit(f"STRIDE: {error}") from None


if __name__ == "__main__":
    main()
