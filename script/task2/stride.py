"""Generate defensive STRIDE findings from the Task 1 DFD and firewall policy."""
import csv
import json

from script.task1.dfd_model import DFD, level1
from script.task1.loader import BASE, ModelError, load_network, system_graph

from script.task2.stride_examples import EXAMPLES

CATEGORIES = {
    "S": ("Spoofing", "Authentication"),
    "T": ("Tampering", "Integrity"),
    "R": ("Repudiation", "Accountability / non-repudiation"),
    "I": ("Information disclosure", "Confidentiality"),
    "D": ("Denial of service", "Availability"),
    "E": ("Elevation of privilege", "Authorization"),
}
FIELDS = ("id", "element", "element_type", "stride_category", "violated_property",
          "description", "trust_boundary", "evidence", "precondition", "element_key", "letter")
OUTPUT = BASE / "output" / "task2"
MODEL = BASE / "output" / "task1" / "System_Model.json"


def enumerate_threats(model, network, diagram=None):
    diagram = diagram if diagram is not None else level1(network)
    nodes = {node["id"]: node for node in model["nodes"]}
    flows = [edge for edge in model["edges"] if edge["kind"] == "data-flow"]
    endpoints = {flow[side] for flow in flows for side in ("src", "dst")}
    rules = network["firewall_rules"]
    ports_by_service = {
        (edge["src"], nodes[edge["dst"]]["name"]): nodes[edge["dst"]]["port"]
        for edge in model["edges"] if edge["kind"] == "hosts-service"
    }
    findings = []

    def add(ident, element, kind, category, description, boundary, evidence, precondition, key=None):
        label, security_property = CATEGORIES[category]
        threat_id = f"ST-{ident}-{category}"
        example = EXAMPLES.get(threat_id, description)
        findings.append(dict(zip(FIELDS, (threat_id, element, kind, label,
                            security_property, example, boundary, evidence, precondition,
                            key or element.split()[0], category))))

    viable = []
    flow_details = {flow["id"]: flow for flow in diagram["flows"]}
    for flow in flows:
        ident = flow["id"]
        record = flow_details[ident]
        if record["status"] != "confirmed":
            continue
        protocol = flow["protocol"].lower()
        boundary, evidence = record["boundary"], record["basis"]
        viable.append((flow, boundary, evidence))
        if protocol in {"http", "ftp"}:
            transport = "The stated protocol is used without a separate protected channel"
            add(ident, ident, "Data flow", "T", f"Alter {flow['data']} in transit.", boundary,
                evidence, transport + " and an unauthorized party can modify traffic on the route.")
            add(ident, ident, "Data flow", "I", f"Read {flow['data']} in transit.", boundary,
                evidence, transport + " and an unauthorized party can observe traffic on the route.")

    for ident in sorted(endpoints):
        node = nodes[ident]
        incoming = [(flow, boundary, evidence) for flow, boundary, evidence in viable if flow["dst"] == ident]
        if node["kind"] == "external-entity":
            actor_id = node["name"].split()[0]
            for flow, boundary, evidence in viable:
                if flow["src"] == ident:
                    add(f"{actor_id}-{flow['id']}", actor_id, "External entity", "S",
                        f"Impersonate the sender of {flow['data']}.", boundary, evidence,
                        "The receiver accepts a stolen, shared or insufficiently verified identity.", ident)
            continue

        name = f"{ident} {node['name']}"
        assets = ", ".join(node["data_assets"])
        kind = "Process"
        for flow, boundary, evidence in incoming:
            if nodes[flow["src"]]["kind"] == "external-entity":
                add(f"{ident}-{flow['id']}", name, kind, "D",
                    f"Disrupt {node['role'].lower()} by exhausting service capacity.",
                    boundary, evidence, "Inbound load exceeds the capacity and any traffic limits.")
            if flow["data"] in {"orders", "order-requests", "partner-files"}:
                add(f"{ident}-{flow['id']}", name, kind, "R",
                    f"Dispute who submitted or changed {flow['data']}.", boundary, evidence,
                    "The receiving process lacks a durable link between the action and an authenticated identity.")

        if "S-" + ident in diagram["nodes"] and node["zone"] == "db-zone":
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
                    add(ident, f"S-{ident} {name}", "Data store", "I", f"Read protected records ({assets}).",
                        boundaries, evidence, "A session on a permitted connection has excessive read access.")
                    add(ident, f"S-{ident} {name}", "Data store", "T", f"Change protected records ({assets}).",
                        boundaries, evidence, "A session on a permitted connection has excessive write access.")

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
            add(ident, f"S-{ident} {name}", "Data store", "R", "Dispute an action after its audit record becomes unavailable.",
                "Within the logging process", f"{ident} inventory lists audit-logs",
                "The relevant records are missing, mutable or retained for too short a period.")
        if "db-backups" in node["data_assets"]:
            add(ident, f"S-{ident} {name}", "Data store", "I", "Read database backups held by the backup server.",
                "Within the backup process", f"{ident} inventory lists db-backups",
                "An account with access to the server has excessive read access to existing backup copies.")

        if ident == "H17" and any(flow["id"] == "F2" for flow, _, _ in incoming):
            record = flow_details["F2"]
            add(ident, name, kind, "S",
                "The order application could accept a request as coming from the ACME web shop "
                "and create an order that the web shop did not submit.",
                record["boundary"], record["basis"],
                "The backend accepts the caller's claimed service identity without verifying it.")
        if ident == "H05" and any(flow["id"] == "F8" for flow, _, _ in incoming):
            add("S-H05", "S-H05 Partner files", "Data store", "I",
                "A support role could read the archived submission of a partner it does not support.",
                "Within dmz", "H05 inventory lists partner-files; A11 models persistence.",
                "Stored submissions are readable by a role outside the partner's authorized scope.")
        if ident == "H27" and any(flow["id"] == "F10" for flow, _, _ in incoming):
            add("S-H27", "S-H27 Dashboards", "Data store", "T",
                "An operator could see a normal status on a modified dashboard while an incident is in progress.",
                "Within mgmt", "H27 inventory lists dashboards; F10 supplies metrics.",
                "An account able to edit shared dashboards has permissions beyond its role.")

    return findings, matrix(diagram, findings)


# These prompts are applied to each relevant DFD type. Evidence determines the mark.
PROMPTS = {
    "External entity": {
        "S": "Check who can present the identity used on the incoming business exchange.",
        "R": "Check evidence binding the actor to its actions. Review receiving-process logging.",
    },
    "Process": {
        "S": "Check how peers verify this process or how it verifies the caller's identity.",
        "T": "Check integrity of inputs and business state under the process's permissions.",
        "R": "Check attribution and retention for business actions performed here.",
        "I": "Check which data the process handles and who can receive it.",
        "D": "Check capacity, dependencies and overload controls.",
        "E": "Check role boundaries and separation between process and administration.",
    },
    "Data store": {
        "T": "Check write permissions and integrity protection for these records.",
        "R": "Check whether these records support attribution and how they are retained.",
        "I": "Check access scope for the inventoried data.",
        "D": "Check restore capability, retention limits and dependency on the store.",
    },
    "Data flow": {
        "T": "Check integrity of the channel and the effect of altered data.",
        "I": "Check confidentiality of the channel and its payload.",
        "D": "Check whether a feasible route interruption can prevent the business exchange.",
    },
}


def matrix(diagram, findings):
    by_cell = {}
    for threat in findings:
        by_cell.setdefault((threat["element_key"], threat["letter"]), []).append(threat)

    rows = []
    elements = [(key, node["kind"], f"{node['code']} {node['name']}",
                 f"{node.get('host', node['zone'])} · {node['zone']}")
                for key, node in diagram["nodes"].items()]
    elements += [(f["id"], "Data flow", f"{f['id']} {f['data']}", f["basis"]) for f in diagram["flows"]]
    flow_status = {f["id"]: f["status"] for f in diagram["flows"]}
    for key, kind, label, basis in elements:
        row = {"element": key, "element_type": kind, "label": label, "basis": basis,
               "status": flow_status.get(key, "")}
        checks = []
        for letter in CATEGORIES:
            threats = by_cell.get((key, letter), [])
            if threats:
                row[letter] = "X"
                reason = " ".join(f"{t['id']} · {t['precondition']}" for t in threats)
                checks.extend(f"{t['id']} · {t['description']}" for t in threats)
            elif letter not in PROMPTS[kind]:
                row[letter] = "—"
                reason = {
                    "External entity": "Review this property on the ACME process or data exchange.",
                    "Data store": "Review identity and privilege changes on the process that accesses this store.",
                    "Data flow": "Review identity, attribution and privilege changes on the communicating endpoints.",
                }[kind]
            else:
                row[letter] = "?"
                reason = PROMPTS[kind][letter]
                if flow_status.get(key) in {"gap", "assumed"}:
                    reason = basis + " " + reason
                elif letter in {"T", "I"} and flow_status.get(key) == "confirmed":
                    reason += " The declared protocol and allow rule leave transport protections or configuration to verify."
                else:
                    reason += " The supplied data leave deployment controls or a required condition unspecified."
            row[letter + "_basis"] = reason
        row["# Checks"] = " | ".join(checks)
        rows.append(row)
    return rows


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
        diagram = json.loads(DFD.read_text(encoding="utf-8"))
        if diagram != level1(network):
            raise ModelError("The Level 1 DFD is stale. Rerun script/task1/dfd_level1.py.")
        findings, coverage = enumerate_threats(model, network, diagram)
        OUTPUT.mkdir(parents=True, exist_ok=True)
        write_csv(OUTPUT / "STRIDE_Threats.csv", findings, FIELDS)
        fields = ("element", "element_type", "label", "status", "basis")
        write_csv(OUTPUT / "DFD_Coverage.csv", [{key: row[key] for key in fields} for row in coverage], fields)
        evaluations = tuple(column for letter in CATEGORIES for column in (letter, letter+"_basis"))
        write_csv(OUTPUT / "STRIDE_Matrix.csv", coverage, (*fields, *evaluations, "# Checks"))
        print(f"{len(findings)} threats. {len(coverage)} DFD elements assessed.")
    except (OSError, ModelError, json.JSONDecodeError) as error:
        raise SystemExit(f"STRIDE: {error}") from None


if __name__ == "__main__":
    main()
