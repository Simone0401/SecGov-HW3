"""Map the declared network flows onto the documented functional DFD."""

import json

from .loader import BASE, EXTERNAL, ModelError, matching_rules

DESIGN = BASE / "data/task1/dfd_design.json"
DFD = BASE / "output/task1/DFD_Model.json"


def flow_evidence(flow, hosts, rules):
    source, target = flow["src"], flow["dst"]
    service = flow["protocol"].lower()
    service = {"postgresql": "postgres"}.get(service, service)
    port = next((s["port"] for s in hosts[target]["services"] if s["name"] == service), None)
    pair = ((hosts[source]["zone"] if source in hosts else "internet", source),
            (hosts[target]["zone"], target))
    matching = [f"R{number:02}" for number, rule in matching_rules(rules, *pair)
                if port and port in rule["ports"]]
    if port is None:
        return "gap", "Destination service absent from inventory."
    if not matching:
        return "gap", f"No matching allow rule for {service}/{port}."
    return "confirmed", f"{source} → {target} ({flow['protocol']}/{port}), {', '.join(matching)}"


def level1(network):
    design = json.loads(DESIGN.read_text(encoding="utf-8"))
    hosts = {host["id"]: host for host in network["hosts"]}
    nodes = {
        key: {"name": name.split(maxsplit=1)[1], "code": name.split()[0], "kind": "External entity",
              "zone": "internet", "xy": design["actors"][key]}
        for key, name in EXTERNAL.items()
    }
    for host, (code, name, x, y) in design["processes"].items():
        nodes[host] = {"name": name, "code": code, "kind": "Process", "host": host,
                       "zone": hosts[host]["zone"], "parent": "P" + code.split(".")[0], "xy": [x, y]}
    for store, (name, host, assets, x, y) in design["stores"].items():
        if not set(assets) <= set(hosts[host]["data_assets"]):
            raise ModelError(f"{store}: data dictionary disagrees with {host} inventory")
        nodes[store] = {"name": name, "code": store, "kind": "Data store", "host": host,
                        "zone": hosts[host]["zone"], "assets": assets, "xy": [x, y]}

    flows = []
    for flow in network["data_flows"]:
        if {flow["src"], flow["dst"]} - nodes.keys():
            raise ModelError(f"{flow['id']}: assign DFD processes to the declared endpoints")
        if flow["dst"] not in hosts:
            raise ModelError(f"{flow['id']}: a declared flow needs an inventoried destination service")
        status, basis = flow_evidence(flow, hosts, network["firewall_rules"])
        flows.append({**flow, "status": status, "basis": basis, "refs": [flow["id"]]})
    for key, (src, dst, data, basis) in design["assumed_flows"].items():
        if key in {flow["id"] for flow in flows}:
            raise ModelError(f"{key}: duplicate DFD flow identifier")
        flows.append({"id": key, "src": src, "dst": dst, "data": data, "protocol": "Logical",
                      "status": "assumed", "basis": basis, "refs": [key]})
    for flow in flows:
        left, right = (nodes[flow[side]] for side in ("src", "dst"))
        if "Process" not in (left["kind"], right["kind"]):
            raise ModelError(f"{flow['id']}: a DFD flow must involve a process")
        flow["boundary"] = (f"{left['zone']} → {right['zone']}" if left["zone"] != right["zone"]
                            else f"Within {left['zone']}")
        flow["label_xy"] = design["labels"].get(flow["id"])
    for key, node in nodes.items():
        if node["kind"] == "Process" and any(not any(f[side] == key for f in flows)
                                              for side in ("src", "dst")):
            raise ModelError(f"{key}: a DFD process needs an input and an output")
    return {"nodes": nodes, "flows": flows, "activities": design["activities"]}
