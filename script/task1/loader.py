"""Validate the HW3 system model and export its data-flow graph."""
import argparse
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parents[2]
EXTERNAL = {"ext-customer": "E1  Customer", "ext-partner": "E2  Business partner",
            "ext-employee": "E3  Remote employee"}
PRIVILEGES = {"none", "user", "root"}


class ModelError(ValueError):
    """The input does not match the HW3 model."""


def require(condition, path, message):
    if not condition:
        raise ModelError(f"{path}: {message}")


def field(obj, key, kind, path):
    require(type(obj) is dict, path, "expected an object")
    value = obj.get(key)
    require(type(value) is kind and (kind is not str or value.strip()),
            f"{path}.{key}", f"expected {'a non-empty string' if kind is str else kind.__name__}")
    return value


def records(obj, key, path):
    for i, record in enumerate(field(obj, key, list, path)):
        location = f"{path}.{key}[{i}]"
        require(type(record) is dict, location, "expected an object")
        yield record, location


def indexed(rows, key="id"):
    result = {}
    for row, path in rows:
        ident = field(row, key, str, path)
        require(ident not in result, f"{path}.{key}", f"duplicate identifier {ident!r}")
        result[ident] = (row, path)
    return result


def reference(obj, key, valid, path):
    ident = field(obj, key, str, path)
    require(ident in valid, f"{path}.{key}", f"unknown value {ident!r}")
    return ident


def validate(data):
    network = field(data, "network", dict, "$")
    metadata = field(data, "metadata", dict, "$")
    zones = indexed(records(network, "zones", "network"))
    require("internet" in zones, "network.zones", "missing the internet zone")
    for zone, path in zones.values():
        field(zone, "trusted", bool, path)

    hosts = indexed(records(network, "hosts", "network"))
    require(field(metadata, "hosts", int, "metadata") == len(hosts),
            "metadata.hosts", f"expected {len(hosts)} to match the inventory")
    for ident, (host, path) in hosts.items():
        require(ident not in {*EXTERNAL, "EXT", "*"}, f"{path}.id", "reserved identifier")
        reference(host, "zone", zones, path)
        for key in ("name", "os", "role"):
            field(host, key, str, path)
        require(1 <= field(host, "criticality", int, path) <= 5,
                f"{path}.criticality", "expected a value from 1 to 5")
        services = indexed(records(host, "services", path), key="name")
        for service, loc in services.values():
            field(service, "product", str, loc)
            field(service, "version", str, loc)
            require(0 <= field(service, "port", int, loc) <= 65535,
                    f"{loc}.port", "expected 0 for local services or a port from 1 to 65535")
        for vuln, loc in records(host, "vulnerabilities", path):
            require(bool(re.fullmatch(r"CVE-\d{4}-\d{4,}", field(vuln, "cve", str, loc))),
                    f"{loc}.cve", "expected a CVE identifier")
            reference(vuln, "service", services, loc)
        for account, loc in records(host, "accounts", path):
            field(account, "user", str, loc)
            reference(account, "privilege", PRIVILEGES, loc)
        for i, asset in enumerate(field(host, "data_assets", list, path)):
            require(type(asset) is str and asset.strip(), f"{path}.data_assets[{i}]", "expected an asset name")

    endpoints = set(hosts) | set(EXTERNAL)
    for flow, path in indexed(records(network, "data_flows", "network")).values():
        reference(flow, "src", endpoints, path)
        reference(flow, "dst", endpoints, path)
        field(flow, "protocol", str, path)
        field(flow, "data", str, path)

    for rule, path in records(network, "firewall_rules", "network"):
        for direction in ("src", "dst"):
            zone = reference(rule, f"{direction}_zone", zones, path)
            host = reference(rule, f"{direction}_host", set(hosts) | {"*"}, path)
            require(host == "*" or hosts[host][0]["zone"] == zone,
                    f"{path}.{direction}_host", f"{host} does not belong to {zone}")
        ports = field(rule, "ports", list, path)
        require(ports and all(type(port) is int and 1 <= port <= 65535 for port in ports),
                f"{path}.ports", "expected one or more integer ports from 1 to 65535")
        require(field(rule, "action", str, path) == "allow", f"{path}.action",
                "only explicit allow rules are supported by this model")

    for trust, path in indexed(records(network, "trust_relations", "network")).values():
        reference(trust, "from_host", hosts, path)
        reference(trust, "to_host", hosts, path)
        field(trust, "type", str, path)
        reference(trust, "grants", PRIVILEGES, path)
        if "requires" in trust:
            field(trust, "requires", str, path)
    for scenario, path in indexed(records(data, "attacker_scenarios", "$")).values():
        require(("entry_host" in scenario) != ("entry_zone" in scenario),
                path, "specify exactly one entry host or entry zone")
        if "entry_host" in scenario:
            reference(scenario, "entry_host", hosts, path)
        else:
            reference(scenario, "entry_zone", zones, path)
        reference(scenario, "initial_privilege", PRIVILEGES, path)
        field(scenario, "name", str, path)
    for goal, path in indexed(records(data, "goals", "$")).values():
        reference(goal, "host", hosts, path)
        reference(goal, "privilege", PRIVILEGES, path)
        reference(goal, "property", {"confidentiality", "integrity", "availability"}, path)
        field(goal, "description", str, path)
    return data


def load_network(path=BASE / "network.json"):
    def unique_object(pairs):
        obj = {}
        for key, value in pairs:
            require(key not in obj, str(path), f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    try:
        text = path.read_text(encoding="utf-8")
        return validate(json.loads(text, object_pairs_hook=unique_object))
    except (OSError, UnicodeError) as error:
        raise ModelError(f"{path}: {error}") from error
    except json.JSONDecodeError as error:
        raise ModelError(f"{path}:{error.lineno}:{error.colno}: {error.msg}") from error


def matching_rules(rules, source, destination):
    """Yield rule numbers and rules for a directional pair of (zone, host) tuples."""
    for number, rule in enumerate(rules, 1):
        if (rule["src_zone"] in ("*", source[0]) and rule["src_host"] in ("*", source[1])
            and rule["dst_zone"] in ("*", destination[0])
            and rule["dst_host"] in ("*", destination[1])):
            yield number, rule


def system_graph(network):
    nodes, edges = [], []
    for zone in network["zones"]:
        nodes.append({**zone, "kind": "zone"})
    for host in network["hosts"]:
        ident = host["id"]
        nodes.append({k: host[k] for k in ("id", "name", "role", "zone", "data_assets")}
                     | {"kind": "host"})
        edges.append({"src": ident, "dst": host["zone"], "kind": "located-in"})
        for service in host["services"]:
            service_id = f"{ident}/{service['name']}"
            nodes.append({**service, "id": service_id, "kind": "service"})
            edges.append({"src": ident, "dst": service_id, "kind": "hosts-service"})
    for ident, name in EXTERNAL.items():
        nodes.append({"id": ident, "name": name, "kind": "external-entity", "zone": "internet"})
        edges.append({"src": ident, "dst": "internet", "kind": "located-in"})
    edges.extend({**flow, "kind": "data-flow"} for flow in network["data_flows"])
    return {"nodes": nodes, "edges": edges}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", type=Path, default=BASE / "network.json")
    parser.add_argument("--output", type=Path, default=BASE / "output" / "task1" / "System_Model.json")
    args = parser.parse_args()
    try:
        data = load_network(args.input)
        graph = system_graph(data["network"])
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    except (ModelError, OSError) as error:
        parser.exit(2, f"LOADER: {error}\n")


if __name__ == "__main__":
    main()
