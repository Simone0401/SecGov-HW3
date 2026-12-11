"""Map ACME findings to CAPEC and ATT&CK using pinned catalogues and a scenario review."""

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from script.task1.loader import BASE, ModelError, load_network


DATA = BASE / "data" / "task3"
OUTPUT = BASE / "output" / "task3"
CATALOGUES = {
    "enterprise-attack-20.1.json": (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack-20.1.json",
        "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
    ),
    "capec_v3.9.xml": (
        "https://capec.mitre.org/data/xml/capec_v3.9.xml",
        "70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d",
    ),
    "cwec_v5.0.xml.zip": (
        "https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip",
        "bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc",
    ),
}
NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/"
CAPEC_DETAIL = "https://capec.mitre.org/data/definitions/"
CWE_DETAIL = "https://cwe.mitre.org/data/definitions/"


@dataclass(frozen=True)
class Catalogues:
    weaknesses: dict
    patterns: dict
    patterns_by_cwe: dict
    techniques: dict
    tactics: dict
    stix: dict


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_artifact(path, content):
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        staged = Path(scratch) / path.name
        staged.write_bytes(content)
        staged.replace(path)


def catalogue_bytes(directory, name, download):
    url, digest = CATALOGUES[name]
    path = directory / name
    if path.exists():
        content = path.read_bytes()
    elif download:
        request = subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
             "--max-time", "60", url],
            capture_output=True,
        )
        if request.returncode:
            raise ModelError(f"Could not download {name}: {request.stderr.decode(errors='replace').strip()}")
        content = request.stdout
    else:
        raise ModelError(f"Missing {path}. Run with --download or supply the pinned file.")
    if hashlib.sha256(content).hexdigest() != digest:
        raise ModelError(f"SHA-256 mismatch for {path}. Expected {digest}.")
    if not path.exists():
        directory.mkdir(parents=True, exist_ok=True)
        write_artifact(path, content)
    return content


def active(item):
    return not (item.get("revoked") or item.get("x_mitre_deprecated"))


def attack_reference(item):
    for reference in item.get("external_references", ()):
        if reference.get("source_name") == "mitre-attack":
            return reference
    raise ModelError(f"Missing ATT&CK reference for {item['id']}")


def load_catalogues(directory, download=False):
    stix = {
        item["id"]: item for item in
        json.loads(catalogue_bytes(directory, "enterprise-attack-20.1.json", download))["objects"]
    }
    matrix, = (item for item in stix.values() if item["type"] == "x-mitre-matrix")
    tactics = {}
    for reference in matrix["tactic_refs"]:
        item = stix[reference]
        tactics[item["x_mitre_shortname"]] = (attack_reference(item)["external_id"], item["name"])
    techniques = {
        attack_reference(item)["external_id"]: item for item in stix.values()
        if item["type"] == "attack-pattern" and active(item)
    }

    cwe_zip = catalogue_bytes(directory, "cwec_v5.0.xml.zip", download)
    with ZipFile(io.BytesIO(cwe_zip)) as archive:
        cwe_root = ET.fromstring(archive.read("cwec_v5.0.xml"))
    weaknesses = {
        f"CWE-{item.attrib['ID']}": item.attrib["Name"]
        for item in cwe_root.findall("./{*}Weaknesses/{*}Weakness")
        if item.get("Status") not in {"Deprecated", "Obsolete"}
    }

    capec_root = ET.fromstring(catalogue_bytes(directory, "capec_v3.9.xml", download))
    patterns, patterns_by_cwe = {}, defaultdict(set)
    for item in capec_root.findall("./{*}Attack_Patterns/{*}Attack_Pattern"):
        if item.get("Status") in {"Deprecated", "Obsolete"}:
            continue
        capec = f"CAPEC-{item.attrib['ID']}"
        identifiers = set()
        for mapping in item.findall("./{*}Taxonomy_Mappings/{*}Taxonomy_Mapping"):
            identifier = mapping.findtext("{*}Entry_ID", "").strip()
            if mapping.get("Taxonomy_Name") == "ATTACK" and re.fullmatch(r"T?\d{4}(?:\.\d{3})?", identifier):
                identifiers.add("T" + identifier.removeprefix("T"))
        patterns[capec] = (item.attrib["Name"], identifiers)
        for weakness in item.findall("./{*}Related_Weaknesses/{*}Related_Weakness"):
            patterns_by_cwe[f"CWE-{weakness.attrib['CWE_ID']}"].add(capec)
    return Catalogues(weaknesses, patterns, patterns_by_cwe, techniques, tactics, stix)


def weakness_assertions(record):
    return {
        (description["value"], weakness["source"], weakness["type"])
        for weakness in record.get("weaknesses", ())
        for description in weakness["description"]
        if description["lang"] == "en"
    }


def exposure(network, host, port):
    if port == 0:
        return "local", []
    sources = defaultdict(set)
    sources["internet"].add("EXT")
    for entry in network["hosts"]:
        if entry["id"] != host["id"]:
            sources[entry["zone"]].add(entry["id"])
    scopes, matches = set(), []
    for number, rule in enumerate(network["firewall_rules"], 1):
        if (rule["dst_zone"] != host["zone"] or rule["dst_host"] not in ("*", host["id"])
                or port not in rule["ports"]):
            continue
        origins = sources[rule["src_zone"]]
        if origins and (rule["src_host"] == "*" or rule["src_host"] in origins):
            scopes.add("public" if rule["src_zone"] == "internet" else "internal")
            matches.append(f"R{number:02}")
    return "; ".join(sorted(scopes)) or "unlisted", matches


def procedure_source(catalogues, ref, finding, technique):
    procedure = catalogues.stix[ref]
    identifiers = re.findall(r"CVE-\d{4}-\d{4,}", procedure.get("description", ""))
    if (not active(procedure) or procedure.get("relationship_type") != "uses"
            or procedure["target_ref"] != technique["id"] or finding not in identifiers):
        raise ModelError(f"{finding}: {ref} does not support this technique")
    return attack_reference(catalogues.stix[procedure["source_ref"]])["url"]


def mapping_row(network, host, service, finding, kind, nvd, review, catalogues):
    port = service["port"]
    scope, rules = exposure(network, host, port)
    record = nvd.get(finding, {})
    assertions = weakness_assertions(record)
    sources = [NVD_DETAIL + finding] if kind == "CVE" else ["network.json"]
    if kind == "Misconfiguration" and review.get("cwe"):
        assertions.add((review["cwe"], "ACME scenario review", "analyst"))
    cwes = sorted({identifier for identifier, _, _ in assertions if identifier in catalogues.weaknesses})
    patterns = set().union(*(catalogues.patterns_by_cwe.get(cwe, ()) for cwe in cwes))
    candidates = [
        f"{capec} -> {identifier}" for capec in sorted(patterns)
        for identifier in sorted(catalogues.patterns[capec][1] & catalogues.techniques.keys())
    ]
    sources.extend(CWE_DETAIL + cwe.removeprefix("CWE-") + ".html" for cwe in cwes)
    reason = review.get("reason", "No scenario review is available for this finding.")
    identifier = review.get("technique", "")
    required_scope = review.get("scope")
    if identifier and kind == "CVE" and not record:
        identifier, reason = "", "The pinned NVD snapshot has no record for this CVE."
    elif identifier and required_scope and required_scope not in scope.split("; "):
        identifier, reason = "", f"The reviewed classification requires {required_scope} service access. Model policy shows {scope}."

    basis, capec, pattern_name, technique_name, stride, procedure_ref = "", "", "", "", "", ""
    tactic_names = []
    if identifier:
        technique = catalogues.techniques[identifier]
        technique_name = technique["name"]
        phases = {phase["phase_name"] for phase in technique["kill_chain_phases"]
                  if phase["kill_chain_name"] == "mitre-attack"}
        tactic_names = [name for key, (_, name) in catalogues.tactics.items() if key in phases]
        if not tactic_names:
            raise ModelError(f"{identifier} has no Enterprise tactic")
        stride = review["stride"]
        sources.append(attack_reference(technique)["url"])
        basis = "contextual alternative"
        if capec := review.get("capec", ""):
            pattern_name, references = catalogues.patterns[capec]
            if identifier not in references:
                raise ModelError(f"{finding}: {capec} does not reference {identifier}")
            basis = "catalogue chain" if capec in patterns else "CAPEC alternative"
            sources.append(CAPEC_DETAIL + capec.removeprefix("CAPEC-") + ".html")
        if procedure_ref := review.get("procedure", ""):
            basis = "ATT&CK procedure alternative"
            sources.append(procedure_source(catalogues, procedure_ref, finding, technique))
        sources.extend(review.get("sources", ()))

    return {
        "host": host["id"], "zone": host["zone"], "service": service["name"], "port": port,
        "finding_type": kind, "finding_id": finding, "status": "mapped" if identifier else "unmapped",
        "policy_scope": scope, "firewall_rules": "; ".join(rules),
        "cwe_ids": "; ".join(cwes),
        "weakness_evidence": "; ".join(f"{e} ({source}, {kind})" for e, source, kind in sorted(assertions)),
        "related_capec": "; ".join(sorted(patterns)),
        "catalogue_candidates": "; ".join(candidates),
        "mapping_basis": basis, "capec_id": capec, "capec_name": pattern_name,
        "technique_id": identifier, "technique": technique_name, "tactics": "; ".join(tactic_names),
        "stride": stride, "reason": reason, "attack_procedure": procedure_ref,
        "sources": "; ".join(sources),
    }


def map_inventory(network, nvd, review, catalogues):
    rows = []
    for host in network["hosts"]:
        services = {service["name"]: service for service in host["services"]}
        for collection, key, kind in (
            ("vulnerabilities", "cve", "CVE"), ("misconfigurations", "id", "Misconfiguration"),
        ):
            for entry in host.get(collection, []):
                finding = entry[key]
                rows.append(mapping_row(network, host, services[entry["service"]], finding, kind,
                                        nvd, review.get(finding, {}), catalogues))
    return rows


def cve_coverage(rows):
    by_cve = defaultdict(list)
    for row in rows:
        if row["finding_type"] == "CVE":
            by_cve[row["finding_id"]].append(row)
    coverage = []
    for cve, occurrences in sorted(by_cve.items()):
        mapped = [row for row in occurrences if row["status"] == "mapped"]
        coverage.append({
            "cve": cve, "hosts": "; ".join(row["host"] for row in occurrences),
            "mapped_occurrences": len(mapped), "occurrences": len(occurrences),
            "status": "mapped" if mapped else "unmapped",
            "technique_ids": "; ".join(sorted({row["technique_id"] for row in mapped})),
            "unmapped_reason": "; ".join(dict.fromkeys(
                row["reason"] for row in occurrences if row["status"] == "unmapped"
            )),
        })
    return coverage


def tactic_counts(rows, catalogues):
    cve_ids, inventory_ids = defaultdict(set), defaultdict(set)
    for row in rows:
        if row["status"] != "mapped":
            continue
        for name in row["tactics"].split("; "):
            inventory_ids[name].add(row["technique_id"])
            if row["finding_type"] == "CVE":
                cve_ids[name].add(row["technique_id"])
    return [
        {"tactic_id": identifier, "tactic": name, "cve_count": len(cve_ids[name]),
         "inventory_count": len(inventory_ids[name]), "cve_techniques": "; ".join(sorted(cve_ids[name])),
         "inventory_techniques": "; ".join(sorted(inventory_ids[name]))}
        for identifier, name in catalogues.tactics.values()
    ]


def render_heatmap(tactics):
    from matplotlib.figure import Figure
    from matplotlib.colors import LinearSegmentedColormap
    from matplotlib.ticker import MaxNLocator

    values = [[row["cve_count"], row["inventory_count"]] for row in tactics]
    maximum = max(1, max(value for row in values for value in row))
    palette = LinearSegmentedColormap.from_list("acme", ["#edf3f4", "#70b4a9", "#176356"])
    figure = Figure(figsize=(7.1, 7.3), dpi=190, facecolor="white")
    figure.text(.07, .952, "ATT&CK Enterprise tactic coverage", fontsize=17, weight="bold", color="#16333e")
    figure.text(.07, .915, "ACME Retail  /  Distinct technique IDs per tactic", fontsize=10, color="#405962")
    axes = figure.add_axes((.37, .08, .50, .76))
    heatmap = axes.imshow(values, cmap=palette, vmin=0, vmax=maximum, aspect="auto")
    axes.set_xticks([0, 1], ["CVEs", "CVEs + misconfigurations"], fontsize=9)
    axes.xaxis.tick_top()
    axes.set_yticks(range(len(tactics)), [row["tactic"] for row in tactics], fontsize=9)
    axes.tick_params(axis="both", which="both", length=0, pad=8, labelcolor="#16333e")
    axes.set_xticks([-.5, .5, 1.5], minor=True)
    axes.set_yticks([i - .5 for i in range(len(tactics) + 1)], minor=True)
    axes.grid(which="minor", color="white", linewidth=1.5)
    for spine in axes.spines.values():
        spine.set_visible(False)
    for y, row in enumerate(values):
        for x, value in enumerate(row):
            axes.text(x, y, str(value), ha="center", va="center", fontsize=10,
                      weight="bold", color="white" if value == maximum else "#16333e")
    colorbar = figure.colorbar(heatmap, cax=figure.add_axes((.89, .08, .025, .76)))
    colorbar.outline.set_visible(False)
    colorbar.locator = MaxNLocator(integer=True)
    colorbar.update_ticks()
    colorbar.ax.tick_params(labelsize=8, length=0, labelcolor="#405962")
    buffer = io.BytesIO()
    figure.savefig(buffer, format="png")
    return buffer.getvalue()


def csv_content(rows):
    if not rows:
        raise ModelError("Cannot export an empty mapping table")
    target = io.StringIO(newline="")
    writer = csv.DictWriter(target, fieldnames=rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return target.getvalue().encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=BASE / "network.json")
    parser.add_argument("--nvd", type=Path, default=DATA / "nvd_weaknesses.json")
    parser.add_argument("--catalog-dir", type=Path, help="directory for the three pinned MITRE files")
    parser.add_argument("--download", action="store_true", help="download missing MITRE files")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    if not args.catalog_dir and not args.download:
        parser.error("specify --catalog-dir for local files or --download")
    try:
        network = load_network(args.input)["network"]
        nvd = {item["cve"]["id"]: item["cve"] for item in read_json(args.nvd)["vulnerabilities"]}
        with tempfile.TemporaryDirectory(prefix="acme-mapper-") as scratch:
            catalogues = load_catalogues(args.catalog_dir or Path(scratch), args.download)
        rows = map_inventory(network, nvd, read_json(DATA / "mapping_review.json"), catalogues)
        coverage = cve_coverage(rows)
        tactics = tactic_counts(rows, catalogues)
        artifacts = {
            "Attack_Library_Mapping.csv": csv_content(rows),
            "CVE_Coverage.csv": csv_content(coverage),
            "ATTACK_Tactics.csv": csv_content(tactics),
            "ATTACK_Tactic_Heatmap.png": render_heatmap(tactics),
        }
        args.output.mkdir(parents=True, exist_ok=True)
        for filename, content in artifacts.items():
            write_artifact(args.output / filename, content)
    except (OSError, ValueError, ImportError, KeyError) as error:
        parser.exit(2, f"MAPPER: {error}\n")
    mapped = sum(row["status"] == "mapped" for row in coverage)
    print(f"CVE coverage: {mapped}/{len(coverage)} ({mapped / len(coverage):.1%})")
    print(f"Mapping table and heatmap: {args.output}")


if __name__ == "__main__":
    main()
