"""Build the offline STRIDE explorer from the Level 1 drawing and Task 2 tables."""
import csv
from html import escape
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from script.task2.stride import MODEL, OUTPUT


def read_rows(name):
    with (OUTPUT / name).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def style(cell):
    return dict(word.split("=", 1) for word in cell.get("style", "").split(";") if "=" in word)


def box(cell):
    geometry = cell.find("mxGeometry")
    return tuple(float(geometry.get(key, 0)) for key in ("x", "y", "width", "height"))


def line(x1, y1, x2, y2, attributes):
    return f'<line x1="{x1:g}" y1="{y1:g}" x2="{x2:g}" y2="{y2:g}" {attributes}/>'


def rect(x, y, w, h, attributes):
    return f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" {attributes}/>'


def text(x, y, label, css):
    return f'<text class="{css}" x="{x:g}" y="{y:g}">{escape(label)}</text>'


def control(key, label, graphics):
    return (f'<g data-element="{escape(key)}" role="button" aria-label="{escape(label)}" '
            f'aria-pressed="false" tabindex="0">{graphics}</g>')


def draw(level1, model, coverage):
    mx = ET.parse(level1).find(".//mxGraphModel")
    cells = {c.get("id"): c for c in mx.findall("./root/mxCell")}
    nodes = {n["id"]: n for n in model["nodes"]}
    flows = {f["id"]: f for f in model["edges"] if f["kind"] == "data-flow"}
    endpoints = {f[k] for f in flows.values() for k in ("src", "dst")}
    details = {}
    graphics = []
    flow_labels = []

    for key, cell in cells.items():
        if key.startswith("header-"):
            x, y, w, h = box(cell)
            graphics.append(text(x+w/2, y+h/2, cell.get("value"), "zone"))
        elif cell.get("edge") == "1" and cell.get("source") is None:
            start, end = cell.findall("./mxGeometry/mxPoint")
            points = [float(p.get(axis)) for p in (start, end) for axis in ("x", "y")]
            graphics.append(line(*points, 'class="boundary"'))

    for key, flow in flows.items():
        cell = cells[key]
        source, target = cell.get("source"), cell.get("target")
        if (source, target) != (flow["src"], flow["dst"]):
            raise ValueError(f"{key}: Level 1 drawing and system model disagree")
        appearance = style(cell)
        points = []
        for endpoint, prefix in ((source, "exit"), (target, "entry")):
            x, y, w, h = box(cells[endpoint])
            points.extend((x+w*float(appearance[prefix+"X"]), y+h*float(appearance[prefix+"Y"])))
        x1, y1, x2, y2 = points
        fraction = (box(cell)[0]+1)/2
        x, y = x1+(x2-x1)*fraction, y1+(y2-y1)*fraction
        label = f"{key}  {flow['data']}"
        pair = f"{nodes[source]['zone']} → {nodes[target]['zone']}"
        status = coverage[key]["status"]
        details[key] = {"title": label, "kind": "Data flow", "meta": f"{source} → {target} / {flow['protocol']}",
                        "boundary": pair, "related": [source, target], "review": coverage[key]["basis"]}
        tracks = line(*points, 'class="rail"')
        tracks += line(*points, f'class="trace {status}" marker-end="url(#arrow-{status})"')
        tracks += line(*points, 'class="hit"')
        graphics.append(control(key, label, tracks))
        width = max(len(label) * 9 + 12, 72)
        if x2 - x1 < 200:
            y -= 26
        tags = rect(x-width/2, y-19, width, 38, 'rx="3" class="flow-label"')
        tags += text(x, y-5, label, "flow-id")
        tags += text(x, y+12, flow["protocol"], "flow-protocol")
        flow_labels.append(f'<g data-element="{escape(key)}" class="label-target" aria-hidden="true">{tags}</g>')

    for key in sorted(endpoints):
        cell = cells[key]
        x, y, w, h = box(cell)
        cx, cy = x+w/2, y+h/2
        title, name = cell.get("value").splitlines()
        shape = style(cell)["shape"]
        alias = title.split()[0]
        if shape == "cylinder":
            path = (f"M{x:g} {y+10:g} A{w/2:g} 10 0 0 1 {x+w:g} {y+10:g} V{y+h-10:g} "
                    f"A{w/2:g} 10 0 0 1 {x:g} {y+h-10:g} Z")
            marks = f'<path class="node" d="{path}"/><ellipse class="rim" cx="{cx:g}" cy="{y+10:g}" rx="{w/2:g}" ry="10"/>'
        elif shape == "ellipse":
            marks = f'<ellipse class="node" cx="{cx:g}" cy="{cy:g}" rx="{w/2:g}" ry="{h/2:g}"/>'
        else:
            marks = rect(x, y, w, h, 'class="node external" rx="3"')
        marks += text(cx, cy-5, title, "node-id")
        marks += text(cx, cy+17, name, "node-name")
        graphics.append(control(key, f"{title} {name}", marks))
        record = coverage[alias]
        details[key] = {"title": f"{title} / {name}", "kind": record["element_type"],
                        "meta": nodes[key]["zone"], "review": record["basis"],
                        "threat_key": alias,
                        "related": [f["id"] for f in flows.values() if key in (f["src"], f["dst"])]}

    graphics.extend(flow_labels)
    for key, wall in cells.items():
        if not key.startswith("wall-") or wall.get("parent") != "1":
            continue
        x, y, w, h = box(wall)
        marks = rect(x-5, y-5, w+10, h+6, 'rx="4" class="wall-hit"')
        for child in cells.values():
            if child.get("parent") == key and child.get("value") != "Firewall":
                dx, dy, bw, bh = box(child)
                marks += rect(x+dx, y+dy, bw, bh, 'class="brick"')
        marks += text(x+w/2, y+48, "Firewall", "wall-label")
        matching = [f for f in flows.values() if key == "wall-" + "-".join(
                    nodes[f[k]]["zone"] for k in ("src", "dst"))]
        if not matching:
            raise ValueError(f"{key}: no corresponding zone crossing in the system model")
        boundary = details[matching[0]["id"]]["boundary"]
        graphics.append(control(key, f"Firewall {boundary}", marks))
        details[key] = {"title": "Firewall", "kind": "Logical boundary", "meta": boundary,
                        "review": "Select a crossing flow to review its STRIDE scenarios and feasibility.",
                        "related": [f["id"] for f in matching]}
    svg = ('<svg class="dfd" viewBox="0 75 1620 645" xmlns="http://www.w3.org/2000/svg" '
           'aria-label="Interactive Level 1 data flow diagram"><defs>'
           '<marker id="arrow-confirmed" markerWidth="10" markerHeight="11" refX="9" refY="5.5" '
           'orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0 L10 5.5 L0 11 Z" fill="#087268"/></marker>'
           '<marker id="arrow-gap" markerWidth="10" markerHeight="11" refX="9" refY="5.5" '
           'orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0 L10 5.5 L0 11 Z" fill="#925521"/></marker>'
           '</defs>' + "".join(graphics) + '</svg>')
    return svg, details


def main():
    try:
        model = json.loads(MODEL.read_text(encoding="utf-8"))
        coverage = {}
        for row in read_rows("DFD_Coverage.csv"):
            row["status"] = "gap" if "excluded pending verification" in row["basis"] else "confirmed"
            coverage[row["element"]] = row
        svg, details = draw(MODEL.with_name("DFD_Level_1.drawio"), model, coverage)
        threats = read_rows("STRIDE_Threats.csv")
        keys = {item.get("threat_key", key) for key, item in details.items()}
        for row in threats:
            row["element_key"] = row["element"].split()[0]
            if row["element_key"] not in keys:
                raise ValueError(f"{row['id']}: threat element has no matching Level 1 object")
        payload = json.dumps({"elements": details, "threats": threats}, ensure_ascii=False).replace("<", "\\u003c")
        template = Path(__file__).with_name("stride_view.html").read_text(encoding="utf-8")
        page = template.replace("<!-- DFD -->", svg).replace("<!-- DATA -->", payload)
        (OUTPUT / "STRIDE_DFD.html").write_text(page, encoding="utf-8")
    except (OSError, ValueError, KeyError, ET.ParseError) as error:
        raise SystemExit(f"STRIDE explorer: {error}") from None


if __name__ == "__main__":
    main()
