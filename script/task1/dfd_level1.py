"""Render the functional Level 1 DFD as PNG and editable diagrams.net XML."""

import json
import math
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw, ImageFont

if __package__ in (None, ""):
    # Preserve the documented file entry point.
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from script.task1.dfd_model import DFD, level1
from script.task1.loader import ModelError, load_network

OUT = DFD.parent
SCALE = 2
INK, BLUE, GREY = "#1D2934", "#34596C", "#53616B"
COLOURS = {"confirmed": BLUE, "assumed": "#647483", "gap": "#925521"}
SIZE = (210, 66)
ZONE_X = {"internet": 135, "dmz": 510, "server-lan": 875, "db-zone": 1580, "mgmt": 1580}
WALLS = {
    ("internet", "dmz"): (315, 375),
    ("dmz", "server-lan"): (692, 322),
    ("server-lan", "db-zone"): (1242, 570),
    ("server-lan", "mgmt"): (1242, 835),
}


def font(size, bold=False):
    for name in (("Arial Bold.ttf", "DejaVuSans-Bold.ttf") if bold else ("Arial.ttf", "DejaVuSans.ttf")):
        try:
            return ImageFont.truetype(name, size * SCALE)
        except OSError:
            pass
    return ImageFont.load_default(size=size * SCALE)


def pixels(points):
    return tuple(round(value * SCALE) for value in points)


def geometry(cell, **values):
    return ET.SubElement(cell, "mxGeometry", {"as": "geometry", **{k: str(v) for k, v in values.items()}})


class Drawing:
    def __init__(self, title, size):
        self.width, self.height = size
        self.image = Image.new("RGB", pixels(size), "white")
        self.pen = ImageDraw.Draw(self.image)
        self.doc = ET.Element("mxfile", host="app.diagrams.net")
        page = ET.SubElement(self.doc, "diagram", name=title)
        model = ET.SubElement(page, "mxGraphModel", page="1", grid="1", pageScale="1",
                              pageWidth=str(self.width), pageHeight=str(self.height), background="#FFFFFF")
        self.root = ET.SubElement(model, "root")
        ET.SubElement(self.root, "mxCell", id="0")
        ET.SubElement(self.root, "mxCell", id="1", parent="0")
        self.caption("title", f"ACME Retail | {title}", self.width/2, 41, self.width, 27, True)

    def caption(self, key, label, x, y, width, size=17, bold=False):
        height = size + 8
        style = (f"text;html=0;align=center;verticalAlign=middle;strokeColor=none;fillColor=none;"
                 f"fontFamily=Arial;fontSize={size};fontStyle={int(bold)};fontColor={INK};")
        cell = ET.SubElement(self.root, "mxCell", id=key, parent="1", vertex="1", value=label, style=style)
        geometry(cell, x=x-width/2, y=y-height/2, width=width, height=height)
        self.pen.text(pixels((x, y)), label, fill=INK, font=font(size, bold), anchor="mm")

    def boundary(self, key, start, end):
        cell = ET.SubElement(self.root, "mxCell", id=key, parent="1", edge="1",
                             style="endArrow=none;dashed=1;strokeColor=#788693;strokeWidth=1.5;")
        g = geometry(cell, relative=1)
        for tag, (x, y) in (("sourcePoint", start), ("targetPoint", end)):
            ET.SubElement(g, "mxPoint", {"as": tag, "x": str(x), "y": str(y)})
        self.lane(start, end, "#788693", dashed=True)

    def lane(self, start, end, colour, dashed=False):
        a, b = start
        dx, dy = end[0]-a, end[1]-b
        length = math.hypot(dx, dy)
        if dashed:
            for i in range(0, round(length), 12):
                u, v = i/length, min(i+6, length)/length
                self.pen.line(pixels((a+u*dx, b+u*dy, a+v*dx, b+v*dy)), fill=colour, width=3)
        else:
            self.pen.line(pixels((*start, *end)), fill=colour, width=4)
        return dx/length, dy/length

    def node(self, key, node):
        x, y = node["xy"]
        w, h = SIZE
        name = node["code"] + (f" · {node['host']}" if node["kind"] == "Process" and "host" in node else "")
        shape = {"External entity": "rectangle", "Process": "ellipse", "Data store": "cylinder"}[node["kind"]]
        fill = "white" if shape == "rectangle" else "#EFF5F7"
        cell = ET.SubElement(self.root, "mxCell", id=key, parent="1", vertex="1", value=f"{name}\n{node['name']}",
                             style=(f"shape={shape};whiteSpace=wrap;html=0;boundedLbl=0;size=10;strokeColor={BLUE};"
                                    f"fillColor={fill};strokeWidth=2;fontFamily=Arial;fontSize=17;fontColor={INK};"))
        geometry(cell, x=x-w/2, y=y-h/2, width=w, height=h)
        box = pixels((x-w/2, y-h/2, x+w/2, y+h/2))
        if shape == "ellipse":
            self.pen.ellipse(box, fill=fill, outline=BLUE, width=4)
            if node.get("composite"):
                self.pen.ellipse((box[0]+7, box[1]+7, box[2]-7, box[3]-7), outline=BLUE, width=2)
                cell.set("style", cell.get("style").replace("shape=ellipse", "shape=doubleEllipse"))
        elif shape == "cylinder":
            left, top, right, bottom = box
            lip = 10 * SCALE
            self.pen.ellipse((left, bottom-2*lip, right, bottom), fill=fill, outline=BLUE, width=4)
            self.pen.rectangle((left, top+lip, right, bottom-lip), fill=fill)
            for xside in (left, right):
                self.pen.line((xside, top+lip, xside, bottom-lip), fill=BLUE, width=4)
            self.pen.ellipse((left, top, right, top+2*lip), fill=fill, outline=BLUE, width=4)
        else:
            self.pen.rectangle(box, fill=fill, outline=BLUE, width=4)
        offset = 5 if shape == "cylinder" else 0
        self.pen.text(pixels((x, y-10+offset)), name, fill=INK, font=font(15, True), anchor="mm")
        self.pen.text(pixels((x, y+10+offset)), node["name"], fill=INK, font=font(17), anchor="mm")

    def edge(self, flow, nodes, offset):
        source, target = (nodes[flow[side]] for side in ("src", "dst"))
        sx, sy = source["xy"]
        tx, ty = target["xy"]
        dx, dy = tx-sx, ty-sy
        nx, ny = dx/math.hypot(dx, dy), dy/math.hypot(dx, dy)
        w, h = SIZE

        def anchor(node, x, y, direction):
            slope = (math.hypot(dx/(w/2), dy/(h/2)) if node["kind"] == "Process"
                     else max(abs(dx/(w/2)), abs(dy/(h/2))))
            return x+direction*dx/slope-ny*offset, y+direction*dy/slope+nx*offset

        a, b = start = anchor(source, sx, sy, 1)
        c, d = end = anchor(target, tx, ty, -1)
        x, y = flow["label_xy"] or ((a+c)/2, (b+d)/2-21)
        suffix = {"assumed": "assumed", "gap": f"{flow['protocol']} · unverified"}.get(
            flow["status"], flow["protocol"])
        label = f"{flow['id']}  {flow['data']}\n{suffix}"
        colour = COLOURS[flow["status"]]
        props = (f"exitX={.5+(a-sx)/w};exitY={.5+(b-sy)/h};exitPerimeter=0;"
                 f"entryX={.5+(c-tx)/w};entryY={.5+(d-ty)/h};entryPerimeter=0;")
        cell = ET.SubElement(self.root, "mxCell", id=flow["id"], parent="1", edge="1", source=flow["src"],
                             target=flow["dst"], value=label, flowRefs=",".join(flow["refs"]),
                             labelX=str(x), labelY=str(y),
                             style=(props+f"endArrow=block;endFill=1;strokeColor={colour};strokeWidth=2;"
                                    f"dashed={int(flow['status'] != 'confirmed')};fontFamily=Arial;"
                                    "fontSize=14;labelBackgroundColor=#FFFFFF;"))
        g = geometry(cell, relative=1)
        ET.SubElement(g, "mxPoint", {"as": "offset", "x": str(x-(a+c)/2), "y": str(y-(b+d)/2)})
        u, v = self.lane(start, end, colour, dashed=flow["status"] != "confirmed")
        self.pen.polygon([pixels(end), pixels((c-12*u-5*v, d-12*v+5*u)),
                          pixels((c-12*u+5*v, d-12*v-5*u))], fill=colour)
        return label, x, y, colour

    def wall(self, pair, x, y):
        key = "wall-" + "-".join(pair)
        group = ET.SubElement(self.root, "mxCell", id=key, parent="1", vertex="1",
                              style="group;connectable=0;")
        geometry(group, x=x-35, y=y-22, width=70, height=62)
        for row in range(3):
            cuts = [0, 23, 47, 70] if row % 2 == 0 else [0, 12, 35, 58, 70]
            for col, (a, b) in enumerate(zip(cuts, cuts[1:])):
                cell = ET.SubElement(self.root, "mxCell", id=f"{key}-{row}-{col}", parent=key, vertex="1",
                                     style="rounded=0;fillColor=#AA6452;strokeColor=#FFFFFF;strokeWidth=1.5;")
                geometry(cell, x=a, y=row*11, width=b-a, height=11)
                self.pen.rectangle(pixels((x-35+a, y-22+row*11, x-35+b, y-11+row*11)),
                                   fill="#AA6452", outline="white", width=4)
        cell = ET.SubElement(self.root, "mxCell", id=key+"-label", parent=key, vertex="1", value="Firewall",
                             style="text;align=center;verticalAlign=middle;fillColor=#FFFFFF;fontSize=16;fontStyle=1;")
        geometry(cell, x=0, y=34, width=70, height=23)
        self.pen.rectangle(pixels((x-35, y+12, x+35, y+35)), fill="white")
        self.pen.text(pixels((x, y+24)), "Firewall", fill=INK, font=font(16, True), anchor="mm")

    def save(self, stem):
        ET.indent(self.doc)
        ET.ElementTree(self.doc).write(OUT / f"{stem}.drawio", encoding="utf-8", xml_declaration=True)
        self.image.save(OUT / f"{stem}.png")


def draw(model, title, stem, size, boundaries, walls=(), headers=()):
    drawing = Drawing(title, size)
    for key, start, end in boundaries:
        drawing.boundary(key, start, end)
    for name, x, y in headers:
        drawing.caption("header-"+name, name, x, y, 250, 18, True)
    nodes, flows = model["nodes"], model["flows"]
    labels = []
    directions = {(f["src"], f["dst"]) for f in flows}
    # Parallel flows use different lanes; both directions share the same offset convention.
    for index, flow in enumerate(flows):
        pair = flow["src"], flow["dst"]
        same = [i for i, f in enumerate(flows) if (f["src"], f["dst"]) == pair]
        lane = (same.index(index) - (len(same)-1)/2) * 18
        if pair[::-1] in directions:
            lane -= 11
        labels.append(drawing.edge(flow, nodes, lane))
    for key, node in nodes.items():
        drawing.node(key, node)
    for label, x, y, colour in labels:
        options = dict(font=font(14), anchor="mm", align="center", spacing=2*SCALE)
        left, top, right, bottom = drawing.pen.multiline_textbbox(pixels((x, y)), label, **options)
        drawing.pen.rectangle((left-6, top-4, right+6, bottom+4), fill="white")
        drawing.pen.multiline_text(pixels((x, y)), label, fill=colour, **options)
    for pair in walls:
        drawing.wall(pair, *WALLS[pair])
    drawing.caption("key", "Dashed boundaries mark changes in trust. Flow labels identify assumptions and service gaps.",
                    size[0]/2, size[1]-24, size[0], 16)
    drawing.save(stem)


def render(network):
    model = level1(network)
    boundaries = [
        ("TB1", (315, 68), (315, 950)),
        ("TB2", (692, 68), (692, 950)),
        ("TB3", (1242, 68), (1242, 950)),
        ("TB4", (1242, 650), (1918, 650)),
    ]
    crossings = {(model["nodes"][f["src"]]["zone"], model["nodes"][f["dst"]]["zone"])
                 for f in model["flows"] if f["status"] != "assumed"}
    rules = {(r["src_zone"], r["dst_zone"]) for r in network["firewall_rules"]}
    walls = sorted(crossings & rules)
    headers = [(z, x, 88 if z != "mgmt" else 686) for z, x in ZONE_X.items()]
    OUT.mkdir(parents=True, exist_ok=True)
    draw(model, "Level 1 data flow diagram", "DFD_Level_1", (1920, 985), boundaries, walls, headers)
    DFD.write_text(json.dumps(model, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    try:
        render(load_network()["network"])
    except (ModelError, OSError, ValueError, KeyError) as error:
        raise SystemExit(f"DFD: {error}") from None
