"""Render ACME's declared application flows in the Level 1 DFD (Python + Pillow)."""
from pathlib import Path
import math
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw, ImageFont

from loader import EXTERNAL, ModelError, load_network

BASE = Path(__file__).resolve().parents[1]
OUT = BASE / "output"
W, H, SCALE = 1620, 770, 2
INK, BLUE, GREY = "#1D2934", "#34596C", "#53616B"
SIZE = (210, 78)
# Page positions govern presentation. Flow directions, labels and zones come from the input.
POSITIONS = {
    "ext-customer": (135, 170), "ext-partner": (135, 360), "ext-employee": (135, 500),
    "H01": (523, 170), "H05": (523, 360), "H04": (523, 500),
    "H17": (893, 170), "H18": (893, 420), "H19": (893, 650),
    "H20": (1480, 170), "H21": (1480, 308), "H22": (1480, 452), "H27": (1480, 650),
}
# Fractions along each arrow leave room around converging flows and the central crossing.
LABEL_AT = {"F3": .42, "F4": .34, "F5": .30, "F6": .44, "F7": .42}
ZONE_X = {"internet": 135, "dmz": 523, "server-lan": 893, "db-zone": 1480, "mgmt": 1480}


def font(size, bold):
    names = (["Arial Bold.ttf", "DejaVuSans-Bold.ttf"] if bold
             else ["Arial.ttf", "DejaVuSans.ttf"])
    for name in names:
        try:
            return ImageFont.truetype(name, size * SCALE)
        except OSError:
            pass
    return ImageFont.load_default(size=size * SCALE)


def render(network):
    hosts = {h["id"]: h for h in network["hosts"]}
    flows = network["data_flows"]
    active = {f[key] for f in flows for key in ("src", "dst")}
    if unseen := active - POSITIONS.keys():
        raise ValueError(f"Assign page positions to new endpoints: {sorted(unseen)}")

    image = Image.new("RGB", (W * SCALE, H * SCALE), "white")
    pen = ImageDraw.Draw(image)
    doc = ET.Element("mxfile", host="app.diagrams.net")
    page = ET.SubElement(doc, "diagram", name="Level 1", id="acme-detail")
    model = ET.SubElement(page, "mxGraphModel", page="1", grid="1", pageScale="1",
                          pageWidth=str(W), pageHeight=str(H), background="#FFFFFF")
    root = ET.SubElement(model, "root")
    ET.SubElement(root, "mxCell", id="0")
    ET.SubElement(root, "mxCell", id="1", parent="0")

    def coords(values):
        return tuple(round(v * SCALE) for v in values)

    def geometry(cell, **values):
        return ET.SubElement(cell, "mxGeometry", {"as": "geometry", **{k: str(v) for k,v in values.items()}})

    def caption(key, msg, x, y, width, size=17, bold=False, color=INK):
        height = size + 8
        style = (f"text;html=0;align=center;verticalAlign=middle;spacing=0;strokeColor=none;"
                 f"fillColor=none;fontFamily=Arial;fontSize={size};fontStyle={int(bold)};fontColor={color};")
        cell = ET.SubElement(root, "mxCell", id=key, parent="1", vertex="1", value=msg, style=style)
        geometry(cell, x=x-width/2, y=y-height/2, width=width, height=height)
        pen.text(coords((x,y)), msg, font=font(size,bold), fill=color, anchor="mm")

    def boundary(key, x, y, endx, endy):
        cell = ET.SubElement(root, "mxCell", id=key, parent="1", edge="1",
                             style="endArrow=none;dashed=1;strokeColor=#788693;strokeWidth=1.5;")
        g = geometry(cell, relative=1)
        for tag, a, b in [("sourcePoint",x,y),("targetPoint",endx,endy)]:
            ET.SubElement(g, "mxPoint", {"as":tag,"x":str(a),"y":str(b)})
        length = math.hypot(endx-x,endy-y)
        for t in range(0,round(length),12):
            u,v=t/length,min(t+6,length)/length
            pen.line(coords((x+u*(endx-x),y+u*(endy-y),x+v*(endx-x),y+v*(endy-y))),fill="#788693",width=2)

    caption("title","ACME Retail Ltd. | Level 1 data flow diagram",327,45,635,28,True)
    boundary("TB1",315,90,315,715)
    boundary("zone-dmz-server",685,90,685,715)
    boundary("zone-server-right",1258,90,1258,715)
    boundary("zone-db-management",1258,535,1605,535)
    zones = {hosts[k]["zone"] if k in hosts else "internet" for k in active}
    for zone in sorted(zones):
        caption("header-"+zone,zone if zone!="internet" else "Internet / external",
                ZONE_X[zone],570 if zone=="mgmt" else 104,240,18,True,GREY)
    caption("key","Dashed lines mark trust boundaries between zones.",267,735,515,16,False,GREY)

    def shape(key):
        if key in EXTERNAL:
            return "rectangle"
        return "cylinder" if hosts[key]["zone"]=="db-zone" else "ellipse"

    def anchor(key, dx, dy):
        x,y=POSITIONS[key]; rx,ry=SIZE[0]/2,SIZE[1]/2
        if shape(key)=="ellipse":
            t=1/math.hypot(dx/rx,dy/ry)
        else:
            t=1/max(abs(dx/rx),abs(dy/ry))
        return x+dx*t,y+dy*t

    for key in sorted(active):
        x,y=POSITIONS[key]; w,h=SIZE; sh=shape(key)
        name=(EXTERNAL[key]+"\n"+key if key in EXTERNAL
              else key+"\n"+hosts[key]["name"])
        fill="white" if key in EXTERNAL else "#EFF5F7"
        cell=ET.SubElement(root,"mxCell",id=key,parent="1",vertex="1",value=name,
                           style=f"shape={sh};whiteSpace=wrap;html=0;boundedLbl=0;size=10;strokeColor={BLUE};fillColor={fill};strokeWidth=2;fontFamily=Arial;fontSize=18;fontColor={INK};")
        geometry(cell,x=x-w/2,y=y-h/2,width=w,height=h)
        box=coords((x-w/2,y-h/2,x+w/2,y+h/2))
        if sh=="ellipse":
            pen.ellipse(box,fill=fill,outline=BLUE,width=2*SCALE)
        elif sh=="rectangle":
            pen.rectangle(box,fill=fill,outline=BLUE,width=2*SCALE)
        else:
            left,top,right,bottom=box; lip=10*SCALE
            pen.ellipse((left,bottom-2*lip,right,bottom),fill=fill,outline=BLUE,width=2*SCALE)
            pen.rectangle((left,top+lip,right,bottom-lip),fill=fill)
            for xside in (left,right):
                pen.line((xside,top+lip,xside,bottom-lip),fill=BLUE,width=2*SCALE)
            pen.ellipse((left,top,right,top+2*lip),fill=fill,outline=BLUE,width=2*SCALE)
        for j,line in enumerate(name.splitlines()):
            pen.text(coords((x,y+(j-.5)*21+(5 if sh=="cylinder" else 0))),line,font=font(18,False),anchor="mm",fill=INK)

    for f in flows:
        src,dst=f["src"],f["dst"]; sx,sy=POSITIONS[src]; tx,ty=POSITIONS[dst]
        dx,dy=tx-sx,ty-sy
        a,b=anchor(src,dx,dy); c,d=anchor(dst,-dx,-dy)
        props=(f"exitX={.5+(a-sx)/SIZE[0]};exitY={.5+(b-sy)/SIZE[1]};exitPerimeter=0;"
               f"entryX={.5+(c-tx)/SIZE[0]};entryY={.5+(d-ty)/SIZE[1]};entryPerimeter=0;")
        fx=LABEL_AT.get(f["id"],.52); label=f["id"]+"  "+f["data"]+"\n"+f["protocol"]
        cell=ET.SubElement(root,"mxCell",id=f["id"],parent="1",edge="1",source=src,target=dst,
                           value=label,style=props+"endArrow=block;endFill=1;strokeColor=#34596C;strokeWidth=2;fontFamily=Arial;fontSize=15;labelBackgroundColor=#FFFFFF;")
        geometry(cell,relative=1,x=2*fx-1,y=0)
        pen.line(coords((a,b,c,d)),fill=BLUE,width=2*SCALE)
        L=math.hypot(c-a,d-b); u,v=(c-a)/L,(d-b)/L
        pen.polygon([coords((c,d)),coords((c-12*u-5*v,d-12*v+5*u)),
                     coords((c-12*u+5*v,d-12*v-5*u))],fill=BLUE)
    # Label after drawing all arrows so the crossing remains legible.
    for f in flows:
        src,dst=f["src"],f["dst"]; sx,sy=POSITIONS[src]; tx,ty=POSITIONS[dst]
        a,b=anchor(src,tx-sx,ty-sy); c,d=anchor(dst,sx-tx,sy-ty); k=LABEL_AT.get(f["id"],.52)
        x,y=coords((a+k*(c-a),b+k*(d-b))); label=f["id"]+"  "+f["data"]+"\n"+f["protocol"]
        opts=dict(font=font(15,False),anchor="mm",align="center",spacing=2*SCALE)
        l,t,r,bot=pen.multiline_textbbox((x,y),label,**opts)
        pen.rectangle((l-4*SCALE,t-3*SCALE,r+4*SCALE,bot+3*SCALE),fill="white")
        pen.multiline_text((x,y),label,fill=INK,**opts)
    # A wall on a boundary denotes filtering policy. Several walls may represent one appliance.
    placements = {("internet", "dmz"): (315, 260),
                  ("dmz", "server-lan"): (685, 260),
                  ("server-lan", "db-zone"): (1258, 305),
                  ("server-lan", "mgmt"): (1258, 590)}
    def zone(endpoint):
        return "internet" if endpoint in EXTERNAL else hosts[endpoint]["zone"]

    used = {(zone(f["src"]), zone(f["dst"])) for f in flows}
    rules = {(r["src_zone"], r["dst_zone"]) for r in network["firewall_rules"]}
    for pair in sorted(used & rules):
        if pair not in placements:
            raise ValueError(f"Assign a firewall symbol position to the boundary {pair}")
        x, y = placements[pair]
        key = "wall-" + "-".join(pair)
        # Native diagrams.net group, including staggered bricks and its single label.
        group = ET.SubElement(root, "mxCell", id=key, parent="1", vertex="1",
                              style="group;connectable=0;")
        geometry(group, x=x-35, y=y-22, width=70, height=62)
        for row in range(3):
            cuts = [0, 23, 47, 70] if row % 2 == 0 else [0, 12, 35, 58, 70]
            for col, (a, b) in enumerate(zip(cuts, cuts[1:])):
                cell = ET.SubElement(root, "mxCell", id=f"{key}-{row}-{col}",
                                     parent=key, vertex="1",
                                     style="rounded=0;fillColor=#AA6452;strokeColor=#FFFFFF;strokeWidth=1.5;")
                geometry(cell, x=a, y=row*11, width=b-a, height=11)
                pen.rectangle(coords((x-35+a,y-22+row*11,x-35+b,y-11+row*11)),
                              fill="#AA6452", outline="white", width=2*SCALE)
        cell = ET.SubElement(root, "mxCell", id=key+"-label", parent=key, vertex="1",
                             value="Firewall", style="text;align=center;verticalAlign=middle;fillColor=#FFFFFF;strokeColor=none;fontFamily=Arial;fontSize=16;fontStyle=1;")
        geometry(cell, x=0, y=34, width=70, height=23)
        pen.rectangle(coords((x-35,y+12,x+35,y+35)),fill="white")
        pen.text(coords((x,y+24)), "Firewall",font=font(16,True),anchor="mm",fill=INK)
    OUT.mkdir(exist_ok=True)
    ET.indent(doc)
    ET.ElementTree(doc).write(OUT/"DFD_Level_1.drawio",encoding="utf-8",xml_declaration=True)
    image.save(OUT/"DFD_Level_1.png")


if __name__ == "__main__":
    try:
        render(load_network()["network"])
    except (ModelError, OSError, ValueError) as error:
        raise SystemExit(f"DFD: {error}") from None
