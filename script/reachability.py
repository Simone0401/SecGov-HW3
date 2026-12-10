"""Generate the directional network-policy matrix from network.json (standard library)."""
from html import escape
from itertools import groupby

from loader import BASE, ModelError, load_network

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ACME Retail | Reachability matrix</title>
<style>
*{box-sizing:border-box}body{font:16px/1.5 system-ui,sans-serif;color:#20303b;margin:clamp(12px,3vw,40px)}
h1{font-size:clamp(22px,3vw,32px);margin:0}p{max-width:85ch;margin:.45rem 0 1rem}
#inspector{position:sticky;top:0;z-index:2;background:#f0f7f6;border:1px solid #9dbbb5;border-left:5px solid #247567;
padding:10px 16px;margin:12px 0;box-shadow:0 2px 6px #20303b16}
#pair{font-weight:650}#rule{white-space:pre-line;font-size:14px}
.scroll{overflow-x:auto}table{border-collapse:collapse;font-size:12px;font-variant-numeric:tabular-nums}
th,td{border:1px solid #89969c;text-align:center;padding:4px;min-width:32px}
thead th{background:#eae5f3}tbody th{background:#e2edef}.start{border-left:3px solid #415159}
tr.first>*{border-top:3px solid #415159}th.corner{background:white}
td{cursor:crosshair}td.active{background:#17665b;color:white;box-shadow:inset 0 0 0 2px #092f2b}
td:focus-visible{outline:2px solid #132c48;outline-offset:-2px}th.mark{background:#c9e8dd}
#scope{font-size:14px;color:#42505b;margin-top:1rem}
@media print{@page{size:A3 landscape;margin:12mm}body{margin:0}.scroll{overflow:visible}
#inspector,.controls{display:none}td.active,th.mark{background:transparent;color:black;box-shadow:none}}
</style></head><body><main>
<h1>ACME Retail Ltd. | Reachability matrix</h1>
<p>Read from the source on the left to the destination at the top. A 1 means the firewall permits a direct connection on at least one port. Along the diagonal, 1 means the host itself. EXT stands for the Internet.</p>
<p class="controls">Hover over any cell to read its firewall rules and ports above the grid. Tap a cell on a touchscreen. With the keyboard, press Tab to enter the grid and use the arrow keys.</p>
<div id="inspector" role="status" aria-live="polite" aria-atomic="true"><div id="pair">Firewall rule</div><div id="rule">Choose a source and destination in the matrix.</div></div>
<div class="scroll" tabindex="0" role="region" aria-label="Scrollable reachability matrix"><table aria-label="Direct reachability by source and destination"><thead><tr><th class="corner" rowspan="2" colspan="2">Source ↓ / Destination →</th>"""

SCOPE = """</tbody></table></div>
<p id="scope">A blank cell means no allow rule matches. I assumed these connections are denied, including within a zone.
The matrix covers direct connections in the stated direction. Indirect paths, reply traffic and the presence of a listening service are outside its scope.
Rule numbers follow their order in <code>network.json</code>. An asterisk matches any host in the specified zone.</p>"""

INTERACTION = """<script>
const table = document.querySelector('table');
const rows = Array.from(table.tBodies[0].rows, row => Array.from(row.querySelectorAll('td')));
let current = null;
function inspect(cell) {
  if (!cell || current === cell) return;
  if (current) {
    current.classList.remove('active');
    current.tabIndex = -1;
    document.getElementById('src-' + current.dataset.src).classList.remove('mark');
    document.getElementById('dst-' + current.dataset.dst).classList.remove('mark');
  }
  current = cell;
  cell.tabIndex = 0;
  cell.classList.add('active');
  document.getElementById('src-' + cell.dataset.src).classList.add('mark');
  document.getElementById('dst-' + cell.dataset.dst).classList.add('mark');
  document.getElementById('pair').textContent = cell.dataset.src + ' → ' + cell.dataset.dst;
  document.getElementById('rule').textContent = cell.dataset.detail;
}
for (const event of ['pointerover','focusin','click']) {
  table.addEventListener(event, e => inspect(e.target.closest('td')));
}
table.addEventListener('keydown', e => {
  const cell = e.target.closest('td');
  const offsets = {ArrowUp:[-1,0],ArrowDown:[1,0],ArrowLeft:[0,-1],ArrowRight:[0,1]};
  if (!cell || !Object.hasOwn(offsets,e.key)) return;
  e.preventDefault();
  const [dy,dx] = offsets[e.key];
  const next = rows[Number(cell.dataset.y)+dy]?.[Number(cell.dataset.x)+dx];
  if (next) next.focus();
});
</script></main></body></html>
"""


def generate(network):
    nodes = [("internet", "EXT")] + [(h["zone"], h["id"]) for h in network["hosts"]]
    order = {zone["id"]: i for i, zone in enumerate(network["zones"])}
    nodes.sort(key=lambda node: (order[node[0]], node[1]))
    groups = [(zone, list(members)) for zone, members in groupby(nodes, key=lambda node: node[0])]
    rules = network["firewall_rules"]

    def entry(src, dst):
        details = []
        for i, rule in enumerate(rules, 1):
            if (rule["src_zone"] in ("*", src[0]) and rule["src_host"] in ("*", src[1])
                and rule["dst_zone"] in ("*", dst[0]) and rule["dst_host"] in ("*", dst[1])):
                ports = sorted({p for p in rule["ports"] if p > 0})
                if ports:
                    details.append(f"R{i:02} · ALLOW · {rule['src_zone']}/{rule['src_host']} → "
                                   f"{rule['dst_zone']}/{rule['dst_host']} · "
                                   f"{'Port' if len(ports)==1 else 'Ports'} {', '.join(map(str, ports))}")
        if src == dst:
            details.insert(0, "Same host. The diagonal is 1 by convention.")
        if details:
            return '1', '\n'.join(details)
        return '', "No allow rule matches this direction. The model treats the connection as denied."

    html = [PAGE]
    for zone, members in groups:
        html.append(f'<th class="start" colspan="{len(members)}">{escape(zone)}</th>')
    html.append('</tr><tr>')
    for _, members in groups:
        for i, (_, host) in enumerate(members):
            html.append(f'<th scope="col" id="dst-{escape(host)}" class="{("start" if i==0 else "")}">{escape(host)}</th>')
    html.append('</tr></thead><tbody>')
    indexes = {node: i for i, node in enumerate(nodes)}
    for zone, sources in groups:
        for j, src in enumerate(sources):
            html.append('<tr class="first">' if j==0 else '<tr>')
            if j==0:
                html.append(f'<th class="zone" scope="rowgroup" rowspan="{len(sources)}">{escape(zone)}</th>')
            html.append(f'<th class="source" scope="row" id="src-{escape(src[1])}">{escape(src[1])}</th>')
            for _, targets in groups:
                for i, dst in enumerate(targets):
                    value, detail = entry(src, dst)
                    x, y = indexes[dst], indexes[src]
                    src_id, dst_id = escape(src[1]), escape(dst[1])
                    classes = "start" if i == 0 else ""
                    html.append(f'<td class="{classes}" tabindex="{0 if x==y==0 else -1}" '
                                f'data-src="{src_id}" data-dst="{dst_id}" data-x="{x}" data-y="{y}" '
                                f'data-detail="{escape(detail)}" aria-label="{src_id} to {dst_id}. {escape(detail)}">{value}</td>')
            html.append('</tr>')
    return ''.join(html) + SCOPE + INTERACTION


if __name__ == "__main__":
    try:
        data = load_network()
        out = BASE / "output"
        out.mkdir(exist_ok=True)
        (out / "Reachability_Matrix.html").write_text(generate(data["network"]), encoding="utf-8")
    except (ModelError, OSError) as error:
        raise SystemExit(f"Matrix: {error}") from None
