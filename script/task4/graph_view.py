"""Draw the goal-relevant part of the ACME risk graph."""
from collections import defaultdict

POSITIONS = {
    ("EXT", "outside"): (0.08, .81), ("H10", "user"): (.08, .39),
    ("H03", "relay"): (.32, .81), ("H26", "user"): (.34, .15),
    ("H07", "user"): (.34, .56), ("H08", "user"): (.57, .33),
    ("H13", "root"): (.65, .81), ("H17", "user"): (.70, .52),
    ("H21", "read"): (.92, .23),
}
COLORS = ("#1e5176", "#9d3f26", "#32745d")


def draw(paths, catalogue, floor, output, zones=None):
    from matplotlib.figure import Figure
    from matplotlib.lines import Line2D
    from matplotlib.patches import FancyArrowPatch

    overview = zones is not None
    relevant = sorted(catalogue if overview else {key for path in paths for key in path.edges})
    states = sorted({state for key in relevant
                     for state in (catalogue[key].source, catalogue[key].target)})
    if overview:
        groups = defaultdict(list)
        for state in states:
            groups[zones[state[0]]].append(state)
        positions = {}
        columns = {}
        for i, (zone, states_in_zone) in enumerate(groups.items()):
            x = (i+.5)/len(groups)
            columns[zone] = x
            for j, state in enumerate(states_in_zone):
                positions[state] = x, .92-.88*(j+.5)/len(states_in_zone)
    elif set(states) <= POSITIONS.keys():
        positions = POSITIONS
    else:
        positions = {state: ((i % 5 + .5)/5, 1-(i//5 + .5)/((len(states)+4)//5))
                     for i, state in enumerate(states)}
    highlights = defaultdict(list)
    for path, color in zip(paths[:3], COLORS):
        for key in path.edges:
            highlights[key].append(color)

    fig = Figure(figsize=(13, 9.5) if overview else (10.5, 5.0), facecolor="white", dpi=210)
    ax = fig.add_axes((.035, .21, .94, .72))
    ax.set(xlim=(0, 1), ylim=(0, 1))
    ax.axis("off")

    def arrow(edge, color, width, curve, z):
        origin, target = positions[edge.source], positions[edge.target]
        patch = FancyArrowPatch(origin, target, arrowstyle="-|>", mutation_scale=12,
                                connectionstyle=f"arc3,rad={curve}",
                                shrinkA=17 if overview else 23, shrinkB=17 if overview else 24,
                                linewidth=width, color=color, alpha=.42 if overview and z==1 else 1,
                                zorder=z)
        ax.add_patch(patch)

    seen_pairs = set()
    for key in relevant:
        edge = catalogue[key]
        pair = (edge.source, edge.target)
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            arrow(edge, "#b0bdc4", 1.15, .12, 1)
    for key, colors in highlights.items():
        for offset, color in enumerate(colors):
            arrow(catalogue[key], color, 2, .12+offset*.13, 2)

    focus = {path.states[-1] for path in paths}
    for state in states:
        host, capability = state
        x, y = positions[state]
        label = "Internet" if host == "EXT" else host
        node_label = f"{label} {capability}" if overview else f"{label}\n{capability}"
        ax.text(x, y, node_label, ha="center", va="center", fontsize=7.5 if overview else 9.5,
                color="#233a49", zorder=4, linespacing=1.2,
                bbox=dict(boxstyle="round,pad=.5", facecolor="#e8eff1" if state in focus else "white",
                          edgecolor="#607986", linewidth=1.25))
    if overview:
        for zone, x in columns.items():
            ax.text(x, .985, zone, ha="center", va="top", fontsize=9, weight="bold", color="#475b65")
    title = "Full model of conditional transitions" if overview else "Goal-relevant risk graph"
    fig.text(.05, .96, f"ACME Retail · {title}", fontsize=17, weight="bold", color="#192d39")
    legend = [Line2D([0], [0], color=color, lw=2.2,
                     label=f"{p.id}  {p.scenario} → {p.goal}   Risk {p.metrics(floor)[-1]:.3f}")
              for color, p in zip(COLORS, paths[:3])]
    if legend:
        fig.legend(handles=legend, loc="lower center", ncol=3, bbox_to_anchor=(.5, .075),
                   frameon=False, fontsize=9.5)
    note = ("Parallel grey transitions appear as one arrow. The JSON preserves each control separately."
            if overview else "Grey arrows are other goal-relevant transitions. G1 has no qualifying baseline path.")
    fig.text(.5, .055, note,
             ha="center", fontsize=8.5, color="#475b65")
    fig.savefig(output, dpi=210)
