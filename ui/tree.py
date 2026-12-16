"""The company's dependency tree as an interactive pyvis graph, top to bottom.

Services at the top, then one band per dependency depth. A package is coloured by its
worst risk level, and its label always says the level in words, so colour never
carries the meaning alone. The selected item's paths are drawn thick.

The layout is computed here, not by vis-network: every node gets a slot as wide as its
own label, and a band too wide for the page wraps onto extra rows inside that depth.
So labels can't overlap, whatever the package names are.
"""
import re

from pyvis.network import Network

from kb.normalise import normalise_name

# Status colours from the reference palette: the same four steps in both modes (all
# clear 3:1 on either surface). Low is a neutral grey.
LEVEL_COLOUR = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#9c9c9c"}
ORDER = ["low", "medium", "high", "critical"]

# Service identity: categorical slots violet, green, magenta, kept clear of the
# red/orange/yellow reserved for risk. Each mode has its own validated steps (all pairs,
# colour-blind safe) rather than an automatic flip. Assigned in fixed order by service
# name, so a filter never repaints a service.
THEMES = {
    "light": {"surface": "#ffffff", "text": "#191919", "muted": "#5c6470", "clean": "#e3e3e3",
              "edge": "#c4c4c4", "highlight": "#191919", "border": "#8a8a8a",
              "hues": ["#6a4ce2", "#008a17", "#ee7fac"]},
    "dark": {"surface": "#0b1220", "text": "#e6edf5", "muted": "#8a9bb0", "clean": "#2a3a4f",
             "edge": "#2a3a4f", "highlight": "#2dd4bf", "border": "#3b4b60",
             "hues": ["#9887ef", "#0aac23", "#e24d8b"]},
}
# Kept for callers that only need the light values.
CLEAN, TEXT, EDGE, HIGHLIGHT = "#e3e3e3", "#191919", "#c4c4c4", "#191919"
SERVICE_HUES = THEMES["light"]["hues"]


def mix(hex_colour, amount, base="#ffffff"):
    """Blend towards base: amount 0 = the colour, 1 = base."""
    a = [int(hex_colour.lstrip("#")[i:i + 2], 16) for i in (0, 2, 4)]
    b = [int(base.lstrip("#")[i:i + 2], 16) for i in (0, 2, 4)]
    return "#" + "".join(f"{round(x + (y - x) * amount):02x}" for x, y in zip(a, b))


def tint(hex_colour, amount):
    """Mix with white: amount 0 = the colour, 1 = white."""
    return mix(hex_colour, amount)


def wash(hex_colour, amount, theme="light"):
    """A pale (light mode) or deep (dark mode) background version of a colour."""
    return mix(hex_colour, amount, THEMES[theme]["surface"])


def service_colours(graph, theme="light"):
    hues = THEMES[theme]["hues"]
    names = sorted(n for n, d in graph.nodes(data=True) if d.get("kind") == "service")
    return {name: hues[i % len(hues)] for i, name in enumerate(names)}

FONT = 14
LINE = 18            # px per label line at FONT
GAP = 26             # px between neighbouring slots
ROW_WIDTH = 760      # a band wider than this wraps onto another row (middle column)
NODE_R = 14          # dot radius (diamonds are drawn at the same size)
ROW_GAP = 34         # px between a label's bottom and the next row's nodes
DEPTH_GAP = 30       # extra px between depths, so wrapped rows read as one band

OPTIONS = """{
  "layout": {"hierarchical": {"enabled": false}},
  "physics": {"enabled": false},
  "interaction": {"hover": true, "navigationButtons": true, "tooltipDelay": 120,
                  "zoomView": true, "dragView": true},
  "edges": {"arrows": {"to": {"enabled": true, "scaleFactor": 0.45}},
            "smooth": {"type": "cubicBezier", "forceDirection": "vertical", "roundness": 0.5}},
  "nodes": {"font": {"face": "Segoe UI, Helvetica, Arial, sans-serif", "size": 14,
                     "background": "#ffffff"}}
}"""

PAGE_CSS = """<style>
html, body {{margin: 0; background: {surface};}}
#mynetwork {{border: 1px solid {edge} !important; background: {surface} !important;}}
.card {{border: none !important; background: {surface} !important;}}
div.vis-tooltip {{background: {surface}; color: {text}; border: 1px solid {border};
                 font-family: Segoe UI, Helvetica, Arial, sans-serif; font-size: 13px;
                 border-radius: 6px; padding: 6px 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.25);}}
</style>"""


def safe(text):
    """Labels end up inside the page's <script>; no package name needs angle brackets."""
    return str(text).replace("<", "").replace(">", "")


def node_id(node):
    return safe(node if isinstance(node, str) else f"{node[0]}:{node[1]}@{node[2]}")


def text_width(line, size=FONT):
    """Generous estimate of rendered width: overestimating only adds whitespace."""
    upper = sum(1 for c in line if c.isupper() or c in "@mwMW")
    return (upper * 0.72 + (len(line) - upper) * 0.6) * size


def worst_levels(items):
    """(ecosystem, name, version) -> worst level among installed items."""
    worst = {}
    for it in items:
        if not it.installed:
            continue
        key = (it.ecosystem, normalise_name(it.ecosystem, it.name), it.version)
        if key not in worst or ORDER.index(it.level) > ORDER.index(worst[key]):
            worst[key] = it.level
    return worst


def selected_node(graph, it):
    """The graph node for an item. A next-install version isn't in the graph yet, so it
    points at the installed version of the same package."""
    if it is None:
        return None
    key = (it.ecosystem, normalise_name(it.ecosystem, it.name), it.version)
    if key in graph:
        return key
    return next((n for n in graph if isinstance(n, tuple) and n[:2] == key[:2]), None)


def highlight_edges(graph, node):
    if node is None:
        return set()
    edges = set()
    for paths in graph.nodes[node].get("paths", {}).values():
        for path in paths:
            edges |= set(zip(path, path[1:]))
    return edges


def labels(graph, worst):
    out = {}
    for node, d in graph.nodes(data=True):
        if d.get("kind") == "service":
            out[node] = [node, f"{d['criticality']} · {d['exposure']}"]
        else:
            level = worst.get(node)
            out[node] = [node[1], node[2]] + ([level.upper()] if level else [])
    return out


def depths(graph):
    """Longest distance from a service, so every edge points down the page."""
    depth = {}
    import networkx as nx
    for node in nx.topological_sort(graph):
        preds = list(graph.predecessors(node))
        depth[node] = max((depth[p] + 1 for p in preds), default=0)
    return depth


def layout(graph, shown, label_lines, row_width=ROW_WIDTH):
    """{node: (x, y, slot width)}, and the drawing's total height. Rows are ordered by
    the average position of each node's parents, which keeps edges short."""
    depth = depths(graph)
    by_depth = {}
    for node in shown:
        by_depth.setdefault(depth[node], []).append(node)

    pos, y = {}, 0.0
    for lvl in sorted(by_depth):
        def parent_x(n):
            xs = [pos[p][0] for p in graph.predecessors(n) if p in pos]
            return (sum(xs) / len(xs) if xs else 0.0, node_id(n))
        nodes = sorted(by_depth[lvl], key=parent_x)

        def slot(n):
            size = 15 if isinstance(n, str) else FONT
            pad = 34 if isinstance(n, str) else 0      # box margin + border
            return max(text_width(line, size) for line in label_lines[n]) + pad + GAP

        rows, row, used = [], [], 0.0
        for n in nodes:
            w = slot(n)
            if row and used + w > row_width:
                rows.append(row)
                row, used = [], 0.0
            row.append((n, w))
            used += w
        rows.append(row)

        for row in rows:
            total = sum(w for _, w in row)
            x = -total / 2
            lines = max(len(label_lines[n]) for n, _ in row)
            for n, w in row:
                pos[n] = (x + w / 2, y, w)
                x += w
            if isinstance(row[0][0], str):                 # service boxes: label inside
                y += lines * LINE + 20 + ROW_GAP
            else:                                          # dot, then label below it
                y += 2 * NODE_R + lines * LINE + 8 + ROW_GAP
        y += DEPTH_GAP
    return pos, y


def render(graph, items, selected=None, show_dev=True, row_width=ROW_WIDTH, theme="light"):
    """(html, suggested iframe height in px)."""
    worst = worst_levels(items)
    target = selected_node(graph, selected)
    lit = highlight_edges(graph, target)
    on_path = {n for edge in lit for n in edge}
    lines = labels(graph, worst)
    hues = service_colours(graph, theme)
    t = THEMES[theme]

    shown = []
    for node, d in graph.nodes(data=True):
        if d.get("kind") != "service":
            dev = all(env == "dev" for env in d["environments"].values())
            if dev and not show_dev and node not in on_path:
                continue
        shown.append(node)
    pos, total_h = layout(graph, shown, lines, row_width)
    height = int(min(1400, max(420, total_h + 60)))

    # font_color=False: otherwise pyvis replaces each node's font settings with {"color": ...}
    # and drops the label backing that keeps edges from running through the text.
    net = Network(height=f"{height}px", width="100%", directed=True, bgcolor=t["surface"],
                  font_color=False, cdn_resources="in_line")
    for node in shown:
        d = graph.nodes[node]
        x, y, w = pos[node]
        common = {"x": x, "y": y, "physics": False,
                  "widthConstraint": {"maximum": int(w - GAP)}}
        if d.get("kind") == "service":
            net.add_node(node_id(node), label=safe("\n".join(lines[node])), shape="box",
                         color={"background": wash(hues[node], 0.78, theme), "border": hues[node]},
                         borderWidth=3,
                         title=safe(f"{node}\ncriticality: {d['criticality']}\n"
                                    f"environment: {d['environment']}\nexposure: {d['exposure']}"),
                         font={"size": 15, "color": t["text"], "background": "rgba(0,0,0,0)"},
                         margin=10, **common)
            continue
        level = worst.get(node)
        shared = len(d["services"]) > 1
        dev = all(env == "dev" for env in d["environments"].values())
        tip = [f"{node[0]}: {node[1]} {node[2]}",
               f"risk: {level or 'no findings'}",
               "used by: " + ", ".join(f"{s} ({d['environments'][s]})" for s in d["services"])]
        if shared:
            tip.append("shared by more than one service")
        owner = hues[d["services"][0]] if not shared else None
        fill = LEVEL_COLOUR[level] if level else (wash(owner, 0.62, theme) if owner else t["clean"])
        edge_of_node = t["highlight"] if node == target else (owner or t["border"])
        net.add_node(node_id(node), label=safe("\n".join(lines[node])),
                     title=safe("\n".join(tip)),
                     shape="diamond" if shared else "dot", size=NODE_R,
                     color={"background": fill, "border": edge_of_node},
                     borderWidth=4 if node == target else 1,
                     shapeProperties={"borderDashes": [4, 3] if dev else False},
                     font={"size": FONT, "color": t["text"], "background": t["surface"]},
                     **common)

    shown_set = set(shown)
    for u, v in graph.edges():
        if u not in shown_set or v not in shown_set:
            continue
        on = (u, v) in lit
        svcs = graph.nodes[v].get("services", [])
        colour = (t["highlight"] if on else
                  wash(hues[svcs[0]], 0.45, theme) if len(svcs) == 1 else t["edge"])
        net.add_edge(node_id(u), node_id(v), color=colour, width=4 if on else 1.5)
    net.set_options(OPTIONS.replace('"background": "#ffffff"', f'"background": "{t["surface"]}"'))
    html = offline(net.generate_html(notebook=False))
    return html.replace("</head>", PAGE_CSS.format(**t) + "</head>", 1), height


def build_html(graph, items, selected=None, show_dev=True, theme="light"):
    return render(graph, items, selected, show_dev, theme=theme)[0]


def offline(html):
    """pyvis inlines vis-network but still links Bootstrap from a CDN for its card
    wrapper. Drop it, so the tree renders with no network access."""
    html = re.sub(r"<link[^>]*cdn\.jsdelivr\.net[^>]*>", "", html, flags=re.S)
    return re.sub(r"<script[^>]*cdn\.jsdelivr\.net[^>]*>\s*</script>", "", html, flags=re.S)
