"""Dashboard data and tree rendering (no Streamlit server needed)."""
from datetime import datetime, timezone

import pytest

from kb import ROOT, load_config
from detect.models import Dependency, Finding, Signal
from detect.pipeline import Detector
from detect.registry import Registries
from risk import score
from risk.report import build, gather, score_findings
from ui import data, tree

CFG = load_config("risk")
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def scan():
    regs = Registries(offline=True)
    try:
        return gather(ROOT / "company", Detector(None, regs, now=NOW))
    finally:
        regs.close()


def find(items, name):
    return next(it for it in items if it.name == name)


def test_score_findings_matches_build(scan):
    regs = Registries(offline=True)
    try:
        built, _ = build(None, ROOT / "company", Detector(None, regs, now=NOW), cfg=CFG)
    finally:
        regs.close()
    split = score_findings(scan, None, load_config("risk"))
    assert [(i.name, i.version, i.kind, i.score, i.lane) for i in split] == \
           [(i.name, i.version, i.kind, i.score, i.lane) for i in built]


def test_actions(scan):
    items = score_findings(scan, None, load_config("risk"))
    assert find(items, "starlette").action == "upgrade starlette to 1.3.1 or later"
    colour = find(items, "colour-utils")
    assert "pin to 1.2.0" in colour.action and "1.2.1" in colour.action


def test_slow_drift_pins_to_baseline_not_previous():
    f = Finding(Dependency("PyPI", "drifty", "1.4.0"), verdict="suspicious", score=0.8,
                previous_version="1.3.0", baseline_version="1.0.0")
    f.signals = [Signal("history", "slow_drift", 0.5, "added one capability per release")]
    assert score.malicious_action(f).endswith("pin to 1.0.0")


def test_tree_colours_labels_and_highlights_selected_path(scan):
    items = score_findings(scan, None, load_config("risk"))
    star = find(items, "starlette")
    html = tree.build_html(scan.graph, items, selected=star)
    for node, d in scan.graph.nodes(data=True):
        if d.get("kind") == "package":
            assert f'"{tree.node_id(node)}"' in html
    assert "starlette\\n0.41.3\\n" + star.level.upper() in html       # level in words
    assert tree.LEVEL_COLOUR[star.level] in html
    lit = tree.highlight_edges(scan.graph, tree.selected_node(scan.graph, star))
    assert ("payment-api", ("PyPI", "fastapi", "0.115.6")) in lit
    assert (("PyPI", "fastapi", "0.115.6"), ("PyPI", "starlette", "0.41.3")) in lit
    assert '"borderDashes": [4, 3]' in html                             # dev-only nodes
    assert "cdn.jsdelivr.net" not in html                               # renders offline


def test_hiding_dev_tools_drops_their_nodes(scan):
    with_dev = tree.build_html(scan.graph, [], show_dev=True)
    without = tree.build_html(scan.graph, [], show_dev=False)
    assert '"npm:vite@5.4.21"' in with_dev and '"npm:vite@5.4.21"' not in without


def test_filters(scan):
    items = score_findings(scan, None, load_config("risk"))
    only_pay = data.filter_items(items, services=["payment-api"])
    assert only_pay and all("payment-api" in it.services for it in only_pay)
    assert not any(data.dev_only(it) for it in data.filter_items(items, show_dev=False))
    assert {it.kind for it in data.filter_items(items, kinds=["suspicious"])} == {"suspicious"}


def test_budget_change_needs_no_rescan(scan):
    two = score_findings(scan, None, {**load_config("risk"), "alert_budget": 2})
    assert sum(it.lane == "alert" for it in two) == 2


def boxes(graph, shown, lines):
    """Each node's drawn footprint (node plus label) from the computed layout."""
    pos, _ = tree.layout(graph, shown, lines)
    out = {}
    for n in shown:
        x, y, w = pos[n]
        text_w = w - tree.GAP
        if isinstance(n, str):
            h = len(lines[n]) * tree.LINE + 20
            out[n] = (x - text_w / 2, y - h / 2, x + text_w / 2, y + h / 2)
        else:
            top = y - tree.NODE_R
            out[n] = (x - text_w / 2, top, x + text_w / 2,
                      y + tree.NODE_R + 8 + len(lines[n]) * tree.LINE)
    return out


def assert_no_overlap(b):
    items = list(b.items())
    for i, (n1, (a1, b1, c1, d1)) in enumerate(items):
        for n2, (a2, b2, c2, d2) in items[i + 1:]:
            assert c1 <= a2 or c2 <= a1 or d1 <= b2 or d2 <= b1, (n1, n2)


def test_layout_is_top_down_and_labels_never_overlap(scan):
    items = score_findings(scan, None, load_config("risk"))
    lines = tree.labels(scan.graph, tree.worst_levels(items))
    shown = list(scan.graph.nodes)
    assert_no_overlap(boxes(scan.graph, shown, lines))
    pos, _ = tree.layout(scan.graph, shown, lines)
    for u, v in scan.graph.edges():
        assert pos[u][1] < pos[v][1]                     # every edge points down the page
    assert max(x + w / 2 for x, _, w in pos.values()) - \
           min(x - w / 2 for x, _, w in pos.values()) <= tree.ROW_WIDTH


def test_wide_rows_wrap_instead_of_overlapping():
    import networkx as nx
    g = nx.DiGraph()
    g.add_node("svc", kind="service", criticality="high", environment="production",
               exposure="internet")
    for i in range(40):
        node = ("npm", f"@some-very-long-scope/package-with-a-long-name-{i}", "10.20.30")
        g.add_node(node, kind="package", services=["svc"], environments={"svc": "production"},
                   paths={"svc": [["svc", node]]}, max_criticality="high")
        g.add_edge("svc", node)
    lines = tree.labels(g, {})
    assert_no_overlap(boxes(g, list(g.nodes), lines))
    pos, _ = tree.layout(g, list(g.nodes), lines)
    assert len({y for n, (_, y, _) in pos.items() if n != "svc"}) > 1   # wrapped


def test_dark_tree_uses_its_own_validated_steps(scan):
    items = score_findings(scan, None, load_config("risk"))
    dark = tree.build_html(scan.graph, items, theme="dark")
    light = tree.build_html(scan.graph, items, theme="light")
    surface = tree.THEMES["dark"]["surface"]
    assert f"background: {surface}" in dark and f"background: {surface}" not in light
    for hue in tree.THEMES["dark"]["hues"]:
        assert hue in dark
    assert tree.THEMES["light"]["hues"][0] not in dark
    assert f'"color": "{tree.THEMES["dark"]["text"]}"' in dark                     # light text on dark
    assert tree.LEVEL_COLOUR["high"] in dark                   # risk colours unchanged


def test_dark_css_recolours_streamlit_widgets():
    from ui import view
    dark, light = view.css("dark"), view.css("light")
    assert 'stMultiSelect' in dark and 'stMultiSelect' not in light
    assert tree.THEMES["dark"]["surface"] in dark


def test_page_runs_in_both_themes():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "ui" / "app.py"), default_timeout=120)
    at.session_state["dark"] = False
    at.session_state["offline"] = True        # local test packages only: no network calls
    at.run()
    assert not at.exception
    next(t for t in at.toggle if "Dark" in t.label).set_value(True).run()
    assert not at.exception and at.session_state["dark"] is True
