"""Sentinel: supply-chain risk dashboard. Run from the repo root:  streamlit run ui/app.py

Layout: header and counts across the top; then controls and alerts on the left, the
dependency tree in the middle, and the selected item's details on the right.
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st                      # noqa: E402

from ui import data, tree, view            # noqa: E402

st.set_page_config(page_title="Sentinel", layout="wide",
                   initial_sidebar_state="expanded")


@st.cache_resource(show_spinner=False)
def cached_scan(offline):
    started = time.time()
    result = data.scan(offline=offline)
    return result, time.strftime("%H:%M:%S"), time.time() - started


def select(it):
    st.session_state.selected = data.item_key(it)


# Dark (navy) is the default; ?theme=light opens it light. The toggle takes over from there.
if "dark" not in st.session_state:
    st.session_state.dark = st.query_params.get("theme") != "light"

# Sidebar: logo and nav (filled once the scan is in), then the controls.
with st.sidebar:
    shell = st.container()
    st.markdown('<div class="navgroup" id="settings">Settings</div>', unsafe_allow_html=True)
    with st.container(key="controls"):
        rescan = st.button("↻ Rescan", width="stretch", type="primary")
        dark = st.toggle("🌙 Dark mode", key="dark")
        offline = st.toggle("Offline (local test packages only)", key="offline",
                            help="Skip PyPI and npm; only the local test packages are checked")
        budget = st.slider("Alert budget", 1, 10, 5,
                           help="How many High-or-above items alert today; the rest go to "
                                "the digest. Critical items always alert.")
        services = st.multiselect("Services", data.service_names(), placeholder="All services")
        levels = st.multiselect("Levels", data.LEVELS, placeholder="All")
        kinds = st.multiselect("Kind", ["malicious", "suspicious", "vulnerable"],
                               placeholder="All")
        show_dev = st.checkbox("Show dev-only build tools", value=True)
        status = st.empty()

theme = "dark" if dark else "light"
st.markdown(view.css(theme), unsafe_allow_html=True)
top = st.container()                        # top bar and page header
left, middle, right = st.columns([3, 6, 3], gap="medium")

if rescan:
    cached_scan.clear()
with middle:
    with st.spinner("Scanning the company's dependencies (first load checks PyPI and npm)..."):
        scan, scanned_at, took = cached_scan(offline)
status.caption(f"Last scan {scanned_at} ({took:.0f} s)")

items, cfg = data.rescore(scan, budget)
kb = data.kb_status()
hues = tree.service_colours(scan.graph, theme)
shown = data.filter_items(items, services, levels, kinds, show_dev)
by_key = {data.item_key(it): it for it in items}
alerts = [it for it in shown if it.lane == "alert"]
digest = [it for it in shown if it.lane == "digest"]
if st.session_state.get("selected") not in by_key:
    st.session_state.selected = data.item_key(alerts[0]) if alerts else None
selected = by_key.get(st.session_state.selected)

with shell:
    view.sidebar_shell(len(alerts), kb[0])

with top:
    view.topbar(offline, kb[0], scanned_at)
    view.page_header(len(scan.company))
    if not kb[0]:
        st.error("No knowledge base at data/kb.sqlite: KB checks were skipped. "
                 "Run `python -m kb.collect --all` first.")

# Left column: stats, then the ranked alerts
with left:
    with st.container(key="stats"):
        view.stats(items, cfg, len(scan.company), data.package_count(scan), kb)
    with st.container(key="ranked"):
        st.markdown('<div id="alerts"></div>', unsafe_allow_html=True)
        view.card_title(f"Alerts ({len(alerts)})", "Highest score first. Click one to see its "
                                                   "path and details.")
        if not alerts:
            st.caption("Nothing to alert on with these filters.")
        for n, it in enumerate(alerts, 1):
            view.alert_row(it, n, select, data.item_key(it) == st.session_state.selected, theme)

# Middle column: the dependency tree, with the legend over its bottom corner
with middle:
    with st.container(key="treecard"):
        st.markdown('<div id="tree"></div>', unsafe_allow_html=True)
        view.card_title("Dependency tree", "Scroll to zoom, drag to pan. Hover a package for "
                                           "its services.")
        tree_html, tree_height = tree.render(scan.graph, items, selected, show_dev, theme=theme)
        # Our own generated page (labels sanitised in ui/tree.py), not user-supplied HTML.
        st.iframe(tree_html, height=tree_height + 20)
        view.legend(hues, theme)

# Right column: details of the selected item
with right:
    st.markdown('<div id="details"></div>', unsafe_allow_html=True)
    options = list(by_key)
    if not options:
        st.markdown('<div class="empty"><div class="cardtitle">Nothing selected</div>'
                    '<div style="margin-top:8px">No findings yet. Rescan, or clear the '
                    'filters on the left.</div></div>', unsafe_allow_html=True)
    else:
        with st.container(key="details"):
            view.card_title("Details")
            pick = st.selectbox("Item", options, label_visibility="collapsed",
                                index=options.index(st.session_state.selected)
                                if st.session_state.selected in options else 0,
                                format_func=lambda k: f"{view.ICON[by_key[k].level]} "
                                                      f"{by_key[k].level.upper()} · "
                                                      f"{view.label(by_key[k])}")
            if pick != st.session_state.selected:
                st.session_state.selected = pick
                st.rerun()
            view.detail(by_key[pick], data.finding_for(scan, by_key[pick]), hues, theme)

st.markdown('<div id="digest" style="height:12px"></div>', unsafe_allow_html=True)
with st.container(key="digest"):
    view.card_title(f"Digest ({len(digest)})", "Below today's alert budget; review weekly.")
    if digest:
        view.digest(digest)
    else:
        st.caption("Nothing in the digest with these filters.")
