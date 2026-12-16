"""Streamlit render helpers. Risk colours always come with the level in words, and
service colours always come with the service name. Every colour comes from the active
theme ("light" or "dark"); dark mode has its own steps, not an inverted light mode."""
import html

import streamlit as st

from kb.normalise import defang
from ui.tree import LEVEL_COLOUR, THEMES, wash

ICON = {"critical": "▲", "high": "▲", "medium": "●", "low": "○"}
KIND = {"malicious": "Malicious", "suspicious": "Suspicious", "vulnerable": "Vulnerable"}
BADGE_TEXT = "#191919"   # risk badges are bright in both modes, so their text stays dark

# Page-level colours on top of the tree's THEMES. The accent (controls, header, section
# headings) is blue: never a service and never a risk level.
UI = {
    "light": {"panel": "#f1f6fd", "panel_border": "#cce3fd", "input": "#ffffff",
              "line": "#e3e6ea", "accent": "#257de0", "accent_text": "#0e3d7e",
              "hero": "linear-gradient(100deg, #0e3d7e 0%, #1b64be 55%, #338ced 100%)",
              "hero_sub": "#dbe9fb", "info_bg": "#ebf3fe", "info_text": "#0e3d7e",
              "blue_tiles": [("#1b64be", "#e6f0fd"), ("#257de0", "#ebf3fe"),
                             ("#338ced", "#eef5fe"), ("#519ced", "#f1f7fe")],
              "wash": 0.86},
    # Navy control-plane look: one teal accent; orange and red only mean risk.
    "dark": {"panel": "#0f1a2a", "panel_border": "#1e2a3a", "input": "#0d1626",
             "line": "#1e2a3a", "accent": "#2dd4bf", "accent_text": "#5eead4",
             "hero": "#0f1a2a", "hero_sub": "#8a9bb0", "info_bg": "#0f2a2e",
             "info_text": "#99f6e4",
             "blue_tiles": [("#2dd4bf", "#0f1a2a")] * 4,
             "wash": 0.8},
}
FONT_UI = "Inter, 'Segoe UI', system-ui, sans-serif"
FONT_MONO = "'JetBrains Mono', Consolas, ui-monospace, monospace"


def colours(theme):
    return {**THEMES[theme], **UI[theme]}


def css(theme):
    c = colours(theme)
    base = f"""
:root {{--bg: {c['surface']}; --card: {c['panel']}; --border: {c['panel_border']};
        --text: {c['text']}; --muted: {c['muted']}; --accent: {c['accent']};
        --font-ui: {FONT_UI}; --font-mono: {FONT_MONO}; --radius: 10px; --pad: 16px}}
.stApp, .stApp p, .stApp label, .stApp button {{font-family: var(--font-ui)}}
.path, .tbl, code, pre {{font-family: var(--font-mono) !important}}
.block-container {{padding-top: 3.2rem; padding-bottom: 2rem; max-width: 100%;}}
.hero {{background: {c['hero']}; color: #fff; border-radius: 12px; padding: 16px 22px;
        margin-bottom: 14px; display: flex; align-items: center;
        justify-content: space-between; gap: 16px}}
.hero h1 {{color: #fff !important; font-size: 1.65rem; margin: 0; padding: 0}}
.hero .sub {{color: {c['hero_sub']}; font-size: 0.9rem; margin-top: 2px}}
.hero .sim {{background: rgba(255,255,255,0.14); border: 1px solid rgba(255,255,255,0.5);
             border-radius: 8px; padding: 6px 12px; font-size: 0.82rem; max-width: 420px;
             color: #fff}}
.kpis {{display: grid; grid-template-columns: repeat(8, minmax(0, 1fr)); gap: 10px;
        margin-bottom: 16px}}
.kpi {{border-radius: 10px; padding: 10px 14px; border-left: 6px solid; min-width: 0}}
.kpi .l {{font-size: 0.78rem; color: {c['muted']}; font-weight: 600; text-transform: uppercase;
          letter-spacing: 0.04em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis}}
.kpi .v {{font-size: 1.55rem; font-weight: 700; color: {c['text']}; line-height: 1.25}}
.badge {{display: inline-block; padding: 2px 9px; border-radius: 4px; font-weight: 700;
         font-size: 0.74rem; letter-spacing: 0.03em; color: {BADGE_TEXT};
         border: 1px solid {BADGE_TEXT}}}
.chip {{display: inline-flex; align-items: center; gap: 5px; padding: 1px 9px 1px 7px;
        border-radius: 999px; font-size: 0.74rem; color: {c['text']}; margin: 2px 4px 2px 0;
        white-space: nowrap}}
.chip .dot {{width: 9px; height: 9px; border-radius: 50%; display: inline-block}}
.meta {{color: {c['muted']}; font-size: 0.83rem}}
.section {{color: {c['accent_text']}; font-weight: 700; font-size: 0.8rem;
           text-transform: uppercase; letter-spacing: 0.06em; margin: 14px 0 6px 0;
           border-bottom: 2px solid {c['panel_border']}; padding-bottom: 2px}}
.path {{font-family: ui-monospace, Consolas, monospace; font-size: 0.8rem; margin: 2px 0;
        color: {c['text']}}}
.legend {{display: flex; flex-wrap: wrap; gap: 4px 12px; align-items: center;
          font-size: 0.78rem; color: {c['muted']}; margin-bottom: 6px}}
.legend b {{color: {c['text']}}}
.legend .sw {{width: 12px; height: 12px; display: inline-block; border-radius: 50%;
              vertical-align: -2px; margin-right: 4px; border: 1px solid {c['border']}}}
.metrics {{display: grid; grid-template-columns: 1fr 1fr; gap: 8px}}
.metrics > div {{background: {c['panel']}; border: 1px solid {c['panel_border']};
               border-radius: 8px; padding: 6px 10px}}
.metrics .l {{font-size: 0.75rem; color: {c['muted']}}}
.metrics .v {{font-size: 1.35rem; font-weight: 700; color: {c['text']}}}
.action {{background: {c['info_bg']}; color: {c['info_text']}; border-left: 5px solid
          {c['accent']}; border-radius: 8px; padding: 9px 12px; font-size: 0.9rem;
          margin: 6px 0}}
.tbl {{width: 100%; border-collapse: collapse; font-size: 0.8rem; color: {c['text']}}}
.tbl th {{text-align: left; color: {c['muted']}; font-weight: 600; padding: 5px 6px;
          border-bottom: 2px solid {c['line']}; white-space: nowrap}}
.tbl td {{padding: 5px 6px; border-bottom: 1px solid {c['line']}; vertical-align: top}}
.tbl-wrap {{max-height: 340px; overflow: auto; border: 1px solid {c['line']};
            border-radius: 8px}}
.ico {{font-family: 'Material Symbols Rounded'; font-size: 18px; line-height: 1;
        font-weight: normal; font-style: normal; color: var(--muted)}}
[data-testid="stHeader"] {{background: transparent !important}}
[data-testid="stSidebar"] {{width: 248px !important; min-width: 248px !important;
                            background: {c['panel']} !important;
                            border-right: 1px solid var(--border)}}
.brand {{display: flex; gap: 12px; align-items: center; margin-bottom: 6px}}
.brand .tile {{width: 38px; height: 38px; border-radius: 10px; border: 1px solid var(--accent);
               background: {wash(c['accent'], 0.8, theme)}; display: flex;
               align-items: center; justify-content: center}}
.brand .tile i {{width: 12px; height: 12px; border-radius: 50%; background: var(--accent)}}
.brand b {{color: var(--text); letter-spacing: 0.04em}}
.brand small, .navgroup, .eyebrow, .topbar .where {{display: block; color: var(--muted);
        text-transform: uppercase; letter-spacing: 0.1em; font-size: 0.7rem}}
.navgroup {{margin: 18px 0 6px 4px}}
a.nav, div.nav {{display: flex; align-items: center; gap: 10px; padding: 7px 10px;
                 border-radius: 8px; border: 1px solid transparent; font-size: 0.9rem;
                 color: var(--text) !important; text-decoration: none !important}}
a.nav:hover {{background: {wash(c['accent'], 0.92, theme)}}}
a.nav.on {{background: {wash(c['accent'], 0.86, theme)}; border-color: {wash(c['accent'], 0.5, theme)}}}
.nav.on .ico {{color: var(--accent)}}
.nav .dot {{margin-left: auto; width: 6px; height: 6px; border-radius: 50%;
            background: var(--accent)}}
.topbar {{display: flex; justify-content: space-between; align-items: center;
           border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 26px}}
.topbar .where {{display: flex; gap: 10px; align-items: center; font-size: 0.78rem}}
.pill {{display: inline-flex; align-items: center; gap: 6px; border-radius: 999px;
        padding: 3px 12px; margin-left: 8px; font-size: 0.78rem; color: {c['accent_text']};
        border: 1px solid {wash(c['accent'], 0.45, theme)};
        background: {wash(c['accent'], 0.88, theme)}}}
.pill.warn {{color: {LEVEL_COLOUR['high']}; border-color: {LEVEL_COLOUR['high']};
             background: transparent}}
.pill .d {{width: 6px; height: 6px; border-radius: 50%; background: currentColor}}
.ptitle {{display: flex; gap: 12px; align-items: center; font-size: 1.75rem;
          font-weight: 600; color: var(--text); margin: 4px 0 6px}}
.ptitle .ico {{color: var(--accent); font-size: 30px}}
.pdesc {{color: var(--muted); max-width: 900px; font-size: 0.95rem; margin-bottom: 18px}}
.st-key-stats, .st-key-ranked, .st-key-treecard, .st-key-details, .st-key-digest
  {{background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 18px 20px}}
.cardtitle {{font-size: 0.8rem; font-weight: 600; letter-spacing: 0.1em;
             text-transform: uppercase; color: var(--text)}}
.cardsub {{font-size: 0.8rem; color: var(--muted); margin: 2px 0 6px}}
.srow {{display: flex; justify-content: space-between; align-items: center;
        padding: 9px 0; border-bottom: 1px solid var(--border); font-size: 0.85rem;
        color: var(--muted)}}
.srow:last-child {{border-bottom: none}}
.srow b {{font-family: var(--font-mono); color: var(--text); font-weight: 500}}
.srow .sw {{width: 8px; height: 8px; border-radius: 50%; display: inline-block;
            margin-right: 8px}}
.st-key-ranked button {{justify-content: flex-start; background: transparent;
                        border: 1px solid transparent; padding: 4px 8px; min-height: 0}}
.st-key-ranked button p {{white-space: pre; font-family: var(--font-mono) !important;
                          font-size: 0.8rem; color: var(--text)}}
.st-key-ranked button:hover {{background: {wash(c['accent'], 0.92, theme)}}}
.empty {{border: 1px dashed var(--border); border-radius: 12px; padding: 18px 20px;
         color: var(--muted); font-size: 0.88rem}}
.st-key-treecard {{position: relative}}
.st-key-treecard [data-testid="stElementContainer"]:has(.legend-box)
  {{position: absolute; right: 30px; bottom: 74px; width: auto !important; z-index: 3}}
.legend-box {{background: {c['surface']}; border: 1px solid var(--border); border-radius: 8px;
              padding: 10px 12px; max-width: 250px; font-size: 0.75rem; color: var(--muted)}}
.legend-box .row {{display: flex; align-items: center; gap: 7px; margin: 3px 0}}
.legend-box .sw {{width: 9px; height: 9px; border-radius: 50%; display: inline-block}}
.legend-box .chip {{font-size: 0.7rem}}
"""
    if theme == "dark":
        # Streamlit's own widgets: its theme is fixed at startup, so recolour them here.
        base += f"""
.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"], [data-testid="stHeader"],
[data-testid="stBottomBlockContainer"] {{background: {c['surface']} !important;
                                         color: {c['text']}}}
.stApp h1, .stApp h2, .stApp h3, .stApp h4 {{color: {c['text']}}}
[data-testid="stMarkdownContainer"] p, [data-testid="stMarkdownContainer"] li,
[data-testid="stWidgetLabel"] p, [data-testid="stWidgetLabel"] label,
[data-testid="stCheckbox"] p, [data-testid="stToggle"] p,
[data-testid="stExpander"] summary p {{color: {c['text']}}}
[data-testid="stCaptionContainer"], [data-testid="stSpinner"] p {{color: {c['muted']} !important}}
[data-testid="stHeader"] button svg, [data-testid="stToolbar"] * {{color: {c['text']} !important}}
[data-testid="stMultiSelect"] [role="group"], [data-testid="stSelectbox"] [role="group"]
  {{background: {c['input']} !important; border-color: {c['panel_border']} !important}}
[data-testid="stMultiSelect"] input, [data-testid="stSelectbox"] input,
[data-testid="stMultiSelect"] [role="group"] *, [data-testid="stSelectbox"] [role="group"] *
  {{color: {c['text']} !important}}
[data-testid="stMultiSelect"] input::placeholder {{color: {c['muted']} !important}}
[role="listbox"], [role="option"], [data-testid="stSelectboxVirtualDropdown"]
  {{background: {c['input']} !important; color: {c['text']} !important}}
[role="option"]:hover, [role="option"][data-focused] {{background: {c['panel']} !important}}
[data-testid="stExpander"] details {{background: {c['panel']};
                                     border-color: {c['panel_border']} !important}}
[data-testid="stExpander"] summary svg {{color: {c['text']}}}
[data-testid="stCode"] pre, [data-testid="stCode"] code,
.stCode pre {{background: {c['input']} !important; color: {c['text']} !important}}
.stApp button[kind="primary"] {{background: {c['accent']}; color: {c['surface']};
                                border-color: {c['accent']}}}
.stApp button[kind="secondary"] {{background: {c['input']}; color: {c['text']};
                                  border-color: {c['panel_border']}}}
.stApp button[kind="secondary"]:disabled {{color: {c['muted']}}}
[data-testid="stSliderThumbValue"], [data-testid="stSliderTickBarMin"],
[data-testid="stSliderTickBarMax"] {{color: {c['text']}}}
[data-testid="stAlertContainer"] {{color: {c['text']}}}
hr {{border-color: {c['line']} !important}}
[data-testid="stCheckbox"]:has(input[role="switch"]:not(:checked)) label > span + div
  {{background: #55595f !important}}
[data-testid="stTooltipIcon"] svg {{color: {c['muted']} !important; opacity: 1 !important}}
"""
    return f"<style>{base}</style>"


def badge(level):
    colour = LEVEL_COLOUR.get(level, "#9c9c9c")
    return (f'<span class="badge" style="background:{colour}">'
            f'{ICON.get(level, "")} {html.escape(level.upper())}</span>')


def chip(service, hues, theme):
    colour = hues.get(service, "#8a8a8a")
    return (f'<span class="chip" style="background:{wash(colour, 0.8, theme)}">'
            f'<span class="dot" style="background:{colour}"></span>{html.escape(service)}</span>')


def section(title):
    st.markdown(f'<div class="section">{html.escape(title)}</div>', unsafe_allow_html=True)


def table(rows):
    if not rows:
        return ""
    head = "".join(f"<th>{html.escape(str(k))}</th>" for k in rows[0])
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in r.values())
                   + "</tr>" for r in rows)
    return f'<div class="tbl-wrap"><table class="tbl"><tr>{head}</tr>{body}</table></div>'


def label(it):
    nxt = "" if it.installed else " (next install)"
    return f"{it.name} {it.version}{nxt}"


NAV = [("Monitor", [("Overview", "space_dashboard", "#overview"),
                     ("Alerts", "notifications", "#alerts"),
                     ("Dependency tree", "account_tree", "#tree"),
                     ("Details", "info", "#details"),
                     ("Digest", "inbox", "#digest")]),
       ("System", [("Settings", "tune", "#settings")])]


def html_block(text):
    st.markdown(text, unsafe_allow_html=True)


def sidebar_shell(n_alerts, kb_ok):
    """Logo block and grouped nav: anchor links to the page's sections."""
    out = ['<div class="brand"><div class="tile"><i></i></div><div><b>SENTINEL</b>'
           '<small>Dependency risk monitor</small></div></div>']
    dots = {"Alerts": n_alerts > 0, "Overview": True}
    for group, items in NAV:
        out.append(f'<div class="navgroup">{group}</div>')
        for name, icon, href in items:
            on = " on" if name == "Overview" else ""
            dot = '<span class="dot"></span>' if dots.get(name) else ""
            out.append(f'<a class="nav{on}" href="{href}" target="_self">'
                       f'<span class="ico">{icon}</span>{name}{dot}</a>')
    dot = '<span class="dot"></span>' if kb_ok else ""
    out.append(f'<div class="nav"><span class="ico">database</span>Knowledge base{dot}</div>')
    html_block("".join(out))


def topbar(offline, kb_ok, scanned_at):
    live = ('<span class="pill warn"><span class="d"></span>offline</span>' if offline
            else '<span class="pill"><span class="ico" style="color:inherit;font-size:15px">'
                 'monitoring</span>live</span>')
    state = ('<span class="pill"><span class="d"></span>system nominal</span>' if kb_ok
             else '<span class="pill warn"><span class="d"></span>no knowledge base</span>')
    html_block(f'<div class="topbar" id="overview"><div class="where"><span class="ico">'
               f'sensors</span>Control plane · last scan {scanned_at}</div>'
               f'<div>{live}{state}</div></div>')


def page_header(n_services):
    html_block('<div class="eyebrow">Sentinel · supply-chain monitor</div>'
               '<div class="ptitle"><span class="ico">account_tree</span>Dependency risk</div>'
               f'<div class="pdesc">Every package across Acme Checkout Ltd\'s {n_services} '
               'services, ranked by confidence × severity × exposure. Click an alert to see '
               'its path through the tree. <b>Simulated company:</b> Acme Checkout Ltd does '
               'not exist; this shows what a security team could see with internal '
               'access.</div>')


def card_title(title, sub=""):
    sub = f'<div class="cardsub">{html.escape(sub)}</div>' if sub else ""
    html_block(f'<div class="cardtitle">{html.escape(title)}</div>{sub}')


def stats(items, cfg, n_services, n_packages, kb):
    """Stats card: label on the left, monospace value on the right."""
    available, verified, _ = kb
    alerts = sum(it.lane == "alert" for it in items)
    rows = [(f'<span class="sw" style="background:{LEVEL_COLOUR[lvl]}"></span>{lvl.title()}',
             sum(it.level == lvl for it in items))
            for lvl in ["critical", "high", "medium", "low"]]
    rows += [("Alerts today", f"{alerts} / {cfg['alert_budget']}"),
             ("Services", n_services), ("Packages", n_packages),
             ("KB verified threats", f"{verified:,}" if available else "none")]
    card_title("Stats")
    html_block("".join(f'<div class="srow"><span>{lab}</span><b>{html.escape(str(val))}</b>'
                       "</div>" for lab, val in rows))


def alert_row(it, n, on_select, selected, theme):
    """One ranked alert: monospace name on the left, score on the right."""
    c = colours(theme)
    name = f"{it.name} {it.version}"
    name = name if len(name) <= 22 else name[:21] + "…"
    key = f"sel-{n}-{it.name}"
    if selected:
        html_block(f"<style>.st-key-{key} button {{background: "
                   f"{wash(c['accent'], 0.86, theme)} !important; border-color: "
                   f"{wash(c['accent'], 0.5, theme)} !important}}</style>")
    st.button(f"{ICON[it.level]} {name:<22} {it.score:.2f}", key=key, on_click=on_select,
              args=(it,), type="tertiary", width="stretch",
              help=f"{it.level.upper()} · {KIND.get(it.kind, it.kind)} · {it.title}")


def legend(hues, theme):
    risk = "".join(f'<div class="row"><span class="sw" style="background:{LEVEL_COLOUR[l]}">'
                   f'</span>{l}</div>' for l in ["critical", "high", "medium", "low"])
    svc = "".join(chip(s, hues, theme) for s in hues)
    html_block(f'<div class="legend-box"><div class="cardtitle" style="font-size:0.7rem;'
               f'color:var(--muted)">Legend</div>{risk}<div style="margin-top:6px">{svc}</div>'
               '<div style="margin-top:6px">◆ shared · dashed = dev-only · thick = selected '
               'path</div></div>')


def detail(it, finding, hues, theme):
    c = colours(theme)
    colour = LEVEL_COLOUR.get(it.level, "#9c9c9c")
    st.markdown(f"<div style='border-top: 6px solid {colour}; "
                f"background:{wash(colour, c['wash'] + 0.06, theme)};"
                f" border-radius: 8px; padding: 10px 12px; margin-bottom: 8px'>"
                f"{badge(it.level)} &nbsp;<b style='font-size:1.1rem'>{html.escape(label(it))}</b>"
                f"<div class='meta'>{it.ecosystem} · {KIND.get(it.kind, it.kind)}</div>"
                f"<div style='margin-top:4px'>{html.escape(it.title)}</div>"
                + "".join(chip(s, hues, theme) for s in it.services) + "</div>",
                unsafe_allow_html=True)
    if it.action:
        st.markdown(f"<div class='action'><b>Suggested first action:</b> "
                    f"{html.escape(it.action)}</div>", unsafe_allow_html=True)

    section("Score = confidence × severity × exposure")
    st.markdown("<div class='metrics'>" + "".join(
        f"<div><div class='l'>{k}</div><div class='v'>{v:.2f}</div></div>"
        for k, v in [("Confidence", it.confidence), ("Severity", it.severity),
                     ("Exposure", it.exposure), ("Score", it.score)]) + "</div>",
        unsafe_allow_html=True)

    section("Why")
    st.markdown(f"<div style='font-size:0.88rem'>{html.escape(it.why)}</div>"
                f"<div class='meta' style='margin-top:4px'><b>Main uncertainty:</b> "
                f"{html.escape(it.uncertainty)}</div>", unsafe_allow_html=True)

    section("Where it sits")
    for svc, paths in it.paths.items():
        env = it.environments.get(svc, "")
        env = "dev-only build tool" if env == "dev" else env
        st.markdown(chip(svc, hues, theme) + f"<span class='meta'>{html.escape(env)}</span>"
                    + "".join(f"<div class='path'>{html.escape(' → '.join(p))}</div>"
                              for p in paths), unsafe_allow_html=True)
    if it.connected_nodes:
        st.markdown(f"<div class='meta'>{it.connected_nodes} nodes depend on it, directly or "
                    "indirectly</div>", unsafe_allow_html=True)

    if it.sources:
        section("Sources")
        st.markdown(f"<div style='font-size:0.88rem'>{html.escape(', '.join(it.sources))}</div>",
                    unsafe_allow_html=True)
    if it.iocs:
        section("Indicators in the code (defanged)")
        st.code("\n".join(defang(i) for i in it.iocs), language=None)

    if it.cves:
        section(f"Vulnerabilities ({len(it.cves)}, exploited first)")
        st.markdown(table([{"CVE": v["id"], "Severity": v.get("severity") or "",
                            "KEV": "exploited" if v.get("exploited") else "",
                            "Fixed in": v.get("fixed") or ""} for v in it.cves]),
                    unsafe_allow_html=True)

    if finding is not None and finding.signals:
        section("Stage 4 signals (weight; code evidence)")
        for sig in sorted(finding.signals, key=lambda s: -s.weight):
            with st.expander(f"{sig.weight:.2f} · {sig.kind}"):
                st.write(sig.detail)
                if sig.evidence:
                    st.code("\n".join(str(e) for e in sig.evidence[:6]), language=None)


def digest(items):
    st.markdown(table([{"Level": f"{ICON[it.level]} {it.level}", "Score": f"{it.score:.2f}",
                        "Kind": it.kind, "Package": f"{it.ecosystem}:{label(it)}",
                        "Title": it.title, "Services": ", ".join(it.services)}
                       for it in items]), unsafe_allow_html=True)
