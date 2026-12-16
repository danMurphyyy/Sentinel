"""Stage 6 risk scoring."""
import sqlite3
from datetime import datetime, timezone

import networkx as nx
import pytest

from kb import ROOT, load_config
from kb.query import Hit
from detect.models import Dependency, Finding, Signal
from detect.pipeline import Detector
from detect.registry import Registries
from risk import score
from risk.report import build

CFG = load_config("risk")
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


def graph(*packages):
    """packages: (name, version, {service: env}). Services: pay (critical, internet), web (high, internet)."""
    g = nx.DiGraph()
    g.add_node("pay", kind="service", criticality="critical", environment="production", exposure="internet")
    g.add_node("web", kind="service", criticality="high", environment="production", exposure="internet")
    for name, version, envs in packages:
        node = ("npm", name, version)
        g.add_node(node, kind="package", services=sorted(envs), environments=envs,
                   paths={s: [[s, node]] for s in envs}, max_criticality="critical")
        for s in envs:
            g.add_edge(s, node)
    return g


def suspicious_finding(name="evil", version="1.0.1", caps=("env_harvest", "network"), score_=1.0):
    f = Finding(Dependency("npm", name, version), capabilities=list(caps), verdict="suspicious",
                score=score_)
    f.signals = [Signal("history", "exfil_pattern", 0.8, "reads secrets and can send them")]
    return f


def test_malicious_build_tool_stays_serious_but_vulnerable_one_does_not():
    g = graph(("evil", "1.0.1", {"web": "dev"}), ("old", "1.0.0", {"web": "dev"}))
    bad = score.malicious_item(suspicious_finding(), g, CFG)
    vuln = score.vulnerable_item("npm", "old", "1.0.0", [{"id": "CVE-1", "severity": "HIGH"}],
                                 [], None, g, CFG)
    items = score.finish([bad, vuln], CFG)
    assert bad.level == "high" and vuln.level == "low"
    assert "dev-only build tool" in bad.why
    assert items[0] is bad


def test_sandbox_verdict_moves_confidence_both_ways():
    g = graph(("evil", "1.0.1", {"pay": "production"}))
    static = score.malicious_item(suspicious_finding(), g, CFG)
    confirmed = score.malicious_item(suspicious_finding(), g, CFG, "confirmed")
    cleared = score.malicious_item(suspicious_finding(), g, CFG, "not_confirmed")
    assert cleared.confidence < static.confidence < confirmed.confidence
    assert confirmed.kind == "malicious" and static.kind == "suspicious"
    score.finish([static, confirmed, cleared], CFG)
    assert confirmed.level == "critical"


def test_exploited_cve_takes_kb_confidence_and_severity_floor():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE alias_groups (external_id TEXT, group_id TEXT);
        CREATE TABLE vulnerabilities (cve TEXT, kev_date_added TEXT, ransomware_use INT, exploited INT);
        INSERT INTO alias_groups VALUES ('CVE-9', 'GHSA-x');
        INSERT INTO vulnerabilities VALUES ('CVE-9', '2026-11-01', 0, 1);""")
    hit = Hit("GHSA-x", None, "exploited_vuln", "verified", 0.84, 0.8, ["cisa_kev", "osv_mal"], "<2")
    g = graph(("lib", "1.0.0", {"pay": "production"}))
    item = score.vulnerable_item("npm", "lib", "1.0.0", [{"id": "CVE-9", "severity": "MEDIUM"}],
                                 [hit], conn, g, CFG)
    score.finish([item], CFG)
    assert item.confidence == 0.84 and item.severity == CFG["severity"]["exploited_floor"]
    assert item.level == "critical" and item.cves[0]["exploited"]
    assert "CISA KEV" in item.title


def test_breadth_and_next_install_change_exposure():
    g = graph(("lib", "1.0.0", {"web": "production"}), ("both", "1.0.0", {"web": "production", "pay": "production"}))
    one = score.exposure(g, g.nodes[("npm", "lib", "1.0.0")], "vulnerable", CFG)
    two = score.exposure(g, g.nodes[("npm", "both", "1.0.0")], "vulnerable", CFG)
    later = score.exposure(g, g.nodes[("npm", "lib", "1.0.0")], "vulnerable", CFG, installed=False)
    assert two > one > later


def test_alert_budget_with_critical_override():
    cfg = {**CFG, "alert_budget": 2}
    items = [score.RiskItem("npm", f"p{i}", "1", "vulnerable", "", 1.0, 0.5, 1.0) for i in range(4)]
    items.append(score.RiskItem("npm", "crit", "1", "vulnerable", "", 1.0, 1.0, 1.0))
    items.append(score.RiskItem("npm", "crit2", "1", "vulnerable", "", 1.0, 0.95, 1.0))
    items.append(score.RiskItem("npm", "crit3", "1", "vulnerable", "", 1.0, 0.9, 1.0))
    score.finish(items, cfg)
    alerts = [it.name for it in items if it.lane == "alert"]
    assert alerts == ["crit", "crit2", "crit3"]   # criticals alert past the budget
    assert all(it.lane == "digest" for it in items if it.level == "high")


def test_whole_company_offline():
    regs = Registries(offline=True)
    items, _ = build(None, ROOT / "company", Detector(None, regs, now=NOW), cfg=CFG)
    by_name = {it.name: it for it in items}
    colour = by_name["colour-utils"]
    assert colour.kind == "suspicious" and colour.lane == "alert"
    assert colour.paths == {"internal-analytics": [["internal-analytics", "colour-utils@1.2.1"]],
                            "payment-api": [["payment-api", "colour-utils@1.2.1"]]}
    # Customer dashboard CVEs are all in dev-only build tools: none alert.
    dash = [it for it in items if it.services == ["customer-dashboard"]]
    assert dash and all(it.level == "low" for it in dash)
    assert sum(it.lane == "alert" for it in items) <= CFG["alert_budget"] + sum(
        it.level == "critical" for it in items)
    starlette = by_name["starlette"]
    assert starlette.paths["payment-api"][0] == ["payment-api", "fastapi@0.115.6", "starlette@0.41.3"]


def test_sandbox_confirmed_item_says_remove_not_review():
    g = graph(("evil", "1.0.1", {"pay": "production"}))
    f = suspicious_finding()
    f.previous_version = "1.0.0"
    assert score.malicious_item(f, g, CFG).action.startswith("have someone read")
    confirmed = score.malicious_item(f, g, CFG, "confirmed")
    assert confirmed.action.startswith("remove evil 1.0.1 and rotate")
    assert confirmed.action.endswith("pin to 1.0.0")
