"""Loading for the dashboard, kept free of Streamlit so it can be tested.

scan() is the slow part (registry downloads, KB lookups) and runs once; rescore() is
fast and runs on every widget change. Each call opens its own read-only KB connection,
because Streamlit reruns the page on different threads and SQLite connections can't
be shared across threads.
"""
from datetime import datetime, timezone
from pathlib import Path

from kb import ROOT, data_dir, load_config, query
from detect.pipeline import Detector
from detect.registry import Registries
from risk.report import gather, score_findings

LEVELS = ["critical", "high", "medium", "low"]


def db_path():
    return data_dir() / "kb.sqlite"


def _connect():
    db = db_path()
    return query.connect_readonly(db) if db.exists() else None


def kb_status():
    """(available, verified threat count, watch threat count)."""
    conn = _connect()
    if conn is None:
        return False, 0, 0
    try:
        rows = dict(conn.execute("SELECT lane, COUNT(*) FROM threats GROUP BY lane").fetchall())
        return True, rows.get("verified", 0), rows.get("watch", 0)
    finally:
        conn.close()


def scan(company_dir=None, offline=False, deep=False, now=None):
    company_dir = Path(company_dir or ROOT / "company")
    now = now or datetime.now(timezone.utc)
    conn = _connect()
    registries = Registries(offline=offline)
    try:
        return gather(company_dir, Detector(conn, registries, now=now, deep=deep))
    finally:
        registries.close()
        if conn is not None:
            conn.close()


def rescore(scan_result, budget=None):
    cfg = load_config("risk")
    if budget is not None:
        cfg["alert_budget"] = budget
    conn = _connect()
    try:
        return score_findings(scan_result, conn, cfg), cfg
    finally:
        if conn is not None:
            conn.close()


def item_key(it):
    return f"{it.kind}|{it.ecosystem}:{it.name}@{it.version}|{'installed' if it.installed else 'next'}"


def dev_only(it):
    return bool(it.environments) and all(env == "dev" for env in it.environments.values())


def filter_items(items, services=None, levels=None, kinds=None, show_dev=True):
    out = []
    for it in items:
        if services and not set(it.services) & set(services):
            continue
        if levels and it.level not in levels:
            continue
        if kinds and it.kind not in kinds:
            continue
        if not show_dev and dev_only(it):
            continue
        out.append(it)
    return out


def finding_for(scan_result, it):
    """The Stage 4 finding behind a malicious/suspicious item (for its code evidence)."""
    from kb.normalise import normalise_name
    for f in scan_result.findings:
        d = f.dependency
        if (d.ecosystem, normalise_name(d.ecosystem, d.name), d.version, f.installed) == \
                (it.ecosystem, it.name, it.version, it.installed):
            return f
    return None


def package_count(scan_result):
    return sum(1 for _, d in scan_result.graph.nodes(data=True) if d.get("kind") == "package")


def service_names(company_dir=None):
    """Service names straight from the company folder, so the filters can be drawn
    before the (slow) scan has run."""
    company_dir = Path(company_dir or ROOT / "company")
    return sorted(p.parent.name for p in company_dir.glob("*/service.yaml"))
