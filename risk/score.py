"""Stage 6: turn Stage 4 findings, Trivy CVEs and the Stage 3 graph into ranked risk items.

One item per package version and kind (malicious/suspicious, or vulnerable), so one
upgrade or removal closes one item. score = confidence x severity x exposure.
"""
from dataclasses import asdict, dataclass, field

import networkx as nx

from kb.normalise import normalise_name

LEVELS = ["low", "medium", "high", "critical"]
STEALS = {"env_harvest", "credential_file_read", "crypto_wallet"}
REMOTE = {"install_network", "url_dependency"}
HIDDEN = {"obfuscation", "dynamic_exec", "process_spawn", "binary", "local_llm"}


@dataclass
class RiskItem:
    ecosystem: str
    name: str
    version: str
    kind: str                  # malicious | suspicious | vulnerable
    title: str
    confidence: float
    severity: float
    exposure: float
    score: float = 0.0
    level: str = "low"
    lane: str = "digest"       # alert | digest
    installed: bool = True
    why: str = ""              # one line, for the analyst
    uncertainty: str = ""      # the main thing we don't know
    services: list[str] = field(default_factory=list)
    environments: dict = field(default_factory=dict)
    paths: dict = field(default_factory=dict)
    connected_nodes: int = 0   # shown in the summary only, never used in the level
    sources: list[str] = field(default_factory=list)
    cves: list[dict] = field(default_factory=list)
    signals: list[dict] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)
    action: str = ""            # suggested first step for whoever picks this up

    def to_dict(self):
        return asdict(self)


# Exposure

def node_context(graph, ecosystem, name, version):
    """Services, environments and paths for a package version. A version that is not
    installed yet (next install) borrows the context of the installed version."""
    name = normalise_name(ecosystem, name)
    node = (ecosystem, name, version)
    if node not in graph:
        node = next((n for n in graph if isinstance(n, tuple) and n[:2] == (ecosystem, name)), None)
    if node is None:
        return None, {}
    return node, graph.nodes[node]


def exposure(graph, data, kind, cfg, installed=True):
    e = cfg["exposure"]
    env_w = e["environment"]["malicious" if kind != "vulnerable" else "vulnerability"]
    weights = []
    for svc in data.get("services", []):
        s = graph.nodes[svc]
        weights.append(e["criticality"][s["criticality"]] * e["network"][s["exposure"]]
                       * env_w.get(data["environments"][svc], 1.0))
    if not weights:
        return 0.0
    value = min(1.0, max(weights) + e["breadth_per_extra_service"] * (len(weights) - 1))
    return value * (1.0 if installed else e["not_installed_factor"])


def where(graph, data):
    parts = []
    for svc in data.get("services", []):
        s = graph.nodes[svc]
        env = data["environments"][svc]
        env_text = "dev-only build tool" if env == "dev" else env
        parts.append(f"{svc} ({s['criticality']}, {s['exposure']}, {env_text})")
    return ", ".join(parts)


# Malicious / suspicious (from Stage 4)

def malicious_item(f, graph, cfg, sandbox_verdict=None):
    c, s = cfg["confidence"], cfg["severity"]
    d = f.dependency
    caps = set(f.capabilities)
    kinds = {sig.kind for sig in f.signals}
    verified_hits = [h for h in f.kb_hits if h.lane == "verified"]
    ioc_verified = any(sig.kind == "ioc_match" and sig.weight >= 0.9 for sig in f.signals)

    if f.verdict == "known_bad":
        kind, conf, sev = "malicious", max(h.confidence for h in verified_hits), s["known_malicious"]
        title = f"Known malicious package: {verified_hits[0].name or verified_hits[0].threat_id}"
        uncertainty = f"relies on the knowledge base ({', '.join(verified_hits[0].sources)})"
    else:
        kind = "suspicious"
        conf = min(c["suspicious_static_cap"], f.score * c["suspicious_from_detection_score"])
        if ioc_verified:
            conf = max(conf, c["verified_ioc_match"])
        if (caps & STEALS) or "exfil_pattern" in kinds:
            sev, what = s["steals_secrets"], "reads secrets and can send them out"
        elif caps & REMOTE:
            sev, what = s["remote_code_at_install"], "fetches or runs remote code at install"
        elif caps & HIDDEN:
            sev, what = s["hidden_or_dynamic_code"], "hidden or dynamically executed code"
        else:
            sev, what = s["other_suspicious"], "unusual changes"
        title = f"Suspicious release: {what}"
        uncertainty = "static analysis only; not yet run in the sandbox"
        if sandbox_verdict == "confirmed":
            conf, kind = c["sandbox_confirmed"], "malicious"
            title = f"Confirmed malicious in sandbox: {what}"
            uncertainty = "confirmed in the sandbox; not yet reported by any public source"
        elif sandbox_verdict == "not_confirmed":
            conf *= c["sandbox_not_confirmed_factor"]
            uncertainty = ("sandbox saw nothing, but payloads can wait for a trigger "
                           "the sandbox did not reproduce")

    node, data = node_context(graph, d.ecosystem, d.name, d.version)
    item = RiskItem(d.ecosystem, normalise_name(d.ecosystem, d.name), d.version, kind, title,
                    conf, sev, exposure(graph, data, kind, cfg, f.installed), installed=f.installed,
                    uncertainty=uncertainty, iocs=list(f.iocs),
                    sources=[src for h in verified_hits for src in h.sources],
                    signals=[{"kind": sig.kind, "weight": sig.weight, "detail": sig.detail}
                             for sig in f.signals])
    _place(item, graph, node, data)
    item.action = malicious_action(f, confirmed=kind == "malicious")
    top = ", ".join(sig.kind.split(":")[-1] for sig in f.signals[:3])
    item.why = (f"{title.split(': ', 1)[-1]} ({top or 'KB match'}) in {where(graph, data)}"
                if data else title)
    return item


# Vulnerabilities (Trivy + KB exploitation data)

def exploited_cves(conn, hits):
    """CVE -> (kev date, ransomware use) for verified KB hits, read-only."""
    out = {}
    if conn is None:
        return out
    for h in hits:
        if h.lane != "verified":
            continue
        rows = conn.execute(
            """SELECT v.cve, v.kev_date_added, v.ransomware_use FROM alias_groups a
               JOIN vulnerabilities v ON v.cve = a.external_id
               WHERE a.group_id = ? AND v.exploited = 1""", (h.threat_id,)).fetchall()
        for r in rows:
            out[r["cve"]] = {"kev_date_added": r["kev_date_added"],
                             "ransomware": bool(r["ransomware_use"]), "kb": h}
    return out


def vulnerable_item(ecosystem, name, version, cves, kb_hits, conn, graph, cfg):
    c, s = cfg["confidence"], cfg["severity"]
    exploited = exploited_cves(conn, kb_hits)
    cves = {v["id"]: dict(v) for v in cves}
    for cve, info in exploited.items():   # KEV CVEs Trivy did not list still count
        cves.setdefault(cve, {"id": cve, "severity": "UNKNOWN"})
    sev, conf = 0.0, c["cve_unexploited"]
    for cve, v in cves.items():
        v_sev = s["cve"].get((v.get("severity") or "UNKNOWN").upper(), s["cve"]["UNKNOWN"])
        if cve in exploited:
            v["exploited"] = True
            v["kev_date_added"] = exploited[cve]["kev_date_added"]
            v_sev = max(v_sev, s["ransomware"] if exploited[cve]["ransomware"] else s["exploited_floor"])
            conf = max(conf, exploited[cve]["kb"].confidence)
        v["score"] = v_sev
        sev = max(sev, v_sev)
    serious = sum(1 for v in cves.values() if v["score"] >= s["cve"]["HIGH"])
    sev = min(1.0, sev + s["extra_per_serious_cve"] * max(0, serious - 1))
    ordered = sorted(cves.values(), key=lambda v: (not v.get("exploited"), -v["score"], v["id"]))

    node, data = node_context(graph, ecosystem, name, version)
    item = RiskItem(ecosystem, name, version, "vulnerable", "", conf, sev,
                    exposure(graph, data, "vulnerable", cfg), cves=ordered,
                    sources=sorted({src for e in exploited.values() for src in e["kb"].sources}))
    _place(item, graph, node, data)
    worst = ordered[0]
    n_exp = sum(1 for v in ordered if v.get("exploited"))
    if n_exp:
        item.title = f"Exploited vulnerability {worst['id']} (CISA KEV)"
        item.uncertainty = "whether the vulnerable code path is reachable from this service"
    else:
        item.title = f"{len(ordered)} known CVE{'s' * (len(ordered) > 1)}, worst {worst.get('severity')}"
        item.uncertainty = "no evidence of exploitation in the wild; reachability not checked"
    fixes = [v.get("fixed") for v in ordered if v.get("fixed")]
    fix_text = f"; fixed in {max(fixes, key=_vkey)}" if fixes else ""
    more = f" ({len(ordered)} CVEs in total)" if n_exp and len(ordered) > 1 else ""
    item.why = f"{item.title}{more} in {where(graph, data)}{fix_text}" if data else item.title
    item.action = (f"upgrade {name} to {max(fixes, key=_vkey)} or later" if fixes
                   else f"no fixed version yet: check whether {name} is reachable, or replace it")
    return item


def malicious_action(f, confirmed=False):
    """Rule-based first step. Slow drift means the previous release is suspect too, so
    fall back to the long-term baseline."""
    d = f.dependency
    if not f.installed:
        return (f"pin {d.name} to the installed version so the next install cannot pull "
                f"{d.version}, until it is cleared")
    drift = any(sig.kind == "slow_drift" for sig in f.signals)
    safe = f.baseline_version if drift else (f.previous_version or f.baseline_version)
    if f.verdict == "known_bad" or confirmed:   # known bad, or confirmed in the sandbox
        step = f"remove {d.name} {d.version} and rotate any secrets the build could read"
    else:
        step = f"have someone read the flagged code in {d.name} {d.version} before the next build"
    return f"{step}; pin to {safe}" if safe else step


def _vkey(v):
    import re
    return tuple(int(n) for n in re.findall(r"\d+", v))


def _place(item, graph, node, data):
    item.services = list(data.get("services", []))
    item.environments = dict(data.get("environments", {}))
    item.paths = {svc: [[n if isinstance(n, str) else f"{n[1]}@{n[2]}" for n in p] for p in paths]
                  for svc, paths in data.get("paths", {}).items()}
    item.connected_nodes = len(nx.ancestors(graph, node)) if node is not None else 0


# Ranking and the alert budget

def finish(items, cfg):
    for it in items:
        it.score = round(it.confidence * it.severity * it.exposure, 3)
        it.level = next((lvl for lvl in ("critical", "high", "medium")
                         if it.score >= cfg["levels"][lvl]), "low")
    items.sort(key=lambda it: (-LEVELS.index(it.level), -it.score, it.name))
    budget = cfg["alert_budget"]
    min_level = LEVELS.index(cfg["alert_min_level"])
    used = 0
    for it in items:
        eligible = LEVELS.index(it.level) >= min_level
        forced = it.level == "critical" and cfg["critical_always_alerts"]
        if eligible and (used < budget or forced):
            it.lane = "alert"
            used += 1
    return items
