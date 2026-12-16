"""Gather Stage 3-4 outputs (slow: registry and KB lookups) and score them (fast)."""
import json
from dataclasses import dataclass, field
from pathlib import Path

from kb import deptree, load_config
from kb.normalise import normalise_name
from detect.deps import read_services
from risk import score


def trivy_cves(folder, ecosystem):
    """{(name, version): [cve dict]} from a service's saved Trivy report, with fix versions."""
    path = Path(folder) / "trivy.json"
    if not path.exists():
        return {}
    report = json.loads(path.read_text(encoding="utf-8"))
    found = {}
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            key = (normalise_name(ecosystem, v["PkgName"]), v["InstalledVersion"])
            found.setdefault(key, {})[v["VulnerabilityID"]] = {
                "id": v["VulnerabilityID"], "severity": v.get("Severity"),
                "fixed": v.get("FixedVersion"), "title": (v.get("Title") or "")[:120]}
    return {k: list(v.values()) for k, v in found.items()}


def load_sandbox(path):
    """Stage 5 verdicts: {"PyPI:colour-utils@1.2.1": "confirmed" | "not_confirmed"}."""
    return json.loads(Path(path).read_text()) if path else {}


@dataclass
class Scan:
    """Everything scoring needs. Built once; re-scored as often as the UI likes."""
    company: dict
    graph: object
    findings: list
    cves: dict = field(default_factory=dict)      # (eco, name, version) -> {cve id: cve}
    kb_hits: dict = field(default_factory=dict)   # (eco, name, version) -> [Hit]


def gather(company_dir, detector):
    folders = sorted(p.parent for p in Path(company_dir).glob("*/service.yaml"))
    company = {f.name: deptree.load_service(f) for f in folders}
    graph = deptree.build_graph(company)
    findings = [f for dep in read_services(folders) for f in detector.check(dep)]

    kb_hits = {}
    for f in findings:
        d = f.dependency
        if f.kb_hits and f.installed:
            kb_hits[(d.ecosystem, normalise_name(d.ecosystem, d.name), d.version)] = f.kb_hits

    cves = {}
    for name, s in company.items():
        for (pkg, version), found in trivy_cves(Path(company_dir) / name, s["ecosystem"]).items():
            merged = cves.setdefault((s["ecosystem"], pkg, version), {})
            for v in found:
                merged[v["id"]] = v
    return Scan(company, graph, findings, cves, kb_hits)


def score_findings(scan, conn, cfg=None, sandbox=None):
    cfg = cfg or load_config("risk")
    sandbox = sandbox or {}
    items, seen = [], set()
    for f in scan.findings:
        d = f.dependency
        node = (d.ecosystem, normalise_name(d.ecosystem, d.name), d.version, f.installed)
        if node in seen:   # same version checked once per allowed range; score it once
            continue
        seen.add(node)
        if f.verdict in ("known_bad", "suspicious", "review"):
            verdict = sandbox.get(f"{d.ecosystem}:{d.name}@{d.version}")
            items.append(score.malicious_item(f, scan.graph, cfg, verdict))

    vulnerable = set(scan.cves) | {k for k, hits in scan.kb_hits.items()
                                   if any(h.lane == "verified" and h.type == "exploited_vuln" for h in hits)}
    for key in sorted(vulnerable):
        items.append(score.vulnerable_item(*key, list(scan.cves.get(key, {}).values()),
                                           scan.kb_hits.get(key, []), conn, scan.graph, cfg))
    return score.finish(items, cfg)


def build(conn, company_dir, detector, sandbox=None, cfg=None):
    scan = gather(company_dir, detector)
    return score_findings(scan, conn, cfg, sandbox), scan.findings
