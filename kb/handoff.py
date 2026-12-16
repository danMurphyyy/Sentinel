"""Stage 3 hand-off: every package node with its blast radius, KB hits and Trivy CVEs, for Stage 4.
Run: python -m kb.handoff  (writes data/stage3_handoff.json; reads the KB read-only)"""
import json
from dataclasses import asdict

from kb import ROOT, data_dir, deptree, query
from kb.normalise import normalise_name


def trivy_findings(folder, ecosystem):
    """{(name, version): [{"id", "severity"}]} from the service's saved Trivy report."""
    report = json.loads((folder / "trivy.json").read_text(encoding="utf-8"))
    found = {}
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            key = (normalise_name(ecosystem, v["PkgName"]), v["InstalledVersion"])
            found.setdefault(key, []).append({"id": v["VulnerabilityID"], "severity": v.get("Severity")})
    return found


def build(conn, company_dir):
    company = deptree.load_company(company_dir)
    graph = deptree.build_graph(company)
    trivy = {name: trivy_findings(company_dir / name, s["ecosystem"]) for name, s in company.items()}

    packages = []
    for node, data in graph.nodes(data=True):
        if data["kind"] != "package":
            continue
        ecosystem, name, version = node
        cves = {}
        for svc in data["services"]:
            for finding in trivy[svc].get((name, version), []):
                cves[finding["id"]] = finding
        packages.append({
            "ecosystem": ecosystem, "name": name, "version": version,
            "services": data["services"],
            "environments": data["environments"],
            "max_criticality": data["max_criticality"],
            "paths": {svc: [[n if isinstance(n, str) else f"{n[1]}@{n[2]}" for n in path] for path in paths]
                      for svc, paths in data["paths"].items()},
            "allowed_ranges": {svc: company[svc]["ranges"][name]
                               for svc in data["services"] if name in company[svc]["ranges"]},
            "kb_hits": [asdict(h) for h in query.lookup_package(conn, ecosystem, name, version)],
            "trivy": sorted(cves.values(), key=lambda f: f["id"]),
        })
    return sorted(packages, key=lambda p: (p["ecosystem"], p["name"], p["version"]))


def main():
    conn = query.connect_readonly(data_dir() / "kb.sqlite")
    packages = build(conn, ROOT / "company")
    out = data_dir() / "stage3_handoff.json"
    out.write_text(json.dumps(packages, indent=2))
    print(f"{len(packages)} package nodes -> {out}")
    print(f"  {sum(bool(p['kb_hits']) for p in packages)} with knowledge-base hits, "
          f"{sum(bool(p['trivy']) for p in packages)} with Trivy CVEs")


if __name__ == "__main__":
    main()
