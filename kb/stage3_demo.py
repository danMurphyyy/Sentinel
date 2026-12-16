"""Stage 3 demo: match every package of the simulated company against the knowledge base.
Run: python -m kb.stage3_demo  (reads data/kb.sqlite read-only; makes no network calls)"""
from kb import ROOT, data_dir, deptree, handoff, query


def main():
    conn = query.connect_readonly(data_dir() / "kb.sqlite")
    company = deptree.load_company(ROOT / "company")
    graph = deptree.build_graph(company)

    print("SIMULATED COMPANY: Acme Checkout Ltd does not exist. This shows what a security")
    print("team could see with internal access. SBOMs generated with Syft 1.57.2 (CycloneDX).\n")

    for name, s in company.items():
        info = s["info"]
        print(f"{name}  ({info['criticality']}, {info['environment']}, {info['exposure']})")
        print(f"  {len(s['packages'])} packages, {len(s['edges'][name])} direct, {len(s['dev'])} dev-only")
        trivy = handoff.trivy_findings(ROOT / "company" / name, s["ecosystem"])
        runtime = sum(len(v) for (pkg, _), v in trivy.items() if pkg not in s["dev"])
        print(f"  Trivy: {sum(map(len, trivy.values()))} CVE findings, {runtime} in runtime packages, "
              f"{sum(map(len, trivy.values())) - runtime} in dev-only build tools")
        found = False
        for pkg, version in sorted(s["packages"].items()):
            for hit in query.lookup_package(conn, s["ecosystem"], pkg, version):
                found = True
                cves = [r[0] for r in conn.execute(
                    "SELECT external_id FROM alias_groups WHERE group_id = ? AND external_id LIKE 'CVE-%'",
                    (hit.threat_id,))]
                label = ", ".join(cves) or hit.threat_id
                dev = "  [dev only]" if pkg in s["dev"] else ""
                print(f"  {pkg} {version}  {hit.lane.upper()}  {hit.type}  {label}"
                      f"  confidence {hit.confidence:.2f}  sources: {', '.join(hit.sources)}{dev}")
                node = graph.nodes[(s["ecosystem"], pkg, version)]
                for path in node["paths"][name]:
                    print("     path: " + " -> ".join([path[0]] + [n[1] for n in path[1:]]))
                print(f"     blast radius: {', '.join(node['services'])} (highest: {node['max_criticality']})")
        for pkg, spec in sorted(s["ranges"].items()):
            installed = {h.threat_id for h in query.lookup_package(conn, s["ecosystem"], pkg, s["packages"][pkg])}
            for hit in query.lookup_range(conn, s["ecosystem"], pkg, spec):
                if hit.threat_id not in installed:
                    found = True
                    print(f"  {pkg} allows '{spec}'  EXPOSED ON NEXT INSTALL  {hit.lane.upper()}"
                          f"  {hit.threat_id} affects {hit.matched}  (installed {s['packages'][pkg]} is fine)")
        if not found:
            print("  no knowledge-base threats (malicious or known-exploited), installed or on next install")
        print()

    print("Shared packages (same version in more than one service):")
    for node, data in sorted(graph.nodes(data=True), key=lambda n: str(n[0])):
        if data["kind"] == "package" and len(data["services"]) > 1:
            direct = any(len(path) == 2 for paths in data["paths"].values() for path in paths)
            note = "  <- direct dependency" if direct else ""
            print(f"  {node[1]} {node[2]}: {', '.join(data['services'])} (highest: {data['max_criticality']}){note}")


if __name__ == "__main__":
    main()
