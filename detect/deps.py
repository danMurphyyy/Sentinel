"""Stage 3 -> Stage 4 hand-off: package nodes from kb.deptree's graph -> Dependency list.

Packages, services and direct/transitive come from the graph. Allowed ranges are read
raw from each service's manifest (requirements.in / package.json), because Stage 4
checks them with PEP 440 and npm semver rules, not the KB's normalised spec format.
"""
import json
import re
from pathlib import Path

from kb import deptree
from kb.normalise import normalise_name
from detect.models import Dependency

REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")


def raw_ranges(folder, info, ecosystem):
    path = Path(folder) / info["manifest"]
    if ecosystem == "npm":
        manifest = json.loads(path.read_text())
        return {normalise_name("npm", n): r for n, r in
                {**manifest.get("devDependencies", {}), **manifest.get("dependencies", {})}.items()}
    ranges = {}
    for line in path.read_text().splitlines():
        m = REQ.match(line)
        if m and not line.lstrip().startswith(("#", "-")):
            ranges[normalise_name("PyPI", m.group(1))] = m.group(2).strip() or None
    return ranges


def read_services(folders):
    """One Dependency per (package version, allowed range), listing the services that use it."""
    folders = [Path(f) for f in folders]
    company = {f.name: deptree.load_service(f) for f in folders}
    graph = deptree.build_graph(company)
    ranges = {f.name: raw_ranges(f, company[f.name]["info"], company[f.name]["ecosystem"])
              for f in folders}

    merged = {}
    for node, data in graph.nodes(data=True):
        if data["kind"] != "package":
            continue
        ecosystem, name, version = node
        for svc in data["services"]:
            direct = graph.has_edge(svc, node)
            spec = ranges[svc].get(name) if direct else None
            key = (node, spec)
            if key in merged:
                merged[key].services.append(svc)
                merged[key].direct = merged[key].direct or direct
            else:
                merged[key] = Dependency(ecosystem, name, version, spec, direct, [svc])
    return sorted(merged.values(), key=lambda d: (d.ecosystem, d.name, d.version))


def read_service(folder):
    return read_services([folder])
