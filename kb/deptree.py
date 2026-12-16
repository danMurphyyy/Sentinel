"""Stage 3: each service's dependency tree, from its Syft SBOM plus lockfile edges.
Syft records no Python edges and misses some npm ones, so lockfiles fill the gaps."""
import json
import re
from pathlib import Path

import networkx as nx
import yaml

from kb.normalise import normalise_name, parse_purl


def load_service(folder):
    folder = Path(folder)
    info = yaml.safe_load((folder / "service.yaml").read_text())
    bom = json.loads((folder / "sbom.cdx.json").read_text())
    root = info["name"]

    packages = {}  # normalised name -> version
    ref_names = {}
    ecosystem = None
    for c in bom["components"]:
        if not c.get("purl", "").startswith("pkg:"):
            continue
        ecosystem, name, version = parse_purl(c["purl"])
        name = normalise_name(ecosystem, name)
        ref_names[c["bom-ref"]] = name
        if name != root:
            packages[name] = version

    edges = {root: set()}
    for d in bom.get("dependencies", []):
        for target in d.get("dependsOn", []):
            parent = ref_names[d["ref"]]
            edges.setdefault(parent, set()).add(ref_names[target])

    dev = set()
    if ecosystem == "npm":
        dev = add_npm_lock_edges(folder / info["lockfile"], edges, root)
        manifest = json.loads((folder / info["manifest"]).read_text())
        ranges = {normalise_name("npm", n): npm_range(r) for n, r in
                  {**manifest.get("dependencies", {}), **manifest.get("devDependencies", {})}.items()}
    else:
        add_pip_via_edges(folder / info["lockfile"], edges, root)
        ranges = pip_ranges(folder / info["manifest"])

    return {"info": info, "ecosystem": ecosystem, "packages": packages, "edges": edges, "dev": dev,
            "ranges": ranges}


def npm_range(text):
    """Turn an npm range ("^1.2.0", "~1.2.0", "1.2.0", "*") into a spec like ">= 1.2.0, < 2.0.0"."""
    text = text.strip()
    if text in ("", "*", "latest"):
        return "*"
    if text[0] not in "^~":
        return text
    version = text[1:]
    major, minor = (int(n) for n in (version.split("-")[0].split(".") + ["0"])[:2])
    if text[0] == "~" or major == 0:
        return f">= {version}, < {major}.{minor + 1}.0"
    return f">= {version}, < {major + 1}.0.0"


def pip_ranges(path):
    """Read requirements.in lines like "fastapi>=0.115,<0.116" into {name: spec}."""
    ranges = {}
    for line in path.read_text().splitlines():
        line = line.split("#")[0].strip()
        m = re.match(r"([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)", line)
        if not m:
            continue
        parts = []
        for part in m.group(2).split(","):
            op, version = re.match(r"\s*(~=|==|!=|>=|<=|>|<)?\s*(\S*)", part).groups()
            if op == "~=":  # ~=2.2 means >= 2.2, < 3; ~=1.4.5 means >= 1.4.5, < 1.5
                nums = version.split(".")[:-1]
                nums[-1] = str(int(nums[-1]) + 1)
                parts += [f">= {version}", f"< {'.'.join(nums)}"]
            elif op == "==":
                parts.append(f"= {version}")
            elif op and op != "!=":
                parts.append(f"{op} {version}")
        ranges[normalise_name("PyPI", m.group(1))] = ", ".join(parts) or "*"
    return ranges


def add_npm_lock_edges(path, edges, root):
    """Add every edge in package-lock.json and return the names marked "dev": true."""
    lock = json.loads(path.read_text())
    dev = set()
    for key, p in lock["packages"].items():
        name = normalise_name("npm", key.split("node_modules/")[-1]) if key else root
        if p.get("dev"):
            dev.add(name)
        wanted = {**p.get("dependencies", {}), **p.get("optionalDependencies", {})}
        if not key:
            wanted.update(p.get("devDependencies", {}))
        for dep in wanted:
            if "node_modules/" + dep in lock["packages"]:
                edges.setdefault(name, set()).add(normalise_name("npm", dep))
    return dev


def add_pip_via_edges(path, edges, root):
    """Read pip-compile "# via" comments: "x==1  # via y" means y depends on x."""
    current = None
    for line in path.read_text().splitlines():
        text = line.strip()
        if text and not text.startswith("#"):
            current = normalise_name("PyPI", text.split("==")[0])
            continue
        if current is None or not text.startswith("#"):
            continue
        text = text.lstrip("#").strip()
        if text.startswith("via"):
            text = text[3:].strip()
        if not text:
            continue
        parent = root if text.startswith("-r ") else normalise_name("PyPI", text)
        edges.setdefault(parent, set()).add(current)


def load_company(folder):
    return {s.parent.name: load_service(s.parent)
            for s in sorted(Path(folder).glob("*/service.yaml"))}


CRITICALITY = ["low", "medium", "high", "critical"]


def build_graph(company):
    """Service nodes -> direct -> transitive dependencies; one node per (ecosystem, name, version).
    Each package node stores the services that reach it, their paths and environments, once."""
    graph = nx.DiGraph()
    for service_name, s in company.items():
        info = s["info"]
        graph.add_node(service_name, kind="service", criticality=info["criticality"],
                       environment=info["environment"], exposure=info["exposure"])
        for name, version in s["packages"].items():
            graph.add_node((s["ecosystem"], name, version), kind="package")
    for service_name, s in company.items():
        key = {name: (s["ecosystem"], name, version) for name, version in s["packages"].items()}
        key[service_name] = service_name
        for parent, children in s["edges"].items():
            for child in children:
                graph.add_edge(key[parent], key[child])

    for node, data in graph.nodes(data=True):
        if data["kind"] != "package":
            continue
        services = sorted(n for n in nx.ancestors(graph, node) if graph.nodes[n]["kind"] == "service")
        data["services"] = services
        data["paths"] = {svc: sorted(nx.all_simple_paths(graph, svc, node)) for svc in services}
        # A dev-only package never reaches production, whatever the service's environment.
        data["environments"] = {svc: "dev" if node[1] in company[svc]["dev"] else graph.nodes[svc]["environment"]
                                for svc in services}
        data["max_criticality"] = max((graph.nodes[svc]["criticality"] for svc in services),
                                      key=CRITICALITY.index)
    return graph


def blast_radius(graph, ecosystem, name, version):
    """Which services does this package version reach? Empty if no service uses it."""
    node = (ecosystem, name, version)
    return graph.nodes[node]["services"] if node in graph else []
