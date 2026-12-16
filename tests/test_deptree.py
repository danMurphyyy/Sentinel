import pytest

from conftest import datadog_routes
from kb import ROOT, deptree, handoff, query
from kb.normalise import ranges_overlap

COMPANY = deptree.load_company(ROOT / "company")
GRAPH = deptree.build_graph(COMPANY)


def paths(ecosystem, name, version, service):
    return [[n if isinstance(n, str) else n[1] for n in p]
            for p in GRAPH.nodes[(ecosystem, name, version)]["paths"][service]]


def test_trees_have_planted_paths_and_fill_edges_syft_misses():
    payment = COMPANY["payment-api"]
    assert payment["packages"]["starlette"] == "0.41.3"
    # Python edges come only from the lockfile's "# via" comments.
    assert paths("PyPI", "starlette", "0.41.3", "payment-api") == [["payment-api", "fastapi", "starlette"]]
    assert paths("PyPI", "colour-utils", "1.2.1", "internal-analytics") == [
        ["internal-analytics", "colour-utils"]]

    dashboard = COMPANY["customer-dashboard"]
    # Syft's SBOM lacks the root -> vite dev edge; package-lock.json supplies it.
    assert paths("npm", "esbuild", "0.21.5", "customer-dashboard") == [["customer-dashboard", "vite", "esbuild"]]
    assert GRAPH.nodes[("npm", "esbuild", "0.21.5")]["environments"] == {"customer-dashboard": "dev"}
    assert "react" not in dashboard["dev"]

    for name, s in COMPANY.items():
        assert all(GRAPH.nodes[(s["ecosystem"], p, v)]["paths"][name] for p, v in s["packages"].items()), name


def test_blast_radius_and_criticality():
    assert deptree.blast_radius(GRAPH, "PyPI", "httpx", "0.27.2") == ["internal-analytics", "payment-api"]
    assert GRAPH.nodes[("PyPI", "httpx", "0.27.2")]["max_criticality"] == "critical"
    assert deptree.blast_radius(GRAPH, "PyPI", "colour-utils", "1.2.1") == ["internal-analytics", "payment-api"]
    assert deptree.blast_radius(GRAPH, "PyPI", "httpx", "9.9.9") == []


def test_manifest_ranges_are_read():
    assert COMPANY["payment-api"]["ranges"]["fastapi"] == ">= 0.115, < 0.116"
    assert COMPANY["internal-analytics"]["ranges"]["colour-utils"] == ">= 1.2"
    assert COMPANY["customer-dashboard"]["ranges"]["vite"] == ">= 5.4.21, < 6.0.0"
    assert deptree.npm_range("^0.2.3") == ">= 0.2.3, < 0.3.0"
    assert deptree.npm_range("~1.2.3") == ">= 1.2.3, < 1.3.0"


@pytest.mark.parametrize("a, b, overlap", [
    (">= 1.2, < 2", "1.5.0", True),
    (">= 1.2, < 2", "2.0.0", False),
    (">= 1.2, < 2", ">= 0, < 1.2", False),
    (">= 1.2, < 2", ">= 0, <= 1.2", True),
    (">= 1.2", "< 1.2.1", True),
    ("*", "0.1.0", True),
    ("<= 2", "2.0.0", True),
])
def test_ranges_overlap(a, b, overlap):
    assert ranges_overlap(a, b) is overlap


def test_range_that_allows_a_bad_version_is_exposed(kb, run):
    run("datadog", datadog_routes())  # evil-dd 2.0.0 is known-bad
    assert [h.threat_id for h in query.lookup_range(kb, "npm", "evil-dd", ">= 2.0.0, < 3.0.0")]
    assert query.lookup_range(kb, "npm", "evil-dd", ">= 2.0.1, < 3.0.0") == []


def test_trivy_report_is_read():
    found = handoff.trivy_findings(ROOT / "company" / "payment-api", "PyPI")
    assert "CVE-2026-48710" in [f["id"] for f in found[("starlette", "0.41.3")]]


def test_handoff_joins_graph_kb_and_trivy(kb, run):
    run("datadog", datadog_routes())
    packages = {p["name"]: p for p in handoff.build(kb, ROOT / "company")}
    httpx = packages["httpx"]
    assert httpx["services"] == ["internal-analytics", "payment-api"]
    assert httpx["allowed_ranges"] == {"internal-analytics": ">= 0.27", "payment-api": ">= 0.27, < 0.28"}
    assert packages["starlette"]["paths"] == {"payment-api": [["payment-api", "fastapi@0.115.6", "starlette@0.41.3"]]}
    assert packages["starlette"]["trivy"] and packages["starlette"]["kb_hits"] == []  # fixture KB has no starlette
