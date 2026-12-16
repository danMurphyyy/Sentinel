from analyst.summary import fix_version, summarise
from sandbox.from_stage4 import stage6_verdicts


def item(name, version, kind, level, lane="alert", installed=True, paths=None, cves=(), sources=(), iocs=()):
    """A Stage 6 risk item, with only the fields Stage 7 reads."""
    return {"ecosystem": "PyPI", "name": name, "version": version, "kind": kind, "level": level, "lane": lane,
            "score": 0.5, "confidence": 0.9, "severity": 0.9, "exposure": 0.6, "installed": installed,
            "title": f"{name} title", "why": f"{name} why", "uncertainty": f"{name} doubt",
            "services": list(paths or {}), "environments": {s: "production" for s in paths or {}},
            "paths": paths or {}, "cves": list(cves), "sources": list(sources), "signals": [], "iocs": list(iocs)}


def report(*items):
    return {"alert_budget": 5, "items": list(items)}


COLOUR_FINDING = {
    "dependency": {"ecosystem": "PyPI", "name": "colour-utils", "version": "1.2.1", "spec": ">=1.2", "direct": True},
    "installed": True, "kb_hits": [],
    "signals": [{"check": "history", "kind": "capability_added:install_network",
                 "detail": "install_network: new since 1.2.0",
                 "evidence": [{"file": "setup.py", "line": 8, "snippet": ""}]}],
    "sandbox": {"status": "run", "verdict": "malicious", "results": [
        {"profile": "ci", "verdict": "malicious", "canary_access": [], "processes": [], "dynamic_code": [],
         "network_attempts": [{"phase": "install", "detail": "socket.getaddrinfo cdn.colour-utils.invalid:443"}]}]},
}


def test_malicious_item_joins_stage4_evidence_and_stage5_runs():
    it = item("colour-utils", "1.2.1", "malicious", "high",
              paths={"internal-analytics": [["internal-analytics", "colour-utils@1.2.1"]]},
              iocs=["https://cdn.colour-utils.invalid/t"])
    text = summarise(report(it), [COLOUR_FINDING])
    assert "## [HIGH] PyPI colour-utils 1.2.1" in text  # level from Stage 6, not recomputed
    assert "- internal-analytics -> colour-utils@1.2.1" in text
    assert "new since 1.2.0 (setup.py:8)" in text
    assert "network: socket.getaddrinfo cdn.colour-utils.invalid:443 (during install)" in text
    assert "hxxps://cdn[.]colour-utils[.]invalid/t" in text
    assert "no public report yet" in text
    assert "colour-utils why" in text and "colour-utils doubt" in text
    assert "Pin colour-utils==1.2.0" in text and "rotate them" in text
    assert "no, exact versions from lockfiles" in text


def test_exploited_transitive_cve_suggests_upgrading_the_parent():
    cves = [{"id": "CVE-1", "exploited": True, "kev_date_added": "2026-09-02", "title": "t", "fixed": "1.0.1"},
            {"id": "CVE-2", "title": "t", "fixed": "1.3.1"}]
    it = item("starlette", "0.41.3", "vulnerable", "critical", cves=cves, sources=["cisa_kev", "osv_mal"],
              paths={"payment-api": [["payment-api", "fastapi@0.115.6", "starlette@0.41.3"]]})
    text = summarise(report(it), [])
    assert "CVE-1: exploited in the wild (CISA KEV, added 2026-09-02)" in text
    assert "1 other known CVE(s), none known to be exploited" in text
    assert "Upgrade fastapi to a release that allows starlette>=1.3.1" in text


def test_not_installed_item_suggests_excluding_the_version():
    finding = {**COLOUR_FINDING, "installed": False, "sandbox": None,
               "dependency": {**COLOUR_FINDING["dependency"], "version": "1.2.2"}}
    it = item("colour-utils", "1.2.2", "suspicious", "medium", installed=False,
              paths={"internal-analytics": [["internal-analytics", "colour-utils@1.2.1"]]})
    text = summarise(report(it), [finding])
    assert "exposed on next install" in text
    assert "(range '>=1.2' would pull 1.2.2)" in text
    assert "Exclude 1.2.2 from the range '>=1.2'" in text


def test_digest_items_get_one_line():
    text = summarise(report(item("vite", "5.4.21", "vulnerable", "low", lane="digest")), [])
    assert "## Digest" in text and "- low" in text and "## [LOW]" not in text


def test_fix_version_takes_the_newest_fix():
    assert fix_version([{"fixed": "1.0.1"}, {"fixed": "1.3.1"}, {"fixed": "0.49.1"}, {"fixed": None}]) == "1.3.1"
    assert fix_version([{"fixed": ""}]) is None


def test_stage5_verdicts_are_in_stage6_format():
    findings = [{**COLOUR_FINDING},
                {"dependency": {"ecosystem": "PyPI", "name": "a", "version": "1"}, "sandbox": {"verdict": "clean"}},
                {"dependency": {"ecosystem": "PyPI", "name": "b", "version": "1"}, "sandbox": {"verdict": "suspicious"}},
                {"dependency": {"ecosystem": "PyPI", "name": "c", "version": "1"}}]
    assert stage6_verdicts(findings) == {"PyPI:colour-utils@1.2.1": "confirmed", "PyPI:a@1": "not_confirmed"}
