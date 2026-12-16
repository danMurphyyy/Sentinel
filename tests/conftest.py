import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from kb import collect, fetch, load_config

FIXTURES = Path(__file__).parent / "fixtures"
SOURCES = load_config("sources")


def fixture_bytes(name):
    return (FIXTURES / name).read_bytes()


def osv_record(record_id):
    return json.loads(fixture_bytes(f"osv/{record_id}.json"))


def osv_routes(*records):
    """The npm bulk export holds the given records; PyPI's is empty."""
    zips = []
    for recs in (records, ()):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for rec in recs:
                zf.writestr(f"{rec['id']}.json", json.dumps(rec))
        zips.append(buf.getvalue())
    urls = SOURCES["osv_mal"]["urls"]
    return {urls["npm"]: zips[0], urls["PyPI"]: zips[1]}


def ghsa_routes():
    base = SOURCES["ghsa_malware"]["url"]
    return {f"{base}?type=malware&ecosystem=npm": fixture_bytes("ghsa_npm.json"),
            f"{base}?type=malware&ecosystem=pip": b"[]"}


def datadog_routes():
    cfg = SOURCES["datadog"]
    routes = {}
    for eco, manifest in (("npm", fixture_bytes("datadog_npm_manifest.json")), ("pypi", b"{}")):
        raw = cfg["raw_url"].format(eco=eco)
        routes[cfg["contents_url"].format(eco=eco)] = json.dumps({"type": "file", "download_url": raw}).encode()
        routes[raw] = manifest
    return routes


def mock_client(routes, requested):
    """A client that serves canned bodies by URL prefix and records every URL asked for."""
    def handler(request):
        url = str(request.url)
        requested.append(url)
        for prefix, body in routes.items():
            if url.startswith(prefix):
                return httpx.Response(200, content=body)
        return httpx.Response(404)
    return fetch.make_client(transport=httpx.MockTransport(handler))


@pytest.fixture
def kb(tmp_path, monkeypatch):
    monkeypatch.setenv("KB_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    conn = collect.open_kb(tmp_path / "kb.sqlite")
    yield conn
    conn.close()


@pytest.fixture
def run(kb):
    """run(source, routes) runs one collector against canned responses; returns its run row."""
    def _run(source, routes):
        with mock_client(routes, []) as client:
            collect.run_source(kb, source, SOURCES[source], client)
        return kb.execute("SELECT * FROM collector_runs ORDER BY id DESC LIMIT 1").fetchone()
    return _run
