import json

from kb import collect, query
from conftest import SOURCES, fixture_bytes

KEV_URL = SOURCES["cisa_kev"]["url"]
THREATFOX_URL = SOURCES["threatfox"]["url"]


def test_unchanged_snapshot_is_not_parsed_again(kb, run, tmp_path):
    routes = {KEV_URL: fixture_bytes("kev.json")}
    assert run("cisa_kev", routes)["records_in"] == 1
    assert run("cisa_kev", routes)["records_in"] == 0

    metas = list((tmp_path / "raw" / "cisa_kev").glob("*.meta.json"))
    assert len(metas) == 1
    assert len(json.loads(metas[0].read_text())["sha256"]) == 64


def test_failed_run_does_not_mark_its_snapshot_as_seen(kb, run, monkeypatch):
    routes = {KEV_URL: fixture_bytes("kev.json")}
    with monkeypatch.context() as m:
        m.setattr("kb.store.ingest", lambda *args: 1 / 0)
        assert run("cisa_kev", routes)["status"] == "failed"
    retry = run("cisa_kev", routes)
    assert (retry["status"], retry["records_in"]) == ("ok", 1)


def test_quarantined_snapshot_does_not_stop_ingest(kb, run, monkeypatch):
    # Antivirus can remove a snapshot the moment it is written (seen live with GHSA).
    monkeypatch.setattr("pathlib.Path.write_bytes", lambda self, data: None)
    result = run("cisa_kev", {KEV_URL: fixture_bytes("kev.json")})
    assert (result["status"], result["records_in"]) == ("ok", 1)


def test_kev_marks_ransomware_use(kb, run):
    run("cisa_kev", {KEV_URL: fixture_bytes("kev.json")})
    row = kb.execute("SELECT * FROM vulnerabilities WHERE cve = 'CVE-2026-10001'").fetchone()
    assert (row["exploited"], row["ransomware_use"], row["kev_date_added"]) == (1, 1, "2026-12-10")
    assert json.loads(row["cwes"]) == ["CWE-502"]


def test_threatfox_iocs_become_a_malware_family(kb, run, monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    result = run("threatfox", {THREATFOX_URL: fixture_bytes("threatfox.json")})
    # The sha1 entry has no IoC type in our schema and is rejected, not coerced.
    assert (result["records_in"], result["records_rejected"]) == (3, 1)

    hits = query.lookup_ioc(kb, "evil-c2[.]example[.]com")
    assert [(h.threat_id, h.type) for h in hits] == [("family:lumma stealer", "malware_family")]
    row = kb.execute("SELECT verified_structured FROM iocs WHERE value_normalised = '203.0.113.7:443'")
    assert row.fetchone()[0] == 1


def test_summary_prints_iocs_defanged(kb, run, monkeypatch, capsys):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    run("threatfox", {THREATFOX_URL: fixture_bytes("threatfox.json")})
    collect.print_summary(kb, 1, 0.0)
    out = capsys.readouterr().out
    assert "evil-c2[.]example[.]com" in out or "203[.]0[.]113[.]7:443" in out
    assert "evil-c2.example.com" not in out and "203.0.113.7" not in out
