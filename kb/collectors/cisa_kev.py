"""CISA Known Exploited Vulnerabilities catalogue."""
import json

from kb import fetch, store
from kb.extract import capabilities


def run(conn, source, cfg, client):
    path, response = fetch.get(client, source, "kev", cfg["url"], "json")
    if path is None:
        return 0, 0
    feed = json.loads(response.content)
    return store.ingest(conn, source, feed["vulnerabilities"], to_reports, str(path))


def to_reports(v):
    cve = v["cveID"]
    text = f"{v['vulnerabilityName']}\n{v['shortDescription']}"
    return [{
        "external_id": cve,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
        "published": f"{v['dateAdded']}T00:00:00+00:00",
        # Confirmed exploitation, a named product and CWEs: the most detail a report can carry.
        "evidence_level": 3,
        "aliases": [cve],
        "threat_type": "exploited_vuln",
        "threat_name": v["vulnerabilityName"],
        "capabilities": capabilities(text),
        "text": text,
        "vulnerability": {
            "cve": cve,
            "cwes": v.get("cwes", []),
            "exploited": True,
            "kev_date_added": v["dateAdded"],
            "ransomware_use": v["knownRansomwareCampaignUse"] == "Known",
        },
    }]
