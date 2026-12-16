"""RSS early-warning feed (NCSC by default; any RSS feed works by changing the URL).

Only title, link, date and summary are used. Linked pages are never fetched."""
from datetime import datetime, timezone

import feedparser

from kb import fetch, store
from kb.extract import capabilities, entry_vector, find_entities
from kb.normalise import purl


def run(conn, source, cfg, client):
    path, response = fetch.get(client, source, "feed", cfg["url"], "xml")
    if path is None:
        return 0, 0
    feed = feedparser.parse(response.content)
    return store.ingest(conn, source, feed.entries, to_reports, str(path))


def to_reports(entry):
    """One report per CVE and per package an item names, so an article listing five
    CVEs does not merge five unrelated threats into one."""
    guid = entry.get("id") or entry["link"]
    title = entry["title"]
    text = f"{title}\n{entry.get('summary', '')}"
    published = None
    if entry.get("published_parsed"):
        published = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc).isoformat()

    found = find_entities(text)
    iocs = [{"type": t, "value": v} for t, v in found["iocs"]]
    base = {
        "url": entry.get("link"),
        "published": published,
        "evidence_level": 1 if (found["cves"] or found["packages"] or iocs) else 0,
        "threat_name": title,
        "entry_vector": entry_vector(text),
        "iocs": iocs,
        "capabilities": capabilities(text),
        "text": text,
    }

    reports = [{**base, "external_id": f"{guid}#{cve}", "aliases": [cve],
                "threat_type": "exploited_vuln"} for cve in found["cves"]]
    for ecosystem, name, version in found["packages"]:
        reports.append({**base, "external_id": f"{guid}#{purl(ecosystem, name, version)}",
                        "threat_type": "malicious_package",
                        "packages": [{"ecosystem": ecosystem, "name": name,
                                      "versions": [version or "*"], "status": "known_bad"}]})
    if not reports:
        # IoCs only: a campaign. Nothing at all: plain news, stored but not a threat.
        reports.append({**base, "external_id": guid, "threat_type": "campaign" if iocs else None})
    return reports
