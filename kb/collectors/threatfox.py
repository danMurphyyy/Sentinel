"""abuse.ch ThreatFox IoCs from the last N days. Needs ABUSECH_AUTH_KEY."""
import json
import os

from kb import fetch, store
from kb.normalise import fang

IOC_TYPES = {"domain": "domain", "ip:port": "ip_port", "url": "url",
             "md5_hash": "md5", "sha256_hash": "sha256"}


def run(conn, source, cfg, client):
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        raise fetch.SkipSource("ABUSECH_AUTH_KEY is not set (free key at auth.abuse.ch)")
    path, response = fetch.get(client, source, "iocs", cfg["url"], "json",
                               json={"query": "get_iocs", "days": cfg["days"]},
                               headers={"Auth-Key": key})
    if path is None:
        return 0, 0
    reply = json.loads(response.content)
    if reply["query_status"] != "ok":
        raise RuntimeError(f"ThreatFox returned query_status={reply['query_status']}")
    return store.ingest(conn, source, reply["data"], to_reports, str(path))


def threatfox_time(text):
    # "2024-05-01 12:34:56 UTC"
    return text.replace(" UTC", "+00:00").replace(" ", "T") if text else None


def to_reports(item):
    # Types we have no column for (e.g. sha1_hash) keep their name and fail the schema gate.
    ioc_type = IOC_TYPES.get(item["ioc_type"], item["ioc_type"])
    value = fang(item["ioc"])
    if ioc_type in ("domain", "md5", "sha256"):
        value = value.lower()
    family = item["malware_printable"]

    level = 1
    if item["confidence_level"] >= 75:
        level += 1
    if item.get("reference"):
        level += 1
    return [{
        "external_id": f"threatfox:{item['id']}",
        "url": f"https://threatfox.abuse.ch/ioc/{item['id']}/",
        "published": threatfox_time(item["first_seen"]),
        "modified": threatfox_time(item.get("last_seen")),
        "evidence_level": level,
        "aliases": [f"family:{family.lower()}"],
        "threat_type": "malware_family",
        "threat_name": family,
        "iocs": [{"type": ioc_type, "value": value, "verified_structured": True}],
        "source_confidence": item["confidence_level"],
        "text": item.get("threat_type_desc") or "",
    }]
