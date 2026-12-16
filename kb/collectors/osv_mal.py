"""OSV bulk export: malicious packages (MAL-*), plus vulnerability records that tie a
CISA KEV CVE to an npm/PyPI package."""
import io
import json
import re
import zipfile

from kb import fetch, store
from kb.extract import capabilities, entry_vector
from kb.normalise import osv_ranges_to_specs

# Header of each "Per source details" block inside an OSV MAL `details` field.
SOURCE_BLOCK = re.compile(r"^## Source: (\S+).*$", re.M)


def run(conn, source, cfg, client):
    kev_cves = store.exploited_cves(conn)
    total_in = total_rejected = 0
    for ecosystem, url in cfg["urls"].items():
        path, response = fetch.get(client, source, ecosystem, url, "zip")
        if path is None:
            continue
        with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
            # Entries are read into memory as JSON; nothing is extracted to disk.
            raw_items = (json.loads(zf.read(name)) for name in zf.namelist() if name.endswith(".json"))
            records_in, rejected = store.ingest(
                conn, source, raw_items,
                lambda rec: to_reports(rec, source, cfg["cited_sources"], kev_cves), str(path))
        total_in += records_in
        total_rejected += rejected
    return total_in, total_rejected


def to_reports(rec, source, cited_sources, kev_cves):
    is_mal = rec["id"].startswith("MAL-")
    linked_cves = sorted(kev_cves.intersection(rec.get("aliases", [])))
    if not is_mal and not linked_cves:
        return []

    packages = []
    for affected in rec.get("affected", []):
        package = affected["package"]
        if package["ecosystem"] not in ("npm", "PyPI"):
            continue
        specs = osv_ranges_to_specs(affected.get("ranges", []))
        versions = ["*"] if "*" in specs else (affected.get("versions") or specs)
        packages.append({"ecosystem": package["ecosystem"], "name": package["name"],
                         "versions": versions,
                         "status": "known_bad" if is_mal else "known_vulnerable"})

    summary = rec.get("summary", "")
    details = rec.get("details", "")
    base = {
        "url": f"https://osv.dev/vulnerability/{rec['id']}",
        "published": rec.get("published"),
        "modified": rec.get("modified"),
        "withdrawn": "withdrawn" in rec,
        "aliases": [rec["id"], *rec.get("aliases", [])],
        "threat_type": "malicious_package" if is_mal else "exploited_vuln",
        "threat_name": summary or rec["id"],
        "packages": packages,
    }
    has_concrete_versions = any(v != "*" for p in packages for v in p["versions"])

    if not is_mal:
        text = f"{summary}\n{details}"
        return [{**base, "external_id": rec["id"], "text": text,
                 "evidence_level": 1 + has_concrete_versions,
                 "vulnerability": {"cve": linked_cves[0], "affected": rec.get("affected", [])}}]

    # One report per originating source, so a GHSA block here and the GHSA advisory
    # itself count as one source in scoring.
    parts = SOURCE_BLOCK.split(details)
    blocks = list(zip(parts[1::2], parts[2::2])) or [(None, details)]
    reports = []
    for name, body in blocks:
        cited = cited_sources.get(name, name) if name else None
        text = f"{summary}\n{body.strip()}"
        caps = capabilities(text)
        reports.append({
            **base,
            "external_id": f"{rec['id']}/{name}" if name else rec["id"],
            "cites": None if cited in (None, source) else cited,
            "evidence_level": bool(packages) + has_concrete_versions + bool(caps),
            "entry_vector": entry_vector(text),
            "capabilities": caps,
            "text": text,
        })
    return reports
