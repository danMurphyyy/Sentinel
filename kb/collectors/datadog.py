"""DataDog malicious-software-packages-dataset: manifest.json files only.
The .zip samples beside them are live malware; fetch.check_url blocks them."""
import json

from kb import fetch, store

ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}


def run(conn, source, cfg, client):
    total_in = total_rejected = 0
    for eco in cfg["ecosystems"]:
        raw_url = cfg["raw_url"].format(eco=eco)
        # Confirm the manifest path through the contents API before fetching it.
        meta = client.get(cfg["contents_url"].format(eco=eco), headers=fetch.github_headers())
        meta.raise_for_status()
        info = meta.json()
        if info.get("type") != "file" or info.get("download_url") != raw_url:
            raise ValueError(f"DataDog manifest not where expected: {info.get('download_url')}")

        path, response = fetch.get(client, source, eco, raw_url, "json")
        if path is None:
            continue
        manifest = json.loads(response.content)
        ecosystem = ECOSYSTEMS[eco]
        records_in, rejected = store.ingest(conn, source, manifest.items(),
                                            lambda item: to_reports(item, ecosystem), str(path))
        total_in += records_in
        total_rejected += rejected
    return total_in, total_rejected


def to_reports(item, ecosystem):
    name, versions = item
    versions = versions or ["*"]  # null or [] in the manifest means every version
    return [{
        "external_id": f"{ecosystem}/{name}",
        "evidence_level": 2 if versions != ["*"] else 1,
        "threat_type": "malicious_package",
        "threat_name": f"Malicious package {name} ({ecosystem})",
        "packages": [{"ecosystem": ecosystem, "name": name, "versions": versions,
                      "status": "known_bad"}],
    }]
