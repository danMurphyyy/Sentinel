"""HTTP fetching with a download guard and raw snapshot caching."""
import hashlib
import json
import os
from datetime import datetime, timezone

import httpx

from kb import data_dir

BLOCKED_SUFFIXES = (".zip", ".tgz", ".whl", ".tar.gz")
# The only archive we ever download: OSV's bulk export. Kept in code, not config,
# so a config edit cannot widen it.
ALLOWED_ARCHIVE_HOSTS = {"osv-vulnerabilities.storage.googleapis.com"}
KEEP_SNAPSHOTS = 3  # per label; OSV zips are large


class BlockedURL(Exception):
    pass


class SkipSource(Exception):
    """Raised by a collector that cannot run (e.g. missing API key)."""


def check_url(url):
    url = httpx.URL(str(url))
    if url.path.lower().endswith(BLOCKED_SUFFIXES) and url.host not in ALLOWED_ARCHIVE_HOSTS:
        raise BlockedURL(f"refusing to download archive {url}")


def make_client(transport=None):
    # The hook runs on every request, including each redirect hop.
    return httpx.Client(
        timeout=120, follow_redirects=True, transport=transport,
        headers={"User-Agent": "supply-chain-kb/0.1"},
        event_hooks={"request": [lambda request: check_url(request.url)]})


def github_headers():
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    return headers


def get(client, source, label, url, ext, conditional=True, **kwargs):
    """Fetch url and save a raw snapshot. Returns (snapshot path, response).

    The path is None when the content has not changed since the last snapshot."""
    folder = data_dir() / "raw" / source
    folder.mkdir(parents=True, exist_ok=True)
    metas = sorted(folder.glob(f"*.{label}.meta.json"))
    last = json.loads(metas[-1].read_text()) if metas else {}

    headers = dict(kwargs.pop("headers", {}))
    if conditional and last.get("etag"):
        headers["If-None-Match"] = last["etag"]
    if conditional and last.get("last_modified"):
        headers["If-Modified-Since"] = last["last_modified"]
    method = "POST" if "json" in kwargs else "GET"
    response = client.request(method, url, headers=headers, **kwargs)
    if response.status_code == 304:
        return None, response
    response.raise_for_status()

    sha256 = hashlib.sha256(response.content).hexdigest()
    if sha256 == last.get("sha256"):
        return None, response

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = folder / f"{stamp}.{label}.{ext}"
    path.write_bytes(response.content)
    meta = {"url": str(response.url), "etag": response.headers.get("ETag"),
            "last_modified": response.headers.get("Last-Modified"), "sha256": sha256,
            "fetched": stamp}
    (folder / f"{stamp}.{label}.meta.json").write_text(json.dumps(meta))

    for old in metas[:max(0, len(metas) - (KEEP_SNAPSHOTS - 1))]:
        old.with_name(old.name.replace(".meta.json", f".{ext}")).unlink(missing_ok=True)
        old.unlink()
    return path, response
