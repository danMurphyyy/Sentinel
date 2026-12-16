"""Package history and contents from a registry, read as text in memory.

Safety: archives are downloaded into memory, unpacked with tarfile/zipfile into a
dict of strings, and never written to disk, imported, installed or run. Only the
hosts in config/detection.yaml are contacted, checked on every redirect hop.
"""
import io
import json
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path

import httpx

from kb import ROOT, load_config
from kb.normalise import normalise_name
from detect.models import Artifact, VersionInfo
from detect.versions import sort_versions

CFG = load_config("detection")["registry"]
LOCAL_INDEX = ROOT / "testpkgs"


class RegistryError(Exception):
    pass


def _parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def _is_binary(data):
    return b"\x00" in data[:8192]


def unpack(data, filename):
    """Read an sdist, wheel or npm tarball into an Artifact, in memory only."""
    max_file = CFG["max_file_kb"] * 1024
    art = Artifact(files={})

    def add(path, read, size):
        # Drop the archive's top folder (package-1.0/ or package/) so paths compare across versions.
        path = path.split("/", 1)[1] if "/" in path and not filename.endswith(".whl") else path
        blob = read()
        if size > max_file:
            # Too big to read as text; still record it as a binary if it is one (ELF, PE, Mach-O).
            (art.binaries if _is_binary(blob) else art.skipped).append(path)
            return
        if _is_binary(blob):
            art.binaries.append(path)
        else:
            art.files[path] = blob.decode("utf-8", errors="replace")

    if filename.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if not info.is_dir():
                    add(info.filename, lambda i=info: zf.read(i), info.file_size)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in tf.getmembers():
                if member.isfile():  # links and devices are ignored, never followed
                    add(member.name, lambda m=member: tf.extractfile(m).read(), member.size)
    if "package.json" in art.files:
        try:
            art.manifest = json.loads(art.files["package.json"])
        except ValueError:
            pass
    return art


class LocalIndex:
    """Our own test packages under testpkgs/{ecosystem}/{name}/, laid out as plain folders."""

    def __init__(self, root=LOCAL_INDEX):
        self.root = Path(root)

    def _dir(self, ecosystem, name):
        return self.root / ecosystem.lower() / normalise_name(ecosystem, name)

    def has(self, ecosystem, name):
        return (self._dir(ecosystem, name) / "index.json").exists()

    def history(self, ecosystem, name):
        index = json.loads((self._dir(ecosystem, name) / "index.json").read_text())
        return [VersionInfo(v["version"], _parse_time(v.get("published")), v.get("uploader"),
                            v.get("maintainers", [v["uploader"]] if v.get("uploader") else []),
                            v.get("repository"), v.get("requires", []))
                for v in index["versions"]]

    def artifact(self, ecosystem, name, version):
        folder = self._dir(ecosystem, name) / version
        if not folder.is_dir():
            raise RegistryError(f"{name} {version} is not in the local test index")
        art = Artifact(files={})
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                rel = path.relative_to(folder).as_posix()
                data = path.read_bytes()
                (art.binaries.append(rel) if _is_binary(data)
                 else art.files.__setitem__(rel, data.decode("utf-8", errors="replace")))
        if "package.json" in art.files:
            art.manifest = json.loads(art.files["package.json"])
        return art


def _check_host(request):
    if request.url.host not in CFG["allowed_hosts"]:
        raise RegistryError(f"refusing to contact {request.url.host}")


def make_client(transport=None):
    return httpx.Client(timeout=60, follow_redirects=True, transport=transport,
                        headers={"User-Agent": "supply-chain-detect/0.1"},
                        event_hooks={"request": [_check_host]})


def _download(client, url):
    limit = CFG["max_download_mb"] * 1024 * 1024
    with client.stream("GET", url) as response:
        response.raise_for_status()
        chunks, size = [], 0
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > limit:
                raise RegistryError(f"{url} is larger than {CFG['max_download_mb']} MB")
            chunks.append(chunk)
    return b"".join(chunks)


class PyPIRegistry:
    def __init__(self, client):
        self.client = client
        self._meta = {}

    def _project(self, name):
        if name not in self._meta:
            r = self.client.get(f"https://pypi.org/pypi/{name}/json")
            if r.status_code == 404:
                raise RegistryError(f"{name} is not on PyPI")
            r.raise_for_status()
            self._meta[name] = r.json()
        return self._meta[name]

    def history(self, name):
        project = self._project(name)
        info = project["info"]
        repo = next((u for k, u in (info.get("project_urls") or {}).items()
                     if k.lower() in ("source", "repository", "source code", "code", "homepage")
                     and "github.com" in (u or "")), None)
        versions = []
        for version, files in project["releases"].items():
            if not files or all(f.get("yanked") for f in files):
                continue
            published = min(_parse_time(f["upload_time_iso_8601"]) for f in files)
            # PyPI's JSON API does not say who uploaded each file. Per-version author
            # fields come from _version_info(), fetched only for versions we scan.
            versions.append(VersionInfo(version, published, repository=repo))
        return sort_versions("PyPI", versions)

    def version_details(self, name, vi):
        r = self.client.get(f"https://pypi.org/pypi/{name}/{vi.version}/json")
        r.raise_for_status()
        info = r.json()["info"]
        people = [p for p in (info.get("maintainer"), info.get("author"),
                              info.get("maintainer_email"), info.get("author_email")) if p]
        vi.maintainers = people
        vi.uploader = people[0] if people else None
        vi.requires = info.get("requires_dist") or []
        return vi

    def artifact(self, name, version):
        files = self._project(name)["releases"].get(version) or []
        # Prefer the sdist: it holds setup.py, which is where install-time code lives.
        ranked = sorted(files, key=lambda f: f["packagetype"] != "sdist")
        if not ranked:
            raise RegistryError(f"{name} {version} has no files on PyPI")
        f = ranked[0]
        return unpack(_download(self.client, f["url"]), f["filename"])


class NpmRegistry:
    def __init__(self, client):
        self.client = client
        self._meta = {}

    def _package(self, name):
        if name not in self._meta:
            r = self.client.get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
            if r.status_code == 404:
                raise RegistryError(f"{name} is not on npm")
            r.raise_for_status()
            self._meta[name] = r.json()
        return self._meta[name]

    def history(self, name):
        pkg = self._package(name)
        times = pkg.get("time", {})
        versions = []
        for version, manifest in pkg.get("versions", {}).items():
            repo = manifest.get("repository")
            repo = repo.get("url") if isinstance(repo, dict) else repo
            deps = {**manifest.get("dependencies", {}), **manifest.get("optionalDependencies", {})}
            versions.append(VersionInfo(
                version, _parse_time(times.get(version)),
                (manifest.get("_npmUser") or {}).get("name"),
                [m.get("name") for m in manifest.get("maintainers", []) if isinstance(m, dict)],
                repo, [f"{k} {v}" for k, v in deps.items()]))
        return sort_versions("npm", versions)

    def version_details(self, name, vi):
        return vi  # the packument already carries everything

    def artifact(self, name, version):
        manifest = self._package(name)["versions"].get(version)
        if not manifest:
            raise RegistryError(f"{name} {version} is not on npm")
        url = manifest["dist"]["tarball"]
        return unpack(_download(self.client, url), url.rsplit("/", 1)[-1])


class Registries:
    """Routes each lookup to the local test index if the package is there, else the registry."""

    def __init__(self, client=None, local=None, offline=False):
        self.local = local or LocalIndex()
        self.offline = offline
        self.client = None if offline else (client or make_client())
        self.remote = {} if offline else {"PyPI": PyPIRegistry(self.client),
                                          "npm": NpmRegistry(self.client)}

    def _source(self, ecosystem, name):
        if self.local.has(ecosystem, name):
            return "local"
        if self.offline:
            raise RegistryError(f"{name}: offline, and not in the local test index")
        return "remote"

    def history(self, ecosystem, name):
        if self._source(ecosystem, name) == "local":
            return sort_versions(ecosystem, self.local.history(ecosystem, name))
        return self.remote[ecosystem].history(name)

    def details(self, ecosystem, name, vi):
        if self._source(ecosystem, name) == "local":
            return vi
        return self.remote[ecosystem].version_details(name, vi)

    def artifact(self, ecosystem, name, version):
        if self._source(ecosystem, name) == "local":
            return self.local.artifact(ecosystem, name, version)
        return self.remote[ecosystem].artifact(name, version)

    def close(self):
        if self.client:
            self.client.close()
