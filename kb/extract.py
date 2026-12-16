"""Regex extraction of CVEs, packages and IoCs from untrusted text.

Text is only ever matched against these patterns; nothing in it is acted on.
"""
import ipaddress
import re

from kb.normalise import fang, parse_purl

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
PURL_RE = re.compile(r"\bpkg:(?:npm|pypi)/[^\s\"'<>()]+", re.I)
INSTALL_RE = re.compile(r"\b(npm|pip3?)\s+install\s+(@?\w[\w.-]*(?:/[\w.-]+)?)", re.I)
SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)
MD5_RE = re.compile(r"\b[a-f0-9]{32}\b", re.I)
# Only defanged network indicators are taken from prose; plain domains in news text
# are almost always references, not IoCs.
DEFANGED_RE = re.compile(r"hxxps?://\S+|\S*(?:\[\.\]|\(\.\))\S*", re.I)
DOMAIN_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}")

# Fixed keyword map from advisory text to capability tags (behaviour_patterns.kind = capability).
CAPABILITY_KEYWORDS = {
    "env_exfil": ["environment variables", "process.env", "os.environ"],
    "install_hook_exec": ["postinstall", "preinstall", "install script", "install hook"],
    "remote_download_exec": ["downloads and executes", "download and execute", "second-stage",
                             "second stage", "dropper"],
    "credential_file_read": [".npmrc", ".pypirc", ".aws/credentials", ".ssh/", "ssh keys",
                             "browser credentials", "credential stealer"],
    "crypto_wallet_theft": ["crypto wallet", "cryptocurrency wallet", "seed phrase", "mnemonic",
                            "metamask", "wallet stealer"],
}

ENTRY_VECTOR_KEYWORDS = {
    "typosquat": ["typosquat", "typo-squat"],
    "dependency_confusion": ["dependency confusion"],
    "account_takeover": ["account takeover", "compromised maintainer", "maintainer account",
                         "hijacked"],
    "install_script": ["postinstall", "preinstall", "install script"],
}


def capabilities(text):
    text = text.lower()
    return sorted(tag for tag, words in CAPABILITY_KEYWORDS.items()
                  if any(w in text for w in words))


def entry_vector(text):
    text = text.lower()
    for vector, words in ENTRY_VECTOR_KEYWORDS.items():
        if any(w in text for w in words):
            return vector
    return "unknown"


def classify_ioc(token):
    """Return (type, normalised value) for a network indicator, or None."""
    value = fang(token).strip("\"'.,;)]>")
    lower = value.lower()
    if lower.startswith(("http://", "https://")):
        return "url", value
    host, _, port = lower.rpartition(":")
    for candidate, kind in ((lower, "ip"), (host, "ip_port")):
        if kind == "ip_port" and not port.isdigit():
            continue
        try:
            ipaddress.ip_address(candidate)
            return kind, lower
        except ValueError:
            pass
    if DOMAIN_RE.fullmatch(lower):
        return "domain", lower
    return None


def find_entities(text):
    cves = sorted({c.upper() for c in CVE_RE.findall(text)})

    packages = set()
    for match in PURL_RE.findall(text):
        parsed = parse_purl(match.rstrip(".,;"))
        if parsed:
            packages.add(parsed)
    for tool, name in INSTALL_RE.findall(text):
        packages.add(("npm" if tool.lower() == "npm" else "PyPI", name, None))

    iocs = set()
    for token in DEFANGED_RE.findall(text):
        found = classify_ioc(token)
        if found:
            iocs.add(found)
    iocs.update(("sha256", h.lower()) for h in SHA256_RE.findall(text))
    iocs.update(("md5", h.lower()) for h in MD5_RE.findall(text))

    return {"cves": cves, "packages": sorted(packages, key=str), "iocs": sorted(iocs)}
