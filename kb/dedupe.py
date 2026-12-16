"""Alias grouping (union-find over external IDs) and RSS clustering."""
import re
from collections import defaultdict
from datetime import datetime
from itertools import combinations

from kb.normalise import purl

# Which member names the group: MAL-x beats GHSA-y beats CVE-z, and so on.
ID_PRIORITY = ("MAL-", "GHSA-", "CVE-", "family:", "pkg:")


def find(parent, x):
    parent.setdefault(x, x)
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x


def union(parent, a, b):
    parent[find(parent, a)] = find(parent, b)


def id_priority(node):
    for i, prefix in enumerate(ID_PRIORITY):
        if node.startswith(prefix):
            return i, node
    return len(ID_PRIORITY), node


def nodes_for(record):
    nodes = [record["external_id"], *record["aliases"]]
    # A malicious package is the same threat whoever reports it, so the package itself
    # is an identifier. Not for vulnerabilities: one package can have many CVEs.
    if record["threat_type"] == "malicious_package":
        nodes += [purl(p["ecosystem"], p["name"]) for p in record["packages"]]
    return nodes


def title_words(title):
    return set(re.findall(r"[a-z0-9]+", (title or "").lower()))


def jaccard(a, b):
    return len(a & b) / len(a | b) if a | b else 0.0


def rss_pairs(campaigns, threshold, window_days):
    """Pairs of campaign records that share an IoC, or have similar titles within the window."""
    for a, b in combinations(campaigns, 2):
        shared_ioc = ({(i["type"], i["value"]) for i in a["iocs"]}
                      & {(i["type"], i["value"]) for i in b["iocs"]})
        close = False
        if a["published"] and b["published"]:
            gap = datetime.fromisoformat(a["published"]) - datetime.fromisoformat(b["published"])
            close = abs(gap.days) <= window_days
        if shared_ioc or (close and jaccard(title_words(a["threat_name"]),
                                            title_words(b["threat_name"])) >= threshold):
            yield a["external_id"], b["external_id"]


def group(records, threshold, window_days):
    """Group threat records. records: {report_id: record dict}.

    Returns ({report_id: group_id}, {external_id: group_id})."""
    parent = {}
    for record in records.values():
        nodes = nodes_for(record)
        find(parent, nodes[0])
        for node in nodes[1:]:
            union(parent, nodes[0], node)

    # CVEs and packages already cluster RSS items through the aliases above; this adds
    # the IoC and title rules for items that name neither.
    campaigns = [r for r in records.values() if r["threat_type"] == "campaign"]
    for a, b in rss_pairs(campaigns, threshold, window_days):
        union(parent, a, b)

    members = defaultdict(list)
    for node in list(parent):
        members[find(parent, node)].append(node)
    group_ids = {root: min(nodes, key=id_priority) for root, nodes in members.items()}
    aliases = {node: group_ids[find(parent, node)] for node in parent}
    by_report = {rid: aliases[r["external_id"]] for rid, r in records.items()}
    return by_report, aliases
