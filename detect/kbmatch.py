"""Deterministic matching against the knowledge base. Reads through kb.query, plus one
read-only query for capability patterns."""
import re

from kb import query
from detect.capabilities import kb_tags
from detect.models import Signal

MALICIOUS_TYPES = {"malicious_package", "malware_family", "campaign"}


def package_hits(conn, dep):
    """Stage 4 step 1: is this exact version known-bad or known-vulnerable?"""
    return query.lookup_package(conn, dep.ecosystem, dep.name, dep.version)


def ioc_signals(conn, iocs, cfg):
    signals = []
    for value in sorted(iocs):
        host = re.match(r"\w+://([^/:]+)", value)
        for candidate in sorted({value, host.group(1)} if host else {value}):
            for hit in query.lookup_ioc(conn, candidate):
                verified = hit.lane == "verified"
                signals.append(Signal(
                    "match", "ioc_match", 0.9 if verified else cfg["kb"]["ioc_watch_weight"],
                    f"code contacts {candidate}, a {hit.lane} indicator of {hit.threat_id} "
                    f"({hit.name or hit.type}; sources: {', '.join(hit.sources)})", sandbox=True))
    return signals


def capability_signals(conn, tags, cfg, baseline_tags=frozenset()):
    """Does this version behave like a known threat? Jaccard on KB capability tags.
    Only asked when the threat-shaped behaviour is new since the baseline: a package that
    has always read .netrc and talked to the network (httpx) is not a new stealer."""
    mine = kb_tags(tags)
    if not mine or not mine - kb_tags(baseline_tags):
        return []
    rows = conn.execute(
        """SELECT l.from_id AS threat, group_concat(DISTINCT l.to_id) AS tags,
                  t.confidence, t.lane, t.name, t.type
           FROM links l JOIN threats t ON t.id = l.from_id
           WHERE l.from_type = 'threat' AND l.relation = 'exhibits'
           GROUP BY l.from_id""").fetchall()
    best = None
    for row in rows:
        theirs = set(row["tags"].split(","))
        jaccard = len(mine & theirs) / len(mine | theirs)
        if jaccard >= cfg["kb"]["capability_match_min_jaccard"] and (
                best is None or (jaccard, row["confidence"]) > best[0]):
            best = ((jaccard, row["confidence"]), row, theirs)
    if not best:
        return []
    (jaccard, conf), row, theirs = best
    return [Signal("match", "behaves_like_known_threat",
                   cfg["kb"]["capability_match_weight"] * conf,
                   f"capabilities {sorted(mine)} match {row['threat']} ({row['name'] or row['type']}, "
                   f"{row['lane']}) on {sorted(mine & theirs)}, Jaccard {jaccard:.2f}")]
