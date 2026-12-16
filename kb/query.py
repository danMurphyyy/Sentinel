"""Read API for later stages. Scanners use only these functions; they never fetch."""
import sqlite3
from dataclasses import dataclass

from kb.normalise import fang, normalise_name, ranges_overlap, version_matches


@dataclass
class Hit:
    threat_id: str
    name: str | None
    type: str
    lane: str  # only "verified" hits may raise alerts
    confidence: float
    rank: float
    sources: list[str]  # most trusted first
    matched: str  # the version spec, IoC or CVE that matched


def connect_readonly(path):
    """Open the KB for reading only (store.connect would write its schema and seed rows)."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _hit(conn, threat_id, matched):
    t = conn.execute("SELECT * FROM threats WHERE id = ?", (threat_id,)).fetchone()
    rows = conn.execute(
        """SELECT s.name, max(s.trust) AS trust FROM links l
           JOIN reports r ON CAST(r.id AS TEXT) = l.from_id
           JOIN sources s ON s.id = coalesce(r.cites_source_id, r.source_id)
           WHERE l.to_type = 'threat' AND l.to_id = ? AND l.relation = 'alias_of' AND r.withdrawn = 0
           GROUP BY s.name ORDER BY trust DESC""", (threat_id,))
    return Hit(t["id"], t["name"], t["type"], t["lane"], t["confidence"], t["rank"],
               [row["name"] for row in rows], matched)


def _affects_rows(conn, ecosystem, name):
    return conn.execute(
        """SELECT pv.version, l.from_id FROM packages p
           JOIN package_versions pv ON pv.package_id = p.id
           JOIN links l ON l.to_type = 'package_version' AND l.to_id = CAST(pv.id AS TEXT)
                        AND l.relation = 'affects'
           WHERE p.ecosystem = ? AND p.name_normalised = ?""",
        (ecosystem, normalise_name(ecosystem, name)))


def lookup_package(conn, ecosystem, name, version):
    hits = {}
    for row in _affects_rows(conn, ecosystem, name):
        if row["from_id"] not in hits and version_matches(version, row["version"]):
            hits[row["from_id"]] = _hit(conn, row["from_id"], row["version"])
    return sorted(hits.values(), key=lambda h: -h.rank)


def lookup_range(conn, ecosystem, name, spec):
    """Threats affecting any version the manifest range allows: exposure on the next install."""
    hits = {}
    for row in _affects_rows(conn, ecosystem, name):
        if row["from_id"] not in hits and ranges_overlap(spec, row["version"]):
            hits[row["from_id"]] = _hit(conn, row["from_id"], row["version"])
    return sorted(hits.values(), key=lambda h: -h.rank)


def lookup_ioc(conn, value):
    value = fang(value)
    rows = conn.execute(
        """SELECT DISTINCT l.to_id, i.value_normalised FROM iocs i
           JOIN links l ON l.from_type = 'ioc' AND l.from_id = CAST(i.id AS TEXT)
                        AND l.relation = 'indicates'
           WHERE i.value_normalised IN (?, ?)""", (value, value.lower()))
    return sorted((_hit(conn, row["to_id"], row["value_normalised"]) for row in rows),
                  key=lambda h: -h.rank)


def lookup_cve(conn, cve):
    row = conn.execute("SELECT group_id FROM alias_groups WHERE external_id = ?",
                       (cve.upper(),)).fetchone()
    return _hit(conn, row["group_id"], cve.upper()) if row else None
