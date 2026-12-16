"""SQLite storage. Reports are the source of truth; threats, alias groups and links
are derived from them by scoring.rebuild()."""
import json
import sqlite3
from datetime import datetime, timezone

from kb import load_config
from kb.extract import CAPABILITY_KEYWORDS
from kb.normalise import normalise_name, purl
from kb.schema import reject, validate

DDL = """
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    tier TEXT NOT NULL,
    base_trust REAL NOT NULL,
    confirmed_count INTEGER NOT NULL DEFAULT 0,
    withdrawn_count INTEGER NOT NULL DEFAULT 0,
    trust REAL NOT NULL,
    first_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    external_id TEXT NOT NULL,
    url TEXT,
    published TEXT,
    modified TEXT,
    withdrawn INTEGER NOT NULL DEFAULT 0,
    cites_source_id INTEGER REFERENCES sources(id),
    evidence_level INTEGER NOT NULL,
    raw_ref TEXT,
    ingested TEXT NOT NULL,
    record TEXT NOT NULL,
    UNIQUE (source_id, external_id)
);
CREATE TABLE IF NOT EXISTS threats (
    id TEXT PRIMARY KEY,
    name TEXT,
    type TEXT NOT NULL,
    entry_vector TEXT NOT NULL,
    first_reported TEXT,
    ecosystems TEXT NOT NULL,
    confidence REAL NOT NULL,
    lane TEXT NOT NULL,
    rank REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve TEXT PRIMARY KEY,
    cwes TEXT NOT NULL DEFAULT '[]',
    affected TEXT NOT NULL DEFAULT '[]',
    exploited INTEGER NOT NULL DEFAULT 0,
    kev_date_added TEXT,
    ransomware_use INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    name_normalised TEXT NOT NULL,
    purl TEXT NOT NULL,
    UNIQUE (ecosystem, name_normalised)
);
CREATE TABLE IF NOT EXISTS package_versions (
    id INTEGER PRIMARY KEY,
    package_id INTEGER NOT NULL REFERENCES packages(id),
    version TEXT NOT NULL,
    status TEXT NOT NULL,
    UNIQUE (package_id, version, status)
);
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    value_normalised TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    verified_structured INTEGER NOT NULL DEFAULT 0,
    UNIQUE (type, value_normalised)
);
-- kind: capability (filled now), structure_fp and cwe_pattern (left empty for the scanning stage)
CREATE TABLE IF NOT EXISTS behaviour_patterns (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    signature TEXT NOT NULL,
    description TEXT
);
CREATE TABLE IF NOT EXISTS links (
    from_type TEXT NOT NULL,
    from_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    to_type TEXT NOT NULL,
    to_id TEXT NOT NULL,
    report_id INTEGER REFERENCES reports(id)
);
CREATE INDEX IF NOT EXISTS links_from ON links (from_type, from_id, relation);
CREATE INDEX IF NOT EXISTS links_to ON links (to_type, to_id, relation);
CREATE TABLE IF NOT EXISTS alias_groups (
    external_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lane_events (
    id INTEGER PRIMARY KEY,
    threat_id TEXT NOT NULL,
    old_lane TEXT NOT NULL,
    new_lane TEXT NOT NULL,
    confidence REAL NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS collector_runs (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    started TEXT NOT NULL,
    finished TEXT,
    status TEXT NOT NULL,
    records_in INTEGER NOT NULL DEFAULT 0,
    records_rejected INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
"""


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat() if dt else None


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(DDL)
    conn.executemany(
        "INSERT OR IGNORE INTO behaviour_patterns (id, kind, signature, description) "
        "VALUES (?, 'capability', ?, ?)",
        [(tag, json.dumps({"keywords": words}), f"Advisory text mentions {tag}")
         for tag, words in CAPABILITY_KEYWORDS.items()])
    conn.commit()
    return conn


def ensure_source(conn, name, tier):
    row = conn.execute("SELECT id FROM sources WHERE name = ?", (name,)).fetchone()
    if row:
        return row["id"]
    base = load_config("scoring")["tier_trust"][tier]
    cur = conn.execute(
        "INSERT INTO sources (name, tier, base_trust, trust, first_seen) VALUES (?, ?, ?, ?, ?)",
        (name, tier, base, base, utcnow()))
    return cur.lastrowid


def add_report(conn, source, record, raw_ref):
    source_id = conn.execute("SELECT id FROM sources WHERE name = ?", (source,)).fetchone()["id"]
    cites_id = ensure_source(conn, record.cites, "new") if record.cites else None
    conn.execute(
        """INSERT INTO reports (source_id, external_id, url, published, modified, withdrawn,
                                cites_source_id, evidence_level, raw_ref, ingested, record)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (source_id, external_id) DO UPDATE SET
               url = excluded.url, published = excluded.published, modified = excluded.modified,
               withdrawn = excluded.withdrawn, cites_source_id = excluded.cites_source_id,
               evidence_level = excluded.evidence_level, raw_ref = excluded.raw_ref,
               record = excluded.record""",
        (source_id, record.external_id, record.url, iso(record.published), iso(record.modified),
         record.withdrawn, cites_id, record.evidence_level, raw_ref, utcnow(),
         record.model_dump_json()))

    for p in record.packages:
        name = normalise_name(p.ecosystem, p.name)
        conn.execute("INSERT OR IGNORE INTO packages (ecosystem, name_normalised, purl) VALUES (?, ?, ?)",
                     (p.ecosystem, name, purl(p.ecosystem, name)))
        package_id = conn.execute("SELECT id FROM packages WHERE ecosystem = ? AND name_normalised = ?",
                                  (p.ecosystem, name)).fetchone()["id"]
        conn.executemany(
            "INSERT OR IGNORE INTO package_versions (package_id, version, status) VALUES (?, ?, ?)",
            [(package_id, v, p.status) for v in p.versions])

    seen = iso(record.published) or utcnow()
    last = iso(record.modified) or seen
    for ioc in record.iocs:
        conn.execute(
            """INSERT INTO iocs (type, value_normalised, first_seen, last_seen, verified_structured)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (type, value_normalised) DO UPDATE SET
                   first_seen = min(first_seen, excluded.first_seen),
                   last_seen = max(last_seen, excluded.last_seen),
                   verified_structured = max(verified_structured, excluded.verified_structured)""",
            (ioc.type, ioc.value, seen, last, ioc.verified_structured))

    v = record.vulnerability
    if v:
        conn.execute(
            """INSERT INTO vulnerabilities (cve, cwes, affected, exploited, kev_date_added, ransomware_use)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (cve) DO UPDATE SET
                   cwes = CASE WHEN excluded.cwes != '[]' THEN excluded.cwes ELSE cwes END,
                   affected = CASE WHEN excluded.affected != '[]' THEN excluded.affected ELSE affected END,
                   exploited = max(exploited, excluded.exploited),
                   kev_date_added = coalesce(excluded.kev_date_added, kev_date_added),
                   ransomware_use = max(ransomware_use, excluded.ransomware_use)""",
            (v.cve, json.dumps(v.cwes), json.dumps(v.affected), bool(v.exploited),
             v.kev_date_added.isoformat() if v.kev_date_added else None, bool(v.ransomware_use)))


def ingest(conn, source, raw_items, to_reports, raw_ref):
    """Map raw source items to records, pass each through the schema gate and store it.

    Returns (records_in, records_rejected)."""
    records_in = records_rejected = 0
    for raw in raw_items:
        try:
            items = to_reports(raw)
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            # Upstream item missing fields we need: reject it, keep going with the rest.
            records_in += 1
            records_rejected += 1
            reject(source, raw, f"{type(e).__name__}: {e}")
            continue
        for data in items:
            records_in += 1
            record = validate(source, data)
            if record is None:
                records_rejected += 1
            else:
                add_report(conn, source, record, raw_ref)
    conn.commit()
    return records_in, records_rejected


def exploited_cves(conn):
    return {row["cve"] for row in conn.execute("SELECT cve FROM vulnerabilities WHERE exploited = 1")}


def start_run(conn, source):
    cur = conn.execute("INSERT INTO collector_runs (source, started, status) VALUES (?, ?, 'running')",
                       (source, utcnow()))
    conn.commit()
    return cur.lastrowid


def finish_run(conn, run_id, status, records_in=0, records_rejected=0, error=None):
    conn.execute(
        "UPDATE collector_runs SET finished = ?, status = ?, records_in = ?, records_rejected = ?, "
        "error = ? WHERE id = ?",
        (utcnow(), status, records_in, records_rejected, error, run_id))
    conn.commit()
