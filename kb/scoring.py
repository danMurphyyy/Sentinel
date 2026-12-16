"""Three-layer trust ranking: source trust, threat confidence, final rank; plus lanes.

rebuild() recomputes everything derived from the reports table."""
import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from kb import dedupe, load_config
from kb.normalise import normalise_name


def beta_trust(base, prior_weight, confirmed, withdrawn):
    """Beta posterior mean with a prior of mean `base` and weight `prior_weight`."""
    alpha, beta = base * prior_weight, (1 - base) * prior_weight
    return (alpha + confirmed) / (alpha + beta + confirmed + withdrawn)


def noisy_or(contributions):
    miss = 1.0
    for c in contributions:
        miss *= 1 - c
    return 1 - miss


def rebuild(conn, now=None):
    cfg = load_config("scoring")
    watchlist = set(load_config("watchlist")["ecosystems"])
    now = now or datetime.now(timezone.utc)

    sources = {row["id"]: dict(row) for row in conn.execute("SELECT * FROM sources")}
    reports = {}
    for row in conn.execute("SELECT id, source_id, cites_source_id, withdrawn, evidence_level, "
                            "published, ingested, record FROM reports"):
        report = dict(row)
        report["record"] = json.loads(row["record"])
        reports[row["id"]] = report
    # A re-report is judged by the source it cites.
    root = {rid: r["cites_source_id"] or r["source_id"] for rid, r in reports.items()}

    threat_records = {rid: r["record"] for rid, r in reports.items() if r["record"]["threat_type"]}
    by_report, aliases = dedupe.group(threat_records, cfg["rss_title_jaccard"], cfg["rss_window_days"])
    members = defaultdict(list)
    for rid, gid in by_report.items():
        members[gid].append(rid)

    # Layer 1: source trust from track record.
    tier_a = {sid for sid, s in sources.items() if s["tier"] == "A"}
    confirmed, withdrawn = Counter(), Counter()
    for rids in members.values():
        live_roots = {root[r] for r in rids if not reports[r]["withdrawn"]}
        for r in rids:
            if reports[r]["withdrawn"]:
                withdrawn[root[r]] += 1
            elif (live_roots & tier_a) - {root[r]}:
                confirmed[root[r]] += 1
    for sid, s in sources.items():
        s["trust"] = beta_trust(s["base_trust"], cfg["prior_weight"], confirmed[sid], withdrawn[sid])
        conn.execute("UPDATE sources SET confirmed_count = ?, withdrawn_count = ?, trust = ? WHERE id = ?",
                     (confirmed[sid], withdrawn[sid], s["trust"], sid))

    version_ids = {(r["ecosystem"], r["name_normalised"], r["version"], r["status"]): r["id"]
                   for r in conn.execute("SELECT pv.id, p.ecosystem, p.name_normalised, pv.version, "
                                         "pv.status FROM package_versions pv "
                                         "JOIN packages p ON p.id = pv.package_id")}
    ioc_ids = {(r["type"], r["value_normalised"]): (r["id"], r["verified_structured"])
               for r in conn.execute("SELECT id, type, value_normalised, verified_structured FROM iocs")}
    old_lanes = dict(conn.execute("SELECT id, lane FROM threats").fetchall())
    fast_words = re.compile(r"\b(" + "|".join(cfg["fast_keywords"]) + r")", re.I)

    threats, links = [], []
    for gid, rids in members.items():
        live = [r for r in rids if not reports[r]["withdrawn"]]
        records = [reports[r]["record"] for r in rids]

        # Layer 2: noisy-OR over independent root sources, each capped.
        best = {}
        for r in live:
            factor = cfg["evidence_factor"][reports[r]["evidence_level"]]
            contribution = min(cfg["single_source_cap"], sources[root[r]]["trust"] * factor)
            best[root[r]] = max(best.get(root[r], 0.0), contribution)
        confidence = noisy_or(best.values())
        group_iocs = {(i["type"], i["value"]) for r in live for i in reports[r]["record"]["iocs"]}
        if any(ioc_ids[key][1] for key in group_iocs):
            confidence = min(1.0, confidence + cfg["verified_ioc_bonus"])

        verified = confidence >= cfg["verified_min_confidence"] and (
            bool(set(best) & tier_a) or len(best) >= cfg["verified_min_independent_sources"])
        lane = "verified" if verified else "watch"

        # Layer 3: rank.
        ordered = sorted(rids, key=lambda r: -sources[root[r]]["trust"])
        top = reports[ordered[0]]["record"]
        first_reported = min(reports[r]["published"] or reports[r]["ingested"] for r in rids)
        ecosystems = sorted({p["ecosystem"] for rec in records for p in rec["packages"]})
        text = " ".join(f"{rec['threat_name'] or ''} {rec['text']}" for rec in records)
        fast = bool(fast_words.search(text)) or any(
            rec["vulnerability"] and rec["vulnerability"]["ransomware_use"] for rec in records)
        half_life = cfg["half_life_days_fast"] if fast else cfg["half_life_days_default"]
        age_days = max(0.0, (now - datetime.fromisoformat(first_reported)).total_seconds() / 86400)
        relevance = cfg["relevance_watchlist"] if watchlist & set(ecosystems) else cfg["relevance_other"]
        rank = confidence * relevance * math.exp(-age_days / half_life)

        entry_vector = next((reports[r]["record"]["entry_vector"] for r in ordered
                             if reports[r]["record"]["entry_vector"] != "unknown"), "unknown")
        threats.append((gid, top["threat_name"], top["threat_type"], entry_vector, first_reported,
                        json.dumps(ecosystems), confidence, lane, rank))

        for r in rids:
            links.append(("report", r, "alias_of", "threat", gid, r))
            if reports[r]["cites_source_id"]:
                links.append(("report", r, "cites", "source", reports[r]["cites_source_id"], r))
        # Withdrawn reports keep their membership but no longer assert facts.
        for r in live:
            rec = reports[r]["record"]
            for p in rec["packages"]:
                name = normalise_name(p["ecosystem"], p["name"])
                for v in p["versions"]:
                    links.append(("threat", gid, "affects", "package_version",
                                  version_ids[(p["ecosystem"], name, v, p["status"])], r))
            for ioc in rec["iocs"]:
                links.append(("ioc", ioc_ids[(ioc["type"], ioc["value"])][0], "indicates", "threat", gid, r))
            for tag in rec["capabilities"]:
                links.append(("threat", gid, "exhibits", "behaviour_pattern", tag, r))
            if rec["vulnerability"]:
                links.append(("threat", gid, "exploits", "vulnerability", rec["vulnerability"]["cve"], r))

    stamp = now.isoformat()
    events = [(t[0], old_lanes[t[0]], t[7], t[6], stamp) for t in threats
              if t[0] in old_lanes and old_lanes[t[0]] != t[7]]

    conn.execute("DELETE FROM threats")
    conn.execute("DELETE FROM links")
    conn.execute("DELETE FROM alias_groups")
    conn.executemany("INSERT INTO threats VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", threats)
    conn.executemany("INSERT INTO links VALUES (?, ?, ?, ?, ?, ?)", links)
    conn.executemany("INSERT INTO alias_groups VALUES (?, ?)", aliases.items())
    conn.executemany("INSERT INTO lane_events (threat_id, old_lane, new_lane, confidence, at) "
                     "VALUES (?, ?, ?, ?, ?)", events)
    conn.commit()
