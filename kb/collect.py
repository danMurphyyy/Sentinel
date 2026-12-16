"""Run collectors.

    python -m kb.collect --source osv_mal
    python -m kb.collect --all
"""
import argparse
import logging
import time

from kb import data_dir, fetch, load_config, scoring, store
from kb.collectors import cisa_kev, datadog, ghsa_malware, ncsc_rss, osv_mal, threatfox
from kb.normalise import defang

COLLECTORS = {"osv_mal": osv_mal, "ghsa_malware": ghsa_malware, "datadog": datadog,
              "cisa_kev": cisa_kev, "threatfox": threatfox, "ncsc_rss": ncsc_rss}

log = logging.getLogger("kb.collect")


def open_kb(path):
    conn = store.connect(path)
    # Register every configured source up front, so a source cited by another
    # (e.g. ghsa-malware inside OSV) gets its own tier and not "new".
    for name, cfg in load_config("sources").items():
        store.ensure_source(conn, name, cfg["tier"])
    conn.commit()
    return conn


def run_source(conn, name, cfg, client):
    started = time.time() - 1  # file times on Windows can lag the clock slightly
    run_id = store.start_run(conn, name)
    try:
        records_in, rejected = COLLECTORS[cfg["collector"]].run(conn, name, cfg, client)
    except fetch.SkipSource as e:
        log.warning("skipping %s: %s", name, e)
        store.finish_run(conn, run_id, "skipped", error=str(e))
        return
    except Exception as e:
        # One source failing must not stop the others; the failure is logged and recorded.
        conn.rollback()
        # Forget this run's snapshot hashes, or the next run would skip them as unchanged.
        for meta in (data_dir() / "raw" / name).glob("*.meta.json"):
            if meta.stat().st_mtime >= started:
                meta.unlink()
        log.exception("collector %s failed", name)
        store.finish_run(conn, run_id, "failed", error=f"{type(e).__name__}: {e}")
        return
    store.finish_run(conn, run_id, "ok", records_in, rejected)
    log.info("%s: %d records, %d rejected", name, records_in, rejected)
    if records_in:
        scoring.rebuild(conn)


def run_all(conn, names, client):
    sources = load_config("sources")
    for name in names:
        run_source(conn, name, sources[name], client)


def print_summary(conn, first_run_id, seconds):
    print("\nCollector runs")
    print(f"{'source':<14}{'status':<9}{'records':>9}{'rejected':>10}")
    for r in conn.execute("SELECT * FROM collector_runs WHERE id >= ? ORDER BY id", (first_run_id,)):
        print(f"{r['source']:<14}{r['status']:<9}{r['records_in']:>9}{r['records_rejected']:>10}")

    print("\nThreats by lane")
    for r in conn.execute("SELECT lane, count(*) AS n FROM threats GROUP BY lane"):
        print(f"  {r['lane']:<9}{r['n']:>8}")

    print("\nTop 10 by rank")
    top = conn.execute("SELECT * FROM threats ORDER BY rank DESC LIMIT 10").fetchall()
    for t in top:
        ioc = conn.execute(
            """SELECT i.value_normalised FROM links l JOIN iocs i ON l.from_id = CAST(i.id AS TEXT)
               WHERE l.from_type = 'ioc' AND l.to_id = ? LIMIT 1""", (t["id"],)).fetchone()
        ioc_text = f"  ioc={defang(ioc[0])}" if ioc else ""
        print(f"  {t['rank']:.3f}  {t['lane']:<8} conf={t['confidence']:.2f}  {t['id']}  "
              f"{(t['name'] or '')[:60]}{ioc_text}")
    print(f"\nTime taken: {seconds:.1f}s")


def main(argv=None):
    sources = load_config("sources")
    parser = argparse.ArgumentParser(description="Collect threat intelligence into the knowledge base.")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--source", choices=list(sources))
    which.add_argument("--all", action="store_true")
    parser.add_argument("--db", default=str(data_dir() / "kb.sqlite"))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    data_dir().mkdir(parents=True, exist_ok=True)
    conn = open_kb(args.db)
    first_run_id = (conn.execute("SELECT max(id) FROM collector_runs").fetchone()[0] or 0) + 1
    started = time.monotonic()
    with fetch.make_client() as client:
        run_all(conn, list(sources) if args.all else [args.source], client)
    print_summary(conn, first_run_id, time.monotonic() - started)


if __name__ == "__main__":
    main()
