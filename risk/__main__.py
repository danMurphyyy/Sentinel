"""python -m risk                 score the whole simulated company
Options: --sandbox verdicts.json (Stage 5 results), --budget N, --offline, --deep,
--json out.json (default data/risk_report.json), --now 2026-12-12T12:00:00Z."""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from kb import ROOT, data_dir, load_config, query
from kb.normalise import defang
from detect.pipeline import Detector
from detect.registry import Registries
from risk.report import build, load_sandbox


def show(it, n):
    tag = "" if it.installed else "  [next install only]"
    print(f"\n{n:>2}. {it.level.upper():8} {it.score:.2f}  {it.ecosystem}:{it.name}@{it.version}"
          f"  ({it.kind}){tag}")
    print(f"    {it.why}")
    print(f"    confidence {it.confidence:.2f} x severity {it.severity:.2f} x exposure {it.exposure:.2f}"
          f"   reaches {len(it.services)} service(s), {it.connected_nodes} connected node(s)")
    for svc, paths in it.paths.items():
        print(f"    path: {' -> '.join(paths[0])}" + (f"  (+{len(paths) - 1} more)" if len(paths) > 1 else ""))
    if it.sources:
        print(f"    sources: {', '.join(dict.fromkeys(it.sources))}")
    if it.iocs:
        print(f"    iocs: {', '.join(defang(i) for i in it.iocs[:3])}")
    print(f"    uncertain: {it.uncertainty}")
    if it.action:
        print(f"    action: {it.action}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m risk", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--company", default=str(ROOT / "company"))
    ap.add_argument("--budget", type=int, default=None)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--deep", action="store_true")
    ap.add_argument("--json", default=None)
    ap.add_argument("--now", default=None)
    ap.add_argument("--db", default=None)
    ap.add_argument("--sandbox", default=None)
    args = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")

    cfg = load_config("risk")
    if args.budget is not None:
        cfg["alert_budget"] = args.budget
    db = Path(args.db) if args.db else data_dir() / "kb.sqlite"
    conn = query.connect_readonly(db) if db.exists() else None
    if conn is None:
        print(f"note: no knowledge base at {db}; KB checks skipped", file=sys.stderr)
    now = (datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now
           else datetime.now(timezone.utc))

    registries = Registries(offline=args.offline)
    try:
        items, _ = build(conn, Path(args.company), Detector(conn, registries, now=now, deep=args.deep),
                         load_sandbox(args.sandbox), cfg)
    finally:
        registries.close()

    alerts = [it for it in items if it.lane == "alert"]
    digest = [it for it in items if it.lane == "digest"]
    print(f"ALERTS ({len(alerts)}, budget {cfg['alert_budget']})")
    for n, it in enumerate(alerts, 1):
        show(it, n)
    print(f"\nDIGEST ({len(digest)})")
    for it in digest:
        print(f"   {it.level:8} {it.score:.2f}  {it.ecosystem}:{it.name}@{it.version}  {it.title}"
              f"  [{', '.join(it.services)}]")
    counts = {lvl: sum(it.level == lvl for it in items) for lvl in ("critical", "high", "medium", "low")}
    print("\n" + "  ".join(f"{k}: {v}" for k, v in counts.items()))

    out = Path(args.json) if args.json else data_dir() / "risk_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"generated": now.isoformat(), "alert_budget": cfg["alert_budget"],
                               "items": [it.to_dict() for it in items]}, indent=2, default=str))
    print(f"report: {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
