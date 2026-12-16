"""python -m detect company/*            scan every service folder
python -m detect --package PyPI:colour-utils@1.2.1
Options: --deep (download contents for every package), --offline (local test index only),
--json out.json, --db data/kb.sqlite, --now 2026-12-12T12:00:00Z."""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from kb import data_dir, query
from kb.normalise import defang
from detect.deps import read_services
from detect.models import Dependency
from detect.pipeline import Detector
from detect.registry import Registries

ORDER = {"known_bad": 0, "suspicious": 1, "known_vulnerable": 2, "review": 3, "clean": 4}


def parse_package(text):
    eco, rest = text.split(":", 1)
    name, version = rest.rsplit("@", 1)
    return Dependency(eco, name, version)


def show(f):
    d = f.dependency
    tag = "" if f.installed else "  [NOT INSTALLED: next install would pull this]"
    print(f"\n{f.verdict.upper():17} {d.ecosystem}:{d.name}@{d.version}  score {f.score:.2f}"
          f"  services: {', '.join(d.services) or '-'}{tag}")
    for h in f.kb_hits:
        print(f"   kb   {h.lane:8} {h.threat_id} ({h.type}) conf {h.confidence:.2f}  "
              f"sources: {', '.join(h.sources)}")
    for s in f.signals:
        print(f"   {s.check:8} {s.weight:.2f}  {s.kind}: {s.detail}")
        for e in s.evidence[:2]:
            print(f"                 {e}")
    if f.iocs:
        more = f" (+{len(f.iocs) - 8} more)" if len(f.iocs) > 8 else ""
        print(f"   iocs     {', '.join(defang(i) for i in f.iocs[:8])}{more}")
    if f.route_to_sandbox:
        print("   -> route to Stage 5 sandbox")
    for e in f.errors:
        print(f"   error    {e}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m detect", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("services", nargs="*", help="service folders (with service.yaml)")
    ap.add_argument("--package", action="append", default=[], help="ECOSYSTEM:name@version")
    ap.add_argument("--deep", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--db", default=None)
    ap.add_argument("--json", default=None)
    ap.add_argument("--now", default=None)
    ap.add_argument("--all", action="store_true", help="print clean findings too")
    args = ap.parse_args(argv)
    # Windows consoles default to cp1252; package text can hold any character.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")

    deps = read_services(args.services) + [parse_package(p) for p in args.package]
    if not deps:
        ap.error("give service folders or --package")
    db = Path(args.db) if args.db else data_dir() / "kb.sqlite"
    conn = query.connect_readonly(db) if db.exists() else None
    if conn is None:
        print(f"note: no knowledge base at {db}; KB checks skipped", file=sys.stderr)
    now = (datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now
           else datetime.now(timezone.utc))

    registries = Registries(offline=args.offline)
    detector = Detector(conn, registries, now=now, deep=args.deep)
    findings = []
    try:
        for i, dep in enumerate(deps, 1):
            print(f"[{i}/{len(deps)}] {dep.ecosystem}:{dep.name}@{dep.version}", file=sys.stderr)
            findings += detector.check(dep)
    finally:
        registries.close()

    findings.sort(key=lambda f: (ORDER[f.verdict], -f.score))
    for f in findings:
        if args.all or f.verdict != "clean" or f.errors:
            show(f)
    counts = {v: sum(f.verdict == v for f in findings) for v in ORDER}
    print("\n" + "  ".join(f"{v}: {n}" for v, n in counts.items()))
    if args.json:
        Path(args.json).write_text(json.dumps([f.to_dict() for f in findings], indent=2, default=str))
    return 1 if counts["known_bad"] or counts["suspicious"] else 0


if __name__ == "__main__":
    sys.exit(main())
