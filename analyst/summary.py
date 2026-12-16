"""Stage 7: one plain summary per risk item for the human analyst. Risk levels come from Stage 6;
evidence from Stage 4 and sandbox runs from Stage 5. Run: python -m analyst.summary"""
import argparse
import json
import re
import sys

import yaml
from packaging.version import InvalidVersion, Version

from kb import ROOT, data_dir
from kb.normalise import defang


def fix_version(cves):
    """Newest fixed version across the item's CVEs: the lowest release that fixes them all."""
    fixed = []
    for cve in cves:
        try:
            fixed.append(Version(cve["fixed"].split(",")[0].strip()))
        except (AttributeError, InvalidVersion):
            continue
    return str(max(fixed)) if fixed else None


def first_action(item, finding):
    name, version = item["name"], item["version"]
    if item["kind"] in ("malicious", "suspicious"):
        if not item["installed"]:
            spec = finding["dependency"]["spec"] if finding else "the range"
            return f"Exclude {version} from the range '{spec}' (for example '{spec},!={version}')"
        signals = finding["signals"] if finding else item["signals"]
        baseline = next((m.group(1) for s in signals
                         for m in [re.search(r"new since (?:baseline )?(\S+)", s["detail"])] if m), None)
        action = (f"Pin {name}=={baseline} (the last version without these changes) and regenerate the lockfile"
                  if baseline else f"Remove {name} or replace it with a maintained alternative")
        runs = (finding or {}).get("sandbox", {}).get("results", [])
        if any(r["profile"] == "ci" and r["verdict"] == "malicious" for r in runs):
            action += "; treat secrets in CI jobs that installed it as exposed and rotate them"
        return action
    fix = fix_version(item["cves"])
    if fix is None:
        return f"No fixed release is listed: replace or remove {name}, or accept the risk with a compensating control"
    parents = sorted({path[1].split("@")[0] for paths in item["paths"].values() for path in paths if len(path) > 2})
    if not parents:
        return f"Upgrade to {name}>={fix}"
    return (f"Upgrade {', '.join(parents)} to a release that allows {name}>={fix}, "
            f"or override it with a constraint ({name}>={fix}) and check {', '.join(parents)} still works")


def write_item(item, finding, estimated):
    lines = [f"## [{item['level'].upper()}] {item['ecosystem']} {item['name']} {item['version']}"
             f"  (score {item['score']:.2f}, {item['kind']})", "", "**What's compromised**"]
    for paths in item["paths"].values():
        for path in paths:
            line = f"- {' -> '.join(path)}"
            if not item["installed"] and finding:
                line += f"  (range '{finding['dependency']['spec']}' would pull {item['version']})"
            lines.append(line)
    if not item["paths"]:
        lines.append("- no path found in the Stage 3 graph")

    lines += ["", "**How many systems**",
              f"- {len(item['services'])} service(s): {', '.join(item['services'])}",
              f"- environments: {', '.join(f'{s}: {e}' for s, e in item['environments'].items())}",
              f"- {'installed now' if item['installed'] else 'exposed on next install (not installed now)'}",
              "", "**Cause**", f"- {item['title']}"]
    for s in [s for s in (finding["signals"] if finding else item["signals"]) if s.get("check") != "kb"][:5]:
        ev = s.get("evidence") or []
        where = f" ({ev[0]['file']}:{ev[0]['line']})" if ev and ev[0]["line"] else ""
        lines.append(f"- change: {s['kind']}: {s['detail']}{where}")
    exploited = [c for c in item["cves"] if c.get("exploited")]
    for c in exploited:
        lines.append(f"- {c['id']}: exploited in the wild (CISA KEV, added {c.get('kev_date_added', '?')}); "
                     f"{c['title']}; fixed in {c['fixed']}")
    others = len(item["cves"]) - len(exploited)
    if others:
        lines.append(f"- {others} other known CVE(s), none known to be exploited" if exploited
                     else "- none of these CVEs is known to be exploited")
    hits = finding["kb_hits"] if finding else []
    sources = hits[0]["sources"] if hits else item["sources"]  # KB lists them most trusted first
    if sources:
        lines.append(f"- sources, most trusted first: {', '.join(sources)}")
    elif item["cves"]:
        lines.append("- source: public CVE records, matched by Trivy on the exact version")
    else:
        lines.append("- no public report yet: the evidence is our own analysis")
    if item["iocs"]:
        lines.append(f"- indicators: {', '.join(defang(i) for i in item['iocs'][:3])}")
    sandbox = (finding or {}).get("sandbox")
    if sandbox and sandbox["status"] == "run":
        for r in sandbox["results"]:
            seen = [f"{label} {e['detail']} (during {e['phase']})"
                    for k, label in (("canary_access", "canary:"), ("network_attempts", "network:"),
                                     ("processes", "process:"), ("dynamic_code", "hidden code:"))
                    for e in r[k]]
            lines.append(f"- sandbox [{r['profile']}]: {r['verdict']}" + (f": {'; '.join(seen)}" if seen else ""))
    elif sandbox:
        lines.append(f"- sandbox: not run ({sandbox['why']})")

    lines += ["", f"**Risk level: {item['level'].upper()}**: {item['why']}.",
              f"- score {item['score']:.2f} = confidence {item['confidence']:.2f} x severity "
              f"{item['severity']:.2f} x exposure {item['exposure']:.2f} (Stage 6)",
              f"- main uncertainty: {item['uncertainty']}",
              f"- estimated versions: {'yes, no lockfile for ' + ', '.join(estimated) if estimated else 'no, exact versions from lockfiles'}",
              "", f"**Suggested first action** (the analyst decides): {first_action(item, finding)}.", ""]
    return "\n".join(lines)


def summarise(report, findings):
    """Markdown: a full write-up for each alert, then one line per digest item."""
    by_key = {(f["dependency"]["ecosystem"], f["dependency"]["name"], f["dependency"]["version"], f["installed"]): f
              for f in findings}
    alerts = [it for it in report["items"] if it["lane"] == "alert"]
    digest = [it for it in report["items"] if it["lane"] == "digest"]
    parts = [f"# Supply-chain findings for the analyst\n\n"
             f"Simulated company (Acme Checkout Ltd does not exist). {len(alerts)} alert(s) within a daily "
             f"budget of {report['alert_budget']}, {len(digest)} in the digest. Suggested actions are "
             "suggestions: the analyst decides.\n"]
    for item in alerts:
        finding = by_key.get((item["ecosystem"], item["name"], item["version"], item["installed"]))
        estimated = []
        for s in item["services"]:
            info = yaml.safe_load((ROOT / "company" / s / "service.yaml").read_text())
            if not (ROOT / "company" / s / info["lockfile"]).exists():
                estimated.append(s)
        parts.append(write_item(item, finding, estimated))
    if digest:
        parts.append("## Digest (not alerted today)\n")
        parts += [f"- {it['level']:8} {it['score']:.2f}  {it['ecosystem']} {it['name']} {it['version']}: "
                  f"{it['title']} [{', '.join(it['services'])}]" for it in digest]
    return "\n".join(parts) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--risk", default=str(data_dir() / "risk_report.json"), help="Stage 6 report")
    ap.add_argument("--findings", default=str(data_dir() / "stage5_findings.json"), help="Stage 4+5 findings")
    args = ap.parse_args()
    with open(args.risk, encoding="utf-8") as fh:
        report = json.load(fh)
    try:
        with open(args.findings, encoding="utf-8") as fh:
            findings = json.load(fh)
    except FileNotFoundError:
        print(f"note: no {args.findings}; summary without Stage 4 evidence or sandbox runs", file=sys.stderr)
        findings = []

    text = summarise(report, findings)
    out = data_dir() / "stage7_summary.md"
    out.write_text(text, encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(text)
    print(f"-> {out}")


if __name__ == "__main__":
    main()
