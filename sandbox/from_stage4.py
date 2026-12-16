"""Stage 4 -> 5 -> 6: run the sandbox on every finding Stage 4 routed, and attach the results.
Writes data/stage5_findings.json, and data/stage5_verdicts.json for python -m risk --sandbox."""
import json
import sys

from kb import data_dir, load_config
from sandbox import run as sandbox


def attach_sandbox_results(findings):
    """Add a "sandbox" entry to each routed finding: the results per profile, or why it was not run."""
    cfg = load_config("sandbox")
    for f in findings:
        if not f["route_to_sandbox"]:
            continue
        d = f["dependency"]
        allowed = cfg["allowlist"].get(d["name"], {}).get("versions", {})
        if d["version"] not in allowed:
            f["sandbox"] = {"status": "not_run", "why": "not on the allowlist; needs a real isolated sandbox"}
            continue
        reason = ", ".join(s["kind"] for s in f["signals"] if s["sandbox"]) or f["verdict"]
        results = [sandbox.run(d["name"], d["version"], profile, reason) for profile in cfg["profiles"]]
        worst = max((r["verdict"] for r in results), key=["clean", "suspicious", "malicious"].index)
        f["sandbox"] = {"status": "run", "verdict": worst, "results": results}
    return findings


def stage6_verdicts(findings):
    """Stage 6's format: {"PyPI:name@version": "confirmed" | "not_confirmed"}. A "suspicious"
    run (hidden code, no harmful action seen) is left out, so Stage 6 keeps its static estimate."""
    verdicts = {}
    for f in findings:
        d, verdict = f["dependency"], f.get("sandbox", {}).get("verdict")
        if verdict in ("malicious", "clean"):
            verdicts[f"{d['ecosystem']}:{d['name']}@{d['version']}"] = \
                "confirmed" if verdict == "malicious" else "not_confirmed"
    return verdicts


def main():
    source = sys.argv[1] if len(sys.argv) > 1 else data_dir() / "stage4_findings.json"
    with open(source, encoding="utf-8") as fh:
        findings = attach_sandbox_results(json.load(fh))
    out = data_dir() / "stage5_findings.json"
    out.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    (data_dir() / "stage5_verdicts.json").write_text(json.dumps(stage6_verdicts(findings), indent=2))
    for f in findings:
        if "sandbox" in f:
            d, s = f["dependency"], f["sandbox"]
            print(f"{d['name']} {d['version']}: sandbox {s.get('verdict', s['status']).upper()}"
                  + (f" ({s['why']})" if s["status"] == "not_run" else ""))
    print(f"-> {out}")


if __name__ == "__main__":
    main()
