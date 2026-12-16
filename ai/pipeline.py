"""AI layer pipeline for one update: features -> reviewer -> score -> sandbox -> similarity, risk, summary.
CLI: python -m ai.pipeline colour-utils 1.2.0 1.2.1 [more new versions]  |  --stage4"""
import argparse
import json
import sys

from ai import adapters, classifier, llm, score_fallback
from ai.features import extract
from ai.reviewer import ask_triggers, review
from ai.similarity import behaviour_text, local_patterns, top_matches
from ai.summary import summarise
from kb import data_dir, load_config
from kb.query import connect_readonly


def analyse_update(name, old, new, context=None, post=None):
    """context: {"graph": Stage 3 graph, "conn": KB connection or None, "write_kb": bool}."""
    context = context or {}
    cfg = load_config("models")
    graph = context.get("graph") or adapters.company_graph()
    conn = context.get("conn")
    tokens_before = llm.usage["tokens"]

    features = extract(name, old, new)
    rev = review(features, cfg, post)
    predicted = classifier.predict(features)
    prob, threshold = predicted or (score_fallback.score(features), cfg["route_threshold"])

    sandbox = {"status": "not_routed", "runs": [], "confirmed": False, "trigger": None}
    if features["caps"] and (prob >= threshold or rev["injection"] or rev["refused"]):
        conditions = features["conditions"] + rev["triggers"]
        if not conditions:
            conditions = ask_triggers(features, cfg, post)
        sandbox = adapters.sandbox_runs(name, new, conditions, cfg["condition_profiles"],
                                         cfg["max_condition_runs"])
    verdict = ("confirmed" if sandbox["confirmed"] else "not_confirmed") if sandbox["status"] == "run" else None

    patterns = (adapters.kb_patterns(conn) if conn else []) or local_patterns()
    matches = top_matches(behaviour_text(rev["intent"], features["caps"]), patterns) if features["caps"] else []

    item = adapters.risk(features, prob, rev, verdict, graph, cfg)
    evidence = {"package": name, "old": old, "new": new, "caps": features["caps"],
                "conditions": [c["n"] for c in features["conditions"]], "intent": rev["intent"],
                "sandbox": {"confirmed": sandbox["confirmed"], "trigger": sandbox["trigger"]},
                "top_match": matches[0]["id"] if matches else None, "services": item.services,
                "risk": {"level": item.level, "score": item.score, "why": item.why}}
    text, mode = summarise(evidence, item.to_dict(), None, cfg, post)
    written = adapters.write_back(conn, features, rev, sandbox) if context.get("write_kb") and conn else None
    return {"package": name, "old": old, "new": new, "features": features, "review": rev, "prob": prob, "model": "drift" if predicted else "fallback",
            "sandbox": sandbox, "matches": matches, "risk": item.to_dict(), "summary": text,
            "summary_mode": mode, "kb_written": written, "llm_tokens": llm.usage["tokens"] - tokens_before}


def table(results):
    rows = [("update", "caps", "intent", "prob", "sandbox", "top match", "risk", "tokens")]
    for r in results:
        sb = r["sandbox"]
        sandbox = (f"confirmed ({sb['trigger']})" if sb["confirmed"] else
                   "not confirmed" if sb["status"] == "run" else sb["status"])
        rows.append((f"{r['old']}->{r['new']}", ",".join(r["features"]["caps"]) or "-",
                     (r["review"]["intent"] or "-")[:40], f"{r['prob']:.2f}", sandbox,
                     (r["matches"][0]["id"] if r["matches"] else "-")[:30],
                     f"{r['risk']['level']} {r['risk']['score']:.2f}", str(r["llm_tokens"])))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(row, widths)) for row in rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("package", nargs="?")
    ap.add_argument("old", nargs="?")
    ap.add_argument("new", nargs="*")
    ap.add_argument("--stage4", action="store_true", help="analyse the updates in data/stage4_findings.json")
    ap.add_argument("--write-kb", action="store_true", help="store sandbox-confirmed behaviour in the KB")
    args = ap.parse_args(argv)

    if args.stage4:
        findings = json.loads((data_dir() / "stage4_findings.json").read_text(encoding="utf-8"))
        updates = adapters.updates_from_stage4(findings)
    elif args.package and args.old and args.new:
        updates = [(args.package, args.old, new) for new in args.new]
    else:
        ap.error("give a package, an old version and new versions, or --stage4")

    db = data_dir() / "kb.sqlite"
    if args.write_kb:
        from kb.store import connect
        conn = connect(db)
    else:
        conn = connect_readonly(db) if db.exists() else None
    context = {"graph": adapters.company_graph(), "conn": conn, "write_kb": args.write_kb}
    results = []
    for name, old, new in updates:
        print(f"analysing {name} {old} -> {new} ...", file=sys.stderr)
        results.append(analyse_update(name, old, new, context))
    out = data_dir() / "ai_findings.json"
    out.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    for r in results:
        print(r["summary"], "\n")
    print(table(results))
    print(f"\n-> {out}")


if __name__ == "__main__":
    main()
