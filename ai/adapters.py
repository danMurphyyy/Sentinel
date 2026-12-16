"""Thin glue between the AI layer and Stages 3-7. Nothing here changes how those stages work."""
from detect.registry import Registries

# Stage 4 capability tags -> the AI layer's names. Tags not listed keep their Stage 4 name.
STAGE4_TO_AI = {
    "network": "network_call",
    "install_network": "network_call",
    "env_harvest": "credential_env_read",
    "env_read": "env_read",
    "process_spawn": "subprocess_exec",
    "dynamic_exec": "eval_exec",
    "obfuscation": "base64_decode",
    "credential_file_read": "credential_file_read",
    "install_hook": "install_hook_code",
    "local_llm": "local_llm_call",
}


def stage4_caps(tags):
    return {STAGE4_TO_AI.get(tag, tag) for tag in tags}


def version_files(name, version, ecosystem="PyPI", registries=None):
    """The same files Stage 4 reads: the local test index first, else PyPI (host-checked)."""
    regs = registries or Registries(offline=True)
    return regs.artifact(ecosystem, name, version)


# Stage 3: blast radius from the company graph

def company_graph():
    from kb import ROOT
    from kb.deptree import build_graph, load_company
    return build_graph(load_company(ROOT / "company"))


def installed_version(graph, name, ecosystem="PyPI"):
    """The version the company runs now, or None if no service uses the package."""
    from kb.normalise import normalise_name
    key = normalise_name(ecosystem, name)
    return next((node[2] for node in graph.nodes
                 if isinstance(node, tuple) and node[:2] == (ecosystem, key)), None)


def blast(graph, name, version, ecosystem="PyPI"):
    from kb.deptree import blast_radius
    return blast_radius(graph, ecosystem, name, version)


# Stage 5: sandbox runs, one per condition the code checks

def condition_profile(condition, mapping):
    """The Stage 5 profile that replays a condition like {"k": "env", "n": "CI"}, or None."""
    for word in (condition.get("n"), condition.get("v")):
        if word and str(word).upper() in mapping:
            return mapping[str(word).upper()]
    return None


def sandbox_runs(name, version, conditions, mapping, limit=6):
    """Baseline run, then one run per Stage 5 profile the conditions map to."""
    from sandbox.run import run
    wanted = []
    for c in conditions:
        p = condition_profile(c, mapping)
        if p and p not in wanted:
            wanted.append(p)
    try:
        runs = [run(name, version, "laptop", reason="baseline")]
        runs += [run(name, version, p, reason="condition") for p in wanted[:limit]]
    except PermissionError as e:
        return {"status": "not_run", "reason": str(e), "runs": [], "confirmed": False, "trigger": None}
    bad = [r for r in runs if r["verdict"] == "malicious"]
    trigger = None
    if bad:
        names = sorted({c["n"] for c in conditions if condition_profile(c, mapping) == bad[0]["profile"]})
        trigger = "baseline" if bad[0]["profile"] == "laptop" else f"{bad[0]['profile']} ({', '.join(names)})"
    return {"status": "run", "runs": runs, "confirmed": bool(bad), "trigger": trigger,
            "unreplayed": [c for c in conditions if not condition_profile(c, mapping)]}


# Stage 6: risk, where the LLM-derived inputs can only raise it

AI_TO_STAGE4 = {"network_call": "network", "credential_env_read": "env_harvest", "env_read": "env_read",
                "subprocess_exec": "process_spawn", "eval_exec": "dynamic_exec",
                "base64_decode": "obfuscation", "install_hook_code": "install_hook",
                "local_llm_call": "local_llm", "credential_file_read": "credential_file_read"}


def _finding(features, prob, version, extra=()):
    from detect.models import Dependency, Finding, Signal
    caps = {AI_TO_STAGE4.get(c, c) for c in features["caps"]}
    if {"install_hook", "network"} <= caps:
        caps.add("install_network")
    signals = [Signal("ai", f"capability_added:{AI_TO_STAGE4.get(c, c)}", 0.0, f"{c}: new in {features['new']}")
               for c in features["caps"]] + list(extra)
    return Finding(Dependency("PyPI", features["package"], version), signals=signals,
                   iocs=[h.replace("[.]", ".") for h in features["new_hosts_defanged"]], capabilities=sorted(caps),
                   verdict="suspicious", score=prob)


def risk(features, prob, review, sandbox_verdict, graph, mcfg):
    """Stage 6 item for this update. Scored without and with the LLM inputs; the higher wins."""
    from detect.models import Signal
    from kb import load_config
    from risk.score import finish, malicious_item
    cfg = load_config("risk")
    raise_cfg = mcfg["llm_raise"]
    version = installed_version(graph, features["package"]) or features["new"]
    base = malicious_item(_finding(features, prob, version), graph, cfg, sandbox_verdict)

    boosts = []
    if review.get("injection"):
        boosts.append(("reviewer:injection", raise_cfg["injection"], "code tries to instruct the AI reviewer"))
    if review.get("refused"):
        boosts.append(("reviewer:refused", raise_cfg["refused"], "reviewer refused or went off-topic"))
    if review.get("cwe") and review.get("conf", 0) >= raise_cfg["min_conf_for_cwe"]:
        boosts.append(("reviewer:cwe", raise_cfg["cwe"], f"reviewer: {', '.join(review['cwe'])}"))
    llm_prob = max([prob] + [w for _, w, _ in boosts])
    with_llm = malicious_item(_finding(features, llm_prob, version,
                                       [Signal("ai", k, w, d) for k, w, d in boosts]),
                              graph, cfg, sandbox_verdict)
    item = with_llm if with_llm.confidence > base.confidence else base
    item.version = features["new"]
    finish([item], cfg)
    return item


# Knowledge base: read behaviour patterns, write back only sandbox-confirmed behaviour

def kb_patterns(conn):
    """One pattern per distinct set of capability tags known threats exhibit."""
    rows = conn.execute(
        """SELECT tags, count(*) AS n, min(name) AS example FROM (
               SELECT t.id, coalesce(t.name, t.id) AS name,
                      group_concat(DISTINCT l.to_id) AS tags
               FROM links l JOIN threats t ON t.id = l.from_id
               WHERE l.from_type = 'threat' AND l.relation = 'exhibits' GROUP BY t.id)
           GROUP BY tags""").fetchall()
    return [{"id": f"kb:{row['tags']}", "text": f"known threats ({row['n']}, e.g. {row['example']}) that "
             f"{row['tags'].replace(',', ', ').replace('_', ' ')}"} for row in rows]


def write_back(conn, features, review, sandbox):
    """Store a sandbox-confirmed behaviour as source internal_sandbox (tier B), via the gate."""
    from datetime import datetime, timezone
    from detect.capabilities import kb_tags
    from kb import schema, store
    if not sandbox.get("confirmed"):
        return None
    caps = {AI_TO_STAGE4.get(c, c) for c in features["caps"]}
    if {"install_hook", "network"} <= caps:
        caps.add("install_network")
    hosts = [h.replace("[.]", ".") for h in features["new_hosts_defanged"]]
    record = schema.validate("internal_sandbox", {
        "external_id": f"internal-sandbox:PyPI:{features['package']}@{features['new']}",
        "published": datetime.now(timezone.utc), "evidence_level": 2,
        "threat_type": "malicious_package", "threat_name": f"{features['package']} {features['new']}",
        "entry_vector": "install_script" if "install_hook" in caps else "unknown",
        "packages": [{"ecosystem": "PyPI", "name": features["package"], "versions": [features["new"]],
                      "status": "known_bad"}],
        "iocs": [{"type": "domain", "value": h} for h in hosts if h.endswith(".invalid")],
        "capabilities": sorted(kb_tags(caps)),
        "text": f"{review.get('intent', '')} (sandbox trigger: {sandbox.get('trigger')})"})
    if record is None:
        return None
    store.ensure_source(conn, "internal_sandbox", "B")
    store.add_report(conn, "internal_sandbox", record, "ai.pipeline")
    conn.commit()
    return record.external_id


# Stage 4: which updates to analyse

def updates_from_stage4(findings, registries=None):
    """(name, previous, new) for Stage 4 findings that were routed or gained a capability."""
    regs = registries or Registries(offline=True)
    out = []
    for f in findings:
        dep = f["dependency"]
        gained = any(s["kind"].startswith("capability_added") for s in f["signals"])
        if dep["ecosystem"] != "PyPI" or not (f["route_to_sandbox"] or gained):
            continue
        versions = [v.version for v in regs.history("PyPI", dep["name"])]
        if dep["version"] in versions and versions.index(dep["version"]) > 0:
            out.append((dep["name"], versions[versions.index(dep["version"]) - 1], dep["version"]))
    return out
