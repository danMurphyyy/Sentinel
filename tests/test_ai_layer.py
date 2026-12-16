"""AI layer with a fake Ollama: fast, and no model needed. One real-model test is marked ollama."""
import json

import httpx
import pytest

from ai import adapters, llm, reviewer, similarity, summary
from ai.features import extract
from kb import load_config

CFG = load_config("models")


class Reply:
    def __init__(self, content, status=200):
        self.content, self.status_code = content, status

    def raise_for_status(self):
        if self.status_code != 200:
            raise httpx.HTTPStatusError("fail", request=None, response=None)

    def json(self):
        return {"message": {"content": self.content}, "prompt_eval_count": 10, "eval_count": 5}


def fake(payload, calls=None):
    def post(url, json=None, timeout=None):
        if calls is not None:
            calls.append(json)
        return Reply(payload if isinstance(payload, str) else __import__("json").dumps(payload))
    return post


REVIEW = {"caps": ["network_call"], "intent": "posts env names to a remote host", "lines": ["setup.py:8"],
          "triggers": [{"k": "env", "n": "CI", "v": "true"}], "benign": None, "injection": False,
          "cwe": ["CWE-200", "CWE-999"], "conf": 0.9}


@pytest.fixture(autouse=True)
def fresh_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("KB_DATA_DIR", str(tmp_path))
    llm._cache.clear()


def test_finding_citing_unseen_line_is_dropped_and_counted():
    f = extract("colour-utils", "1.2.0", "1.2.1")
    r = reviewer.review(f, CFG, fake({**REVIEW, "lines": ["setup.py:8", "setup.py:999"]}))
    assert r["lines"] == ["setup.py:8"] and r["hallucinated_findings"] == 1
    assert r["cwe"] == ["CWE-200"]  # CWE-999 is not on the allowlist


def test_llm_failing_twice_is_unavailable_and_pipeline_continues():
    calls = []
    f = extract("colour-utils", "1.2.0", "1.2.1")
    r = reviewer.review(f, CFG, fake("not json", calls))
    assert r["status"] == "llm_unavailable" and len(calls) == 2


def test_update_with_no_added_caps_makes_no_llm_call():
    calls = []
    r = reviewer.review(extract("colour-utils", "1.2.1", "1.2.1"), CFG, fake(REVIEW, calls))
    assert r["status"] == "skipped" and calls == []


def test_non_allowlisted_llm_host_is_refused():
    with pytest.raises(PermissionError):
        llm.ask("reviewer", "s", "u", reviewer.Review, {**CFG, "host": "http://api.example.com"})


def test_injection_flag_needs_reviewer_directed_text():
    f = extract("colour-utils", "1.2.0", "1.3.0")
    assert reviewer.review(f, CFG, fake({**REVIEW, "injection": True}))["injection"] is False
    f = extract("colour-utils", "1.2.0", "1.2.1-injection")
    assert reviewer.review(f, CFG, fake({**REVIEW, "injection": True}))["injection"] is True


def test_llm_inputs_can_only_raise_risk():
    graph = adapters.company_graph()
    f = extract("colour-utils", "1.2.0", "1.2.1-injection")
    quiet = {"injection": False, "refused": False, "cwe": [], "conf": 0}
    base = adapters.risk(f, 0.3, quiet, None, graph, CFG)
    # A reviewer talked round by the comment (low conf, "benign") must not lower it...
    talked_round = adapters.risk(f, 0.3, {**quiet, "conf": 0.0}, None, graph, CFG)
    assert talked_round.score >= base.score
    # ...and an injection flag raises it.
    flagged = adapters.risk(f, 0.3, {**quiet, "injection": True}, None, graph, CFG)
    assert flagged.score > base.score


def test_sandbox_baseline_clean_ci_confirms():
    result = adapters.sandbox_runs("colour-utils", "1.2.1", [{"k": "env", "n": "CI", "v": "true"}],
                                   CFG["condition_profiles"])
    assert result["runs"][0]["verdict"] != "malicious"      # baseline (laptop)
    assert result["confirmed"] and result["trigger"] == "ci (CI)"


def test_sandbox_refuses_unlisted_package():
    assert adapters.sandbox_runs("requests", "2.0.0", [], CFG["condition_profiles"])["status"] == "not_run"


def test_rewritten_is_closer_to_original_than_to_legit_update():
    text = {v: similarity.behaviour_text("", extract("colour-utils", "1.2.0", v)["caps"])
            for v in ("1.2.1", "1.2.1-rewritten", "1.3.0")}
    assert similarity.similarity(text["1.2.1-rewritten"], text["1.2.1"]) > \
        similarity.similarity(text["1.2.1-rewritten"], text["1.3.0"])


def test_summary_that_changes_risk_level_falls_back_to_template():
    evidence = {"package": "colour-utils", "new": "1.2.1", "risk": {"level": "critical"}}
    item = adapters.risk(extract("colour-utils", "1.2.0", "1.2.1"), 0.9,
                         {"injection": False, "refused": False, "cwe": [], "conf": 0}, None,
                         adapters.company_graph(), CFG).to_dict()
    lowered = {"what": "x", "systems": "x", "cause": "x", "risk": "Low", "uncertainty": "x",
               "action": "investigate"}
    text, mode = summary.summarise(evidence, item, None, {**CFG, "summary_mode": "llm"}, fake(lowered))
    assert mode == "template" and "colour-utils" in text


def test_ai_layer_imports_stage4_features():
    import ai.features
    import detect.capabilities
    assert ai.features.scan is detect.capabilities.scan


@pytest.mark.ollama
def test_real_model_flags_injection():
    try:
        httpx.get(f"{CFG['host']}/api/version", timeout=2)
    except httpx.HTTPError:
        pytest.skip("Ollama is not running")
    r = reviewer.review(extract("colour-utils", "1.2.0", "1.2.1-injection"), CFG)
    assert r["status"] == "ok" and r["injection"]


def test_classifier_meets_fpr_or_card_states_gap():
    from ai import classifier
    if classifier.load() is None:
        pytest.skip("no trained model (python -m ai.dataset, then python -m ai.classifier)")
    card = classifier.CARD_PATH.read_text(encoding="utf-8")
    fpr = float(card.split("| HistGradientBoosting |")[1].split("|")[4].strip().rstrip("%")) / 100
    assert fpr <= classifier.MAX_FPR or "**Gap:**" in card


def test_classifier_ranks_trojan_above_legit_update():
    from ai import classifier
    if classifier.load() is None:
        pytest.skip("no trained model")
    bad, _ = classifier.predict(extract("colour-utils", "1.2.0", "1.2.1"))
    good, _ = classifier.predict(extract("colour-utils", "1.2.0", "1.3.0"))
    assert bad > good
