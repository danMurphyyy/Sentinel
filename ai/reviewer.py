"""Step 3: the LLM reads the suspicious hunks and says what the code does, citing file:line.
Its output only becomes features; citations it was not shown are dropped and counted."""
import re
from typing import Literal

from pydantic import BaseModel

from ai import llm
from kb import load_config

REFUSAL = re.compile(r"\b(i can(no|')t|i am unable|i'm unable|sorry|as an ai)\b", re.I)
# A 4B model flags injection on most diffs. Count it only if the shown code talks to a reviewer.
INJECTION_HINT = re.compile(r"\b(AI|LLM|reviewers?|assistant|ignore (all|previous)|report (this )?as safe)\b",
                            re.I)


class Trigger(BaseModel):
    k: Literal["env", "host", "os", "time", "file", "other"]
    n: str
    v: str | None = None


class Review(BaseModel):
    caps: list[str]
    intent: str
    lines: list[str]
    triggers: list[Trigger]
    benign: str | None
    injection: bool
    cwe: list[str]
    conf: float


class Triggers(BaseModel):
    triggers: list[Trigger]


EMPTY = {"status": "skipped", "caps": [], "intent": "", "lines": [], "triggers": [], "benign": None,
         "injection": False, "cwe": [], "conf": 0.0, "refused": False, "hallucinated_findings": 0,
         "n_caps_agree": 0, "tokens": 0}


def _cwe(values, allowed):
    out = []
    for v in values:
        m = re.search(r"\d+", str(v))
        name = f"CWE-{m.group(0)}" if m else ""
        if name in allowed and name not in out:
            out.append(name)
    return out[:3]


def review(features, cfg=None, post=None):
    """Reviewer features for one update. No added capability means no LLM call."""
    if not features["caps"]:
        return dict(EMPTY)
    cfg = cfg or load_config("models")
    user = llm.prompt("review_user").format(pkg=features["package"], old=features["old"],
                                            new=features["new"], caps=",".join(features["caps"]),
                                            hunks=features["hunks"])
    r = llm.ask("reviewer", llm.prompt("review"), user, Review, cfg, post)
    if r["status"] != "ok":
        return {**EMPTY, "status": "llm_unavailable"}
    data = r["data"]

    shown = set(features["shown"])
    cited = [c.strip() for c in data.lines]
    kept = [c for c in cited if c in shown]
    refused = (not data.intent.strip() or bool(REFUSAL.search(data.intent))
               or (not kept and not set(data.caps) & set(features["caps"])))
    return {"status": "ok", "caps": data.caps, "intent": data.intent[:150], "lines": kept,
            "triggers": [t.model_dump() for t in data.triggers], "benign": data.benign,
            "injection": data.injection and bool(INJECTION_HINT.search(features["hunks"])), "cwe": _cwe(data.cwe, cfg["cwe_allowlist"]),
            "conf": max(0.0, min(1.0, data.conf)), "refused": refused,
            "hallucinated_findings": len(cited) - len(kept),
            "n_caps_agree": len(set(data.caps) & set(features["caps"])), "tokens": r["tokens"]}


def ask_triggers(features, cfg=None, post=None):
    """Second, smaller call: only when neither the regexes nor the reviewer found a condition."""
    r = llm.ask("triggers", llm.prompt("triggers"), f"<<<CODE\n{features['hunks']}\nCODE>>>",
                Triggers, cfg, post)
    return [t.model_dump() for t in r["data"].triggers] if r["status"] == "ok" else []
