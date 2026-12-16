"""Step 6b: analyst summary. The LLM sees the evidence JSON only, never code; if it changes the
risk level or names a version not in the evidence, Stage 7's template text is used instead."""
import json
import re
from typing import Literal

from pydantic import BaseModel

from ai import llm
from analyst.summary import write_item
from kb import load_config


class Summary(BaseModel):
    what: str
    systems: str
    cause: str
    risk: str
    uncertainty: str
    action: Literal["pin known-good", "override transitive", "replace", "remove", "investigate"]


def template(item, finding):
    return write_item(item, finding, estimated=False)


def check(s, evidence):
    """The risk level is copied exactly and every version named is in the evidence."""
    text = " ".join(s.model_dump().values())
    level_ok = evidence["risk"]["level"].lower() in s.risk.lower()
    blob = json.dumps(evidence)
    versions_ok = all(v in blob for v in re.findall(r"\b\d+\.\d+(?:\.\d+)?\S*", text))
    return level_ok and versions_ok


def summarise(evidence, item, finding, cfg=None, post=None):
    cfg = cfg or load_config("models")
    if cfg["summary_mode"] != "llm":
        return template(item, finding), "template"
    r = llm.ask("summary", llm.prompt("summary"), json.dumps(evidence), Summary, cfg, post)
    if r["status"] != "ok" or not check(r["data"], evidence):
        return template(item, finding), "template"
    s = r["data"]
    head = f"## [{evidence['risk']['level'].upper()}] {evidence['package']} {evidence['new']}"
    return "\n".join([head, f"**What**: {s.what}", f"**Systems**: {s.systems}", f"**Cause**: {s.cause}",
                      f"**Risk**: {s.risk}", f"**Uncertainty**: {s.uncertainty}",
                      f"**Action** (the analyst decides): {s.action}"]), "llm"
