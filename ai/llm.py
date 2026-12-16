"""The only module that calls Ollama: local hosts only, JSON-schema output, every call logged.
A call that fails twice returns {"status": "llm_unavailable"} and the pipeline carries on."""
import hashlib
import json
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError

from detect.capabilities import URL_RE
from kb import data_dir, load_config
from kb.normalise import defang

PROMPTS = Path(__file__).parent / "prompts"
_cache = {}
usage = {"calls": 0, "tokens": 0}


def prompt(name):
    return (PROMPTS / f"{name}.txt").read_text(encoding="utf-8").strip()


def check_host(url, cfg):
    host = urlparse(url).hostname
    if host not in cfg["allowed_hosts"]:
        raise PermissionError(f"LLM host {host} is not in config/models.yaml allowed_hosts")


def _log(task, system, user, reply):
    folder = data_dir() / "llm_logs"
    folder.mkdir(parents=True, exist_ok=True)
    entry = {"task": task, "system": system, "user": user, "reply": reply}
    text = URL_RE.sub(lambda m: defang(m.group(0)), json.dumps(entry))
    with open(folder / f"{date.today().isoformat()}.jsonl", "a", encoding="utf-8") as f:
        f.write(text + "\n")


def ask(task, system, user, schema, cfg=None, post=None):
    """Returns {"status": "ok", "data": schema instance, "tokens": n} or llm_unavailable."""
    cfg = cfg or load_config("models")
    check_host(cfg["host"], cfg)
    key = hashlib.sha256(f"{task}\n{system}\n{user}".encode()).hexdigest()
    if key in _cache:
        return _cache[key]

    t = cfg["tasks"][task]
    body = {"model": t["model"], "stream": False, "think": t["think"],
            "format": schema.model_json_schema(),
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": cfg["temperature"], "num_ctx": cfg["num_ctx"],
                        "num_predict": t.get("num_predict_think", t["num_predict"]) if t["think"]
                        else t["num_predict"]}}
    post = post or httpx.post
    for _ in range(1 + cfg["retries"]):
        usage["calls"] += 1
        try:
            r = post(f"{cfg['host']}/api/chat", json=body, timeout=cfg["timeout"])
            r.raise_for_status()
            out = r.json()
            tokens = out.get("prompt_eval_count", 0) + out.get("eval_count", 0)
            usage["tokens"] += tokens
            content = out["message"]["content"]
            _log(task, system, user, content)
            result = {"status": "ok", "data": schema.model_validate_json(content), "tokens": tokens}
            _cache[key] = result
            return result
        except (httpx.HTTPError, KeyError, ValueError, ValidationError) as e:
            _log(task, system, user, f"error: {e}")
    return {"status": "llm_unavailable"}
