"""Step 6a: which known behaviour does this update look like? MiniLM embeddings, cosine.
Patterns come from the KB; ai/known_behaviours.jsonl is used when the KB has none."""
import json
import os
from pathlib import Path

MODEL = "sentence-transformers/all-MiniLM-L6-v2"
LOCAL = Path(__file__).parent / "known_behaviours.jsonl"
_model = None


def embed(texts):
    global _model
    if _model is None:
        os.environ.setdefault("HF_HUB_OFFLINE", "1")  # cached model only, no network
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer(MODEL)
    return _model.encode(texts, normalize_embeddings=True)


def behaviour_text(intent, caps):
    return f"{intent}. capabilities: {', '.join(sorted(caps))}"


def similarity(a, b):
    ea, eb = embed([a, b])
    return float(ea @ eb)


def local_patterns():
    return [json.loads(line) for line in LOCAL.read_text(encoding="utf-8").splitlines() if line.strip()]


def top_matches(text, patterns, k=3):
    if not patterns:
        return []
    vectors = embed([text] + [p["text"] for p in patterns])
    scores = vectors[1:] @ vectors[0]
    ranked = sorted(zip(patterns, scores), key=lambda ps: -ps[1])[:k]
    return [{"id": p["id"], "text": p["text"], "score": round(float(s), 3)} for p, s in ranked]
