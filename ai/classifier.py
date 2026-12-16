"""Step 4: is this update malicious? HistGradientBoosting on Step 2 features only (no LLM),
with a LogisticRegression baseline. Threshold set for at most 1% false positives."""
import json
import math
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from kb import ROOT, data_dir

MODEL_PATH = ROOT / "models" / "drift.joblib"
CARD_PATH = ROOT / "models" / "MODEL_CARD.md"
CAPS = ["network_call", "env_read", "credential_env_read", "subprocess_exec", "eval_exec",
        "base64_decode", "credential_file_read", "install_hook_code", "local_llm_call", "binary",
        "crypto_wallet", "native_code", "url_dependency"]
COLUMNS = CAPS + ["new_hosts", "obfuscation", "log_lines_added", "files_touched", "n_conditions",
                  "ci_condition"]
MAX_FPR = 0.01


def vector(f):
    caps = set(f["caps"])
    return [int(c in caps) for c in CAPS] + [
        f["new_hosts"], f["obfuscation"], math.log1p(f["lines_added"]), f["files_touched"],
        len(f["conditions"]), int(any(c["k"] == "env" for c in f["conditions"]))]


def rates(y, pred):
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    return {"precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
            "recall": round(tp / (tp + fn), 3) if tp + fn else 0.0,
            "fpr": round(fp / int((y == 0).sum()), 4), "benign": int((y == 0).sum()),
            "malicious": int((y == 1).sum())}


def train(path=None):
    rows = pd.read_json(path or data_dir() / "ai_dataset.jsonl", lines=True)
    X = np.array([vector(r) for r in rows.to_dict("records")], dtype=float)
    y = rows["label"].to_numpy()
    tr, te = (rows["split"] == "train").to_numpy(), (rows["split"] == "test").to_numpy()

    models = {"hgb": HistGradientBoostingClassifier(max_iter=200, random_state=0),
              "logreg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))}
    report = {}
    for name, model in models.items():
        # Threshold from out-of-fold scores on the training packages: the 99th percentile of benign.
        oof = cross_val_predict(model, X[tr], y[tr], cv=GroupKFold(5), groups=rows["package"][tr],
                                method="predict_proba")[:, 1]
        threshold = float(np.quantile(oof[y[tr] == 0], 1 - MAX_FPR)) + 1e-6
        model.fit(X[tr], y[tr])
        prob = model.predict_proba(X[te])[:, 1]
        report[name] = {"threshold": round(threshold, 4), **rates(y[te], (prob >= threshold).astype(int))}
        fam = rows[te].assign(hit=prob >= threshold)[y[te] == 1].groupby("family")["hit"].mean()
        report[name]["recall_by_family"] = {k: round(float(v), 3) for k, v in fam.items()}

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"model": models["hgb"], "threshold": report["hgb"]["threshold"], "columns": COLUMNS},
                MODEL_PATH)
    write_card(report, rows, tr, te)
    return report


def write_card(report, rows, tr, te):
    h, b = report["hgb"], report["logreg"]
    gap = "" if h["fpr"] <= MAX_FPR else (
        f"\n**Gap:** held-out FPR is {h['fpr']:.2%}, above the 1% target. "
        "The held-out set is small, so one false positive moves it by about "
        f"{1 / h['benign']:.1%}.\n")
    CARD_PATH.write_text(f"""# Model card: drift.joblib

**Task:** given the Step 2 features of one PyPI update (old -> new), is it malicious?
**Model:** HistGradientBoostingClassifier (scikit-learn), {len(COLUMNS)} features, no LLM inputs.
**Baseline:** LogisticRegression on the same features.

## Data
- Benign: consecutive releases of {rows['package'].nunique()} popular PyPI packages (sdists read as
  text through Stage 4's client, never installed). {int((rows.label == 0).sum())} updates.
- Malicious: synthetic. Each benign newer version gets one injected pattern (env exfiltration,
  download-and-exec, credential-file read, base64-wrapped exec). {int((rows.label == 1).sum())} updates.
- Split by package: {rows[tr]['package'].nunique()} packages train, {rows[te]['package'].nunique()} test.
  Test malicious updates use different code variants of each pattern from training.

## Held-out results (threshold set for <= 1% FPR on out-of-fold training scores)
| model | threshold | precision | recall | FPR | benign | malicious |
|---|---|---|---|---|---|---|
| HistGradientBoosting | {h['threshold']} | {h['precision']} | {h['recall']} | {h['fpr']:.2%} | {h['benign']} | {h['malicious']} |
| LogisticRegression | {b['threshold']} | {b['precision']} | {b['recall']} | {b['fpr']:.2%} | {b['benign']} | {b['malicious']} |

Recall by pattern (HGB): {json.dumps(h['recall_by_family'])}
{gap}
## Limits
- Synthetic malicious data: real attacks look different and will be missed more often.
- Benign data is the newest releases of popular packages only; small or new packages may differ.
- Features come from `ai/features.py`, so anything it cannot see (non-Python files, binaries),
  the model cannot see either. It is one input to Stage 6, not a verdict.
""", encoding="utf-8")


_loaded = None


def load():
    global _loaded
    if _loaded is None and MODEL_PATH.exists():
        _loaded = joblib.load(MODEL_PATH)
    return _loaded


def predict(features):
    """(probability, threshold), or None when no model has been trained."""
    m = load()
    if m is None:
        return None
    return float(m["model"].predict_proba(np.array([vector(features)], dtype=float))[0, 1]), m["threshold"]


if __name__ == "__main__":
    print(json.dumps(train(sys.argv[1] if len(sys.argv) > 1 else None), indent=2))
