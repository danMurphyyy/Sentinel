# Model card: drift.joblib

**Task:** given the Step 2 features of one PyPI update (old -> new), is it malicious?
**Model:** HistGradientBoostingClassifier (scikit-learn), 19 features, no LLM inputs.
**Baseline:** LogisticRegression on the same features.

## Data
- Benign: consecutive releases of 145 popular PyPI packages (sdists read as
  text through Stage 4's client, never installed). 289 updates.
- Malicious: synthetic. Each benign newer version gets one injected pattern (env exfiltration,
  download-and-exec, credential-file read, base64-wrapped exec). 289 updates.
- Split by package: 97 packages train, 48 test.
  Test malicious updates use different code variants of each pattern from training.

## Held-out results (threshold set for <= 1% FPR on out-of-fold training scores)
| model | threshold | precision | recall | FPR | benign | malicious |
|---|---|---|---|---|---|---|
| HistGradientBoosting | 0.7447 | 0.989 | 0.927 | 1.04% | 96 | 96 |
| LogisticRegression | 0.6448 | 0.949 | 0.771 | 4.17% | 96 | 96 |

Recall by pattern (HGB): {"b64_exec": 0.88, "cred_file": 0.895, "download_exec": 0.962, "env_exfil": 0.962}

**Gap:** held-out FPR is 1.04%, above the 1% target. The held-out set is small, so one false positive moves it by about 1.0%.

## Limits
- Synthetic malicious data: real attacks look different and will be missed more often.
- Benign data is the newest releases of popular packages only; small or new packages may differ.
- Features come from `ai/features.py`, so anything it cannot see (non-Python files, binaries),
  the model cannot see either. It is one input to Stage 6, not a verdict.
