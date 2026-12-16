# AI layer: decisions

The AI layer sits on top of Stages 1-7 and does not change them. All glue is in `ai/adapters.py`.

## Step 1: test packages

- The variants (`1.2.1-rewritten`, `1.2.1-injection`, `1.3.0`) are folders in Stage 4's local
  test index but are not listed in its `index.json`. Stage 4 never treats them as releases, so
  the Stage 4-7 demo output is unchanged by them.
- `colour-utils` is now a direct dependency of payment-api too, so the trojanised release reaches
  the critical, internet-facing service. Stage 6 now ranks it CRITICAL 0.90 (was HIGH 0.54).
- Stage 4's static scan misses `1.2.1-rewritten`: it does not follow `flags = os.environ` or a
  network call inside a function in `setup.py`. The sandbox still catches it in CI. This is the
  gap the AI layer's line-level features and reviewer are meant to close.

## Step 2: features (`ai/features.py`)

- **Two sources, joined.** Stage 4's `scan` gives the capability tags of each whole version; the
  tags new in the newer version are kept (mapped to the AI-layer names in `ai/adapters.py`). On
  top of that, the added lines of the diff are scanned with ast, because a tag the old version
  already had (1.2.0 already does network and env reads) can still be added in a new place.
- **Payloads are decoded with Stage 4's decoder** (`_try_b64`) and charged to the line that holds
  them, so the reviewer can cite `setup.py:8` for code that only exists inside a base64 string.
- **Strings joined with `+` are folded** before matching, which catches split URLs and secret
  names ("TOK" + "EN").
- **credential_env_read** means an added environment read in a file whose added strings include
  a secret-looking name (AWS_, TOKEN, SECRET, KEY, NPM_, GITHUB_). It is a heuristic, and noisy on
  purpose: the reviewer and the sandbox decide.
- **install_hook_code** is any added top-level statement in `setup.py` other than setuptools
  imports and the `setup(...)` call.
- **Conditions** come from added `if`/`elif`/`while` lines (decoded payloads included): CI names,
  hostname, platform and date checks. Step 5 replays them as sandbox profiles.
- **Obfuscation score** is the share of four signs present: a decoded payload, exec of decoded
  data, two or more strings built with `+`, and dead code (`if False:`). Simple to explain; not a
  calibrated probability.
- **Hunks**: capability lines with 3 lines of context, decoded payloads shown under their line,
  at most 40 lines. Every shown line is numbered `file:line`; that list is what Step 3's
  hallucination check compares the reviewer's citations against.
- Only `.py` files get the line-level scan. npm packages still get Stage 4's tags.

## Steps 3-6: LLM, reviewer, sandbox, similarity, summary

Run: `python -m ai.pipeline colour-utils 1.2.0 1.2.1 1.2.1-rewritten 1.2.1-injection 1.3.0`
(about 1 minute per LLM call on CPU), or `--stage4` to take the updates from Stage 4's findings.

- **`ai/llm.py`** is the only module that calls Ollama (qwen3:4b, think off, temperature 0). The host
  must be on `allowed_hosts`. Output is forced to a JSON schema and validated with Pydantic; two
  failures give `llm_unavailable` and the pipeline carries on. Calls are cached by prompt hash and
  logged, defanged, to `data/llm_logs/`.
- **Reviewer token cap is 800, not 300.** Ollama's JSON output is indented, and 300 (then 500)
  cut the reply off mid-object.
- **The injection flag needs corroboration.** qwen3:4b set `injection=true` on almost every diff,
  including clean 1.3.0. It now counts only when the shown code contains reviewer-directed text
  (AI, LLM, reviewer, "report as safe"...).
- **LLM inputs can only raise risk.** `adapters.risk` scores the update with Stage 6 twice, without
  and with the reviewer's injection/refused/CWE inputs, and keeps the higher. Known noise: the 4B
  model named CWE-798 for 1.3.0, which lifts it from low to MEDIUM 0.26. It never lowers anything.
- **Sandbox conditions use Stage 5's own profiles.** CI and GITHUB_ACTIONS map to Stage 5's `ci`
  profile (`condition_profiles` in `config/models.yaml`). Other conditions (GitLab, hostname, date)
  are listed as `unreplayed`; adding a Stage 5 profile for them is a Stage 5 change, so not done here.
- **Similarity** embeds intent + capabilities with MiniLM (offline, cached) and compares with one
  pattern per distinct set of capability tags in the KB; `ai/known_behaviours.jsonl` is the fallback.
- **KB write-back** happens only with `--write-kb` and only for sandbox-confirmed updates, through
  the schema gate, as source `internal_sandbox` (tier B).
- **Summary** is Stage 7's template by default. With `summary_mode: llm` the LLM sees the evidence
  JSON only; if it changes the risk level or names a version not in the evidence, the template is used.
- **Probability** comes from `ai/score_fallback.py` (hand-weighted noisy-OR) until Step 4's
  classifier exists.

## Step 4: classifier (`ai/dataset.py`, `ai/classifier.py`)

Rebuild: `python -m ai.dataset` (about 6 minutes, ~103 MB of sdists read in memory), then
`python -m ai.classifier` (20 s). Results and limits: `models/MODEL_CARD.md`.

- **Download kept under 200 MB.** The plan for 156 packages was ~295 MB; skipping sdists over
  2 MB left 145 packages, 289 version pairs, ~103 MB. PyPI metadata (52 MB, not code) is cached in
  `data/pypi_meta`. Sdists go through Stage 4's client: in memory, host-checked, never installed.
  Only feature rows are saved (`data/ai_dataset.jsonl`), never package code.
- **Malicious data is synthetic**: each benign newer version gets one injected pattern. The test
  packages use different code variants from training, so recall is on unseen code.
- **Split by package** (70/30), so no package appears in both train and test.
- **Threshold** is the 99th percentile of benign out-of-fold scores on the training packages.
- **Result:** HGB precision 0.99, recall 0.93, FPR 1.04% (1 of 96 benign) on held-out packages,
  just over the 1% target; the model card states the gap. The logistic baseline gets FPR 4.2% and
  catches 12% of base64-wrapped payloads.
- `ai/features.py` falls back to a set difference for files over 4000 lines: difflib is quadratic
  and stalled on one package's large test files.
- The pipeline uses the model when `models/drift.joblib` exists, else `ai/score_fallback.py`.

### Not done yet
- Fuzzing and the Docker sandbox: need isolation this machine does not have; roadmap.
- `ai/news_extract.py` (optional).
