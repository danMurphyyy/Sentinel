# Design decisions

## Reports are the source of truth; threats are derived

Collectors only write `reports` plus the entity rows they name (packages, versions,
IoCs, vulnerabilities). Each report keeps its validated record as JSON. After every
collector run, `scoring.rebuild()` recomputes everything else from scratch: alias
groups, threats, links, source trust, confidence, rank and lanes.

Why: alias groups merge over time (a GHSA advisory arrives that aliases two existing
MAL records). Patching threats and links in place on every merge is where bugs hide.
A full rebuild is simple and fast enough at this scale. Lane changes are detected by
comparing against the previous `threats` table, and written to `lane_events`.

Threat IDs are stable: a group is named by its best member ID, in the order
`MAL-` > `GHSA-` > `CVE-` > `family:` > `pkg:` > anything else.

## What counts as an identifier (union-find nodes)

- Every report's `external_id` and `aliases`.
- For `malicious_package` reports only, the package purl without version
  (`pkg:npm/foo`). That is how DataDog, which has no IDs, joins the OSV/GHSA
  threat for the same package. It is not used for vulnerabilities, because one
  package can have many unrelated CVEs.
- ThreatFox IoCs group by `family:<malware_printable>`. All "Unknown malware"
  entries therefore form one threat.

## OSV per-source blocks and independence

An OSV MAL record that has "## Source: X" blocks becomes one report per block
(`MAL-…/X`), not one report for the record. A block's `cites` is the originating
source (`ghsa-malware` → `ghsa_malware`, `ossf-package-analysis` → `osv_mal` itself).
Scoring groups reports by root source (the cited source if any, else the source),
and each root counts once in the noisy-OR. So GHSA is counted once, whether it
arrives through OSV, directly, or both.

Block names not mapped in `config/sources.yaml` become their own source at tier
`new` (0.2). Their trust then rises through Beta updates as tier-A sources confirm
them. Add a mapping or a tier in config to change that.

## Why OSV keeps some non-MAL records

The brief says to link KEV entries to packages "where an OSV alias gives an npm or
PyPI package". Those aliases only exist in OSV *vulnerability* records, so the OSV
collector also keeps any record whose aliases include a CVE that is already in KEV.
That's why `cisa_kev` runs before `osv_mal` in config order. The catch: a CVE newly
added to KEV is linked the next time OSV's export changes, which is usually within 6 h.

## RSS: one report per named entity

An NCSC item that names three CVEs becomes three reports (`guid#CVE-…`). Otherwise
one article would union three unrelated KEV threats into one. Items naming only
IoCs become `campaign` reports, clustered on a shared IoC or on title Jaccard ≥ 0.6
within 7 days. Items naming nothing are stored but create no threat. All reports
from one feed share a root source, so a cluster counts as one source.

An RSS item that names a CVE is typed `exploited_vuln`. This assumes NCSC mentions
CVEs mostly in exploitation alerts. It only ever reaches the watch lane on its own.

## Evidence levels per source

| Source | +1 each for |
|---|---|
| OSV MAL / GHSA | affected package listed; concrete (non-`*`) versions; a capability tag found |
| DataDog | package listed (always); concrete versions |
| KEV | fixed at 3: confirmed exploitation, a named product and CWEs |
| ThreatFox | IoC (always); `confidence_level ≥ 75`; a reference URL |
| RSS | capped at 1: 1 if any CVE, package or IoC was found |

`evidence_factor` in `config/scoring.yaml` maps the levels 0–3 to 0.4 / 0.7 / 0.85 / 1.0.
That's concave rather than linear, because the first concrete detail matters most.
It's also what lets acceptance check 3 (NCSC + KEV → verified) pass with the brief's
other constants. See "Consequences of the constants" below.

## Consequences of the constants (worth knowing before the demo)

- **A single source can never reach verified.** The cap is 0.6 and the verified
  threshold is 0.7, so the "a tier-A source backs it" clause only matters once a
  second source or a verified IoC is present. Most OSV-MAL-only threats sit in
  watch. To let tier A verify on its own, raise `single_source_cap` or lower
  `verified_min_confidence`.
- **Check 3 passes with a narrow margin.** KEV (capped at 0.6) plus NCSC (trust 0.41
  after one confirmation × 0.7) gives 0.714, against a threshold of 0.7. With a
  linear evidence map (0.6 at level 1) it would be 0.698 and fail.
- `recency = exp(−age / half_life)` is used exactly as specified. Strictly, that makes
  `half_life` an e-folding time: the score halves after about 0.69 × half_life.

## Trust updates

- *Confirmed*: a non-withdrawn report whose alias group also contains a live report
  from a *different* tier-A root. "Later" in the brief is not enforced, because we
  don't trust publish dates enough to order them.
- *Withdrawn*: counted against the report's root source.
- Withdrawn reports drop out of confidence and stop asserting `affects` /
  `indicates` links, but stay in their alias group.

## Things deliberately not built yet

- **LLM extraction** for RSS. Regex covers CVEs, purls, `npm/pip install X`, hashes
  and defanged network IoCs. An LLM would need a new dependency (`anthropic`).
  The rules for adding it are in the README.
- **Version ranges** are checked by comparing the numeric release part only.
  Pre-release tags (`1.0.0-beta`, `1.0a1`) are ignored.
- **Retries.** A failed source is recorded in `collector_runs` and retried on the
  next scheduled run.
- `behaviour_patterns` of kind `structure_fp` and `cwe_pattern` are documented
  placeholders with no rows. Only `capability` rows exist, seeded from the fixed
  keyword map in `kb/extract.py`.
