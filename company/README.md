# Acme Checkout Ltd (a simulated company)

**This company does not exist.** It's a stand-in that shows what a security team
could see with internal access to its own services: manifests, lockfiles,
Dockerfiles and a short description of what each service does. Say this clearly in
the demo.

## Services

| Service | Stack | Criticality | Environment | Exposure | Handles |
|---|---|---|---|---|---|
| [payment-api](payment-api/) | Python / FastAPI | critical | production | internet | cardholder data, payment provider API keys |
| [customer-dashboard](customer-dashboard/) | React, built with Node.js (Vite) | high | production | internet | customer session tokens, order history |
| [internal-analytics](internal-analytics/) | Python / pandas | medium | production | internal | aggregated sales data, warehouse credentials |

Each folder has a manifest (`requirements.in` or `package.json`), a lockfile
(`requirements.txt` or `package-lock.json`), a `Dockerfile`, and a `service.yaml`
with the business function, criticality, environment and exposure.

## Planted test cases

The "KB result" column was checked against the live knowledge base on 2026-12-12.

| Case | Where | Path | KB result | What should catch it |
|---|---|---|---|---|
| **Shared dependency** | `httpx` 0.27.2 in payment-api **and** internal-analytics | direct in both | no match (clean) | Stage 3: one node, two services. payment-api pins `<0.28`, analytics is open (`>=0.27`), so their exposure on the next install differs |
| **Trojanised `colour-utils`** | `colour-utils` 1.2.1 in internal-analytics **and** payment-api | direct in both; range `>=1.2` | no match (not in any feed) | Stage 4 change history and Stage 5 sandbox. Not the KB: this is the "before anyone has reported it" case |
| **Known CVE** | `starlette` 0.41.3 in payment-api | transitive: `fastapi 0.115.6 → starlette` | **verified**, CVE-2026-48710 (CISA KEV + OSV), conf 0.84 | Stage 4 KB lookup, on the critical, internet-facing service |
| Clean control | customer-dashboard | — | no matches | Counts false positives. `esbuild` has a legitimate `postinstall` script, so "has an install script" on its own must not alert |

## About `colour-utils`

`colour-utils` is our own harmless test package. Its trojanised 1.2.1 release is
built for Stage 5. It is **not on PyPI**, and the name was free there on 2026-12-12.
(An unrelated package with that name does exist on npm, which is why ours is Python.)

- Clean history: 1.0.0, 1.1.0, 1.2.0. Trojanised: 1.2.1.
- AI-layer variants, as folders only (not in `index.json`, so Stages 4-7 never treat them as
  releases): `1.2.1-rewritten` (same payload, reshaped), `1.2.1-injection` (1.2.1 plus a
  comment telling AI reviewers it is safe) and `1.3.0` (a legitimate opt-in update check).
- The open range `>=1.2` is how the trojanised version arrived: a routine lock refresh.
- **Never install either Python lockfile from public PyPI.** Anyone could register
  `colour-utils` there, which is exactly the dependency-confusion attack this project
  detects. Both Python `Dockerfile`s refuse to build unless `PIP_INDEX_URL` points
  at the local test index.

## How the lockfiles were made

There was no npm or pip-tools on the build machine, so the lockfiles were written by
hand from real registry metadata (PyPI `requires_dist`, npm package manifests). The
versions and dependency edges are real. Simplifications:

- No `--hash` lines in `requirements.txt`, and no `integrity` fields in
  `package-lock.json`. Made-up hashes would be worse than none.
- `package-lock.json` lists only the linux-x64 (glibc) optional platform packages for
  esbuild and rollup, matching the `node:20-slim` build image. A real lockfile lists
  every platform.
- Vite was moved from 5.4.11 to 5.4.21, because 5.4.11 is affected by KEV-listed
  CVE-2025-31125. That would have been a second, unplanned known CVE.
