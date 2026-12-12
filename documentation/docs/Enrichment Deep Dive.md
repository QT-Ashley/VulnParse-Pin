# Enrichment Deep Dive

This document explains VulnParse-Pin **v2.2.0** (`Apache-2.0`) threat-intelligence enrichment sources, unified CVSS provenance, EPSS velocity and Pre-KEV hydration, VulnCheck KEV++ & ENISA EUVD overlays, DuckDB snapshot hydration (`enrichment_snapshots`), and fail-closed security controls.

## Purpose

Enrichment augments normalized findings with external threat intelligence and authoritative severity/exploitability provenance without overwriting raw scanner observations. In **v2.2.0**, matched CVE and Package URL (`package_purl`) intelligence—alongside trailing EPSS velocity metrics, optional offline `PreKEVModel` breakout predictions, and VulnCheck KEV++ / ENISA EUVD extended intelligence—is hydrated per `run_id` into DuckDB's `enrichment_snapshots` table and `runs.intel_metadata_json`.

## Enrichment Sources (7 Source Families / 6 Signed SQLite Caches)

| Source | Cache / Storage | Lookup Keys | Key Signals Hydrated |
| --- | --- | --- | --- |
| **CISA KEV** | `kev_cache.json` + `kev_cache.sqlite3` | `CVE` | `in_kev`, `kev_date_added`, `kev_due_date`, `kev_ransomware`, `kev_required_action`, `catalog_version` |
| **EPSS v5** | `epss_cache.csv` + `epss_cache.sqlite3` (`epss_scores`, `epss_history`) | `CVE` | `epss_score`, `epss_percentile`, `epss_model_version` (`#model_version`), `epss_date`, `epss_delta_7d`, `epss_delta_30d`, `epss_slope` |
| **NVD** | `nvd/feeds/*.json.gz` + `nvd_cache.sqlite3` | `CVE` | CVSS v4.0/v3.1/v3.0/v2.0 vector & score, `cvss_provenance` (`NVD` vs `CNA`), `source_identifier` |
| **GHSA** | `ghsa_cache.sqlite3` (API or offline JSON/dir) | `CVE`, `GHSA`, `package_purl` | Advisory IDs, CVSS v4/v3, references (`ghsa_package_index` PURL matching) |
| **OSV** | `osv_cache.sqlite3` (offline JSON/dir/`.zip`) | `CVE`, `GHSA`, `package_purl` | Advisory IDs, CVSS v4/v3/v2, references (`osv_package_index` PURL matching) |
| **VulnCheck KEV++ & ENISA EUVD** | `vulncheck_euvd_cache.sqlite3` + `.sig.json` | `CVE` | `in_vulncheck_kev`, `vulncheck_ransomware`, `euvd_id`, `euvd_exploited`, `euvd_score` |
| **Exploit-DB** | `files_exploit.csv` (`FeedCacheManager`) + text heuristic | `CVE`, finding text | `verified_exploit`, `exploit_refs_json`, separated from `heuristic_exploit_mention` |

### CISA KEV (`KEVFeedCache`)

- Uses `FeedCacheManager` for remote/offline retrieval (`known_exploited_vulnerabilities.json`) and indexes records in `kev_cache.sqlite3` (signed `.sig.json`).
- Hydrates full KEV fields into `enrichment_snapshots`: `in_kev`, `kev_date_added`, `kev_due_date`, `kev_ransomware`, and `kev_required_action`.

### EPSS v5 (`EPSSFeedCache`), Trajectory History, & Pre-KEV Hydration

- Parses FIRST EPSS v5 comment headers (`#model_version:...,score_date:...`) and extracts both raw probability (`epss_score`) and FIRST percentile (`epss_percentile`).
- Maintains a trailing `epss_history(cve_id, score_date, epss_score, epss_percentile)` table inside `epss_cache.sqlite3` (`src/vulnparse_pin/utils/enricher.py`) so historical EPSS observations persist across feed refreshes.
- Stores `epss_model_version` and `epss_date` in `epss_cache.sqlite3`, `enrichment_snapshots`, and `runs.intel_metadata_json` so `DiffEngine` can track model changes and threshold crossings (`0.04`/`0.10`, percentile `0.90`/`0.95`).
- `populate_enrichment_snapshots()` queries `EPSSFeedCache.query_history()` (falling back to prior DuckDB `enrichment_snapshots` when fewer than 2 distinct dates exist) and runs `compute_epss_velocity()` (`src/vulnparse_pin/ml/pre_kev.py`) to compute `epss_delta_7d`, `epss_delta_30d`, and `epss_slope` (trailing log-odds OLS slope).
- When `ml_pol.mode != "off"` (default `"shadow"`) and `epss_score` is present, `PreKEVModel` (`pre_kev_v1_core`) scores breakout likelihood and writes `pre_kev_score`, `pre_kev_flag`, and `pre_kev_reasons_json` into `enrichment_snapshots` (consumable by `vpp diff --fail-on pre-kev` and `Remediation@1.0`).

### NVD (`NVDFeedCache`)

- Indexes NVD CVE JSON 2.0 feeds into `nvd_cache.sqlite3`, extracting the highest-tier CVSS metric (`cvssMetricV40` -> `cvssMetricV31` -> `cvssMetricV30` -> `cvssMetricV2`).
- Uses `source_identifier` to distinguish authoritative NVD scoring (`nvd@nist.gov` -> `cvss_provenance = "NVD"`) from CNA-supplied scoring (`"CNA"`).

### GHSA (`GHSAEnrichmentSource`)

- Activated explicitly via `--ghsa [PATH|online]` (config does not auto-enable).
- Online mode queries `https://api.github.com/advisories/...` bounded by `--ghsa-budget` (default `25`). Token resolution checks `enrichment.ghsa_token_env` (default `VP_GHSA_TK`, validated against `^[A-Za-z_][A-Za-z0-9_]{0,127}$`), falls back to `GITHUB_TOKEN`, rejects `\r`/`\n` header-injection characters, and validates GitHub token prefixes (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`).
- Offline mode loads advisory JSON files/directories into `ghsa_cache.sqlite3` (`ghsa_cve_index` and `ghsa_package_index`), supporting PURL ecosystem/package matching via `parse_purl()`.

### OSV (`OSVEnrichmentSource`)

- Optional offline advisory source activated via `--osv <PATH>` (JSON file, ecosystem directory, or `.zip` bundle) or `vpp intel sync --feed osv --osv <PATH>`.
- Indexes advisories in `osv_cache.sqlite3` (`osv_advisories`, `osv_cve_index`, `osv_ghsa_index`, `osv_package_index`) with `<= 900`-parameter chunked queries and strict zip path-traversal / zip-bomb validation (`OSVSecurityError`).

### VulnCheck KEV++ & ENISA EUVD (`vulncheck_euvd.py`, `VulnCheckEuvdCache`)

- Implemented in `src/vulnparse_pin/utils/vulncheck_euvd.py`, persisting records in the 6th signed `0o600` SQLite cache (`vulncheck_euvd_cache.sqlite3` + `.sig.json`).
- **Offline snapshots:** Accepts `--vulncheck-kev <PATH>` and `--euvd <PATH>` on `vpp scan` and `vpp intel sync` (JSON, JSONL/NDJSON, CSV; `MAX_SNAPSHOT_BYTES = 64 MiB`, symlink/loop rejection via `O_NOFOLLOW`, `NaN`/`Infinity` rejection).
- **Opt-in pinned-IP HTTPS refresh:** `vpp intel sync --feed vulncheck --vulncheck-online [--vulncheck-token-env VULNCHECK_API_TOKEN]` and `vpp intel sync --feed euvd --euvd-online` enforce HTTPS-only, pinned public-IP SSRF guards, redirect rejection, and a `64 MiB` response cap (blocked fail-closed under `--offline`).
- **Statutory boundary preservation:** `compute_extended_intel_bonus()` adds a bounded supplemental scoring bonus (`+1.5` VulnCheck / `+1.0` EUVD, capped at `<= +1.5`) under `--profile default` when `in_kev == False`, while contributing `0.0` under `--profile bod-26-04` and when CISA KEV is already active.

### Exploit-DB & Negation-Aware Heuristics

- **Verified exploit references:** `files_exploit.csv` (from Exploit-DB or `--exploit-db <CSV>`) populates `verified_exploit = True` and `exploit_refs_json`.
- **Negation-aware heuristic separation:** `is_heuristic_exploit_mention()` (`src/vulnparse_pin/utils/exploit_enrichment_service.py`) scrubs explicit negations via `_NEGATED_EXPLOIT_RE` (e.g., `"not exploitable"`, `"no known exploit"`, `"unexploitable"`, `"without exploit"`, `"unlikely to be exploited"`, `"cannot be exploited"`) before matching `_POSITIVE_EXPLOIT_RE`.
- Heuristic mentions populate `heuristic_exploit_mention` (`0.0` default scoring points) separately from `verified_exploit`, preventing false inflation and preventing KEV + Exploit-DB double-counting (`verified_exploit_with_kev_points = 0.5`).

## Unified CVSS Provenance Precedence

`resolve_cvss_with_provenance()` (`src/vulnparse_pin/utils/enricher.py`) enforces strict provenance ordering across CVSS v4.0, v3.1, v3.0, and v2.0 vectors:

```text
NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing
```

- Whenever a valid vector exists without a score (or with a vector-derivable score), base scores are computed via the clean-room Apache-2.0 calculator in `src/vulnparse_pin/utils/cvss_utils.py` (no LGPL `cvss` dependency).
- In `populate_enrichment_snapshots()`, CVE snapshots intentionally filter out `Scanner-Supplied` CVSS so finding-specific scanner vectors remain bound to the finding while `Scoring@3.0` (`resolve_effective_cvss_fields`) blends snapshot provenance with scanner fallback without `"Missing"` shadowing `"Scanner-Supplied"`.

## DuckDB Hydration (`populate_enrichment_snapshots`)

In `vpp scan`, `populate_enrichment_snapshots()` (`src/vulnparse_pin/app/enrichment.py`):

1. Queries `.vpp.db` for only the distinct CVEs (`finding_cves` / `findings.primary_cve`) and `package_purl`s present in the current `run_id`.
2. Hydrates KEV, EPSS v5 (plus `epss_delta_7d`, `epss_delta_30d`, `epss_slope`, and `PreKEVModel` fields when `ml.mode != "off"`), NVD, GHSA, OSV, VulnCheck KEV++, ENISA EUVD, and Exploit-DB records and computes source-attributed confidence (`enrichment.confidence`, `model_version: v2`).
3. Bulk-inserts snapshot rows via DuckDB `appender` into `_stg_enrich_snap` -> `INSERT OR REPLACE INTO enrichment_snapshots` and updates `runs.intel_metadata_json`.

## Integrity, Network & Inspection Controls

- **HMAC anti-downgrade & hard-fail SQLite guards:** When `VP_FEED_CACHE_HMAC_KEY` (`FeedCacheManager`) or `VP_SQLITE_HMAC_KEY` (all 6 SQLite caches) is set, plain `sha256` sidecars or unsigned pre-existing DBs fail verification closed with zero auto-resign; tampered SQLite caches (NVD, EPSS, KEV, GHSA, OSV) and `FeedCacheManager` files are quarantined to unique `.tampered.<UTCSTAMP>.<pid>.<hex>` backups (failing closed on symlink/non-regular collisions). All 6 SQLite caches reject `symlink`, `non-regular`, `world-writable`, `unreadable` (`0o000` even under UID 0), and `unexpected-sidecar` (`-wal`/`-shm`/`-journal`, including orphan sidecars) states fail-closed—even under `--refresh-cache` or `--allow-regen`—and detect post-verification TOCTOU swaps.
- **HTTPS streaming & pre-egress validation:** Remote fetches use `_open_https_stream` / `stream_https_get_bytes` (`allow_redirects=False` with per-hop HTTPS validation, `MAX_REMOTE_FEED_BYTES = 200 MiB`, `MAX_DECOMPRESSED_FEED_BYTES = 2 GiB`, `MAX_NVD_META_BYTES = 1 MiB`). Local feed override paths (`--nvd`, `--ghsa`, `--osv`, `--kev-feed`, `--epss-feed`, `--exploit-db`, `--vulncheck-kev`, `--euvd`) are validated upfront before any network egress.
- **Read-only inspection & single-feed sync isolation:** `vpp intel status` verifies cache integrity and row counts read-only (`?mode=ro` + `PRAGMA query_only = ON` + `PRAGMA quick_check`) without mutating files or resigning caches. Single-feed `vpp intel sync` for `kev`, `epss`, `exploit_db`, `ghsa`, `osv`, `vulncheck`, or `euvd` skips NVD cache initialization.

## Related pages

- [Enrichment Seam Contract](Enrichment%20Seam%20Contract.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Configs](Configs.md)
- [Security Features](Security%20Features.md)
