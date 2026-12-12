# Performance Optimizations

VulnParse-Pin **v2.2.0** (`Apache-2.0`) builds on the streaming ingestion, columnar DuckDB (`.vpp.db`) execution, and memoized SQL/vectorized pass architecture to scale up to `1,000,000+` multi-scanner findings (`560,706` unique in `v2.2.0` lifecycle runs) while keeping interactive UI queries and bounded Dossier rendering fast and memory-safe on `32 GB` hosts.

See [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md), [Benchmarks](Benchmarks.md), and `benchmarks/bench_scale.py` (`--lifecycle`) for the reproducible `1,000,000`-finding lifecycle benchmark and Layer 1 temporal backtest (`cutoff_year=2025`, `46.03%` alert-volume reduction @ 80% recall vs `CVSS >= 7.0`).

---

## 1. Streaming Parser & Input Layer

- **SARIF 2.1.0 (`_FastSarifStreamReader` in `src/vulnparse_pin/parsers/sarif_parser.py`):**
  - Streams documents using `4 MiB` (`4 * 1024 * 1024` bytes) incremental UTF-8 reads and C-backed `json.JSONDecoder.raw_decode` instead of full-file `json.load()` or pure-Python token parsing across large `results` arrays.
  - Uses bounded `ijson` sniffing only on the initial head window (`64 KiB` / `HEAD_SNIFF_BYTES`) for schema detection, plus O(1)-memory `_skip_json_value()` skipping for unneeded top-level SARIF properties.
- **Hardened Streaming XML (`src/vulnparse_pin/parsers/_xml_security.py` & `nessusXML_parser.py` / `openvasXML_parser.py` / `qualys_parser.py`):**
  - Uses `lxml.etree.iterparse` (`safe_iterparse`) with explicit `tag=(...)` filtering and immediate `prune_element(elem)` after each processed node so memory stays flat across 100 MB+ XML reports (zero `defusedxml` overhead).
  - Builds per-host context once per `<ReportHost>` (`_build_host_ctx` single-pass host context) instead of re-deriving host properties per finding.
- **OCSF Streaming & Bounded `.gz` Decompression (`OcsfParser`, `BoundedDecompressStream`, `_OcsfStreamReader` in `src/vulnparse_pin/parsers/ocsf_parser.py`):**
  - Streams single objects, arrays, envelope arrays (`findings`, `events`, `records`, `Findings`), JSONL/NDJSON, and `.json.gz`/`.jsonl.gz`/`.ndjson.gz` files in O(1) RAM using `256 KiB` incremental UTF-8 chunks (`_OcsfStreamReader`).
  - Uses `BoundedDecompressStream` to enforce hard decompressed byte limits (`512 MiB` default, `50 GiB` with `--allow-large`) and compression-ratio limits (`100.0x` after `1 MiB` warmup) alongside `64 KiB` gzip head sniffing (`decompress_gzip_head_bounded`) and a `512`-level JSON nesting depth guard.
- **C Substring Pre-Guards (`src/vulnparse_pin/parsers/base_parser.py`):**
  - `extract_cves_from_text`, `extract_cwes_from_text`, and `extract_ghsas_from_text` perform fast C-level lowercase substring checks (`"cve-" in s.lower()`, `"cwe" in s.lower()`, `"ghsa-" in s.lower()`) before invoking `CVE_RE`, `CWE_RE`, or `GHSA_RE`.

---

## 2. Columnar DuckDB Ingestion, Resource Pragmas & WAL Checkpointing (`repositories.py` & `db.py`)

Implemented in `src/vulnparse_pin/storage/repositories.py` and `src/vulnparse_pin/storage/db.py`:

- **Non-Incremental Streaming Fast Path:** When `existing_count == 0` for a `run_id`, `ingest_normalized_batches()` skips upfront `SELECT` hydration of existing `assets`, `asset_aliases`, `finding_evidence`, `finding_cves`, and `findings` tables.
- **Zero-Allocation Hot Loop:** Uses `__slots__`-backed `_PendingFinding` records, tuple-cached asset resolution (`asset_resolve_cache`), finding ID caching (`fid_cache`), and JSON list encoding caches (`json_list_cache`).
- **DuckDB Appender Flush:** Streams `finding_evidence`, `assets`, `asset_aliases`, `findings`, and `finding_cves` in `25,000`-row chunks via `conn.appender(...)` inside an explicit transaction.
- **Validated DuckDB Resource Pragmas (`_resolve_duckdb_pragmas` & `_apply_resource_pragmas`):**
  - `VPP_DUCKDB_MEMORY_LIMIT`: Strictly validated size string (e.g., `512MB`, `4GiB`, `12GB`) bounding DuckDB's buffer pool on memory-constrained hosts.
  - `VPP_DUCKDB_THREADS`: Strictly validated integer in `1..256` controlling DuckDB worker threads.
  - `temp_directory`: Validated against SQL injection (`_TEMP_DIR_FORBIDDEN_CHARS` rejecting quotes, semicolons, backticks, and control chars) and symlink/loop traversal (`_check_no_symlinks_or_loops`), then created with `0o700` POSIX permissions.
- **Post-Commit `VppDatabase.checkpoint()`:** Flushes and compacts `.vpp.db.wal` into `.vpp.db` (`0 B` WAL after commit) while verifying `.vpp.db` and `.wal` symlink safety and `0o600` POSIX permissions.
- **Zero-Source-Write Read-Only Snapshots (`copy_readonly_duckdb_snapshot`):** Captures consistent `0o600` copies of `.vpp.db` + `.wal` using `O_NOFOLLOW` and inode/size retry verification for `vpp diff --re-enrich` and concurrent read-only workbenches.

---

## 3. Pass DAG Optimizations (`ACI@2.0`, `Scoring@3.0`, `Triage@2.0`, `Remediation@1.0`)

Executed via `run_v2_duckdb_pipeline()` (`src/vulnparse_pin/core/passes/__init__.py`):

- **`ACI@2.0` (`src/vulnparse_pin/core/passes/ACI/aci_pass.py` & `src/vulnparse_pin/ml/distilled.py`):**
  - `_scan_sig` fast-skips pure numeric `nessus:<id>`, `qualys:<id>`, and `openvas:<id>` signatures unless digit/prefix tokens match.
  - Bounded memoization caches (`text_field_memo`, `cwes_memo`, `tags_memo`, `sig_memo`, `refs_memo`, `eval_memo`) deduplicate repeated plugin text and rule evaluations.
  - When `ACIModel` ML inference is active (`ml_pol.mode != "off"`), `ACIV2Pass._run_duckdb()` memoizes predictions per unique finding signature in `ml_memo` (up to `100,000` entries), and `DistilledLinearModel` (`predict_signature` / `score_signatures_batch`) uses bounded thread-safe signature and matched-vocabulary caches (`_sig_cache`, `_prob_cache`, `_vocab_sig_cache`, capped at `100,000` entries).
  - Appends `aci_signals` via `25,000`-row DuckDB `appender` batches; only materializes per-finding `ACIFindingSemantic` dicts when `row_cnt <= 10_000`.
- **`Scoring@3.0` (`src/vulnparse_pin/core/passes/Scoring/scoringPass.py`):**
  - Probes whether `finding_cves` contains links absent from `findings.cves_json` (`need_fc_join`) and skips the expensive `335k+` `list(cve_id) GROUP BY` join when `findings.cves_json` already holds all CVE links.
  - Memoizes equivalent `(track, cve_tuple, scanner_cvss, detection_mode, signal_reliability, exploit, facing, criticality, aci)` score tuples (`memo`, bounded to `200,000` entries) and ML overlay evaluations (`ml_overlay_memo`, bounded to `50,000` entries).
  - Writes `scores` in `50,000`-row `appender` batches, bulk-updates `findings.signal_reliability` in SQL, and bulk-updates `assets.derived_criticality` via a temp `_stg_asset_crit` table + `appender`.
- **`Triage@2.0` (`src/vulnparse_pin/core/passes/Triage/triage_pass.py`):**
  - **`DecisionsRegistry` Exact vs Wildcard Indexing:** Checks `exact_finding_ids` and `has_wildcard_finding_ids`; when wildcard-free and no finding CVE/ID/`scanner_sig` hits the index, bypasses `DecisionsRegistry.evaluate()` completely.
  - **SSVC & Triage Memoization (`triage_memo`):** Memoizes identical `(profile, internet_facing, kev, exploit, epss_cutoffs, track, sig_rel, score_cutoffs, cvss_vec, aci, sast_fields)` tuples and flushes `triage_decisions` via `25,000`-row `appender` batches.
- **`Remediation@1.0` (`src/vulnparse_pin/core/passes/Remediation/remediation_pass.py`):**
  - Clusters active (non-suppressed) findings into remediation targets and solves Minimum Patch Sets via a heap-backed greedy weighted set-cover (`heapq`), flushing `remediation_actions` and `remediation_action_findings` via `upsert_remediation_actions`.

---

## 4. Sub-Second UI Queries & Bounded Two-Phase Dossier Rendering (`repositories.py` & `renderer.py`)

Interactive TUI (`vpp ui`), browser GUI (`vpp gui`), Dossier rendering, and summary banners stay fast even at `500,000–1,000,000` raw findings via:

- **`_FAST_EFFECTIVE_PRIMARY_CVE_SQL` & `_FAST_SCORE_TRACE_IN_KEV_SQL`:** Pre-filter `score_trace_json` using DuckDB C-level `CONTAINS(...)` string guards so `json_extract` / `json_extract_string` is only parsed on rows where `score_trace_json` actually overrides `f.primary_cve` or indicates `in_kev: true`.
- **`_KEV_CTES_SQL`:** Pre-materializes distinct KEV CVEs (`e_kev`), KEV-linked findings via `finding_cves` (`fc_kev`), and trace-level KEV flags (`s_kev`) as small hash-joinable CTEs instead of per-row correlated subqueries.
- **`GROUPING SETS` Aggregation (`get_run_summary_counts`):** Computes `priority_tier`, `sla_bucket`, and `decision_status` counts in a **single scan** over `triage_decisions` using `GROUP BY GROUPING SETS ((priority_tier), (sla_bucket), (decision_status))`.
- **Bounded Two-Phase Dossier & Simulator Queries (`_fetch_dossier_findings`, `build_simulator_snapshot` in `src/vulnparse_pin/reporting/renderer.py`):** Selects bounded `finding_id` slices first (`_DEFAULT_DOSSIER_PRIORITIZED_LIMIT = 500`, `_DEFAULT_DOSSIER_DEPRIORITIZED_LIMIT = 200`, `_DEFAULT_DOSSIER_SHADOW_ASSETS_LIMIT = 500`, `_DEFAULT_ROADMAP_BUCKET_FINDINGS_LIMIT = 15`) before hydrating evidence and enrichment joins, keeping million-row Dossier rendering to `~8.1s` and Peak RSS bounded at `~12.0 GiB`.

---

## 5. Verified Historical `v2.0` Empirical Scale Results (`benchmarks/bench_scale.py`)

Measured on `2026-11-24` (historical `v2.0` 12-table baseline predating `v2.1.0`'s `Remediation@1.0` and 14-table schema) with cold caches and isolated subprocess RSS tracking (`--profile bod-26-04`, mixed Nessus + Trivy SARIF + Nuclei JSONL + Semgrep SARIF + Nmap, see [Benchmarks](Benchmarks.md)):

| Raw Findings | Canonical Unique | Parse+Ingest | Enrich | Pipeline DAG | UI+Summary | Total Time | Peak RSS | `.vpp.db` Size |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `500,000` | `335,758` | `39.215s` | `8.572s` | `38.705s` | **`0.8695s`** | `87.362s` (`5,723.3 raw/s`) | `2364.70 MiB` | `278.76 MiB` |
| `700,000` | `420,846` | `162.117s` | `6.631s` | `41.830s` | **`0.9523s`** | `211.531s` (`3,309.2 raw/s`) | `2633.21 MiB` | `351.26 MiB` |

## Related Docs

- [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)
- [Benchmarks](Benchmarks.md)
- [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)
- [ACI Technical Deep Dive](ACI%20Technical%20Deep%20Dive.md)
- [ScanResult & DuckDB Schema](ScanResult_Schema.md)
