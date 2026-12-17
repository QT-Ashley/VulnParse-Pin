# Testing Guide

This guide explains how to run tests, check `v2.2.0` feature suites, and verify performance and accuracy benchmarks in VulnParse-Pin.

## Prerequisites

1. Python 3.11+ environment
2. Editable install with dev and optional TUI (`[ui]`) dependencies:

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1
# Windows cmd.exe:
# .venv\Scripts\activate.bat

pip install -e ".[dev,ui]"
```

> [!NOTE]
> `test_tui_pilot.py` and interactive `vpp ui` checks require the `[ui]` extra (`textual>=2.1.0`), whereas `vpp gui` and `test_gui_workbench.py` run with zero extra dependencies. Optional extras `[ml]` (`onnxruntime`) and `[ml-train]` (`scikit-learn`) unlock ONNX inference and model retraining checks. Full CI parity installs from the hash-locked `packaging/requirements-ci.txt` closure (`--require-hashes --only-binary=:all:` plus `--no-isolation` local wheel build for `.[dev,ui,mcp,sbom]`) alongside the system packages `groff-base`, `gnupg`, `zstd`, `rpm`, and `createrepo-c`.

## Test Suite Layout (`v2.2.0`)

### Core v2.2 Handoffs, GitOps, OCSF, VEX, CMDB & Accuracy Suites

- `tests/test_v22_phase1_gates.py`: Phase 1 adversarial security and protocol gate tests covering HTTP `Expect: 100-continue` pre-auth checks, wildcard `--allowed-host` fail-closed rules, strict IPv6 host normalization, `stdio` frame header smuggling defense, and finite/non-boolean numeric guards (`V22-001`–`V22-018`)
- `tests/test_mcp_gui_hardening_and_handoff.py`: MCP `--mcp-scopes` least-privilege gating, `vpp_create_handoff`, `RemediationHandoff@1.0` sealing and `vpp diff --verify-handoff` verification, prompt-injection untrusted framing, and GUI `Sec-Fetch-Site`/`Origin`/`Referer`/OCC checks
- `tests/test_accuracy_benchmark_gates.py`: Unified Layer 1 temporal backtest and Layer 2 multi-scanner accuracy benchmark gates, plus adversarial leakage and symlink guards (`benchmarks/accuracy/run_accuracy_suite.py --strict`)
- `tests/test_scale_operational_caveats.py`: Scale operational caveats (`VPP_DUCKDB_MEMORY_LIMIT`, `VPP_DUCKDB_THREADS`, and temporary spill-directory settings), WAL checkpointing, read-only snapshot isolation, and large-workspace lifecycle checks
- `tests/test_ocsf_parser_and_cloud_correlation.py`: OCSF Security Finding (`class_uid: 2002`) and Compliance Finding (`class_uid: 2003`) streaming parser, bounded compressed-stream gzip-bomb limits, `cloud_cspm` reliability weighting, and cloud resource correlation
- `tests/test_vex_ingestion_and_governance.py`: OpenVEX v0.2.0 and CycloneDX 1.5/1.6 VEX ingestion (`--vex`), `vex_statements` DuckDB persistence, `VEX_CONFLICT_OVERRIDE` governance under CISA KEV / `BOD 26-04` / exploit evidence, and incomplete-statement guards
- `tests/test_vulncheck_euvd_overlays.py`: Offline/online VulnCheck KEV++ and ENISA EUVD overlay ingestion, `vulncheck_euvd_cache.sqlite3` HMAC/SHA-256 verification, SSRF guards, and `BOD 26-04` statutory KEV boundary isolation
- `tests/test_enterprise_cmdb_adapters.py`: Enterprise CMDB adapters (`servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`) and `scripts/pull_cmdb_snapshot.py` pinned-IP SSRF and `0o600` atomic write guards
- `tests/test_gitops_overlays_and_occ.py`: GitOps `assets.d/` and `decisions.d/` directory overlays (lexicographic discovery, 32/64 MiB caps, duplicate ID conflict rejection), `vpp defer --output-fragment`/`--fragment-dir`, GUI decision-fragment rendering, and HTTP `409 Conflict` / `--expected-sha256` OCC
- `tests/test_triage_forensic_runner.py`: CISA BOD 26-04 3-day forensic triage runner covering `TriagePlaybook@1.0` loading, 3-tier hybrid routing (`triage_archetype_v1_core.json`), CWE-78 zero-interpolation `.sh`/`.ps1` collectors, ReDoS-safe IOC analysis, and deterministic `TriageEvidenceManifest@1.0` packing/verification
- `tests/test_triage_pack_verify_and_governance.py`: `vpp triage {plan,pack,verify}`, `vpp verify`, `vpp defer --triage-manifest`, `vpp diff --fail-on triage-unverified`, DuckDB `triage_runs` attestation, atomic rollback, and MCP `vpp_list_triage_runs` / `vpp_create_triage_plan` governance gates
- `tests/test_gui_forensic_triage_tab.py`: GUI Tab **8. Forensic Triage** read-only plan preview, safe artifact inspection (`.jsonl`/`.ndjson`, bounded nested paths, `.tar`/`.zip`/oversized fallbacks), root confinement, and `--allow-write` pack/verify/deferral flows
- `tests/test_v22_r5_phase1_gates.py`: Round 5 Phase 1 adversarial security gates covering ONNX HMAC manifest binding, `fstat` TOCTOU checks, `vpp diff` malformed saved-assumption-state invalidation, and cross-surface invariant enforcement
- `tests/test_mcp_glama_tdqs_and_registry.py`: Official MCP Registry (`server.json`), Glama (`glama.json`), and IDE (`mcp.json`/`.mcp.json`) manifest checks, enriched tool discovery metadata (`outputSchema`, titles, annotations), `4` guided workflow prompts, and zero-side-effect cold-workspace MCP introspection
- `tests/test_v22_holistic_prerelease_gates.py`: Holistic `v2.2.0` pre-release security and reliability gates covering archive collision/trailing-slash rejection, `re._parser` AST playbook ReDoS checks, 64-level JSON nesting limits, parent-pinned atomic writes, non-aborting multi-file/DB rollbacks, cold-DB pre-validation, protected-workspace blocking, DB-backed VEX re-evaluation, and offline HTML/simulator URL verification
- `tests/test_v22_r2_bug_hunt_gates.py`: Round 2 `v2.2.0` gate suite covering cloud inventory anti-false-merge rules, SARIF/OCSF/Qualys parsers, signed read-only SQLite caches, OpenVEX subcomponent PURL scoping, `RemediationHandoff@1.0` contract checks, recursive prompt sanitization, and GUI Bearer auth safeguards
- `tests/test_v22_r3_bug_hunt_gates.py`: Round 3 `v2.2.0` gate suite covering signal-reliability config precedence, RFC 4180 CSV/XML parser edge cases, SQLite cache sidecar/tamper quarantine checks, webhook pinned-IP TLS SNI checks, and order-invariant multi-CVE VEX evaluation
- `tests/test_v22_modularization_and_ci_templates.py`: CLI and MCP modularization parity behind backwards-compatible façades, parallel MCP lock ordering, protected-config guards, and hardened CI starter workflow templates (`examples/ci/`)
- `tests/test_v22_public_benchmark_reports.py`: Public `v2.2.0` accuracy and per-source benchmark report verification (`examples/v22-accuracy-and-scale-reports/`), cross-artifact numerical parity, CLI command truthfulness, and offline zero-script HTML checks
- `benchmarks/triage_drill/run_bod_26_04_drill.py`: Self-contained 6-scenario offline BOD 26-04 drill runner validating clean vs. compromised detection across Windows IIS/Exchange, live POSIX Linux container runtime, and edge appliance (FortiOS, PAN-OS, Ivanti) DFIR exports

### Core v2.1 ML, Remediation, Workbench & Inventory Suites

- `tests/test_ml_aci_v3.py`: `ACI@3.0` distilled ML capability inference, `ml.mode: shadow` parity (scores unchanged unless `active`), signed artifact validation (`VP_MODEL_HMAC_KEY`), and size/symlink guards
- `tests/test_epss_velocity_pre_kev.py`: EPSS feed cache 90-day `epss_history` tracking, EPSS velocity deltas (`7d`/`30d`/slope), Pre-KEV predictions, and `enrichment_snapshots` persistence
- `tests/test_vpp_ml_cli.py`: `vpp ml` subcommands (`status`, `eval`, `calibrate`, `train`) and JSON outputs
- `tests/test_remediation_optimizer.py`: `Remediation@1.0` minimum-patch-set clustering, set-cover ranking, `remediation_actions` / `remediation_action_findings` tables (17-table DuckDB schema), and read-only simulation
- `tests/test_simulate_cli_and_qbr.py`: `vpp simulate` flags (`--top`, `--goal`, `--action-id`, `--target`), QBR Markdown/JSON exports, and standalone `simulator-html`
- `tests/test_mcp_server.py`: `vpp mcp` (`stdio` and `streamable-http`), `--allow-write` gating, `Host`/`Origin`/Bearer security checks, and SEP-1865 workbench resource
- `tests/test_gui_workbench.py`: `vpp gui` local HTTP workbench (`X-VPP-CSRF`, zero-CDN CSP, read-only default vs `--allow-write` deferral/Shadow-IT promotion, exports)
- `tests/test_inventory_compiler.py`: `vpp assets` (`compile`, `audit`, `bootstrap`), multi-source CMDB/cloud/Nmap compilation, pinned-field preservation, and `--fail-on` exit codes
- `tests/test_cli_v21_roundtable.py`: End-to-end `v2.1.0` cross-feature CLI integration (all 14 subcommands, `ml_governance` in `RunManifest`, `--fail-on pre-kev`, and automatic schema migration)
- `tests/test_validation_showcase.py`: Sanitized multi-scanner operational validation showcase checks
- `tests/test_cicd_codeql_and_py311_gates.py`: CI/CD workflow CodeQL anti-cache-poisoning and tag-gating checks, `ci.yml`/`release.yml` dependency parity, `.gitignore` and `0o644` static asset hygiene, and repo-wide Python 3.11+ syntax compatibility
- `tests/test_fuzz_parsers.py`: 4-pillar tests for the Atheris parser fuzzing harness (`fuzz/fuzz_parsers.py` and Atheris-free `fuzz/targets.py`) covering valid parser formats, 64 KiB boundary & zero temp-dir leak checks, offline socket isolation & format auto-detection routing, hostile XXE/UTF-16/deep-JSON corpora, and strict non-masking of unexpected parser errors
- `tests/test_packaging_repos_and_homebrew.py`: End-to-end APT (`.deb`) and RPM (`.rpm`) repository generation, RPM 4.18+ `rpmbuild`/`rpmsign`/`rpmkeys`/`createrepo_c` signing (both padded and unpadded RPMs, tampered-sig/foreign-key rejections, ephemeral GPG macro/path safety), and Homebrew bottle/formula verification
- `tests/test_phase1_v212_cli_core_gates.py`: Regression checks for path-policy symlink/FIFO guards, atomic config and directory initialization, `vpp ml` custom model and workspace telemetry, `vpp intel sync` fail-closed checks, `vpp diff` tier/run-order gates, and threat-intel redirect/traversal defenses
- `tests/test_phase1_v212_engine_storage_gates.py`: Regression checks for DuckDB batch deduplication and zero-finding re-ingest, thread-safe NVD feed-cache locking, finite-number and thread-safe scoring/calibration/triage guards, parser chunking and buffer caps, and percentage formatting
- `tests/test_phase1_v212_mcp_ui_pkg_gates.py`: Regression checks for `--workspace-root` read confinement, multi-tier `P1`/`P1B` and `decision_status` filtering, workbench pagination and `Diff & Drift` selector state, Homebrew Formula hash-locked builds, and `check_release_drift.py` pre-release/supply-chain gates
- `tests/test_phase2_v212_ergonomics_and_cleanup.py`: Regression checks for CLI help/flag symmetry (`--allow-symlinks-read`, `--overlay-mode`, `vpp ui --assets`), unified offline/HTTPS feed-override policy, centralized parser CVSS/IP helpers, version-tolerant pass resolution, and clean deprecated v1 JSON parser errors
- `tests/test_shared_deferral_and_http_hardening.py`: Unit and adversarial tests for the shared transactional deferral engine and local HTTP security middleware across `vpp mcp`, `vpp gui`, and `vpp ui`
- `tests/test_r2_phase1_slice_a_gates.py`: Round 2 verification for OCI image normalization, asset-inventory `--merge` indexing, `vpp defer` / `vpp export` parity, `config.schema.json` `bod-26-04` support, empty `--ghsa`/`--osv`/`--nvd` exit `2` enforcement, `--debug-path-policy` and read-only subcommand fallbacks, and shell completion path-option generation
- `tests/test_r2_phase1_enrichment_parsers_gates.py`: Round 2 verification for zero-header ZIP bomb defense, OSV orphan index pruning, atomic `0o600` `.sig.json` / spool permissions, CSV field-size limit restoration and non-seekable stream guards, and non-bool finite float checks across SARIF/Nuclei/OpenVAS/webhook/canonical JSON
- `tests/test_r2_phase1_ml_gates.py`: Round 2 verification for unconditional primary `onnx_sha256` pinning and in-memory ONNX loading, colon-free text feature namespace isolation, `offensive_confidence` vs classifier `confidence`, and finite float guards across ML models
- `tests/test_r2_phase1_passes_gates.py`: Round 2 verification for SSVC prefix stripping (`signal:`/`capability:`/`chain:`) and `"ACI@3.0"` lookups plus finite float enforcement across scoring, triage, remediation, and CVE selection
- `tests/test_r2_phase1_storage_ui_gates.py`: Round 2 verification for paged findings `decision_status` filtering, DuckDB commit umask hardening, `--workspace-root` YAML defaulting, UI run-switch sequence guards, simulator zero-finding/100%-waived assets + `static-simulator` controls, and TUI deferral modal defaults/expiry/labeling
- `tests/test_ml_quarterly_corpus_and_pipeline.py`: End-to-end verification for the shipped ML reference corpus (`--corpus shipped`), offline corpus harvester (`benchmarks/ml/harvest_corpus.py`), deterministic retrain/quality gates (`benchmarks/ml/train_models.py`), and quarterly GitHub/GitLab ML refresh workflows

### Core v2.0 DuckDB, Pipeline, CLI & TUI Suites

- `tests/test_storage_duckdb.py`: 17-table DuckDB `.vpp.db` schema (including `v2.0.x -> v2.1.0 -> v2.2.0` automatic migration and `triage_runs`), `0o600` POSIX permissions, symlink rejection, appender ingestion, deduplication, and parameterized UI/summary queries
- `tests/test_assets_context.py`: Asset context matching (5-tier IP/FQDN/URI/CIDR/glob matching & shadow assets) and decision-registry predicates plus comment-preserving deferral updates
- `tests/test_bod_26_04.py`: `--profile bod-26-04` vs `default` SSVC actions (`Act`/`Attend`/`Track*`/`Track`), SLA buckets, and `static_sast` P1-cap guardrail
- `tests/test_scoring_v2.py`: `Scoring@3.0` dual-track (`cve_threat` + `exposure_weakness`), EPSS v5 monotonic piecewise breakpoints, Signal Reliability weighting, and `score_trace`
- `tests/test_aci_v2.py`: `ACI@2.0` DuckDB signal enrichment across `finding_cves`, `finding_evidence`, and non-CVE Track B findings
- `tests/test_diff_engine.py`: Scan-over-scan diff deltas, stale-assumption deferral invalidations, and `--fail-on` exit code `2` gates
- `tests/test_reporting_v2.py`: Decision Defense Dossiers (HTML/MD), Executive Roadmaps, Remediation & Simulator exports, Diff PR comments, streaming DuckDB CSV/JSON exports, and `RunManifest` digest sealing
- `tests/test_cli_v2.py`: Subcommand CLI (14 subcommands), read-only `vpp verify`, exit codes, and legacy compatibility shims
- `tests/test_tui_pilot.py`: Interactive Textual TUI pilot tests (tier/track/KEV/shadow filters, search, pagination, diff tab, dossier export, and deferral modal)
- `tests/test_demo_offline.py`: 100% offline `vpp demo` end-to-end execution and bundled multi-scanner fixture validation

### Parser, Security, Intel & Integration Suites

- `tests/test_xxe_hardening.py`: Hardened streaming XML parser guards blocking external DTDs, XXE, and Billion Laughs while permitting benign `<!DOCTYPE nmaprun>` / `<!DOCTYPE SCAN>`
- `tests/test_streaming_parsers.py`: Bounded 64 KB sniffing, UTF-8 BOM handling, streaming batch ingestion, chunked SARIF 2.1.0, Nuclei JSONL, and `--allow-large` (up to 50 GiB)
- `tests/test_intel_v2.py`: CVSS v4.0/v3.x/v2.0 provenance precedence, EPSS v5 / KEV SQLite caches, GHSA package index, OSV archive hardening, and `vpp intel status`/`sync`
- `tests/test_iter1_intel_sec.py`, `tests/test_iter1_math_diff.py`, `tests/test_iter1_parsers_cli.py`: Iteration 1 security, math/diff, and parser/CLI hardening regression tests
- `tests/test_iter2_cross_component.py`: Iteration 2 cross-component security, CVSS provenance, TUI/Dossier, and `bod-26-04` contract tests

### Legacy & Contract Suites

- `tests/test_parser_*.py`, `tests/test_xml_parsers_realworld.py`: Parser behavior, fallback paths, and real-world XML fixture checks
- `tests/test_pass_contracts.py`: Pass interface, dependency DAG, and backward-compatibility checks
- `tests/test_cvss_utils.py`: Clean-room Apache-2.0 CVSS v2.0 / v3.x / v4.0 calculator and effective CVSS version precedence
- `tests/test_runmanifest.py`: `RunManifest` v2 schema, `ml_governance`, SHA-256 hash-chained decision ledger, and `vpp verify` enforcement
- `tests/test_security_hardening.py`, `tests/test_pfh.py`, `tests/test_csv_sanitization.py`: File path-security policy, CSV formula sanitization, and symlink/root confinement
- `tests/test_topn_exposure_inference.py`: Exposure and finding-text inference reliability guards (consolidates the former `test_topn_finding_text_inference.py` and `test_topn_inference_reliability_benchmark.py`)

## Recommended Test Commands

### Full suite

Run the entire test suite directly on a fresh clone (all required fixtures are bundled in the repository):

```bash
# Verbose run
pytest tests/ -v

# Quiet summary run
pytest -q
```

### Targeted v2.2 Handoffs, GitOps, OCSF, VEX, CMDB & Accuracy verification

```bash
pytest tests/test_v22_phase1_gates.py tests/test_mcp_gui_hardening_and_handoff.py tests/test_accuracy_benchmark_gates.py tests/test_scale_operational_caveats.py tests/test_ocsf_parser_and_cloud_correlation.py tests/test_vex_ingestion_and_governance.py tests/test_vulncheck_euvd_overlays.py tests/test_enterprise_cmdb_adapters.py tests/test_gitops_overlays_and_occ.py tests/test_triage_forensic_runner.py tests/test_triage_pack_verify_and_governance.py tests/test_gui_forensic_triage_tab.py tests/test_v22_r5_phase1_gates.py tests/test_mcp_glama_tdqs_and_registry.py tests/test_v22_holistic_prerelease_gates.py tests/test_v22_r2_bug_hunt_gates.py tests/test_v22_r3_bug_hunt_gates.py tests/test_v22_modularization_and_ci_templates.py tests/test_v22_public_benchmark_reports.py -v

# 6-scenario offline BOD 26-04 3-day forensic triage drill
python benchmarks/triage_drill/run_bod_26_04_drill.py
```

### Targeted v2.1 ML, Remediation, Workbench & Inventory verification

```bash
pytest tests/test_ml_aci_v3.py tests/test_epss_velocity_pre_kev.py tests/test_vpp_ml_cli.py tests/test_remediation_optimizer.py tests/test_simulate_cli_and_qbr.py tests/test_mcp_server.py tests/test_gui_workbench.py tests/test_inventory_compiler.py tests/test_cli_v21_roundtable.py tests/test_validation_showcase.py tests/test_cicd_codeql_and_py311_gates.py -v
```

### Targeted v2.0 pipeline & storage verification

```bash
pytest tests/test_storage_duckdb.py tests/test_assets_context.py tests/test_scoring_v2.py tests/test_aci_v2.py tests/test_bod_26_04.py -v
```

### CLI, Diff, Reporting, RunManifest & TUI verification

```bash
pytest tests/test_cli_v2.py tests/test_diff_engine.py tests/test_reporting_v2.py tests/test_runmanifest.py tests/test_tui_pilot.py tests/test_demo_offline.py -v
```

### Security, streaming parsers, fuzzing, packaging & threat-intel verification

```bash
pytest tests/test_xxe_hardening.py tests/test_streaming_parsers.py tests/test_fuzz_parsers.py tests/test_packaging_repos_and_homebrew.py tests/test_intel_v2.py tests/test_cvss_utils.py tests/test_security_hardening.py -v
```

### Shared hardening & multi-surface regression suites

```bash
pytest tests/test_phase1_v212_cli_core_gates.py tests/test_phase1_v212_engine_storage_gates.py tests/test_phase1_v212_mcp_ui_pkg_gates.py tests/test_phase2_v212_ergonomics_and_cleanup.py tests/test_shared_deferral_and_http_hardening.py -v
```

### Round 2 hardening & quarterly ML corpus/pipeline suites

```bash
pytest tests/test_r2_phase1_slice_a_gates.py tests/test_r2_phase1_enrichment_parsers_gates.py tests/test_r2_phase1_ml_gates.py tests/test_r2_phase1_passes_gates.py tests/test_r2_phase1_storage_ui_gates.py tests/test_ml_quarterly_corpus_and_pipeline.py -v
```

### Coverage-Guided Parser Fuzzing (`fuzz/`)

VulnParse-Pin ships a coverage-guided Atheris harness (`fuzz/fuzz_parsers.py`) backed by an Atheris-free target (`fuzz/targets.py`) so standard `pytest` runs require no Atheris installation while continuous fuzzers can instrument all parsers offline:

```bash
# Run the 4-pillar offline fuzzing regression suite without Atheris
pytest tests/test_fuzz_parsers.py -v

# Optional: run coverage-guided fuzzing locally with Atheris installed
python fuzz/fuzz_parsers.py -max_len=65536 -runs=10000
```

### Release Drift Gate & Non-Prod Rehearsal (`scripts/check_release_drift.py`)

Before pushing release branches, packaging changes, container manifests, or documentation updates, run the zero-dependency release drift gate locally (automatically enforced on PRs and release branches by `.github/workflows/release-rehearsal.yml`):

```bash
# Verify version, changelog, lockfile, ignore, workflow, and documentation parity (stdlib-only)
python scripts/check_release_drift.py
```

### Iteration 1 & 2 cross-component suites

```bash
pytest tests/test_iter1_intel_sec.py tests/test_iter1_math_diff.py tests/test_iter1_parsers_cli.py tests/test_iter2_cross_component.py -v
```

## Exposure Inference Invariant Notes

- **`tests/test_topn_exposure_inference.py`**: Consolidated regression and reliability suite covering finding-text and exposure inference rules (replacing the former `test_topn_finding_text_inference.py` and `test_topn_inference_reliability_benchmark.py`). Run it whenever adjusting `tn_triage.json`, exposure rules, or TopN ranking logic.

## Accuracy & Scale Validation (`benchmarks/accuracy/run_accuracy_suite.py` & `benchmarks/bench_scale.py`)

Run the unified Layer 1 (temporal Pre-KEV/EPSS backtest) and Layer 2 (multi-scanner, OCSF, VEX, deduplication, `BOD 26-04` SLA, and closed-loop handoff) accuracy benchmark suite with strict gate enforcement:

```bash
python benchmarks/accuracy/run_accuracy_suite.py --strict
```

Use `benchmarks/bench_scale.py` to benchmark end-to-end streaming ingestion, matched-CVE snapshot hydration, the DuckDB pass DAG, and paged UI/summary queries in isolated subprocesses:

```bash
# Quick developer smoke benchmark (10,000 findings)
python benchmarks/bench_scale.py --findings 10000

# Full 500k-700k scale benchmark with JSON output
python benchmarks/bench_scale.py --findings 500000 --findings 700000 --json-out bench_v2_results.json
```

See [Benchmarks](Benchmarks.md) and [Performance Optimizations](Performance%20Optimizations.md) for measured `v2.0.0` reference numbers and hardware context.

## Test Expectations for Changes

1. **Parser changes**: Preserve streaming batch ingestion, XXE/prolog safety, `--allow-large` (up to 50 GiB), and ingestion confidence/evidence fidelity.
2. **Scoring, ML, remediation & triage changes**: Preserve deterministic `Scoring@3.0`, `ACI@2.0`/`ACI@3.0` (`ml.mode: shadow` score parity), `Triage@2.0` (`default` and `bod-26-04`), `Remediation@1.0`, and scan-over-scan stale-assumption contracts.
3. **Schema or output changes**: Update the bundled JSON schemas, the DuckDB workspace schema, automatic workspace schema migrations, and validation tests together.
4. **RunManifest & CLI changes**: Validate read-only `vpp verify`, exit codes (`0`, `1`, `2`), and `RunManifest` digest/ledger/`ml_governance` verification.

## PR Verification Checklist

1. Run focused tests for changed modules (and the full suite via `pytest tests/ -v` or `pytest -q` for non-trivial changes).
2. Confirm `tests/test_topn_exposure_inference.py` passes when touching scoring, ACI, exposure inference, or triage rules.
3. Include exact commands and observed pass/fail counts in your PR description.

## Related Docs

- [Contributing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CONTRIBUTING.md)
- [Usage](Usage.md)
- [Benchmarks](Benchmarks.md)
- [RunManifest Overview](RunManifest.md)
- [Troubleshooting](Troubleshooting.md)
