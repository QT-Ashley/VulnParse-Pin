# Architecture

VulnParse-Pin (`vpp`) **v2.2.0** (`Apache-2.0`) is organized as a DuckDB-backed, streaming vulnerability intelligence and decision-support pipeline with strict seam boundaries between ingestion, persistence, enrichment, offline ML, derived passes, scan-over-scan diffing, closed-loop remediation handoff, counterfactual simulation, agentic/browser workbenches, and artifact rendering:

```text
Inputs (XML / SARIF / OCSF / JSONL / CSV / Nmap / VEX) + CMDB/Cloud Exports (vpp assets)
  -> FileInputValidator + SchemaDetector
  -> Streaming Parsers (iter_batches)
  -> DuckDB Workspace (.vpp.db: ingest_normalized_batches, 17 tables)
  -> Threat Intel Snapshot (populate_enrichment_snapshots + EPSS Velocity / pre_kev_v1_core + VulnCheck/EUVD)
  -> run_v2_duckdb_pipeline (NmapAdapter@1.0 -> ACI@2.0/ACI@3.0 -> Scoring@3.0 -> Triage@2.0 [+ VEX & triage_runs] -> Remediation@1.0 -> TopN@2.0 -> Summary@2.0)
  -> BOD 26-04 3-Day Forensic Triage (vpp triage plan -> Collectors -> vpp triage pack/verify -> triage_runs)
  -> DiffEngine (vpp diff + --verify-handoff + triage-unverified) + simulate_remediation (vpp simulate) + RemediationHandoff@1.0 / Agent-PR + Reporting / RunManifest / TUI (vpp ui) / Loopback GUI (vpp gui) / MCP (vpp mcp)
```

## High-level module map

- `src/vulnparse_pin/main.py` — Thin CLI entrypoint dispatching `get_args()` to `cli/commands.py` and translating `VppError` to typed exit codes (`0`, `1`, `2`).
- `src/vulnparse_pin/cli/` — Subcommand parser, backwards-compatible façade, and focused subcommand modules:
  - `args.py` — 14 subcommands (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `simulate`, `assets`, `triage` with nested `plan`, `pack`, `verify`) plus legacy compatibility flag rewriting.
  - `commands.py` — Backwards-compatible 213-LOC façade re-exporting shared helpers and delegating end-to-end subcommand execution to `src/vulnparse_pin/cli/subcommands/`.
  - `subcommands/` — 18 focused modules (`__init__.py`, `shared.py`, `source_validation.py`, `source_loader.py`, `scan_cmd.py`, `demo_cmd.py`, `diff_assumptions.py`, `diff_re_enrich.py`, `diff_cmd.py`, `export_verify_cmd.py`, `defer_cmd.py`, `intel_health.py`, `intel_cmd.py`, `ml_cmd.py`, `surfaces_cmd.py`, `assets_simulate_cmd.py`, `triage_cmd.py`, `triage_pack_verify_cmd.py`) handling DuckDB workspace orchestration, `--re-enrich`, read-only `vpp verify` (including `TriageEvidenceManifest@1.0`), intel health/sync, ML, BOD 26-04 triage kit lifecycle, and operator surface launches.
  - `errors.py` — Typed `VppError` carrying explicit process exit codes.
- `src/vulnparse_pin/app/` — Application runtime orchestration:
  - `bootstrap.py` — `AppPaths`, `PermFileHandler` (`build_pfh`), config loading, `FeedCacheManager`, `NVDFeedCache`, and `Services` wiring.
  - `normalization.py` — Input validation (`validate_scanner_input`), streaming ingestion gate enforcement (`enforce_batch_ingestion_gates`), and legacy `normalize_input`.
  - `enrichment_source_loader.py`, `enrichment.py`, `enrichment_handoff.py`, `index_builder.py` — Source loading, `populate_enrichment_snapshots()` DuckDB hydration (including trailing EPSS velocity and `pre_kev_v1_core` breakout inference), and enrichment handoff.
  - `output.py`, `io_resolution.py`, `runtime_helpers.py` — PFH-authorized artifact export (`export_v2_outputs`) and runtime policy helpers.
- `src/vulnparse_pin/storage/` — Persistent DuckDB local workspace (`.vpp.db`):
  - `schema.sql` — 17-table columnar schema (`runs`, `assets`, `asset_aliases`, `findings`, `finding_evidence`, `finding_cves`, `enrichment_snapshots`, `aci_signals`, `scores`, `triage_decisions`, `diff_events`, `ledger_events`, `remediation_actions`, `remediation_action_findings`, `remediation_handoffs`, `vex_statements`, `triage_runs`).
  - `db.py` — `VppDatabase` lifecycle, validated DuckDB resource pragmas (`VPP_DUCKDB_MEMORY_LIMIT`, `VPP_DUCKDB_THREADS`, `temp_directory` symlink/SQLi guards), post-commit `checkpoint()` WAL compaction, ancestor/WAL/temp symlink validation, `0o600` POSIX creation under `_UMASK_LOCK`, read-only snapshot copying (`copy_readonly_duckdb_snapshot`), and safe non-PFH atomic writes (`ensure_safe_dir_non_pfh`, `open_for_write_non_pfh`).
  - `repositories.py` — Columnar Appender ingestion (`ingest_normalized_batches`), cross-scanner deduplication, `cloud_cspm: 0.85` signal reliability mapping, parameterized UI/export queries, `remediation_actions` / `remediation_handoffs` / `vex_statements` persistence, and shadow-asset queries.
- `src/vulnparse_pin/parsers/` — Streaming scanner adapters (`PARSER_SPECS`, including `ocsf_parser.py` for OCSF `2002`/`2003` with `BoundedDecompressStream`), hardened `lxml` XML security (`_xml_security.py`), and `BaseParser` normalization contracts.
- `src/vulnparse_pin/core/` — Core domain engines:
  - `id.py` — Canonical v2 identity (`aid_v2_`, `fid_v2_`, `canonicalize_target_key`), `CloudResourceIdentity` (`extract_cloud_resource_identity`, `normalize_cloud_resource_id` for AWS ARN, GCP resource path, Azure Resource ID), and v1 compatibility helpers.
  - `assets_context.py` — `AssetContextMatcher` (`assets.yaml` and `assets.d/` overlay directories with 5-tier precedence) and `DecisionsRegistry` (`decisions.yaml` and `decisions.d/` overlay directories, predicates, `upsert_decision`, `write_decision_fragment`, and `merge_decisions_registries`).
  - `vex.py` — Native `OpenVEX v0.2.0` and `CycloneDX 1.5/1.6` parser (`VexRegistry`, `VexStatement`, `VexEvaluation`), fail-closed `not_affected` justification/impact validation, and `VEX_CONFLICT_OVERRIDE` enforcement.
  - `handoff.py` — Signed `RemediationHandoff@1.0` builder/verifier (`remediation_handoff.schema.json`), `Agent-PR` bundle writer, and SSRF-hardened pinned HTTPS webhook dispatcher.
  - `deferral_tx.py` — Shared transactional governance deferral executor (`execute_transactional_deferral`, `DeferralOccConflictError`, `acquire_decisions_lock`, `snapshot_db_run_state`, `rollback_yaml_file_safely`) unifying atomic YAML + DuckDB deferral commits and rollbacks across CLI, MCP, GUI, and TUI.
  - `inventory_compiler.py` — `vpp assets` offline inventory compiler, idempotent merger, workspace coverage auditor, shadow-asset bootstrapper, and `fcntl.flock`-guarded rule promoter (`netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`).
  - `diff_engine.py` — `DiffEngine` scan-over-scan comparison, closed-loop handoff verification (`VERIFIED_CLOSED`, `PARTIALLY_CLOSED`, `UNRESOLVED`, `UNVERIFIED_ASSET_MISSING`, `REGRESSED_OR_NEW_EXPOSURE`), and `--fail-on` policy gate evaluator (`evaluate_fail_gate`).
  - `schema_detector.py` — Single-read 64 KiB bounded format sniffing (including `.gz` OCSF streams) and parser confidence scoring.
  - `config_source.py`, `config_validator.py`, `config_projector.py` — 4-stage config pipeline projecting `config.yaml`, `scoring.json`, and `tn_triage.json` into typed `RuntimeConfigBundle` (`VppConfigV2`, including `MLPolicyV2`).
  - `passes/` — `NmapAdapterPass` (`nmap_adapter@1.0`), `ACIV2Pass` / `ACIV3Pass` (`ACI@2.0` / `ACI@3.0`), `ScoringV3Pass` (`Scoring@3.0`), `TriageDecisionPass` (`Triage@2.0`), `RemediationPass` (`Remediation@1.0` + read-only `simulate_remediation`), `TopNV2Pass` (`TopN@2.0`), `SummaryV2Pass` (`Summary@2.0`), and `run_v2_duckdb_pipeline()`.
  - `schemas/` — Draft 2020-12 JSON Schemas (`scanResult`, `assets`, `decisions`, `config`, `remediation_handoff`, `triage_playbook`, `triage_evidence_manifest`).
- `src/vulnparse_pin/triage/` — Automated CISA BOD 26-04 3-day forensic triage engine (`vpp triage`):
  - `playbook_loader.py` — Fail-closed `TriagePlaybook@1.0` loader/validator rejecting `FORBIDDEN_ARTIFACT_KEYS`, symlinks, and unsafe regexes across the `7` shipped playbooks under `src/vulnparse_pin/resources/playbooks/*.yaml` and custom `--playbook-dir` directories.
  - `router.py` — 3-tier hybrid router (`build_triage_plan`) combining CVE/CWE/vendor rules, `TriageArchetypeModel`, and baseline OS fallbacks to build deterministic `TriagePlan@1.0` plans.
  - `script_compiler.py` — Zero-interpolation compiler (`write_triage_plan_kit`) emitting PowerShell (`.ps1`), POSIX `/bin/sh` (`.sh`), and vendor-guided manual DFIR guides with strict workspace allowlists and disk/byte caps.
  - `analyzer.py` — ReDoS-hardened offline IOC analyzer emitting `CLEAN_NO_IOC_DETECTED`, `SUSPICIOUS_ESCALATE_IR`, or `INCONCLUSIVE_MISSING_ARTIFACTS`.
  - `packager.py` — Bounded archive/directory packager and verifier (`pack_triage_evidence`, `verify_triage_evidence_bundle`) sealing `TriageEvidenceManifest@1.0` with SHA-256 and optional `VP_TRIAGE_HMAC_KEY` HMAC-SHA256 signatures.
- `src/vulnparse_pin/ml/` — Explainable offline ML subsystem (`vpp ml`):
  - `aci_model.py` (`ACI@3.0` / `aci_v3_core` 9-label capability and negation classifier emitting signed top-K attributions), `pre_kev.py` (`pre_kev_v1_core` EPSS velocity & breakout detector), `triage_archetype.py` (`triage_archetype_v1_core` 7-archetype BOD 26-04 playbook classifier), `distilled.py`, `calibration.py`, `corpus.py` (fail-closed loader/validator for the bundled reference corpus under `resources/models/corpus/` including `triage_archetype_reference.jsonl` and external user corpora), and `registry.py` (fail-closed `.sig.json` SHA-256 / `VP_MODEL_HMAC_KEY` verification and optional ONNX Runtime provider).
- `src/vulnparse_pin/mcp/` — Zero-dependency JSON-RPC 2.0 MCP server (`vpp mcp`) and unified workbench renderer:
  - `server.py` — Hardened `stdio` and `streamable-http` transports (`VppMcpServer`, `VppMcpHttpServer`, `HttpSecurityPolicy`, `--allowed-host`), `serverInfo.title` (`"VulnParse-Pin MCP Server"`), `prompts/list`, `prompts/get`, and `resources/templates/list` alongside automatic zero-side-effect cold-workspace introspection (`cli/subcommands/surfaces_cmd.py`).
  - `prompts.py` — 4 built-in guided MCP workflow prompts (`vpp_triage_overview`, `vpp_bod_26_04_forensic_readiness`, `vpp_simulate_and_handoff`, `vpp_audit_drift_and_waivers`) with fail-closed argument validation (`MAX_PROMPT_ARG_LEN = 256`, control/BiDi/NUL rejection) and untrusted-content safety guardrails.
  - `tools.py` — Backwards-compatible 160-LOC façade re-exporting `McpToolDispatcher`, `McpToolSpec`, `McpServerConfig`, `parse_mcp_scopes`, and helper hooks over `src/vulnparse_pin/mcp/handlers/`.
  - `handlers/` — 13 focused modules (`__init__.py`, `common.py`, `simulation_utils.py`, `tool_output_schemas.py`, `tool_specs.py`, `read_handlers.py`, `diff_re_enrich.py`, `diff_handlers.py`, `scan_handlers.py`, `defer_export_handlers.py`, `handoff_handlers.py`, `triage_handlers.py`, `dispatcher.py`) composing `McpToolDispatcher` with 8 read-only tools by default and 5 opt-in `--allow-write` tools (`--mcp-scopes` across `read,export,handoff,defer,scan,triage`, `PermFileHandler`-confined, `prompt_sanitization.py`-framed), complete with human-readable titles, behavioral annotations, and Draft 2020-12 `outputSchema` validation (`MCP_TOOL_OUTPUT_SCHEMAS` in `tool_output_schemas.py`).
  - `ui_app.py` — Unified 3-mode, 8-tab zero-CDN HTML workbench (`render_workbench_html`, including `8. Forensic Triage` backed by `ui/gui_triage_handlers.py`) serving `mode="mcp"` (SEP-1865 `ui://vpp/workbench.html`), `mode="loopback"` (`vpp gui`), and `mode="static-simulator"` (`vpp export --format simulator-html` / `vpp simulate --output-html`).
- `src/vulnparse_pin/reporting/renderer.py` — Bounded two-phase Dossier/simulator queries and sandboxed Jinja2 HTML & Markdown rendering for Decision Defense Dossiers, Executive Roadmaps, PR diff comments (`autoescape`, `md_escape`), remediation action plans (`render_remediation_json`, `render_remediation_markdown`), and standalone counterfactual simulator exports (`render_simulation_markdown`, `build_simulator_snapshot`, `render_simulator_html`).
- `src/vulnparse_pin/ui/` — Interactive operator surfaces:
  - `app.py` — Optional Textual TUI workbench (`vpp ui`, `vulnparse-pin[ui]`) backed by parameterized DuckDB queries.
  - `gui_server.py` — Zero-dependency local HTTP browser workbench (`vpp gui` / `vpp demo --gui`) reusing `McpToolDispatcher` and `mcp/ui_app.py` (`mode="loopback"`, adding `GET /api/triage-runs` for the Overview 3-Day BOD 26-04 Forensic Triage Readiness card) with `Sec-Fetch-Site`, `X-VPP-CSRF`, strict CSP, OCC `409 Conflict` (`ETag`/`If-Match`), and opt-in `--allow-write` modals (including Handoff Builder, Shadow-IT Quick-Tag, and optional `forensic_evidence` deferrals).
- `src/vulnparse_pin/utils/` — 6 signed `0o600` SQLite enrichment caches (`feed_cache.py`, `nvdcacher.py`, `enricher.py`, `ghsa_enrichment.py`, `osv_enrichment.py`, `vulncheck_euvd.py`, `exploit_enrichment_service.py`), clean-room Apache-2.0 CVSS calculator (`cvss_utils.py`), shared local HTTP security base (`http_hardening.py`: `BoundedThreadingHTTPServer`, `HardenedLocalHttpHandlerBase`, `HttpSecurityPolicy`), untrusted scanner text framing (`prompt_sanitization.py`), CSV/JSON/Markdown exporters, `RunManifest` builder/verifier (`runmanifest.py`), and HMAC-signed webhooks (`webhook_delivery.py`).
- `src/vulnparse_pin/io/pfhandler.py` — `PermFileHandler` (PFH) path confinement, symlink blocking, and POSIX permission enforcement.

## DuckDB workspace model (`.vpp.db`)

In **v2.2.0**, `.vpp.db` is the primary **17-table** workspace store across `scan`, `demo`, `diff`, `ui`, `gui`, `export`, `defer`, `ml`, `mcp`, `simulate`, `assets`, and `triage`:

| Table | Purpose |
| --- | --- |
| `runs` | Run metadata, SHA-256 config/policy/`vex_sha256` digests, `intel_metadata_json`, `manifest_digest`, `baseline_run_id` |
| `assets` | Canonicalized targets (`aid_v2_...`), criticality, exposure (`internet_facing`), `inventory_status`, `open_ports_json` |
| `asset_aliases` | Observed IP, hostname, URI, image/repo, cloud resource IDs, and `assets.yaml` / `assets.d/` rule aliases per `asset_id` |
| `findings` | Cross-scanner deduplicated findings (`fid_v2_...`), `scoring_track`, `detection_mode`, `signal_reliability`, `source_count` |
| `finding_evidence` | Append-only raw scanner evidence rows preserved across deduplicated scanners |
| `finding_cves` | Normalized many-to-many CVE links per deduplicated finding |
| `enrichment_snapshots` | Run-scoped NVD/CNA/GHSA/OSV CVSS provenance, EPSS v5 score/percentile/model, KEV metadata, exploit flags, EPSS velocity / `pre_kev_*` signals, and VulnCheck KEV++ / ENISA EUVD columns (`in_vulncheck_kev`, `vulncheck_ransomware`, `euvd_id`, `euvd_exploited`, `euvd_score`) |
| `aci_signals` | `ACI@2.0` / `ACI@3.0` inferred attack capabilities, chains, matched tokens, confidence, uplift, and `ml_*` capability attributions |
| `scores` | `Scoring@3.0` dual-track `raw_risk_score`, `operational_score`, `risk_band`, and `score_trace_json` |
| `triage_decisions` | `Triage@2.0` priority tier (`P1`/`P2`/`P3`/`P4`; `P1B` retained as a legacy query/UI filter alias), `oal_compat`, `ssvc_action`, SLA bucket, decision status (`active`, `deferred_*`, `accepted_*`, `mitigated`, `vex_not_affected`), plus VEX columns (`vex_status`, `vex_statement_id`, `vex_rationale`) |
| `diff_events` | Persisted `DiffEngine` scan-over-scan deltas and stale-assumption invalidations |
| `ledger_events` | Append-only SHA-256 hash-chained events (including `VEX_CONFLICT_OVERRIDE` and `REMEDIATION_HANDOFF_CREATED`) |
| `remediation_actions` | `Remediation@1.0` ranked minimum-patch actions (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`) and risk-reduction totals |
| `remediation_action_findings` | Many-to-many links between `remediation_actions` and active `findings` (`is_primary_action`) used by `simulate_remediation` |
| `remediation_handoffs` | Sealed `RemediationHandoff@1.0` contracts (`handoff_id`, `selector_json`, `action_ids_json`, `target_finding_ids_json`, `target_asset_ids_json`, `projected_findings_closed`, `projected_risk_reduced`, `payload_sha256`, `handoff_json`, `bundle_path`) |
| `vex_statements` | Normalized OpenVEX v0.2.0 and CycloneDX 1.5/1.6 VEX statements (`statement_id`, `source_format`, `document_id`, `document_sha256`, `vuln_id`, `status`, `justification`, `impact_statement`, `product_purls_json`, `asset_selectors_json`, `valid_for_suppression`) |
| `triage_runs` | BOD 26-04 3-day forensic triage plans, packed/verified `TriageEvidenceManifest@1.0` records, verdict (`CLEAN_NO_IOC_DETECTED` / `SUSPICIOUS_ESCALATE_IR` / `INCONCLUSIVE_MISSING_ARTIFACTS`), `plan_sha256`, `manifest_sha256`, `target_asset_ids_json`, `target_finding_ids_json`, `playbook_ids_json`, and `routing_trace_json` |

## Legacy v1.x in-memory compatibility path

Legacy `ScanResult` / `Asset` / `Finding` dataclasses (`src/vulnparse_pin/core/classes/dataclass.py`) and the in-memory `PassRunner` sequence (`NmapAdapterPass` -> `Scoring@2.0` -> `AttackCapabilityInferencePass` -> `TopN@1.0` -> `Summary@1.0`) remain available for unit tests and legacy `ScanResult` serialization callers, while all v2.2.0 CLI subcommands execute on the DuckDB pipeline.

## Architectural invariants

- **Deterministic identity:** `aid_v2_` and `fid_v2_` IDs are deterministic SHA-256 prefixes over canonicalized target and deduplication keys.
- **Persistent, auditable provenance:** Raw scanner detections stay intact in `finding_evidence`; enrichment state is snapshotted per `run_id` in `enrichment_snapshots`; decision and write-gated GUI/MCP mutations are hash-chained in `ledger_events` and sealed in `RunManifest`.
- **Policy-driven scoring, ML, and triage:** Scoring weights, signal reliability, EPSS breakpoints, ML mode (`shadow` default), and SSVC/BOD 26-04 mappings come from validated configs (`config.yaml`, `scoring.json`, `tn_triage.json`, `assets.yaml`, `decisions.yaml`).
- **Fail-closed security defaults:** Hardened `lxml` XML parsing (`_xml_security.py`), PFH `forbid_symlinks_read=True` and `0o600`/`0o700` file/dir modes, DuckDB `.vpp.db`/`.wal`/`.tmp` symlink checks, read-only `vpp verify` / `vpp mcp` / `vpp gui` / `vpp simulate` defaults, signed ML model verification, and anti-downgrade HMAC cache verification.

## Recommended reading order

1. [Detection and Parsing](Detection%20and%20Parsing.md)
2. [Identity Contract](Identity%20Contract.md)
3. [Pipeline System](Pipeline%20System.md)
4. [Pass Phases](Pass%20Phases.md)
5. [Nmap Context Deep Dive](Nmap%20Context%20Deep%20Dive.md)
6. [Enrichment Deep Dive](Enrichment%20Deep%20Dive.md)
7. [Caching Deep Dive](Caching%20Deep%20Dive.md)
8. [Runtime Policy Deep Dive](Runtime%20Policy%20Deep%20Dive.md)
9. [Security Features](Security%20Features.md)
10. [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)
11. [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)
12. [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md)
13. [ADR-0003: Agentic MCP Server & SEP-1865 Workbench Seam](adr/ADR-0003-mcp-agentic-seam.md)
