# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Declarative MCP tool specifications, TDQS metadata, and JSON Schemas for VulnParse-Pin."""

from __future__ import annotations

from typing import Any, Dict, List

from vulnparse_pin.core.handoff import HANDOFF_GOALS
from vulnparse_pin.mcp.handlers.common import McpToolSpec
from vulnparse_pin.mcp.handlers.tool_output_schemas import MCP_TOOL_OUTPUT_SCHEMAS
from vulnparse_pin.mcp.ui_app import WORKBENCH_RESOURCE_URI

_READ_ONLY_ANNOTATIONS: Dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_WRITE_APPEND_ANNOTATIONS: Dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": False,
}
_WRITE_OVERWRITE_ANNOTATIONS: Dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": True,
    "openWorldHint": False,
}
_RUN_ID_PROP: Dict[str, Any] = {
    "type": "string",
    "description": "Optional DuckDB scan run identifier; defaults to the latest populated run.",
}
_DECISION_STATUS_ENUM: List[str] = [
    "active", "waived", "invalidated", "non_active",
    "deferred_valid", "accepted_valid", "mitigated", "vex_not_affected",
    "deferred_invalidated", "accepted_invalidated", "mitigated_invalidated",
]
_ACTION_TYPES_ENUM: List[str] = [
    "upgrade_package", "rebuild_image", "remediate_service", "fix_code_location",
]
_FAIL_ON_ENUM: List[str] = [
    "none", "p1", "p2", "kev", "pre-kev",
    "stale-assumption", "handoff-unverified", "triage-unverified",
]
_EXPORT_FORMATS_ENUM: List[str] = [
    "dossier-md", "dossier-html", "roadmap-md", "roadmap-html",
    "remediation-json", "remediation-md", "handoff-json", "csv", "json",
]
_FORENSIC_VERDICT_ENUM: List[str] = [
    "CLEAN_NO_IOC_DETECTED", "SUSPICIOUS_ESCALATE_IR", "INCONCLUSIVE_MISSING_ARTIFACTS",
]


def build_mcp_tool_specs(dispatcher: Any) -> List[McpToolSpec]:
    """Construct the ordered list of read-only and write-gated MCP tool specs bound to ``dispatcher``."""
    workbench_entrypoint_meta = {
        "ui": {"resourceUri": WORKBENCH_RESOURCE_URI},
        "com.google.antigravity/ui": {
            "entrypoints": [
                {"type": "aux_pane", "title": "VulnParse-Pin"},
                {"type": "global", "title": "VulnParse-Pin"},
            ]
        },
    }
    workbench_inline_meta = {"ui": {"resourceUri": WORKBENCH_RESOURCE_URI}}
    app_and_model_meta = {"ui": {"visibility": ["model", "app"]}}

    return [
        McpToolSpec(
            name="vpp_run_overview",
            title="Scan Run Overview & KPIs",
            description=(
                "Retrieve an executive overview of a VulnParse-Pin DuckDB scan run, including priority/SLA counts, "
                "CISA KEV, VulnCheck KEV++, EUVD, VEX coverage, Pre-KEV breakout alerts, shadow assets, and top Remediation@1.0 actions. "
                "Use this first to orient on a workspace before drilling into rows with vpp_query_findings or inspecting one item with vpp_explain_finding. "
                "Runs strictly offline in read-only mode (scope 'read') with scanner text sanitized and tagged via _content_trust."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"run_id": dict(_RUN_ID_PROP)},
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_run_overview"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_run_overview,
            required_scope="read",
            meta=workbench_entrypoint_meta,
        ),
        McpToolSpec(
            name="vpp_query_findings",
            title="Query & Filter Findings",
            description=(
                "Query a paginated slice of prioritized findings from the local DuckDB workspace filtered by priority tier, "
                "scoring track, CISA KEV, Pre-KEV, shadow-asset status, governance decision status, or free-text search. "
                "Use this to list or filter matching finding IDs after vpp_run_overview, then call vpp_explain_finding on a specific finding_id for full score provenance. "
                "Runs strictly offline in read-only mode (scope 'read') with sanitized scanner fields tagged via _content_trust."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": dict(_RUN_ID_PROP),
                    "priority": {"type": "string", "description": "Optional priority tier filter (for example 'P1', 'P1B', 'P2', 'P3', or 'P4')."},
                    "track": {"type": "string", "enum": ["cve_threat", "exposure_weakness"], "description": "Optional scoring track filter separating CVE-based threats from non-CVE exposure weaknesses."},
                    "in_kev": {"type": "boolean", "description": "When true, return only findings matched in the CISA KEV catalog; when false, exclude KEV findings."},
                    "pre_kev": {"type": "boolean", "description": "When true, return only findings flagged as high-velocity Pre-KEV breakout alerts."},
                    "unmatched_shadow": {"type": "boolean", "description": "When true, return only findings on shadow assets absent from assets.yaml."},
                    "decision_status": {"type": "string", "enum": list(_DECISION_STATUS_ENUM), "description": "Optional governance lifecycle filter covering active, waived, VEX not_affected, or assumption-invalidated findings."},
                    "search": {"type": "string", "description": "Optional case-insensitive substring matched against CVE IDs, title, asset hostname/IP, or package name."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50, "description": "Maximum findings returned per page (1 to 500; default 50)."},
                    "offset": {"type": "integer", "minimum": 0, "default": 0, "description": "Zero-based pagination offset for fetching subsequent pages (default 0)."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_query_findings"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_query_findings,
            required_scope="read",
        ),
        McpToolSpec(
            name="vpp_explain_finding",
            title="Explain Finding Score & Evidence",
            description=(
                "Inspect full deterministic score provenance for a single finding, returning its score_trace, "
                "CISA SSVC decision path, advisory ML ACI@3.0 SHAP attributions, Pre-KEV signals, merged scanner evidence, and linked remediation actions. "
                "Use this when auditing why one finding received its tier or SLA; use vpp_query_findings to discover finding_ids first. "
                "Runs strictly offline in read-only mode (scope 'read') with scanner text sanitized and tagged via _content_trust."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["finding_id"],
                "properties": {
                    "finding_id": {"type": "string", "description": "Exact finding_id from vpp_query_findings or vpp_run_overview to inspect."},
                    "run_id": dict(_RUN_ID_PROP),
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_explain_finding"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_explain_finding,
            required_scope="read",
            meta=workbench_inline_meta,
        ),
        McpToolSpec(
            name="vpp_remediation_plan",
            title="List Ranked Remediation Actions",
            description=(
                "Retrieve the ranked Remediation@1.0 minimum-patch action plan for a scan run, grouping findings into high-leverage "
                "package upgrades, container image rebuilds, service fixes, and code changes. "
                "Use this to discover candidate action_ids before modeling what-if impact with vpp_simulate_remediation or sealing an execution contract via vpp_create_handoff. "
                "Runs strictly offline in read-only mode (scope 'read') with untrusted evidence tagged via _content_trust."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": dict(_RUN_ID_PROP),
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 25, "description": "Maximum ranked remediation actions to return (1 to 500; default 25)."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_remediation_plan"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_remediation_plan,
            required_scope="read",
            meta=workbench_inline_meta,
        ),
        McpToolSpec(
            name="vpp_simulate_remediation",
            title="Simulate Counterfactual Risk Reduction",
            description=(
                "Model counterfactual risk reduction, SLA/priority shifts, residual KEVs, and cumulative burn-down curves "
                "for a selected subset of Remediation@1.0 actions chosen by action_ids, top_n, action_types, target_filter, or a goal policy. "
                "Use this for read-only what-if planning before committing to a signed execution contract with vpp_create_handoff; "
                "unlike vpp_create_handoff, it performs zero database or filesystem writes (offline, scope 'read')."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "action_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 500, "description": "Explicit Remediation@1.0 action_ids to simulate (up to 500); omit when selecting by top_n or goal."},
                    "run_id": dict(_RUN_ID_PROP),
                    "top_n": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Optional count of top-ranked actions (1 to 500) to include when not passing explicit action_ids."},
                    "action_types": {"type": "array", "items": {"type": "string", "enum": list(_ACTION_TYPES_ENUM)}, "maxItems": 4, "description": "Optional filter restricting simulated actions to specific remediation types."},
                    "target_filter": {"type": "string", "maxLength": 256, "description": "Optional case-insensitive substring matching action targets (package, image, service, or file path)."},
                    "goal": {"type": "string", "enum": ["clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"], "description": "Optional optimization goal automatically selecting the smallest action set that meets the objective."},
                    "target_risk_pct": {"type": "number", "minimum": 0.1, "maximum": 100.0, "description": "Required percentage (0.1 to 100.0) of total risk to remove when goal is 'risk-pct'."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_simulate_remediation"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_simulate_remediation,
            required_scope="read",
            meta=app_and_model_meta,
        ),
        McpToolSpec(
            name="vpp_diff_and_drift",
            title="Compare Runs & Evaluate Drift Gates",
            description=(
                "Compare a baseline and target DuckDB scan run to detect newly introduced high-risk findings, threat-intel escalations, "
                "verified remediations, violated deferral assumptions, unverified 3-day forensic triage findings, and closed-loop handoff status. "
                "Use this for audit comparisons or CI fail_on gate checks on existing runs; use vpp_scan_and_diff to ingest new scanner files first. "
                "Runs strictly offline in read-only mode (scope 'read') without mutating DuckDB."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "base_run_id": {"type": "string", "description": "Optional baseline DuckDB run identifier; defaults to the run immediately preceding target_run_id."},
                    "target_run_id": {"type": "string", "description": "Optional target DuckDB run identifier; defaults to the latest populated run."},
                    "re_enrich": {"type": "boolean", "default": False, "description": "When true, re-evaluate local offline KEV/EPSS caches against baseline findings to detect threat-intel drift."},
                    "fail_on": {"type": "string", "enum": list(_FAIL_ON_ENUM), "description": "Optional CI gate policy to evaluate (reports gate_triggered and equivalent exit code 0 or 2)."},
                    "verify_handoffs": {"type": "array", "items": {"type": "string"}, "maxItems": 100, "description": "Optional list of recorded RemediationHandoff@1.0 IDs (hof_v1_<16-hex>) to verify against target_run_id."},
                    "auto_verify_recorded_handoffs": {"type": "boolean", "default": True, "description": "When true (default), automatically verifies handoff contracts recorded against base_run_id."},
                    "hmac_env": {"type": "string", "description": "Optional environment variable name holding the HMAC key for verifying signed handoff contracts."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_diff_and_drift"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_diff_and_drift,
            required_scope="read",
        ),
        McpToolSpec(
            name="vpp_verify_manifest",
            title="Verify RunManifest Integrity",
            description=(
                "Cryptographically verify a RunManifest JSON file's schema, canonical SHA-256 manifest digest, "
                "hash-chained decision ledger root, and optional sibling output artifact hashes. "
                "Use this to prove tamper-evidence of exported scan runs; use vpp_export_dossier to generate reports instead. "
                "Runs strictly offline in read-only mode (scope 'read') with workspace-root and symlink enforcement."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["manifest_path"],
                "properties": {
                    "manifest_path": {"type": "string", "description": "Path to the RunManifest JSON file to verify (anchored within the authorized workspace when confined)."},
                    "verify_outputs": {"type": "boolean", "default": False, "description": "When true, also recompute and verify SHA-256 hashes of all sibling output artifacts referenced by the manifest."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_verify_manifest"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_verify_manifest,
            required_scope="read",
        ),
        McpToolSpec(
            name="vpp_list_triage_runs",
            title="List BOD 26-04 Forensic Triage Runs",
            description=(
                "List recorded BOD 26-04 3-day forensic triage runs and compute readiness KPIs (total, covered, verified-clean, "
                "suspicious, and unverified 3-day tier findings) for a scan run. "
                "Use this to audit forensic triage readiness before generating a new plan and collection kit via vpp_create_triage_plan. "
                "Runs strictly offline in read-only mode (scope 'read') with scanner fields tagged via _content_trust."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": dict(_RUN_ID_PROP),
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50, "description": "Maximum triage_runs rows returned (1 to 200; default 50); aggregate KPIs always span all runs."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_list_triage_runs"],
            annotations=_READ_ONLY_ANNOTATIONS,
            handler=dispatcher._handle_list_triage_runs,
            required_scope="read",
            meta=app_and_model_meta,
        ),
        McpToolSpec(
            name="vpp_scan_and_diff",
            title="Run Offline Scan & Optional Diff",
            description=(
                "Execute the offline VulnParse-Pin ingestion, enrichment, scoring, and remediation pipeline over one or more "
                "scanner input files (and optional Nmap XML), appending a new scan run and optional baseline diff into DuckDB. "
                "Use this to ingest fresh scan artifacts before calling vpp_run_overview or vpp_diff_and_drift. "
                "Requires --allow-write and scope 'scan'; runs strictly offline and never deletes prior runs."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["inputs"],
                "properties": {
                    "inputs": {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "One or more local scanner export file paths (Trivy, Grype, Nessus, OpenVAS, SARIF, CycloneDX, Qualys, etc.)."},
                    "nmap_path": {"type": "string", "description": "Optional Nmap XML file path used to corroborate exposed network services and ports."},
                    "profile": {"type": "string", "enum": ["default", "bod-26-04"], "default": "default", "description": "Scoring profile to apply: 'default' for general enterprise prioritization or 'bod-26-04' for CISA BOD 26-04 tiers."},
                    "baseline_run_id": {"type": "string", "description": "Optional prior run_id to compare against immediately after persisting the new scan run."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_scan_and_diff"],
            annotations=_WRITE_APPEND_ANNOTATIONS,
            handler=dispatcher._handle_scan_and_diff,
            write_required=True,
            required_scope="scan",
        ),
        McpToolSpec(
            name="vpp_propose_deferral",
            title="Propose Governance Deferral or Waiver",
            description=(
                "Record a governed deferral, risk acceptance, or mitigation entry with mandatory falsifiable assumptions and future expiry, "
                "either transactionally updating decisions.yaml/decisions.d plus DuckDB with a hash-chained ledger event (with optional OCC SHA-256 check) "
                "or emitting a zero-DB-write GitOps YAML fragment. "
                "Requires --allow-write and scope 'defer'; runs strictly offline inside authorized workspace paths."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["asset_pattern", "cve_or_rule_id", "status", "rationale", "owner", "expires_at", "assumptions"],
                "properties": {
                    "asset_pattern": {"type": "string", "description": "Hostname, IP, asset ID, or glob pattern identifying the affected asset scope."},
                    "cve_or_rule_id": {"type": "string", "description": "Exact CVE identifier (e.g. 'CVE-2024-1234') or scanner rule ID covered by the decision."},
                    "status": {"type": "string", "enum": ["deferred", "accepted", "mitigated"], "description": "Governance disposition: 'deferred' (SLA extension), 'accepted' (residual risk), or 'mitigated' (compensating control)."},
                    "rationale": {"type": "string", "description": "Human-readable engineering justification explaining why this disposition is defensible."},
                    "owner": {"type": "string", "description": "Accountable engineer, team, or role owning review and expiration of this decision."},
                    "expires_at": {"type": "string", "description": "Mandatory future expiration date in ISO-8601 format (YYYY-MM-DD or UTC timestamp)."},
                    "assumptions": {
                        "description": "At least one falsifiable assumption predicate (object map or non-empty list) checked on future scans.",
                        "oneOf": [
                            {"type": "object", "minProperties": 1, "description": "Key-value map of falsifiable assumption predicates (e.g. {'internet_facing': false})."},
                            {"type": "array", "minItems": 1, "description": "Non-empty list of structured assumption predicate objects."},
                        ],
                    },
                    "run_id": dict(_RUN_ID_PROP),
                    "output_fragment": {"type": "string", "description": "Optional explicit YAML file path to emit a zero-DB-write GitOps decision fragment instead of mutating DuckDB."},
                    "fragment_dir": {"type": "string", "description": "Optional directory path where a zero-DB-write GitOps decision fragment (<decision_id>.yaml) will be written."},
                    "expected_decisions_sha256": {"type": "string", "description": "Optional optimistic concurrency control SHA-256 digest of the current decisions registry (returns 409 conflict on mismatch)."},
                    "expected_sha256": {"type": "string", "description": "Alias for expected_decisions_sha256 supporting optimistic concurrency control."},
                    "forensic_evidence": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["triage_id", "manifest_sha256", "verdict"],
                        "description": "Optional sealed BOD 26-04 forensic triage evidence reference linking a clean triage bundle to this decision.",
                        "properties": {
                            "triage_id": {"type": "string", "description": "Forensic triage run identifier (trg_v1_<16-hex>)."},
                            "manifest_sha256": {"type": "string", "description": "SHA-256 digest of the sealed forensic evidence manifest."},
                            "verdict": {"type": "string", "enum": list(_FORENSIC_VERDICT_ENUM), "description": "Verified forensic triage verdict from the sealed evidence bundle."},
                            "verified_at_utc": {"type": "string", "description": "Optional ISO-8601 UTC timestamp when the evidence bundle was verified."},
                            "bundle_ref": {"type": "string", "description": "Optional human-readable storage reference or path to the sealed evidence archive."},
                        },
                    },
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_propose_deferral"],
            annotations=_WRITE_APPEND_ANNOTATIONS,
            handler=dispatcher._handle_propose_deferral,
            write_required=True,
            required_scope="defer",
        ),
        McpToolSpec(
            name="vpp_export_dossier",
            title="Export Audit Dossier or Report",
            description=(
                "Export an auditor-ready Decision Defense Dossier, Executive Roadmap, Remediation Plan, Handoff JSON, CSV, "
                "or full JSON report from DuckDB to a confined workspace file path. "
                "Use this for human- or tool-consumable report exports; use vpp_create_handoff when you also need DuckDB persistence and ledger sealing. "
                "Requires --allow-write and scope 'export'; runs offline and overwrites an existing file at output_path while blocking protected DB/YAML/config targets."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["output_path", "format"],
                "properties": {
                    "output_path": {"type": "string", "description": "Destination file path inside the confined workspace root (protected DB, YAML, and config extensions are blocked)."},
                    "format": {"type": "string", "enum": list(_EXPORT_FORMATS_ENUM), "description": "Output artifact format to render and write atomically to output_path."},
                    "run_id": dict(_RUN_ID_PROP),
                    "finding_id": {"type": "string", "description": "Optional single finding_id to scope the export (supported only with 'dossier-md' and 'dossier-html')."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_export_dossier"],
            annotations=_WRITE_OVERWRITE_ANNOTATIONS,
            handler=dispatcher._handle_export_dossier,
            write_required=True,
            required_scope="export",
        ),
        McpToolSpec(
            name="vpp_create_handoff",
            title="Create Sealed Remediation Handoff",
            description=(
                "Generate a cryptographically sealed RemediationHandoff@1.0 execution contract (with optional handoff.json, "
                "Agent-PR bundle directory, and HMAC-SHA256 signature) and persist it into DuckDB with a hash-chained ledger event. "
                "Use this after reviewing options with vpp_remediation_plan and vpp_simulate_remediation to hand off verified patch work to engineering or automation. "
                "Requires --allow-write and scope 'handoff'; runs strictly offline and never deletes existing runs."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": dict(_RUN_ID_PROP),
                    "action_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 500, "description": "Optional explicit Remediation@1.0 action_ids (1 to 500) to seal into the handoff contract."},
                    "goal": {"type": "string", "enum": sorted(HANDOFF_GOALS), "description": "Optional goal policy automatically selecting actions (clear-kev, clear-p1, clear-3day, clear-pre-kev, risk-pct)."},
                    "top_n": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Optional number of top-ranked actions (1 to 500) to include when not passing action_ids or goal."},
                    "target_risk_pct": {"type": "number", "exclusiveMinimum": 0, "maximum": 100.0, "description": "Required percentage (>0 to 100.0) of total risk reduction when goal is 'risk-pct'."},
                    "output_path": {"type": "string", "description": "Optional workspace-confined file path where the sealed handoff.json contract will be written."},
                    "bundle_dir": {"type": "string", "description": "Optional workspace-confined directory path to materialize an Agent-PR handoff bundle (JSON, Markdown, SHA256SUMS)."},
                    "hmac_env": {"type": "string", "description": "Optional environment variable name containing the HMAC secret used to sign the handoff payload."},
                    "record_in_db": {"type": "boolean", "default": True, "description": "When true (default), persists the handoff contract and hash-chained ledger event into DuckDB."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_create_handoff"],
            annotations=_WRITE_APPEND_ANNOTATIONS,
            handler=dispatcher._handle_create_handoff,
            write_required=True,
            required_scope="handoff",
        ),
        McpToolSpec(
            name="vpp_create_triage_plan",
            title="Create BOD 26-04 Forensic Triage Plan",
            description=(
                "Generate a deterministic CISA BOD 26-04 3-day forensic TriagePlan@1.0 mapping urgent findings to CISA 6-step playbooks "
                "and optional read-only PowerShell/POSIX collection kits (plus appliance guides and SHA256SUMS), persisting into DuckDB triage_runs with a ledger event. "
                "Use this after checking existing coverage with vpp_list_triage_runs; scripts are assistive read-only guides and never perform patching. "
                "Requires --allow-write and scope 'triage'; runs strictly offline inside authorized workspace paths."
            ),
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": dict(_RUN_ID_PROP),
                    "strict_4factor": {"type": "boolean", "default": False, "description": "When true, require all four BOD 26-04 urgent factors (KEV, internet-facing, automatable, total impact)."},
                    "include_14day": {"type": "boolean", "default": False, "description": "When true, also include 14-day tier findings alongside 3-day tier findings in the triage plan."},
                    "cves": {"type": "array", "items": {"type": "string"}, "maxItems": 200, "description": "Optional CVE allowlist (up to 200) restricting the triage plan to specific vulnerabilities."},
                    "asset_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 200, "description": "Optional asset ID allowlist (up to 200) restricting the triage plan to specific hosts or appliances."},
                    "handoff_id": {"type": "string", "pattern": "^hof_v1_[0-9a-f]{16}$", "description": "Optional recorded RemediationHandoff@1.0 ID (hof_v1_<16-hex>) to link forensic triage to an existing patch plan."},
                    "output_dir": {"type": "string", "description": "Optional workspace-confined directory path where triage_plan.json, PLAYBOOK.md, SHA256SUMS, scripts/, and guides/ will be written."},
                    "collection_workspace": {"type": "string", "description": "Optional target-host collection staging directory path embedded into generated read-only collection scripts."},
                    "min_free_mb": {"type": "integer", "minimum": 1, "maximum": 1048576, "default": 512, "description": "Minimum free disk space in MiB required on target hosts before collection scripts run (default 512)."},
                    "max_artifact_mb": {"type": "integer", "minimum": 1, "maximum": 4096, "default": 64, "description": "Maximum single collected artifact size in MiB enforced by generated scripts (default 64; must not exceed max_bundle_mb)."},
                    "max_bundle_mb": {"type": "integer", "minimum": 1, "maximum": 16384, "default": 256, "description": "Maximum total evidence bundle size in MiB enforced by generated scripts (default 256)."},
                    "ml_mode": {"type": "string", "enum": ["off", "shadow", "active"], "default": "active", "description": "Advisory forensic ML playbook-ranking mode: 'active' (default), 'shadow', or 'off'."},
                    "record_in_db": {"type": "boolean", "default": True, "description": "When true (default), persists the triage plan row and hash-chained ledger event into DuckDB."},
                },
            },
            output_schema=MCP_TOOL_OUTPUT_SCHEMAS["vpp_create_triage_plan"],
            annotations=_WRITE_APPEND_ANNOTATIONS,
            handler=dispatcher._handle_create_triage_plan,
            write_required=True,
            required_scope="triage",
        ),
    ]
