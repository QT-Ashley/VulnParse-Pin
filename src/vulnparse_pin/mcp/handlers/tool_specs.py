# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Declarative MCP tool specifications and JSON Schemas for VulnParse-Pin."""

from __future__ import annotations

from typing import Any, List

from vulnparse_pin.core.handoff import HANDOFF_GOALS
from vulnparse_pin.mcp.handlers.common import McpToolSpec
from vulnparse_pin.mcp.ui_app import WORKBENCH_RESOURCE_URI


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
            description="Summarize a VulnParse-Pin DuckDB scan run with KPIs, Pre-KEV signals, shadow assets, and top Remediation@1.0 actions.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": {"type": "string", "description": "Optional run_id (defaults to latest populated run)."},
                },
            },
            handler=dispatcher._handle_run_overview,
            required_scope="read",
            meta=workbench_entrypoint_meta,
        ),
        McpToolSpec(
            name="vpp_query_findings",
            description="Query paged findings from DuckDB with optional priority, track, KEV, Pre-KEV, shadow asset, decision_status, and text search filters.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": {"type": "string"},
                    "priority": {"type": "string"},
                    "track": {"type": "string", "enum": ["cve_threat", "exposure_weakness"]},
                    "in_kev": {"type": "boolean"},
                    "pre_kev": {"type": "boolean"},
                    "unmatched_shadow": {"type": "boolean"},
                    "decision_status": {
                        "type": "string",
                        "enum": [
                            "active",
                            "waived",
                            "invalidated",
                            "non_active",
                            "deferred_valid",
                            "accepted_valid",
                            "mitigated",
                            "vex_not_affected",
                            "deferred_invalidated",
                            "accepted_invalidated",
                            "mitigated_invalidated",
                        ],
                    },
                    "search": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
                    "offset": {"type": "integer", "minimum": 0, "default": 0},
                },
            },
            handler=dispatcher._handle_query_findings,
            required_scope="read",
        ),
        McpToolSpec(
            name="vpp_explain_finding",
            description="Explain a single finding's score_trace (including ML ACI and Pre-KEV), SSVC decision path, evidence, and linked remediation actions.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["finding_id"],
                "properties": {
                    "finding_id": {"type": "string"},
                    "run_id": {"type": "string"},
                },
            },
            handler=dispatcher._handle_explain_finding,
            required_scope="read",
            meta=workbench_inline_meta,
        ),
        McpToolSpec(
            name="vpp_remediation_plan",
            description="Return ranked Remediation@1.0 minimum-patch actions for a run.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 25},
                },
            },
            handler=dispatcher._handle_remediation_plan,
            required_scope="read",
            meta=workbench_inline_meta,
        ),
        McpToolSpec(
            name="vpp_simulate_remediation",
            description="Simulate counterfactual risk reduction for Remediation@1.0 actions by action_ids, top_n, action_types, target_filter, or goal (read-only).",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "action_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 500},
                    "run_id": {"type": "string"},
                    "top_n": {"type": "integer", "minimum": 1, "maximum": 500},
                    "action_types": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": [
                                "upgrade_package",
                                "rebuild_image",
                                "remediate_service",
                                "fix_code_location",
                            ],
                        },
                        "maxItems": 4,
                    },
                    "target_filter": {"type": "string", "maxLength": 256},
                    "goal": {
                        "type": "string",
                        "enum": ["clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"],
                    },
                    "target_risk_pct": {"type": "number", "minimum": 0.1, "maximum": 100.0},
                },
            },
            handler=dispatcher._handle_simulate_remediation,
            required_scope="read",
            meta=app_and_model_meta,
        ),
        McpToolSpec(
            name="vpp_diff_and_drift",
            description="Compare two runs in DuckDB for new high-risk findings, threat-intel escalations, remediations, invalidated assumptions, and closed-loop handoff verification.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "base_run_id": {"type": "string"},
                    "target_run_id": {"type": "string"},
                    "re_enrich": {"type": "boolean", "default": False},
                    "fail_on": {
                        "type": "string",
                        "enum": [
                            "none",
                            "p1",
                            "p2",
                            "kev",
                            "pre-kev",
                            "stale-assumption",
                            "handoff-unverified",
                            "triage-unverified",
                        ],
                    },
                    "verify_handoffs": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 100,
                    },
                    "auto_verify_recorded_handoffs": {"type": "boolean", "default": True},
                    "hmac_env": {"type": "string"},
                },
            },
            handler=dispatcher._handle_diff_and_drift,
            required_scope="read",
        ),
        McpToolSpec(
            name="vpp_verify_manifest",
            description="Verify a RunManifest JSON file's schema, manifest digest, and optional output artifact hashes.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["manifest_path"],
                "properties": {
                    "manifest_path": {"type": "string"},
                    "verify_outputs": {"type": "boolean", "default": False},
                },
            },
            handler=dispatcher._handle_verify_manifest,
            required_scope="read",
        ),
        McpToolSpec(
            name="vpp_list_triage_runs",
            description="List recorded BOD 26-04 3-day forensic triage runs and readiness coverage KPIs for a run (read-only).",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": {"type": "string", "description": "Optional run_id (defaults to latest populated run)."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                },
            },
            handler=dispatcher._handle_list_triage_runs,
            required_scope="read",
            meta=app_and_model_meta,
        ),
        McpToolSpec(
            name="vpp_scan_and_diff",
            description="Execute an offline scan pipeline over input files and optional Nmap XML, persisting results and optional diff into DuckDB.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["inputs"],
                "properties": {
                    "inputs": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                    "nmap_path": {"type": "string"},
                    "profile": {"type": "string", "enum": ["default", "bod-26-04"], "default": "default"},
                    "baseline_run_id": {"type": "string"},
                },
            },
            handler=dispatcher._handle_scan_and_diff,
            write_required=True,
            required_scope="scan",
        ),
        McpToolSpec(
            name="vpp_propose_deferral",
            description="Propose and record a deferral, acceptance, or mitigation with required falsifiable assumptions, future expiry, optional OCC SHA-256 check, or zero-DB-write GitOps fragment emission.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "asset_pattern",
                    "cve_or_rule_id",
                    "status",
                    "rationale",
                    "owner",
                    "expires_at",
                    "assumptions",
                ],
                "properties": {
                    "asset_pattern": {"type": "string"},
                    "cve_or_rule_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["deferred", "accepted", "mitigated"]},
                    "rationale": {"type": "string"},
                    "owner": {"type": "string"},
                    "expires_at": {"type": "string"},
                    "assumptions": {
                        "oneOf": [
                            {"type": "object", "minProperties": 1},
                            {"type": "array", "minItems": 1},
                        ]
                    },
                    "run_id": {"type": "string"},
                    "output_fragment": {"type": "string"},
                    "fragment_dir": {"type": "string"},
                    "expected_decisions_sha256": {"type": "string"},
                    "expected_sha256": {"type": "string"},
                    "forensic_evidence": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["triage_id", "manifest_sha256", "verdict"],
                        "properties": {
                            "triage_id": {"type": "string"},
                            "manifest_sha256": {"type": "string"},
                            "verdict": {
                                "type": "string",
                                "enum": [
                                    "CLEAN_NO_IOC_DETECTED",
                                    "SUSPICIOUS_ESCALATE_IR",
                                    "INCONCLUSIVE_MISSING_ARTIFACTS",
                                ],
                            },
                            "verified_at_utc": {"type": "string"},
                            "bundle_ref": {"type": "string"},
                        },
                    },
                },
            },
            handler=dispatcher._handle_propose_deferral,
            write_required=True,
            required_scope="defer",
        ),
        McpToolSpec(
            name="vpp_export_dossier",
            description="Export a Decision Defense Dossier, Executive Roadmap, Remediation Plan, Handoff JSON, CSV, or JSON report inside the confined workspace root.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["output_path", "format"],
                "properties": {
                    "output_path": {"type": "string"},
                    "format": {
                        "type": "string",
                        "enum": [
                            "dossier-md",
                            "dossier-html",
                            "roadmap-md",
                            "roadmap-html",
                            "remediation-json",
                            "remediation-md",
                            "handoff-json",
                            "csv",
                            "json",
                        ],
                    },
                    "run_id": {"type": "string"},
                    "finding_id": {"type": "string"},
                },
            },
            handler=dispatcher._handle_export_dossier,
            write_required=True,
            required_scope="export",
        ),
        McpToolSpec(
            name="vpp_create_handoff",
            description="Generate a cryptographically sealed RemediationHandoff@1.0 contract (and optional handoff.json / Agent-PR bundle), persisting into DuckDB with a hash-chained ledger event.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": {"type": "string"},
                    "action_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "maxItems": 500,
                    },
                    "goal": {
                        "type": "string",
                        "enum": sorted(HANDOFF_GOALS),
                    },
                    "top_n": {"type": "integer", "minimum": 1, "maximum": 500},
                    "target_risk_pct": {"type": "number", "exclusiveMinimum": 0, "maximum": 100.0},
                    "output_path": {"type": "string"},
                    "bundle_dir": {"type": "string"},
                    "hmac_env": {"type": "string"},
                    "record_in_db": {"type": "boolean", "default": True},
                },
            },
            handler=dispatcher._handle_create_handoff,
            write_required=True,
            required_scope="handoff",
        ),
        McpToolSpec(
            name="vpp_create_triage_plan",
            description="Build a deterministic BOD 26-04 3-day forensic TriagePlan@1.0 (and optional offline collection kit inside workspace), persisting into DuckDB triage_runs with a hash-chained ledger event.",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "run_id": {"type": "string"},
                    "strict_4factor": {"type": "boolean", "default": False},
                    "include_14day": {"type": "boolean", "default": False},
                    "cves": {"type": "array", "items": {"type": "string"}, "maxItems": 200},
                    "asset_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 200},
                    "handoff_id": {"type": "string", "pattern": "^hof_v1_[0-9a-f]{16}$"},
                    "output_dir": {"type": "string"},
                    "collection_workspace": {"type": "string"},
                    "min_free_mb": {"type": "integer", "minimum": 1, "maximum": 1048576, "default": 512},
                    "max_artifact_mb": {"type": "integer", "minimum": 1, "maximum": 4096, "default": 64},
                    "max_bundle_mb": {"type": "integer", "minimum": 1, "maximum": 16384, "default": 256},
                    "ml_mode": {"type": "string", "enum": ["off", "shadow", "active"], "default": "active"},
                    "record_in_db": {"type": "boolean", "default": True},
                },
            },
            handler=dispatcher._handle_create_triage_plan,
            write_required=True,
            required_scope="triage",
        ),
    ]
