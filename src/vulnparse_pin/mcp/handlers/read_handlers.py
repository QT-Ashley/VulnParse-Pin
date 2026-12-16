# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Read-only MCP tool handler mixin for overview, queries, explanations, simulation, and verification."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import (
    _parse_bounded_float,
    _parse_bounded_int,
    _resolve_run_id,
    _tool_result,
)
from vulnparse_pin.mcp.handlers.simulation_utils import _invoke_simulate_remediation
from vulnparse_pin.storage.repositories import (
    get_finding_detail,
    get_run_summary_counts,
    get_shadow_assets,
    query_findings_page,
    query_remediation_actions,
)
from vulnparse_pin.utils.prompt_sanitization import frame_untrusted_payload
from vulnparse_pin.utils.runmanifest import verify_runmanifest_file


class McpReadHandlersMixin:
    """Mixin implementing read-only VulnParse-Pin MCP tool handlers."""

    def _handle_run_overview(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        get_summary_fn = _tools_attr("get_run_summary_counts", get_run_summary_counts)
        query_actions_fn = _tools_attr("query_remediation_actions", query_remediation_actions)
        query_findings_fn = _tools_attr("query_findings_page", query_findings_page)
        get_shadows_fn = _tools_attr("get_shadow_assets", get_shadow_assets)

        with self._open_db_ro() as db:
            run_id, run_meta, runs = _resolve_run_id(db, req_run)
            summary = get_summary_fn(db, run_id)
            actions = query_actions_fn(db, run_id, limit=10)
            pre_kev_rows, pre_kev_total = query_findings_fn(db, run_id, pre_kev=True, limit=20, offset=0)
            shadow_assets = get_shadows_fn(db, run_id)

        vex_sha256 = run_meta.get("vex_sha256")
        vex_stmt_cnt = int(summary.get("vex_statement_count") or 0)
        vex_na_cnt = int(summary.get("vex_not_affected_findings") or 0)
        vex_ov_cnt = int(summary.get("vex_conflict_override_findings") or 0)
        vc_kev_cnt = int(summary.get("vulncheck_kev_findings") or 0)
        euvd_exp_cnt = int(summary.get("euvd_exploited_findings") or 0)

        summary_out = dict(summary)
        summary_out.setdefault("vex_statement_count", vex_stmt_cnt)
        summary_out.setdefault("vex_not_affected_findings", vex_na_cnt)
        summary_out.setdefault("vex_conflict_override_findings", vex_ov_cnt)
        summary_out.setdefault("vulncheck_kev_findings", vc_kev_cnt)
        summary_out.setdefault("euvd_exploited_findings", euvd_exp_cnt)

        run_meta_out = dict(run_meta)
        run_meta_out.setdefault("vex_sha256", vex_sha256)

        structured = {
            "run_id": run_id,
            "run_meta": run_meta_out,
            "vex_sha256": vex_sha256,
            "vex_statement_count": vex_stmt_cnt,
            "vex_not_affected_findings": vex_na_cnt,
            "vex_conflict_override_findings": vex_ov_cnt,
            "vulncheck_kev_findings": vc_kev_cnt,
            "euvd_exploited_findings": euvd_exp_cnt,
            "summary": summary_out,
            "top_remediation_actions": actions,
            "pre_kev_findings": pre_kev_rows,
            "pre_kev_total": pre_kev_total,
            "shadow_assets": shadow_assets[:20],
            "available_runs": [
                {
                    "run_id": r["run_id"],
                    "created_at_utc": r.get("created_at_utc"),
                    "profile": r.get("profile"),
                    "finding_count": r.get("finding_count", 0),
                    "vex_sha256": r.get("vex_sha256"),
                }
                for r in runs
            ],
        }
        tiers = summary_out.get("by_priority_tier", {})
        extra_bits: List[str] = []
        if vex_stmt_cnt > 0 or vex_na_cnt > 0 or vex_ov_cnt > 0:
            extra_bits.append(
                f"VEX={vex_stmt_cnt} (not_affected={vex_na_cnt}, conflict_override={vex_ov_cnt})"
            )
        if vc_kev_cnt > 0 or euvd_exp_cnt > 0:
            extra_bits.append(
                f"VulnCheckKEV={vc_kev_cnt}, EUVDExploited={euvd_exp_cnt}"
            )
        extra_suffix = (", " + ", ".join(extra_bits)) if extra_bits else ""
        text = (
            f"Run '{run_id}' (profile={run_meta_out.get('profile') or 'default'}): "
            f"{summary_out['total_findings']} findings across {summary_out['total_assets']} assets "
            f"(P1={tiers.get('P1', 0)}, P1B={tiers.get('P1B', 0)}, P2={tiers.get('P2', 0)}, "
            f"KEV={summary_out['kev_findings']}, Pre-KEV={summary_out['pre_kev_findings']}, "
            f"Shadow={summary_out['shadow_assets']}, RemediationActions={summary_out['remediation_action_count']}"
            f"{extra_suffix})."
        )
        return _tool_result(text, frame_untrusted_payload(structured))

    def _handle_query_findings(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        priority = args.get("priority")
        track = args.get("track")
        in_kev = args.get("in_kev")
        pre_kev = args.get("pre_kev")
        unmatched_shadow = args.get("unmatched_shadow")
        decision_status = args.get("decision_status")
        if in_kev is not None and not isinstance(in_kev, bool):
            raise ValueError("'in_kev' must be a boolean.")
        if pre_kev is not None and not isinstance(pre_kev, bool):
            raise ValueError("'pre_kev' must be a boolean.")
        if unmatched_shadow is not None and not isinstance(unmatched_shadow, bool):
            raise ValueError("'unmatched_shadow' must be a boolean.")
        if decision_status is not None:
            if not isinstance(decision_status, str) or not decision_status.strip():
                raise ValueError("'decision_status' must be a non-empty string.")
            decision_status = decision_status.strip().lower()
        search = args.get("search")
        limit = _parse_bounded_int(args.get("limit"), field_name="limit", default=50, low=1, high=500)
        offset = _parse_bounded_int(args.get("offset"), field_name="offset", default=0, low=0, high=1_000_000)

        inv_status: Optional[str] = None
        if unmatched_shadow is True:
            inv_status = "unmatched_shadow"
        elif unmatched_shadow is False:
            inv_status = "matched"

        query_findings_fn = _tools_attr("query_findings_page", query_findings_page)
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            rows, total = query_findings_fn(
                db,
                run_id,
                priority_tier=str(priority) if priority is not None else None,
                scoring_track=str(track) if track is not None else None,
                in_kev=in_kev,
                pre_kev=pre_kev,
                inventory_status=inv_status,
                decision_status=decision_status,
                search=str(search) if search is not None else None,
                limit=limit,
                offset=offset,
            )
        normalized_rows: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["vex_status"] = item.get("vex_status")
            item["vex_statement_id"] = item.get("vex_statement_id")
            item["vex_rationale"] = item.get("vex_rationale")
            item["in_vulncheck_kev"] = bool(item.get("in_vulncheck_kev"))
            item["vulncheck_ransomware"] = bool(item.get("vulncheck_ransomware"))
            item["euvd_id"] = item.get("euvd_id")
            item["euvd_exploited"] = bool(item.get("euvd_exploited"))
            item["euvd_score"] = item.get("euvd_score")
            normalized_rows.append(item)
        structured = {
            "run_id": run_id,
            "total": total,
            "limit": limit,
            "offset": offset,
            "findings": normalized_rows,
        }
        return _tool_result(
            f"Returned {len(normalized_rows)} of {total} finding(s) for run '{run_id}'.",
            frame_untrusted_payload(structured),
        )

    def _handle_explain_finding(self, args: Dict[str, Any]) -> Dict[str, Any]:
        finding_id = args.get("finding_id")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("'finding_id' is required and must be a non-empty string.")
        req_run = args.get("run_id")
        get_detail_fn = _tools_attr("get_finding_detail", get_finding_detail)
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            detail = get_detail_fn(db, run_id, finding_id.strip())
            if detail is None:
                raise ValueError(f"Finding '{finding_id}' was not found in run '{run_id}'.")

        score_trace = dict(detail.get("score_trace") or {})
        ml_aci_block = score_trace.get("ml_aci")
        if not isinstance(ml_aci_block, dict):
            ml_aci_block = {
                "model_id": detail.get("ml_model_id"),
                "confidence": detail.get("ml_confidence"),
                "capabilities": detail.get("ml_capabilities") or {},
                "attributions": detail.get("ml_attributions") or [],
            }
            score_trace["ml_aci"] = ml_aci_block

        pre_kev_block = score_trace.get("pre_kev")
        if not isinstance(pre_kev_block, dict):
            pre_kev_block = {
                "flag": bool(detail.get("pre_kev_flag")),
                "score": detail.get("pre_kev_score"),
                "reasons": detail.get("pre_kev_reasons") or [],
                "epss_delta_7d": detail.get("epss_delta_7d"),
                "epss_delta_30d": detail.get("epss_delta_30d"),
                "epss_slope": detail.get("epss_slope"),
            }
            score_trace["pre_kev"] = pre_kev_block

        assumed = detail.get("assumed_state") if isinstance(detail.get("assumed_state"), dict) else {}
        vex_detail = assumed.get("vex") if isinstance(assumed.get("vex"), dict) else {}
        eff_vex_status = detail.get("vex_status") or vex_detail.get("effective_status") or vex_detail.get("status")
        eff_vex_stmt_id = detail.get("vex_statement_id") or vex_detail.get("statement_id")
        eff_vex_rationale = detail.get("vex_rationale") or vex_detail.get("rationale")
        structured = {
            "run_id": run_id,
            "finding": {
                "finding_id": detail.get("finding_id"),
                "asset_id": detail.get("asset_id"),
                "title": detail.get("title"),
                "primary_cve": detail.get("primary_cve"),
                "cves": detail.get("cves") or [],
                "cwes": detail.get("cwes") or [],
                "scoring_track": detail.get("scoring_track"),
                "operational_score": detail.get("operational_score"),
                "raw_risk_score": detail.get("raw_risk_score"),
                "risk_band": detail.get("risk_band"),
                "in_kev": bool(detail.get("in_kev")),
                "in_vulncheck_kev": bool(detail.get("in_vulncheck_kev")),
                "vulncheck_ransomware": bool(detail.get("vulncheck_ransomware")),
                "euvd_id": detail.get("euvd_id"),
                "euvd_exploited": bool(detail.get("euvd_exploited")),
                "euvd_score": detail.get("euvd_score"),
                "vex_status": eff_vex_status,
                "vex_statement_id": eff_vex_stmt_id,
                "vex_rationale": eff_vex_rationale,
                "hostname": detail.get("hostname"),
                "ip_address": detail.get("ip_address"),
                "inventory_status": detail.get("inventory_status"),
            },
            "score_trace": score_trace,
            "ssvc": {
                "priority_tier": detail.get("priority_tier"),
                "oal_compat": detail.get("oal_compat"),
                "ssvc_action": detail.get("ssvc_action"),
                "sla_bucket": detail.get("sla_bucket"),
                "sla_days": detail.get("sla_days"),
                "decision_status": detail.get("decision_status"),
                "decision_id": detail.get("decision_id"),
                "vex_status": eff_vex_status,
                "vex_statement_id": eff_vex_stmt_id,
                "vex_rationale": eff_vex_rationale,
                "ssvc_path": assumed.get("ssvc_path"),
                "rationale_summary": detail.get("rationale_summary"),
                "assumed_state": assumed,
            },
            "ml_aci": {
                "model_id": detail.get("ml_model_id") or ml_aci_block.get("model_id"),
                "confidence": detail.get("ml_confidence") if detail.get("ml_confidence") is not None else ml_aci_block.get("confidence"),
                "capabilities": detail.get("ml_capabilities") or ml_aci_block.get("capabilities") or {},
                "attributions": detail.get("ml_attributions") or ml_aci_block.get("attributions") or [],
            },
            "pre_kev": pre_kev_block,
            "evidence": detail.get("evidence") or [],
            "remediation_actions": detail.get("remediation_actions") or [],
        }
        return _tool_result(
            f"Finding '{finding_id}' ({detail.get('priority_tier') or 'n/a'}, "
            f"score={detail.get('operational_score')}, SSVC={detail.get('ssvc_action') or 'n/a'}).",
            frame_untrusted_payload(structured),
        )

    def _handle_remediation_plan(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        limit = _parse_bounded_int(args.get("limit"), field_name="limit", default=25, low=1, high=500)
        query_actions_fn = _tools_attr("query_remediation_actions", query_remediation_actions)
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            actions = query_actions_fn(db, run_id, limit=limit)
        structured = {
            "run_id": run_id,
            "action_count": len(actions),
            "actions": actions,
        }
        return _tool_result(
            f"Retrieved {len(actions)} Remediation@1.0 action(s) for run '{run_id}'.",
            frame_untrusted_payload(structured),
        )

    def _handle_simulate_remediation(self, args: Dict[str, Any]) -> Dict[str, Any]:
        action_ids = args.get("action_ids")
        top_n = args.get("top_n")
        action_types = args.get("action_types")
        target_filter = args.get("target_filter")
        goal = args.get("goal")
        target_risk_pct = args.get("target_risk_pct")

        if all(v is None for v in (action_ids, top_n, action_types, target_filter, goal)):
            raise ValueError(
                "At least one selector ('action_ids', 'top_n', 'action_types', 'target_filter', or 'goal') is required."
            )

        if action_ids is not None:
            if not isinstance(action_ids, list) or not all(isinstance(x, str) and x.strip() for x in action_ids):
                raise ValueError("'action_ids' must be a list of non-empty action ID strings.")
            if len(action_ids) > 500:
                raise ValueError("'action_ids' must contain at most 500 items.")

        parsed_top_n: Optional[int] = None
        if top_n is not None:
            parsed_top_n = _parse_bounded_int(top_n, field_name="top_n", default=1, low=1, high=500)

        parsed_types: Optional[List[str]] = None
        allowed_action_types = frozenset(
            {"upgrade_package", "rebuild_image", "remediate_service", "fix_code_location"}
        )
        if action_types is not None:
            if not isinstance(action_types, list) or len(action_types) > 4:
                raise ValueError("'action_types' must be a list of up to 4 valid action types.")
            parsed_types = []
            for item in action_types:
                if not isinstance(item, str) or item.strip().lower() not in allowed_action_types:
                    raise ValueError(
                        f"Unsupported action_type '{item}'. Allowed: {', '.join(sorted(allowed_action_types))}."
                    )
                parsed_types.append(item.strip().lower())

        parsed_filter: Optional[str] = None
        if target_filter is not None:
            if not isinstance(target_filter, str) or not target_filter.strip() or len(target_filter) > 256:
                raise ValueError("'target_filter' must be a non-empty string up to 256 characters.")
            parsed_filter = target_filter.strip()

        parsed_goal: Optional[str] = None
        allowed_goals = frozenset({"clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"})
        if goal is not None:
            if not isinstance(goal, str) or goal.strip().lower() not in allowed_goals:
                raise ValueError(
                    f"Unsupported goal '{goal}'. Allowed: {', '.join(sorted(allowed_goals))}."
                )
            parsed_goal = goal.strip().lower()

        parsed_target_pct: Optional[float] = None
        if target_risk_pct is not None:
            if parsed_goal != "risk-pct":
                raise ValueError("'target_risk_pct' requires goal='risk-pct'.")
            parsed_target_pct = _parse_bounded_float(
                target_risk_pct, field_name="target_risk_pct", low=0.1, high=100.0
            )

        explicit_action_ids: Optional[List[str]] = (
            list(action_ids) if "action_ids" in args and action_ids is not None else None
        )
        req_run = args.get("run_id")
        invoke_sim_fn = _tools_attr("_invoke_simulate_remediation", _invoke_simulate_remediation)
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            sim = invoke_sim_fn(
                db,
                run_id,
                explicit_action_ids,
                top_n=parsed_top_n,
                action_types=parsed_types,
                target_filter=parsed_filter,
                goal=parsed_goal,
                target_risk_pct=parsed_target_pct,
            )
        sim_count = len(sim.get("action_ids") or [])
        return _tool_result(
            f"Simulated {sim_count} action(s) on '{run_id}': "
            f"risk {sim.get('total_risk_before', 0.0):.2f} -> {sim.get('simulated_risk_after', 0.0):.2f} "
            f"(-{sim.get('risk_reduced', 0.0):.2f}, {sim.get('findings_resolved', 0)} findings).",
            frame_untrusted_payload(sim),
        )

    def _handle_verify_manifest(self, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_path = args.get("manifest_path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("'manifest_path' is required and must be a non-empty path string.")
        if "\x00" in raw_path:
            raise ValueError("'manifest_path' contains forbidden NUL byte.")
        raw_verify_outputs = args.get("verify_outputs", False)
        if not isinstance(raw_verify_outputs, bool):
            raise ValueError("'verify_outputs' must be a boolean.")
        verify_outputs = raw_verify_outputs
        anchored_path = self._anchor_mcp_path(raw_path.strip())
        checked_path = self.pfh.ensure_readable_file(anchored_path, label="RunManifest file")
        verify_fn = _tools_attr("verify_runmanifest_file", verify_runmanifest_file)
        manifest = verify_fn(
            checked_path,
            verify_outputs=verify_outputs,
            pfh=self.pfh,
        )
        ledger = manifest.get("decision_ledger") or {}
        verification = manifest.get("verification") or {}
        ledger_entry_count = int(ledger.get("entry_count") or 0)
        structured = {
            "verified": True,
            "manifest_path": str(checked_path),
            "run_id": manifest.get("run_id"),
            "manifest_digest": verification.get("manifest_digest"),
            "ledger_entry_count": ledger_entry_count,
            "ledger_chain_root": ledger.get("chain_root"),
            "outputs_verified": verify_outputs,
        }
        return _tool_result(
            f"RunManifest verified for run '{manifest.get('run_id')}' (entries={ledger_entry_count}).",
            structured,
        )
