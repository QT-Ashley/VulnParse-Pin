# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Counterfactual remediation simulation helpers for MCP and TUI callers."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence

from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import _safe_finite_nonneg, _safe_int
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import _table_columns, _table_exists


def _normalize_simulation_payload(raw: Dict[str, Any], action_ids: Sequence[str]) -> Dict[str, Any]:
    """Ensure simulation result exposes both RemediationPass nested metrics and flat convenience keys."""
    before = raw.get("before") if isinstance(raw.get("before"), dict) else {}
    after = raw.get("after") if isinstance(raw.get("after"), dict) else {}
    delta = raw.get("delta") if isinstance(raw.get("delta"), dict) else {}

    before_risk = _safe_finite_nonneg(
        raw["total_risk_before"]
        if "total_risk_before" in raw
        else before.get("total_operational_risk", 0.0)
    )
    after_risk = _safe_finite_nonneg(
        raw["simulated_risk_after"]
        if "simulated_risk_after" in raw
        else after.get("total_operational_risk", 0.0)
    )
    if "risk_reduced" in raw:
        risk_reduced = _safe_finite_nonneg(raw.get("risk_reduced"))
    elif "total_operational_risk" in delta:
        risk_reduced = _safe_finite_nonneg(delta.get("total_operational_risk"))
    else:
        risk_reduced = max(0.0, before_risk - after_risk)

    findings_resolved = _safe_int(
        raw["findings_resolved"]
        if "findings_resolved" in raw
        else delta.get("finding_count", 0)
    )
    kev_resolved = _safe_int(
        raw["kev_resolved"]
        if "kev_resolved" in raw
        else delta.get("kev_count", 0)
    )
    pre_kev_resolved = _safe_int(
        raw["pre_kev_resolved"]
        if "pre_kev_resolved" in raw
        else delta.get("pre_kev_count", 0)
    )
    p1_resolved = _safe_int(
        raw["p1_resolved"]
        if "p1_resolved" in raw
        else delta.get("p1_count", 0)
    )
    fallback_pct = (risk_reduced / before_risk * 100.0) if before_risk > 0.0 else 0.0
    raw_pct = raw.get("risk_reduction_pct")
    if raw_pct is not None and not isinstance(raw_pct, bool):
        try:
            pct_val = float(raw_pct)
            pct = max(0.0, pct_val) if math.isfinite(pct_val) else fallback_pct
        except (TypeError, ValueError):
            pct = fallback_pct
    else:
        pct = fallback_pct

    normalized = dict(raw)
    normalized.setdefault("before", before or {"total_operational_risk": round(before_risk, 4)})
    normalized.setdefault("after", after or {"total_operational_risk": round(after_risk, 4)})
    normalized.setdefault(
        "delta",
        delta
        or {
            "finding_count": findings_resolved,
            "kev_count": kev_resolved,
            "p1_count": p1_resolved,
            "pre_kev_count": pre_kev_resolved,
            "total_operational_risk": round(risk_reduced, 4),
        },
    )
    if "matched_action_ids" in raw and isinstance(raw["matched_action_ids"], list):
        normalized["action_ids"] = list(raw["matched_action_ids"])
    elif "action_ids" in raw and isinstance(raw["action_ids"], list):
        normalized["action_ids"] = list(raw["action_ids"])
    else:
        normalized["action_ids"] = list(action_ids)
    normalized["total_risk_before"] = round(before_risk, 4)
    normalized["simulated_risk_after"] = round(after_risk, 4)
    normalized["risk_reduced"] = round(risk_reduced, 4)
    normalized["risk_reduction_pct"] = round(pct, 2)
    normalized["findings_resolved"] = findings_resolved
    normalized["kev_resolved"] = kev_resolved
    normalized["pre_kev_resolved"] = pre_kev_resolved
    normalized["p1_resolved"] = p1_resolved
    return normalized


def _simulate_remediation_fallback(
    db: VppDatabase,
    run_id: str,
    action_ids: Sequence[str],
) -> Dict[str, Any]:
    """Read-only DuckDB counterfactual fallback when RemediationPass is not yet loaded."""
    conn = db.conn
    rid = str(run_id)
    run_exists = conn.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [rid]).fetchone()
    if run_exists is None:
        f_exists = conn.execute("SELECT 1 FROM findings WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if f_exists is None:
            raise ValueError(f"Run '{rid}' does not exist in workspace.")

    clean_ids: List[str] = []
    seen_ids: set[str] = set()
    for aid in action_ids or ():
        s = str(aid).strip()
        if s and s not in seen_ids:
            seen_ids.add(s)
            clean_ids.append(s)

    table_cols_fn = _tools_attr("_table_columns", _table_columns)
    table_exists_fn = _tools_attr("_table_exists", _table_exists)
    snap_cols = table_cols_fn(conn, "enrichment_snapshots")
    has_pre_kev = "pre_kev_flag" in snap_cols
    fc_pre_kev_sql = "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE)) AS any_pre_kev" if has_pre_kev else "FALSE AS any_pre_kev"
    e_pre_kev_sql = (
        "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.any_pre_kev, FALSE)) AS pre_kev_flag"
        if has_pre_kev
        else "FALSE AS pre_kev_flag"
    )

    score_rows = conn.execute(
        f"""
        WITH fc_agg AS (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS any_in_kev,
                {fc_pre_kev_sql}
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.finding_id
        )
        SELECT
            f.finding_id,
            COALESCE(s.operational_score, 0.0) AS op_score,
            (
                COALESCE(e.in_kev, FALSE)
                OR COALESCE(fc_agg.any_in_kev, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
            ) AS in_kev,
            {e_pre_kev_sql},
            COALESCE(td.priority_tier, '') AS priority_tier
        FROM findings f
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e
            ON e.run_id = f.run_id
           AND UPPER(e.cve_id) = COALESCE(
               UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
               UPPER(f.primary_cve)
           )
        LEFT JOIN fc_agg ON fc_agg.finding_id = f.finding_id
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        WHERE f.run_id = ?
          AND LOWER(TRIM(COALESCE(td.decision_status, 'active'))) NOT IN (
              'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted', 'vex_not_affected'
          )
        """,
        [rid, rid],
    ).fetchall()

    active_fids = {str(r[0]) for r in score_rows}
    total_risk_before = sum(_safe_finite_nonneg(r[1]) for r in score_rows)
    has_actions_table = table_exists_fn(conn, "remediation_actions")
    has_links_table = table_exists_fn(conn, "remediation_action_findings")
    matched_ids: List[str] = []
    unknown_ids: List[str] = list(clean_ids)
    resolved_fids: set[str] = set()
    chunk_size = 500
    if clean_ids and has_actions_table:
        known_set: set[str] = set()
        for idx in range(0, len(clean_ids), chunk_size):
            batch = clean_ids[idx : idx + chunk_size]
            placeholders = ", ".join(["?"] * len(batch))
            found_rows = conn.execute(
                f"SELECT action_id FROM remediation_actions WHERE run_id = ? AND action_id IN ({placeholders})",
                [rid, *batch],
            ).fetchall()
            known_set.update(str(r[0]) for r in found_rows if r and r[0])
        matched_ids = [aid for aid in clean_ids if aid in known_set]
        unknown_ids = [aid for aid in clean_ids if aid not in known_set]
        if matched_ids and has_links_table:
            for idx in range(0, len(matched_ids), chunk_size):
                batch = matched_ids[idx : idx + chunk_size]
                placeholders = ", ".join(["?"] * len(batch))
                link_rows = conn.execute(
                    f"""
                    SELECT DISTINCT finding_id
                    FROM remediation_action_findings
                    WHERE run_id = ? AND action_id IN ({placeholders})
                    """,
                    [rid, *batch],
                ).fetchall()
                resolved_fids.update(str(r[0]) for r in link_rows if r and r[0])
            resolved_fids &= active_fids

    risk_reduced = 0.0
    kev_resolved = 0
    pre_kev_resolved = 0
    p1_resolved = 0
    kev_before = 0
    pre_kev_before = 0
    p1_before = 0
    for fid, op_score, in_kev, pre_kev_flag, tier in score_rows:
        score_val = _safe_finite_nonneg(op_score)
        if in_kev:
            kev_before += 1
        if pre_kev_flag:
            pre_kev_before += 1
        if str(tier).upper() in ("P1", "P1B"):
            p1_before += 1
        if str(fid) in resolved_fids:
            risk_reduced += score_val
            if in_kev:
                kev_resolved += 1
            if pre_kev_flag:
                pre_kev_resolved += 1
            if str(tier).upper() in ("P1", "P1B"):
                p1_resolved += 1

    risk_after = max(0.0, total_risk_before - risk_reduced)
    pct = (risk_reduced / total_risk_before * 100.0) if total_risk_before > 0.0 else 0.0
    before_dict = {
        "finding_count": len(score_rows),
        "kev_count": kev_before,
        "p1_count": p1_before,
        "pre_kev_count": pre_kev_before,
        "total_operational_risk": round(total_risk_before, 4),
    }
    after_dict = {
        "finding_count": max(0, len(score_rows) - len(resolved_fids)),
        "kev_count": max(0, kev_before - kev_resolved),
        "p1_count": max(0, p1_before - p1_resolved),
        "pre_kev_count": max(0, pre_kev_before - pre_kev_resolved),
        "total_operational_risk": round(risk_after, 4),
    }
    delta_dict = {
        "finding_count": len(resolved_fids),
        "kev_count": kev_resolved,
        "p1_count": p1_resolved,
        "pre_kev_count": pre_kev_resolved,
        "total_operational_risk": round(risk_reduced, 4),
    }
    return _normalize_simulation_payload(
        {
            "run_id": rid,
            "before": before_dict,
            "after": after_dict,
            "delta": delta_dict,
            "risk_reduction_pct": round(pct, 2),
            "matched_action_ids": matched_ids,
            "unknown_action_ids": unknown_ids,
            "resolved_finding_ids": sorted(resolved_fids),
        },
        matched_ids,
    )


def _invoke_simulate_remediation(
    db: VppDatabase,
    run_id: str,
    action_ids: Optional[Sequence[str]] = None,
    *,
    top_n: Optional[int] = None,
    action_types: Optional[Sequence[str]] = None,
    target_filter: Optional[str] = None,
    goal: Optional[str] = None,
    target_risk_pct: Optional[float] = None,
) -> Dict[str, Any]:
    has_extra_selectors = any(
        v is not None for v in (top_n, action_types, target_filter, goal, target_risk_pct)
    )
    try:
        from vulnparse_pin.core.passes.Remediation.remediation_pass import simulate_remediation
    except ImportError:
        if has_extra_selectors:
            raise RuntimeError("Remediation@1.0 selector simulation unavailable in fallback mode.")
        fallback_fn = _tools_attr("_simulate_remediation_fallback", _simulate_remediation_fallback)
        return fallback_fn(db, run_id, list(action_ids or ()))
    if not has_extra_selectors:
        raw = dict(simulate_remediation(db, run_id, list(action_ids or ())))
    else:
        raw = dict(
            simulate_remediation(
                db,
                run_id,
                list(action_ids) if action_ids is not None else None,
                top_n=top_n,
                action_types=list(action_types) if action_types is not None else None,
                target_filter=target_filter,
                goal=goal,
                target_risk_pct=target_risk_pct,
            )
        )
    normalize_fn = _tools_attr("_normalize_simulation_payload", _normalize_simulation_payload)
    return normalize_fn(raw, list(action_ids or ()))
