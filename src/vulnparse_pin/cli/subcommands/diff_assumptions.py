# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Optional, Sequence

from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.core.diff_engine import _evaluate_assumed_state_predicates
from vulnparse_pin.storage.db import VppDatabase, copy_readonly_duckdb_snapshot
from vulnparse_pin.utils.cvss_utils import compute_cvss_base_score, resolve_effective_cvss_fields


def _make_offline_re_enrich_args(args: Any) -> Any:
    """Build an offline-enforced args namespace for local cache re-enrichment."""
    ns_dict = dict(vars(args)) if hasattr(args, "__dict__") else {}
    ns_dict["offline"] = True
    ns_dict["allow_regen"] = False
    ns_dict["refresh_cache"] = False
    ns_dict["kev_source"] = "offline"
    ns_dict["epss_source"] = "offline"
    if not ns_dict.get("exploit_db"):
        ns_dict["exploit_source"] = "offline"
    return SimpleNamespace(**ns_dict)


def _copy_db_to_temp_for_re_enrich(pfh: Any, db_path: Path, tmp_dir: Path) -> Path:
    """Copy a consistent DuckDB workspace snapshot into tmp_dir via PFH validation at 0o600."""
    copy_fn = _cmd_attr("copy_readonly_duckdb_snapshot", copy_readonly_duckdb_snapshot)
    temp_db = tmp_dir / db_path.name
    try:
        return copy_fn(db_path, temp_db, pfh=pfh)
    except Exception:
        for artifact in (temp_db, Path(f"{temp_db}.wal"), Path(f"{temp_db}.tmp")):
            try:
                if os.path.lexists(str(artifact)):
                    os.unlink(artifact)
            except OSError:
                pass
        raise


def _flatten_metric_candidates(raw_items: Sequence[Any]) -> List[Any]:
    out: List[Any] = []
    for item in raw_items:
        if isinstance(item, (list, tuple)):
            out.extend(item)
        else:
            out.append(item)
    return out


def _aggregate_max_metric_fail_closed(values: Sequence[Any]) -> Optional[float]:
    """Return max finite float across non-None values, or float('nan') fail-closed on bool/non-finite/invalid."""
    flatten_fn = _cmd_attr("_flatten_metric_candidates", _flatten_metric_candidates)
    max_val: Optional[float] = None
    for raw in flatten_fn(values):
        if raw is None:
            continue
        if isinstance(raw, bool):
            return float("nan")
        try:
            num = float(raw)
        except (TypeError, ValueError):
            return float("nan")
        if not math.isfinite(num):
            return float("nan")
        if max_val is None or num > max_val:
            max_val = num
    return max_val


def _re_evaluate_stored_triage_assumptions(
    db: VppDatabase,
    source_run_id: str,
    target_run_id: str,
) -> None:
    """When no decisions.yaml was supplied to --re-enrich, re-evaluate stored DB decision assumptions."""
    eval_pred_fn = _cmd_attr("_evaluate_assumed_state_predicates", _evaluate_assumed_state_predicates)
    agg_metric_fn = _cmd_attr("_aggregate_max_metric_fail_closed", _aggregate_max_metric_fail_closed)
    resolve_cvss_fn = _cmd_attr("resolve_effective_cvss_fields", resolve_effective_cvss_fields)
    compute_cvss_fn = _cmd_attr("compute_cvss_base_score", compute_cvss_base_score)
    rows = db.execute(
        """
        SELECT
            src.finding_id,
            src.decision_status,
            src.decision_id,
            src.assumed_state_json,
            src.rationale_summary,
            a.internet_facing,
            f.scanner_cvss_score,
            f.scanner_cvss_vector,
            e.cvss_score,
            e.cvss_vector,
            e.cvss_provenance,
            e.in_kev,
            e.epss_score,
            e.epss_percentile,
            fc_agg.fc_in_kev,
            fc_agg.fc_epss_vals,
            fc_agg.fc_epss_pct_vals,
            fc_agg.fc_cvss_vals,
            s.score_trace_json
        FROM triage_decisions src
        JOIN findings f ON f.run_id = ? AND f.finding_id = src.finding_id
        JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN enrichment_snapshots e
          ON e.run_id = f.run_id AND UPPER(e.cve_id) = UPPER(COALESCE(f.primary_cve, ''))
        LEFT JOIN (
            SELECT
                fc.run_id,
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev,
                LIST(es.epss_score) AS fc_epss_vals,
                LIST(es.epss_percentile) AS fc_epss_pct_vals,
                LIST(
                    CASE
                        WHEN es.cvss_provenance IN ('NVD', 'CNA', 'GHSA', 'OSV') THEN es.cvss_score
                        ELSE NULL
                    END
                ) AS fc_cvss_vals
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.run_id, fc.finding_id
        ) fc_agg
          ON fc_agg.run_id = f.run_id AND fc_agg.finding_id = f.finding_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        WHERE src.run_id = ?
          AND src.decision_status IN (
              'deferred_valid', 'deferred_invalidated',
              'accepted_valid', 'accepted_invalidated',
              'mitigated', 'mitigated_valid', 'mitigated_invalidated'
          )
        """,
        [target_run_id, target_run_id, source_run_id],
    ).fetchall()
    if not rows:
        return

    now_dt = datetime.now(timezone.utc)
    for (
        fid,
        src_status,
        src_dec_id,
        assumed_raw,
        rationale_summary,
        t_facing,
        scan_cvss,
        scan_vec,
        snap_cvss,
        snap_vec,
        snap_prov,
        t_in_kev,
        t_epss,
        t_epss_pct,
        fc_in_kev,
        fc_epss,
        fc_epss_pct,
        fc_cvss,
        score_trace_raw,
    ) in rows:
        try:
            payload = json.loads(assumed_raw) if assumed_raw else {}
        except Exception:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        inner = payload.get("assumed_state") if isinstance(payload.get("assumed_state"), dict) else payload
        eval_assumed = dict(inner) if isinstance(inner, dict) else {}
        if "expires_at" not in eval_assumed and payload.get("expires_at"):
            eval_assumed["expires_at"] = payload.get("expires_at")

        try:
            score_trace = json.loads(score_trace_raw) if score_trace_raw else {}
        except Exception:
            score_trace = {}
        if not isinstance(score_trace, dict):
            score_trace = {}

        eff_in_kev = bool(t_in_kev) or bool(fc_in_kev) or bool(score_trace.get("in_kev"))
        eff_epss = agg_metric_fn((t_epss, fc_epss))
        eff_epss_pct = agg_metric_fn((t_epss_pct, fc_epss_pct))
        agg_snap_cvss = agg_metric_fn((snap_cvss, fc_cvss))

        if agg_snap_cvss is not None and not math.isfinite(agg_snap_cvss):
            eff_cvss: Optional[float] = float("nan")
        else:
            eff_cvss, _, _, _ = resolve_cvss_fn(
                snap_cvss=agg_snap_cvss,
                snap_prov=snap_prov,
                snap_vec=snap_vec,
                scanner_cvss=scan_cvss,
                scanner_vec=scan_vec,
                score_trace=score_trace,
            )
            if eff_cvss is None and scan_vec:
                eff_cvss = compute_cvss_fn(scan_vec)
            if eff_cvss is None and scan_cvss is not None and scan_cvss != "":
                scan_check = agg_metric_fn((scan_cvss,))
                if scan_check is not None and not math.isfinite(scan_check):
                    eff_cvss = float("nan")

        violated, reasons = eval_pred_fn(
            eval_assumed,
            target_in_kev=eff_in_kev,
            target_epss=eff_epss,
            target_epss_pct=eff_epss_pct,
            target_facing=bool(t_facing) if t_facing is not None else None,
            target_cvss=eff_cvss,
            now_dt=now_dt,
        )
        base_stat = str(src_status or "deferred").strip().lower()
        for suffix in ("_valid", "_invalidated"):
            if base_stat.endswith(suffix):
                base_stat = base_stat[: -len(suffix)]
                break
        if violated:
            new_status = f"{base_stat}_invalidated"
            new_rationale = "; ".join(reasons) if reasons else str(rationale_summary or "")
            payload["violated_predicates"] = list(violated)
            payload["reasons"] = list(reasons)
        else:
            new_status = "mitigated" if base_stat == "mitigated" else f"{base_stat}_valid"
            new_rationale = str(rationale_summary or "")
            payload.pop("violated_predicates", None)
            payload.pop("reasons", None)
        payload["decision_status"] = new_status

        db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = ?,
                decision_id = ?,
                assumed_state_json = ?,
                rationale_summary = ?
            WHERE run_id = ? AND finding_id = ?
            """,
            [
                new_status,
                src_dec_id,
                json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False),
                new_rationale,
                target_run_id,
                fid,
            ],
        )
