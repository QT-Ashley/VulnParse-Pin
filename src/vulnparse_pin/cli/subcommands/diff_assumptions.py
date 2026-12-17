# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.core.classes.execution_manifest import (
    EMPTY_LEDGER_ROOT,
    DecisionLedgerEntry,
    DecisionWhy,
    _canonical_json,
    _sha256_text,
)
from vulnparse_pin.core.diff_engine import (
    _evaluate_assumed_state_predicates,
    _evaluate_db_vex_fallback,
    _normalize_profile_safe,
    _reject_non_finite_json_constant,
)
from vulnparse_pin.core.passes.Triage.triage_pass import (
    _load_run_triage_runs_map,
    _validate_forensic_triage_db_attestation,
)
from vulnparse_pin.core.vex import load_vex_registry_from_db
from vulnparse_pin.storage.db import VppDatabase, copy_readonly_duckdb_snapshot
from vulnparse_pin.storage.repositories import _table_columns, _table_exists, insert_ledger_events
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
    except BaseException:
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


def _rechain_ledger_entry(
    *,
    seq: int,
    ts: str,
    component: str,
    event_type: str,
    subject_ref: str,
    why: DecisionWhy,
    evidence_digest: str,
    prev_hash: str,
) -> DecisionLedgerEntry:
    hash_input = {
        "seq": seq,
        "ts": ts,
        "component": component,
        "event_type": event_type,
        "subject_ref": subject_ref,
        "why": asdict(why),
        "evidence_digest": evidence_digest,
        "prev_hash": prev_hash,
    }
    entry_hash = _sha256_text(_canonical_json(hash_input))
    return DecisionLedgerEntry(
        seq=seq,
        ts=ts,
        component=component,
        event_type=event_type,
        subject_ref=subject_ref,
        why=why,
        evidence_digest=evidence_digest,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def _reconcile_re_enrich_vex_ledger(
    db: VppDatabase,
    target_run_id: str,
    ledger: Optional[Any],
    valid_human_waiver_fids: Set[str],
) -> None:
    """Purge spurious VEX_CONFLICT_OVERRIDE events for findings covered by valid human waivers and re-chain hashes."""
    if not valid_human_waiver_fids:
        return
    suppressed_refs = {f"finding:{fid}" for fid in valid_human_waiver_fids}

    if ledger is not None and hasattr(ledger, "snapshot") and hasattr(ledger, "_entries"):
        snap = ledger.snapshot()
        kept = [
            ev
            for ev in snap.entries
            if not (ev.event_type == "VEX_CONFLICT_OVERRIDE" and ev.subject_ref in suppressed_refs)
        ]
        if len(kept) != len(snap.entries):
            rechained: List[DecisionLedgerEntry] = []
            prev_h = EMPTY_LEDGER_ROOT
            for idx, ev in enumerate(kept, start=1):
                entry = _rechain_ledger_entry(
                    seq=idx,
                    ts=ev.ts,
                    component=ev.component,
                    event_type=ev.event_type,
                    subject_ref=ev.subject_ref,
                    why=ev.why,
                    evidence_digest=ev.evidence_digest,
                    prev_hash=prev_h,
                )
                rechained.append(entry)
                prev_h = entry.entry_hash
            ledger._entries = rechained

    if _table_exists(db.conn, "ledger_events"):
        existing_rows = db.execute(
            """
            SELECT seq, ts, component, event_type, subject_ref, why, evidence_digest
            FROM ledger_events
            WHERE run_id = ?
            ORDER BY seq ASC
            """,
            [target_run_id],
        ).fetchall()
        has_spurious = any(
            str(r[3] or "") == "VEX_CONFLICT_OVERRIDE" and str(r[4] or "") in suppressed_refs
            for r in existing_rows
        )
        if has_spurious:
            new_entries: List[Dict[str, Any]] = []
            prev_h = EMPTY_LEDGER_ROOT
            seq_no = 0
            for _, ts_v, comp_v, ev_type_v, subj_v, why_raw, ev_dig in existing_rows:
                if str(ev_type_v or "") == "VEX_CONFLICT_OVERRIDE" and str(subj_v or "") in suppressed_refs:
                    continue
                seq_no += 1
                try:
                    why_obj = json.loads(why_raw) if isinstance(why_raw, str) and why_raw else {}
                except Exception:
                    why_obj = {}
                if not isinstance(why_obj, dict):
                    why_obj = {}
                why = DecisionWhy(
                    reason_code=str(why_obj.get("reason_code") or ""),
                    reason_text=str(why_obj.get("reason_text") or ""),
                    factor_refs=[str(x) for x in (why_obj.get("factor_refs") or [])],
                    confidence=why_obj.get("confidence"),
                    weight_context=why_obj.get("weight_context"),
                )
                entry = _rechain_ledger_entry(
                    seq=seq_no,
                    ts=str(ts_v or ""),
                    component=str(comp_v or ""),
                    event_type=str(ev_type_v or ""),
                    subject_ref=str(subj_v or ""),
                    why=why,
                    evidence_digest=str(ev_dig or ""),
                    prev_hash=prev_h,
                )
                prev_h = entry.entry_hash
                new_entries.append(
                    {
                        "seq": entry.seq,
                        "ts": entry.ts,
                        "component": entry.component,
                        "event_type": entry.event_type,
                        "subject_ref": entry.subject_ref,
                        "why": asdict(entry.why),
                        "evidence_digest": entry.evidence_digest,
                        "prev_hash": entry.prev_hash,
                        "entry_hash": entry.entry_hash,
                    }
                )
            insert_ledger_events(db, target_run_id, new_entries, replace_existing=True)


def _re_evaluate_stored_triage_assumptions(
    db: VppDatabase,
    source_run_id: str,
    target_run_id: str,
    *,
    ledger: Optional[Any] = None,
) -> None:
    """When no decisions.yaml was supplied to --re-enrich, re-evaluate stored DB decision assumptions."""
    eval_pred_fn = _cmd_attr("_evaluate_assumed_state_predicates", _evaluate_assumed_state_predicates)
    agg_metric_fn = _cmd_attr("_aggregate_max_metric_fail_closed", _aggregate_max_metric_fail_closed)
    resolve_cvss_fn = _cmd_attr("resolve_effective_cvss_fields", resolve_effective_cvss_fields)
    compute_cvss_fn = _cmd_attr("compute_cvss_base_score", compute_cvss_base_score)
    finding_cols = _table_columns(db.conn, "findings")
    td_cols = _table_columns(db.conn, "triage_decisions")
    has_vex_td_cols = {"vex_status", "vex_statement_id", "vex_rationale"}.issubset(td_cols)
    f_purl_sql = "f.package_purl" if "package_purl" in finding_cols else "NULL"
    f_ghsa_sql = "f.ghsa_ids_json" if "ghsa_ids_json" in finding_cols else "'[]'"
    f_det_sql = "f.detection_mode" if "detection_mode" in finding_cols else "NULL"
    f_exp_sql = "COALESCE(f.exploit_evidence, FALSE)" if "exploit_evidence" in finding_cols else "FALSE"

    rows = db.execute(
        f"""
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
            s.score_trace_json,
            COALESCE(NULLIF(TRIM(rn.profile), ''), NULLIF(TRIM(tgt.profile), '')),
            tgt.sla_bucket,
            f.asset_id,
            f.primary_cve,
            f.cves_json,
            {f_purl_sql},
            {f_ghsa_sql},
            {f_det_sql},
            {f_exp_sql},
            a.hostname,
            a.ip_address,
            a.target_uri,
            a.canonical_key,
            a.image_or_repo,
            tgt.priority_tier
        FROM triage_decisions src
        JOIN findings f ON f.run_id = ? AND f.finding_id = src.finding_id
        LEFT JOIN runs rn ON rn.run_id = f.run_id
        JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN triage_decisions tgt
          ON tgt.run_id = f.run_id AND tgt.finding_id = src.finding_id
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
              'deferred', 'deferred_valid', 'deferred_invalidated',
              'accepted', 'accepted_valid', 'accepted_invalidated',
              'mitigated', 'mitigated_valid', 'mitigated_invalidated'
          )
        """,
        [target_run_id, target_run_id, source_run_id],
    ).fetchall()
    if not rows:
        return

    vex_registry = load_vex_registry_from_db(db.conn, target_run_id)
    aliases_by_asset: Dict[str, List[str]] = {}
    fc_cves_by_finding: Dict[str, List[str]] = {}
    if vex_registry is not None and vex_registry.statements:
        if _table_exists(db.conn, "asset_aliases"):
            for aid, aval in db.execute(
                "SELECT asset_id, alias_value FROM asset_aliases WHERE run_id = ? ORDER BY asset_id, alias_value",
                [target_run_id],
            ).fetchall():
                if aid and aval:
                    aliases_by_asset.setdefault(str(aid), []).append(str(aval))
        if _table_exists(db.conn, "finding_cves"):
            for fc_fid, fc_cve in db.execute(
                """
                SELECT DISTINCT finding_id, UPPER(TRIM(cve_id))
                FROM finding_cves
                WHERE run_id = ? AND cve_id IS NOT NULL AND TRIM(cve_id) <> ''
                ORDER BY finding_id, 2
                """,
                [target_run_id],
            ).fetchall():
                if fc_fid and fc_cve:
                    fc_cves_by_finding.setdefault(str(fc_fid), []).append(str(fc_cve))

    triage_runs_by_id = _load_run_triage_runs_map(db.conn, target_run_id)
    now_dt = datetime.now(timezone.utc)
    valid_human_waiver_fids: Set[str] = set()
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
        tgt_profile,
        tgt_sla_bucket,
        tgt_asset_id,
        f_primary_cve,
        f_cves_json,
        f_package_purl,
        f_ghsa_json,
        f_det_mode,
        f_exploit_ev,
        a_hostname,
        a_ip_address,
        a_target_uri,
        a_canonical_key,
        a_image_or_repo,
        tgt_priority_tier,
    ) in rows:
        corrupt_assumed_json = False
        corrupt_assumed_reason = ""
        if isinstance(assumed_raw, str):
            raw_assumed_text = assumed_raw.strip()
            if raw_assumed_text:
                try:
                    parsed_payload = json.loads(
                        raw_assumed_text,
                        parse_constant=_reject_non_finite_json_constant,
                    )
                except Exception as exc:
                    payload = {}
                    corrupt_assumed_json = True
                    corrupt_assumed_reason = (
                        f"corrupt_assumed_state_json: failed to parse stored assumed_state_json ({exc})"
                    )
                else:
                    if not isinstance(parsed_payload, dict):
                        bad_type = type(parsed_payload).__name__
                        payload = {}
                        corrupt_assumed_json = True
                        corrupt_assumed_reason = (
                            f"corrupt_assumed_state_json: expected JSON object, got {bad_type}"
                        )
                    else:
                        payload = parsed_payload
            else:
                payload = {}
        elif assumed_raw is not None:
            payload = {}
            corrupt_assumed_json = True
            corrupt_assumed_reason = (
                f"corrupt_assumed_state_json: expected JSON string, got {type(assumed_raw).__name__}"
            )
        else:
            payload = {}
        raw_inner = payload.get("assumed_state")
        if "assumed_state" in payload and raw_inner is not None and not isinstance(raw_inner, dict):
            corrupt_assumed_json = True
            if not corrupt_assumed_reason:
                corrupt_assumed_reason = (
                    f"corrupt_assumed_state_json: nested assumed_state must be a JSON object, got {type(raw_inner).__name__}"
                )
        inner = raw_inner if isinstance(raw_inner, dict) else payload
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

        eff_facing = t_facing
        violated, reasons = eval_pred_fn(
            eval_assumed,
            target_in_kev=eff_in_kev,
            target_epss=eff_epss,
            target_epss_pct=eff_epss_pct,
            target_facing=eff_facing,
            target_cvss=eff_cvss,
            now_dt=now_dt,
        )
        if corrupt_assumed_json:
            if "corrupt_assumed_state_json" not in violated:
                violated.append("corrupt_assumed_state_json")
            if corrupt_assumed_reason and corrupt_assumed_reason not in reasons:
                reasons.append(corrupt_assumed_reason)
        raw_expected_facing = eval_assumed.get("internet_facing")
        if (
            isinstance(raw_expected_facing, bool)
            and eff_facing is None
            and "exposure_unknown" not in violated
        ):
            violated.append("exposure_unknown")
            reasons.append(
                f"exposure_unknown: expected internet_facing={raw_expected_facing}, actual=None"
            )

        prev_violated = [
            str(p).strip()
            for p in (payload.get("violated_predicates") or [])
            if isinstance(p, str) and str(p).strip()
        ]
        prev_reasons = [
            str(r).strip()
            for r in (payload.get("reasons") or [])
            if isinstance(r, str) and str(r).strip()
        ]
        if "corrupt_assumed_state_json" in prev_violated:
            if "corrupt_assumed_state_json" not in violated:
                violated.append("corrupt_assumed_state_json")
            for pr in prev_reasons:
                if "corrupt_assumed_state_json" in pr and pr not in reasons:
                    reasons.append(pr)
        prior_forensic_viols = [p for p in prev_violated if p.startswith("forensic_triage_")]
        eff_profile = _normalize_profile_safe(tgt_profile)
        eff_sla = str(tgt_sla_bucket or "").strip().lower()
        require_bod_forensic = eff_profile == "bod-26-04" and eff_sla.startswith("3-day")
        raw_fe = payload.get("forensic_evidence")

        def _norm_sha64(raw_val: Any) -> str:
            s_val = str(raw_val or "").strip().lower()
            if s_val.startswith("sha256:"):
                s_val = s_val[7:]
            return s_val if len(s_val) == 64 and all(c in "0123456789abcdef" for c in s_val) else ""

        if require_bod_forensic or raw_fe is not None:
            if not isinstance(raw_fe, dict):
                if require_bod_forensic and "forensic_triage_missing" not in violated:
                    violated.append("forensic_triage_missing")
                    reasons.append(
                        "BOD-26-04: 3-day tier waiver requires verified CLEAN_NO_IOC_DETECTED forensic_evidence"
                    )
            else:
                fe_tid = str(raw_fe.get("triage_id") or "").strip()
                fe_verdict = str(raw_fe.get("verdict") or "").strip()
                fe_sha = _norm_sha64(raw_fe.get("manifest_sha256"))
                if fe_verdict != "CLEAN_NO_IOC_DETECTED" or not fe_sha:
                    if "forensic_triage_not_clean" not in violated:
                        violated.append("forensic_triage_not_clean")
                        reasons.append(
                            f"forensic_triage_not_clean: verdict={fe_verdict!r}"
                        )
                elif require_bod_forensic:
                    att_viols, att_reasons = _validate_forensic_triage_db_attestation(
                        fe_tid=fe_tid,
                        fe_sha=fe_sha,
                        asset_id=str(tgt_asset_id or "").strip(),
                        finding_id=str(fid or "").strip(),
                        triage_runs_by_id=triage_runs_by_id,
                        run_id_label=str(target_run_id),
                    )
                    for av in att_viols:
                        if av not in violated:
                            violated.append(av)
                    for ar in att_reasons:
                        if ar not in reasons:
                            reasons.append(ar)
        elif prior_forensic_viols:
            for pv in prior_forensic_viols:
                if pv not in violated:
                    violated.append(pv)
            for pr in prev_reasons:
                if "forensic" in pr.lower() and pr not in reasons:
                    reasons.append(pr)
        if str(src_status or "").strip().lower().endswith("_invalidated"):
            for pv in prev_violated:
                if pv not in violated:
                    violated.append(pv)
            for pr in prev_reasons:
                if pr not in reasons:
                    reasons.append(pr)
            if not violated:
                violated.append("decision_invalidated")
            if not reasons:
                reasons.append(f"Decision status is {src_status}")
        base_stat = str(src_status or "deferred").strip().lower()
        for suffix in ("_valid", "_invalidated"):
            if base_stat.endswith(suffix):
                base_stat = base_stat[: -len(suffix)]
                break
        vex_cols_vals: Optional[Tuple[Optional[str], Optional[str], Optional[str]]] = None
        if violated:
            vex_eval = None
            if vex_registry is not None and vex_registry.statements:
                try:
                    cves_list = json.loads(f_cves_json) if isinstance(f_cves_json, str) and f_cves_json else []
                except Exception:
                    cves_list = []
                try:
                    ghsa_list = json.loads(f_ghsa_json) if isinstance(f_ghsa_json, str) and f_ghsa_json else []
                except Exception:
                    ghsa_list = []
                trace_cve = score_trace.get("primary_cve")
                cand_cves = [str(x) for x in cves_list if isinstance(x, str)] if isinstance(cves_list, list) else []
                if isinstance(trace_cve, str) and trace_cve.strip():
                    cand_cves = [trace_cve.strip(), *cand_cves]
                cand_ghsa = [str(x) for x in ghsa_list if isinstance(x, str)] if isinstance(ghsa_list, list) else []
                aid_str = str(tgt_asset_id or "").strip()
                asset_cands: Tuple[Optional[str], ...] = (
                    a_hostname,
                    a_ip_address,
                    a_target_uri,
                    a_canonical_key,
                    aid_str,
                ) + tuple(aliases_by_asset.get(aid_str, ()))
                det_mode_val = str(f_det_mode or score_trace.get("detection_mode") or "").strip().lower()
                vex_eval = _evaluate_db_vex_fallback(
                    vex_registry,
                    primary_cve=f_primary_cve,
                    cves=cand_cves,
                    ghsa_ids=cand_ghsa,
                    finding_cves=fc_cves_by_finding.get(str(fid), ()),
                    package_purl=f_package_purl,
                    image_or_repo=a_image_or_repo,
                    asset_candidates=asset_cands,
                    in_kev=eff_in_kev,
                    profile=eff_profile or "default",
                    priority_tier=tgt_priority_tier,
                    sla_bucket=tgt_sla_bucket,
                    detection_mode=det_mode_val,
                    exploit_evidence=bool(f_exploit_ev),
                )
            if vex_eval is not None and vex_eval.matched:
                payload["vex"] = vex_eval.to_dict()
                vex_cols_vals = (vex_eval.effective_status, vex_eval.statement_id, vex_eval.rationale)
                if vex_eval.suppress and not vex_eval.conflict_override:
                    new_status = "vex_not_affected"
                    base_rat = str(rationale_summary or "").strip()
                    new_rationale = f"{base_rat}; {vex_eval.rationale}" if base_rat else vex_eval.rationale
                    payload.pop("violated_predicates", None)
                    payload.pop("reasons", None)
                else:
                    new_status = f"{base_stat}_invalidated"
                    new_rationale = "; ".join(reasons) if reasons else str(rationale_summary or "")
                    if vex_eval.conflict_override and vex_eval.rationale:
                        new_rationale = (
                            f"{new_rationale}; {vex_eval.rationale}"
                            if new_rationale
                            else vex_eval.rationale
                        )
                    payload["violated_predicates"] = list(violated)
                    payload["reasons"] = list(reasons)
            else:
                new_status = f"{base_stat}_invalidated"
                new_rationale = "; ".join(reasons) if reasons else str(rationale_summary or "")
                payload["violated_predicates"] = list(violated)
                payload["reasons"] = list(reasons)
        else:
            new_status = "mitigated" if base_stat == "mitigated" else f"{base_stat}_valid"
            new_rationale = str(rationale_summary or "")
            payload.pop("violated_predicates", None)
            payload.pop("reasons", None)
            payload.pop("vex", None)
            valid_human_waiver_fids.add(str(fid))
        if vex_cols_vals is None:
            payload.pop("vex", None)
        payload["decision_status"] = new_status

        if has_vex_td_cols:
            db.execute(
                """
                UPDATE triage_decisions
                SET decision_status = ?,
                    decision_id = ?,
                    assumed_state_json = ?,
                    rationale_summary = ?,
                    vex_status = ?,
                    vex_statement_id = ?,
                    vex_rationale = ?
                WHERE run_id = ? AND finding_id = ?
                """,
                [
                    new_status,
                    src_dec_id,
                    json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False),
                    new_rationale,
                    vex_cols_vals[0] if vex_cols_vals is not None else None,
                    vex_cols_vals[1] if vex_cols_vals is not None else None,
                    vex_cols_vals[2] if vex_cols_vals is not None else None,
                    target_run_id,
                    fid,
                ],
            )
        else:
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

    _reconcile_re_enrich_vex_ledger(db, target_run_id, ledger, valid_human_waiver_fids)
