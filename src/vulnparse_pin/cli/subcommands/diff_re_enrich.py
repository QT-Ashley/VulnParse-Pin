# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional
from uuid import uuid4

import duckdb

from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.diff_assumptions import (
    _copy_db_to_temp_for_re_enrich,
    _make_offline_re_enrich_args,
    _re_evaluate_stored_triage_assumptions,
)
from vulnparse_pin.cli.subcommands.shared import (
    _CVE_RE,
    _apply_ml_mode_override,
    _apply_ml_mode_to_ctx,
    _authorize_existing_db_path,
    _build_v2_ctx,
    _call_v2_duckdb_pipeline,
    _normalize_ransomware_flag,
)
from vulnparse_pin.cli.subcommands.source_loader import _collect_run_cves_and_purls, _load_duckdb_sources
from vulnparse_pin.cli.subcommands.source_validation import _prevalidate_duckdb_source_args
from vulnparse_pin.core.diff_engine import (
    DiffEngine,
    clone_run_for_re_enrichment,
    resolve_re_enrich_run_ids,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import _table_columns, _table_exists


def _finite_float(val: Any) -> Optional[float]:
    """Return finite float value or None (fail-closed on None, bool, NaN, Inf, non-numeric)."""
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _merge_preserved_pre_kev_reasons(stored_raw: Any, cur_raw: Any) -> str:
    try:
        stored_list = json.loads(str(stored_raw)) if stored_raw else []
    except Exception:
        return str(stored_raw)
    if not isinstance(stored_list, list):
        return str(stored_raw)
    try:
        cur_list = json.loads(str(cur_raw)) if cur_raw else []
    except Exception:
        cur_list = []
    if not isinstance(cur_list, list):
        cur_list = []
    extra = [
        item
        for item in cur_list
        if isinstance(item, str)
        and item in ("vulncheck_kev_corroborated", "euvd_exploited_corroborated")
        and item not in stored_list
    ]
    if not extra:
        return str(stored_raw)
    return json.dumps([*stored_list, *extra], ensure_ascii=True, allow_nan=False)


def _preserve_stored_feed_sources(
    stored_snaps: List[Dict[str, Any]],
    stored_intel_meta: Dict[str, Any],
    sources: Dict[str, Any],
    *,
    kev_local_present: bool,
    epss_local_present: bool,
    edb_local_present: bool,
    vc_local_present: bool,
    euvd_local_present: bool,
    no_kev: bool,
    no_epss: bool,
    no_exploit: bool,
) -> None:
    """When local feed caches are absent, preserve stored enrichment snapshots instead of wiping intel."""
    norm_ransom_fn = _cmd_attr("_normalize_ransomware_flag", _normalize_ransomware_flag)
    if not stored_snaps:
        return

    if not kev_local_present and not no_kev:
        preserved_kev: Dict[str, Dict[str, Any]] = {}
        for snap in stored_snaps:
            if bool(snap.get("in_kev")):
                cve_u = str(snap["cve_id"]).strip().upper()
                preserved_kev[cve_u] = {
                    "cve_id": cve_u,
                    "date_added": snap.get("kev_date_added"),
                    "due_date": snap.get("kev_due_date"),
                    "known_ransomware": norm_ransom_fn(snap.get("kev_ransomware")),
                    "required_action": snap.get("kev_required_action"),
                }
        if preserved_kev:
            sources["kev_data"] = preserved_kev
            sources["sources"]["kev"] = True
            for mk in ("kev_catalog_version", "kev_date_released", "kev_sha256"):
                if not sources["sources"].get(mk) and stored_intel_meta.get(mk):
                    sources["sources"][mk] = stored_intel_meta.get(mk)

    if not epss_local_present and not no_epss:
        preserved_epss: Dict[str, Dict[str, Any]] = {}
        stored_epss_model_ver: Optional[str] = None
        stored_epss_date: Optional[str] = None
        for snap in stored_snaps:
            epss_score_f = _finite_float(snap.get("epss_score"))
            if epss_score_f is not None:
                cve_u = str(snap["cve_id"]).strip().upper()
                epss_rec: Dict[str, Any] = {
                    "epss_score": epss_score_f,
                    "epss_percentile": _finite_float(snap.get("epss_percentile")),
                }
                if snap.get("epss_date"):
                    epss_rec["epss_date"] = snap["epss_date"]
                    if not stored_epss_date:
                        stored_epss_date = str(snap["epss_date"])
                if snap.get("epss_model_version") and not stored_epss_model_ver:
                    stored_epss_model_ver = str(snap["epss_model_version"])
                preserved_epss[cve_u] = epss_rec
        if preserved_epss:
            sources["epss_data"] = preserved_epss
            sources["sources"]["epss"] = True
            for mk in ("epss_model_version", "epss_score_date", "epss_sha256"):
                if not sources["sources"].get(mk) and stored_intel_meta.get(mk):
                    sources["sources"][mk] = stored_intel_meta.get(mk)
            if not sources["sources"].get("epss_model_version") and stored_epss_model_ver:
                sources["sources"]["epss_model_version"] = stored_epss_model_ver
            if not sources["sources"].get("epss_score_date") and stored_epss_date:
                sources["sources"]["epss_score_date"] = stored_epss_date

    if not edb_local_present and not no_exploit:
        preserved_edb: Dict[str, List[Dict[str, Any]]] = {}
        for snap in stored_snaps:
            if bool(snap.get("verified_exploit")):
                cve_u = str(snap["cve_id"]).strip().upper()
                try:
                    refs = json.loads(snap["exploit_refs_json"]) if snap.get("exploit_refs_json") else []
                except Exception:
                    refs = []
                if isinstance(refs, list) and refs:
                    preserved_edb[cve_u] = [r for r in refs if isinstance(r, dict)]
                else:
                    preserved_edb[cve_u] = [{"source": "stored_snapshot"}]
        if preserved_edb:
            sources["exploit_data"] = preserved_edb
            sources["sources"]["exploitdb"] = True

    if not vc_local_present:
        preserved_vc: Dict[str, Dict[str, Any]] = {}
        for snap in stored_snaps:
            vc_ransomware = norm_ransom_fn(snap.get("vulncheck_ransomware"))
            if bool(snap.get("in_vulncheck_kev")) or vc_ransomware:
                cve_u = str(snap["cve_id"]).strip().upper()
                preserved_vc[cve_u] = {
                    "in_vulncheck_kev": bool(snap.get("in_vulncheck_kev")),
                    "vulncheck_ransomware": vc_ransomware,
                }
        if preserved_vc:
            sources["vulncheck_records"] = preserved_vc
            sources["sources"]["vulncheck_kev"] = True

    if not euvd_local_present:
        preserved_euvd: Dict[str, Dict[str, Any]] = {}
        for snap in stored_snaps:
            raw_euvd_id = snap.get("euvd_id")
            has_euvd_id = isinstance(raw_euvd_id, str) and bool(raw_euvd_id.strip())
            euvd_score_f = _finite_float(snap.get("euvd_score"))
            if (
                has_euvd_id
                or bool(snap.get("euvd_exploited"))
                or euvd_score_f is not None
            ):
                cve_u = str(snap["cve_id"]).strip().upper()
                preserved_euvd[cve_u] = {
                    "euvd_id": raw_euvd_id,
                    "euvd_exploited": bool(snap.get("euvd_exploited")),
                    "euvd_score": euvd_score_f,
                }
        if preserved_euvd:
            sources["euvd_records"] = preserved_euvd
            sources["sources"]["euvd"] = True


def _restore_post_populate_snapshots(
    db: Any,
    re_enriched_id: str,
    stored_snaps: List[Dict[str, Any]],
    *,
    epss_local_present: bool,
    no_epss: bool,
    ml_enabled: bool,
) -> None:
    """Restore preserved CVSS/advisory/EPSS/Pre-KEV snapshot columns guarded by live schema inspection."""
    table_exists_fn = _cmd_attr("_table_exists", _table_exists)
    table_cols_fn = _cmd_attr("_table_columns", _table_columns)
    if not stored_snaps or not table_exists_fn(db.conn, "enrichment_snapshots"):
        return

    post_snap_cols = table_cols_fn(db.conn, "enrichment_snapshots")
    post_query_cols = [
        col
        for col in (
            "cvss_provenance",
            "ghsa_ids_json",
            "osv_ids_json",
            "in_kev",
            "epss_date",
            "epss_model_version",
            "epss_delta_7d",
            "epss_delta_30d",
            "epss_slope",
            "pre_kev_score",
            "pre_kev_prob",
            "pre_kev_model_version",
            "pre_kev_flag",
            "pre_kev_reasons_json",
        )
        if col in post_snap_cols
    ]
    if not post_query_cols:
        return

    post_select_sql = (
        f"SELECT {', '.join(post_query_cols)} "
        "FROM enrichment_snapshots WHERE run_id = ? AND UPPER(cve_id) = ?"
    )
    for snap in stored_snaps:
        cve_u = str(snap["cve_id"]).strip().upper()
        cur_snap = db.execute(post_select_sql, [re_enriched_id, cve_u]).fetchone()
        if cur_snap is None:
            continue
        cur_map = dict(zip(post_query_cols, cur_snap))
        cur_prov = cur_map.get("cvss_provenance")
        cur_ghsa = cur_map.get("ghsa_ids_json")
        cur_osv = cur_map.get("osv_ids_json")
        cur_in_kev = cur_map.get("in_kev")
        cur_epss_date = cur_map.get("epss_date")
        cur_epss_mv = cur_map.get("epss_model_version")
        cur_d7 = cur_map.get("epss_delta_7d")
        cur_d30 = cur_map.get("epss_delta_30d")
        cur_slope = cur_map.get("epss_slope")
        cur_pk_score = cur_map.get("pre_kev_score")
        cur_pk_prob = cur_map.get("pre_kev_prob")
        cur_pk_mv = cur_map.get("pre_kev_model_version")
        cur_pk_flag = cur_map.get("pre_kev_flag")
        cur_pk_reasons = cur_map.get("pre_kev_reasons_json")

        set_clauses: List[str] = []
        set_params: List[Any] = []

        stored_cvss = _finite_float(snap.get("cvss_score"))
        stored_prov = snap.get("cvss_provenance")
        if (
            "cvss_score" in post_snap_cols
            and "cvss_provenance" in post_snap_cols
            and stored_prov in ("NVD", "CNA", "GHSA", "OSV")
            and stored_cvss is not None
            and str(cur_prov or "").strip().lower() in ("", "missing")
        ):
            set_clauses.append("cvss_score = ?")
            set_params.append(stored_cvss)
            if "cvss_vector" in post_snap_cols:
                set_clauses.append("cvss_vector = ?")
                set_params.append(snap.get("cvss_vector"))
            if "cvss_version" in post_snap_cols:
                set_clauses.append("cvss_version = ?")
                set_params.append(snap.get("cvss_version"))
            set_clauses.append("cvss_provenance = ?")
            set_params.append(stored_prov)

        stored_ghsa = snap.get("ghsa_ids_json")
        if (
            "ghsa_ids_json" in post_snap_cols
            and stored_ghsa
            and str(stored_ghsa).strip() not in ("", "[]")
            and str(cur_ghsa or "").strip() in ("", "[]")
        ):
            set_clauses.append("ghsa_ids_json = ?")
            set_params.append(stored_ghsa)

        stored_osv = snap.get("osv_ids_json")
        if (
            "osv_ids_json" in post_snap_cols
            and stored_osv
            and str(stored_osv).strip() not in ("", "[]")
            and str(cur_osv or "").strip() in ("", "[]")
        ):
            set_clauses.append("osv_ids_json = ?")
            set_params.append(stored_osv)

        if not no_epss:
            stored_epss_date = snap.get("epss_date")
            if (
                "epss_date" in post_snap_cols
                and not epss_local_present
                and stored_epss_date
                and str(stored_epss_date).strip()
                and not str(cur_epss_date or "").strip()
            ):
                set_clauses.append("epss_date = ?")
                set_params.append(stored_epss_date)

            stored_epss_mv = snap.get("epss_model_version")
            if (
                "epss_model_version" in post_snap_cols
                and not epss_local_present
                and stored_epss_mv
                and str(stored_epss_mv).strip()
                and (not str(cur_epss_mv or "").strip() or str(cur_epss_mv) != str(stored_epss_mv))
            ):
                set_clauses.append("epss_model_version = ?")
                set_params.append(stored_epss_mv)

            stored_d7 = _finite_float(snap.get("epss_delta_7d"))
            cur_d7_f = _finite_float(cur_d7)
            if (
                "epss_delta_7d" in post_snap_cols
                and stored_d7 is not None
                and (
                    cur_d7_f is None
                    or (not epss_local_present and cur_d7_f == 0.0 and stored_d7 != 0.0)
                )
            ):
                set_clauses.append("epss_delta_7d = ?")
                set_params.append(stored_d7)
            stored_d30 = _finite_float(snap.get("epss_delta_30d"))
            cur_d30_f = _finite_float(cur_d30)
            if (
                "epss_delta_30d" in post_snap_cols
                and stored_d30 is not None
                and (
                    cur_d30_f is None
                    or (not epss_local_present and cur_d30_f == 0.0 and stored_d30 != 0.0)
                )
            ):
                set_clauses.append("epss_delta_30d = ?")
                set_params.append(stored_d30)
            stored_slope = _finite_float(snap.get("epss_slope"))
            cur_slope_f = _finite_float(cur_slope)
            if (
                "epss_slope" in post_snap_cols
                and stored_slope is not None
                and (
                    cur_slope_f is None
                    or (not epss_local_present and cur_slope_f == 0.0 and stored_slope != 0.0)
                )
            ):
                set_clauses.append("epss_slope = ?")
                set_params.append(stored_slope)

            if ml_enabled and not bool(cur_in_kev):
                stored_pk_score = _finite_float(snap.get("pre_kev_score"))
                stored_pk_prob = _finite_float(snap.get("pre_kev_prob"))
                cur_pk_score_f = _finite_float(cur_pk_score)
                cur_pk_prob_f = _finite_float(cur_pk_prob)
                stored_pk_mv = snap.get("pre_kev_model_version")
                stored_pk_flag = bool(snap.get("pre_kev_flag"))
                stored_pk_reasons = snap.get("pre_kev_reasons_json")
                restored_pk = False
                if (
                    "pre_kev_flag" in post_snap_cols
                    and not epss_local_present
                    and stored_pk_flag
                    and not bool(cur_pk_flag)
                ):
                    set_clauses.append("pre_kev_flag = ?")
                    set_params.append(True)
                    restored_pk = True
                    if "pre_kev_score" in post_snap_cols and stored_pk_score is not None:
                        set_clauses.append("pre_kev_score = ?")
                        set_params.append(stored_pk_score)
                        cur_pk_score_f = stored_pk_score
                    if "pre_kev_prob" in post_snap_cols and stored_pk_prob is not None:
                        set_clauses.append("pre_kev_prob = ?")
                        set_params.append(stored_pk_prob)
                        cur_pk_prob_f = stored_pk_prob
                    if (
                        "pre_kev_model_version" in post_snap_cols
                        and stored_pk_mv
                        and str(stored_pk_mv).strip()
                    ):
                        set_clauses.append("pre_kev_model_version = ?")
                        set_params.append(stored_pk_mv)
                        cur_pk_mv = stored_pk_mv
                    if (
                        "pre_kev_reasons_json" in post_snap_cols
                        and stored_pk_reasons
                        and str(stored_pk_reasons).strip() not in ("", "[]")
                    ):
                        merged_reasons = _merge_preserved_pre_kev_reasons(
                            stored_pk_reasons, cur_pk_reasons
                        )
                        set_clauses.append("pre_kev_reasons_json = ?")
                        set_params.append(merged_reasons)
                        cur_pk_reasons = merged_reasons
                if not restored_pk:
                    if (
                        "pre_kev_score" in post_snap_cols
                        and cur_pk_score_f is None
                        and stored_pk_score is not None
                    ):
                        set_clauses.append("pre_kev_score = ?")
                        set_params.append(stored_pk_score)
                        if (
                            "pre_kev_flag" in post_snap_cols
                            and stored_pk_flag
                            and not bool(cur_pk_flag)
                        ):
                            set_clauses.append("pre_kev_flag = ?")
                            set_params.append(True)
                    if (
                        "pre_kev_prob" in post_snap_cols
                        and cur_pk_prob_f is None
                        and stored_pk_prob is not None
                    ):
                        set_clauses.append("pre_kev_prob = ?")
                        set_params.append(stored_pk_prob)
                    if (
                        "pre_kev_model_version" in post_snap_cols
                        and stored_pk_mv
                        and str(stored_pk_mv).strip()
                        and not str(cur_pk_mv or "").strip()
                    ):
                        set_clauses.append("pre_kev_model_version = ?")
                        set_params.append(stored_pk_mv)
                    if (
                        "pre_kev_reasons_json" in post_snap_cols
                        and stored_pk_reasons
                        and str(stored_pk_reasons).strip() not in ("", "[]")
                        and str(cur_pk_reasons or "").strip() in ("", "[]")
                    ):
                        set_clauses.append("pre_kev_reasons_json = ?")
                        set_params.append(stored_pk_reasons)

        if set_clauses:
            set_params.extend([re_enriched_id, cve_u])
            db.execute(
                f"UPDATE enrichment_snapshots SET {', '.join(set_clauses)} WHERE run_id = ? AND UPPER(cve_id) = ?",
                set_params,
            )


def _run_diff_re_enrich(
    *,
    args: Any,
    runtime: Any,
    ctx: Any,
    pfh: Any,
    base_arg: Optional[str],
    target_arg: Optional[str],
    decisions_reg: Any,
    decisions_sha: Optional[str],
    verify_handoffs: Optional[List[str]],
    handoff_signing_val: Optional[str],
) -> Any:
    """Execute read-only temporary-copy --re-enrich diff flow and return DiffReport."""
    make_offline_fn = _cmd_attr("_make_offline_re_enrich_args", _make_offline_re_enrich_args)
    prevalidate_src_fn = _cmd_attr("_prevalidate_duckdb_source_args", _prevalidate_duckdb_source_args)
    apply_ml_fn = _cmd_attr("_apply_ml_mode_override", _apply_ml_mode_override)
    apply_ml_ctx_fn = _cmd_attr("_apply_ml_mode_to_ctx", _apply_ml_mode_to_ctx)
    auth_db_fn = _cmd_attr("_authorize_existing_db_path", _authorize_existing_db_path)
    copy_temp_fn = _cmd_attr("_copy_db_to_temp_for_re_enrich", _copy_db_to_temp_for_re_enrich)
    db_cls = _cmd_attr("VppDatabase", VppDatabase)
    resolve_ids_fn = _cmd_attr("resolve_re_enrich_run_ids", resolve_re_enrich_run_ids)
    clone_run_fn = _cmd_attr("clone_run_for_re_enrichment", clone_run_for_re_enrichment)
    load_sources_fn = _cmd_attr("_load_duckdb_sources", _load_duckdb_sources)
    collect_cves_fn = _cmd_attr("_collect_run_cves_and_purls", _collect_run_cves_and_purls)
    populate_fn = _cmd_attr("populate_enrichment_snapshots", populate_enrichment_snapshots)
    build_ctx_fn = _cmd_attr("_build_v2_ctx", _build_v2_ctx)
    call_pipe_fn = _cmd_attr("_call_v2_duckdb_pipeline", _call_v2_duckdb_pipeline)
    re_eval_fn = _cmd_attr("_re_evaluate_stored_triage_assumptions", _re_evaluate_stored_triage_assumptions)
    diff_engine_cls = _cmd_attr("DiffEngine", DiffEngine)
    table_cols_fn = _cmd_attr("_table_columns", _table_columns)
    table_exists_fn = _cmd_attr("_table_exists", _table_exists)

    prevalidate_src_fn(ctx, make_offline_fn(args), runtime)
    eff_bundle, eff_ml_mode = apply_ml_fn(runtime.config_bundle, args)
    re_ctx = apply_ml_ctx_fn(ctx, eff_bundle)
    db_path = auth_db_fn(pfh, args.db, read_only=True)
    with tempfile.TemporaryDirectory(prefix="vpp-re-enrich-") as tmp_str:
        temp_db_path = copy_temp_fn(pfh, db_path, Path(tmp_str))
        try:
            db_ctx = db_cls(temp_db_path)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
        with db_ctx as db:
            try:
                base_id, target_source_id = resolve_ids_fn(db, base_arg, target_arg)
            except (ValueError, duckdb.Error) as exc:
                raise VppError(str(exc), exit_code=1) from exc

            run_cols = table_cols_fn(db.conn, "runs")
            profile_expr = "profile" if "profile" in run_cols else "NULL"
            intel_meta_expr = (
                "intel_metadata_json" if "intel_metadata_json" in run_cols else "NULL"
            )
            stored_row = db.execute(
                f"SELECT {profile_expr}, {intel_meta_expr} FROM runs WHERE run_id = ?",
                [target_source_id],
            ).fetchone()
            stored_profile = str(stored_row[0]) if (stored_row and stored_row[0]) else None
            try:
                stored_intel_meta = json.loads(stored_row[1]) if (stored_row and stored_row[1]) else {}
            except Exception:
                stored_intel_meta = {}
            if not isinstance(stored_intel_meta, dict):
                stored_intel_meta = {}
            effective_profile = getattr(args, "profile", None) or stored_profile or "default"

            snap_cols = table_cols_fn(db.conn, "enrichment_snapshots")
            base_snap_cols = (
                "cve_id",
                "cvss_score",
                "cvss_vector",
                "cvss_version",
                "cvss_provenance",
                "epss_score",
                "epss_percentile",
                "in_kev",
                "kev_date_added",
                "kev_due_date",
                "kev_ransomware",
                "kev_required_action",
                "verified_exploit",
                "exploit_refs_json",
                "ghsa_ids_json",
                "osv_ids_json",
            )
            select_snap_cols = [c for c in base_snap_cols if c in snap_cols]
            for opt_col in (
                "epss_date",
                "epss_model_version",
                "pre_kev_flag",
                "pre_kev_score",
                "pre_kev_prob",
                "pre_kev_model_version",
                "pre_kev_reasons_json",
                "epss_delta_7d",
                "epss_delta_30d",
                "epss_slope",
                "in_vulncheck_kev",
                "vulncheck_ransomware",
                "euvd_id",
                "euvd_exploited",
                "euvd_score",
            ):
                if opt_col in snap_cols:
                    select_snap_cols.append(opt_col)

            stored_snaps: List[Dict[str, Any]] = []
            if table_exists_fn(db.conn, "enrichment_snapshots") and "cve_id" in snap_cols:
                cur_snaps = db.execute(
                    f"SELECT {', '.join(select_snap_cols)} FROM enrichment_snapshots WHERE run_id = ?",
                    [target_source_id],
                )
                snap_col_names = [d[0] for d in cur_snaps.description]
                stored_snaps = [dict(zip(snap_col_names, r)) for r in cur_snaps.fetchall()]

            re_enriched_id = f"{target_source_id}__re_enriched_{uuid4().hex[:8]}"
            clone_run_fn(
                db,
                target_source_id,
                re_enriched_id,
                baseline_run_id=base_id,
                decisions_sha256=decisions_sha,
                profile=effective_profile,
            )

            offline_args = make_offline_fn(args)
            try:
                sources = load_sources_fn(re_ctx, db, re_enriched_id, offline_args, runtime)
            except VppError:
                raise
            except Exception as exc:
                raise VppError(
                    f"Failed to load local threat-intel caches for --re-enrich: {exc}",
                    exit_code=1,
                ) from exc

            kev_cache_path, _, _ = runtime.feed_cache.resolve("kev")
            epss_cache_path, _, _ = runtime.feed_cache.resolve("epss")
            edb_cache_path, _, _ = runtime.feed_cache.resolve("exploit_db")
            kev_local_present = bool(getattr(args, "kev_feed", None)) or os.path.lexists(str(kev_cache_path))
            epss_local_present = bool(getattr(args, "epss_feed", None)) or os.path.lexists(str(epss_cache_path))
            edb_local_present = bool(getattr(args, "exploit_db", None)) or os.path.lexists(str(edb_cache_path))
            no_kev = bool(getattr(args, "no_kev", False))
            no_epss = bool(getattr(args, "no_epss", False))
            no_exploit = bool(getattr(args, "no_exploit", False))
            vc_cache_obj = sources.get("vulncheck_euvd_cache")
            vc_cache_meta = (
                vc_cache_obj.metadata()
                if vc_cache_obj is not None and hasattr(vc_cache_obj, "metadata")
                else {}
            )
            vc_local_present = (
                bool(getattr(args, "vulncheck_kev", None))
                or bool(sources.get("vulncheck_records"))
                or int(vc_cache_meta.get("vulncheck_kev_count") or 0) > 0
            )
            euvd_local_present = (
                bool(getattr(args, "euvd", None))
                or bool(sources.get("euvd_records"))
                or int(vc_cache_meta.get("euvd_count") or 0) > 0
            )

            _preserve_stored_feed_sources(
                stored_snaps,
                stored_intel_meta,
                sources,
                kev_local_present=kev_local_present,
                epss_local_present=epss_local_present,
                edb_local_present=edb_local_present,
                vc_local_present=vc_local_present,
                euvd_local_present=euvd_local_present,
                no_kev=no_kev,
                no_epss=no_epss,
                no_exploit=no_exploit,
            )

            cves, purls = collect_cves_fn(db, re_enriched_id)
            for snap in stored_snaps:
                scve = snap.get("cve_id")
                if isinstance(scve, str) and _CVE_RE.match(scve.strip()):
                    cves.add(scve.strip().upper())

            sources["ml_policy"] = getattr(eff_bundle, "ml_policy", None)
            populate_fn(
                db, re_enriched_id, re_ctx, sources, target_cves=cves, target_purls=purls
            )

            ml_enabled = str(eff_ml_mode or "").strip().lower() != "off"
            _restore_post_populate_snapshots(
                db,
                re_enriched_id,
                stored_snaps,
                epss_local_present=epss_local_present,
                no_epss=no_epss,
                ml_enabled=ml_enabled,
            )

            v2_ctx = build_ctx_fn(re_ctx, db=db, run_id=re_enriched_id, decisions_registry=decisions_reg)
            call_pipe_fn(
                v2_ctx,
                bundle=eff_bundle,
                profile=effective_profile,
                decisions_registry=decisions_reg,
                ml_mode=eff_ml_mode,
            )
            if decisions_reg is None:
                v2_ledger = getattr(getattr(v2_ctx, "services", None), "ledger", None)
                try:
                    import inspect as _inspect
                    re_params = _inspect.signature(re_eval_fn).parameters
                    if "ledger" in re_params:
                        re_eval_fn(db, target_source_id, re_enriched_id, ledger=v2_ledger)
                    else:
                        re_eval_fn(db, target_source_id, re_enriched_id)
                except (TypeError, ValueError):
                    re_eval_fn(db, target_source_id, re_enriched_id)

            try:
                return diff_engine_cls(db, decisions_registry=decisions_reg).compare(
                    base_id,
                    re_enriched_id,
                    persist=False,
                    verify_handoffs=verify_handoffs,
                    handoff_hmac_key=handoff_signing_val,
                    auto_verify_recorded_handoffs=(not bool(verify_handoffs)),
                    pfh=pfh,
                )
            except (ValueError, FilePathError, FilePermissionError, OSError, duckdb.Error) as exc:
                raise VppError(str(exc), exit_code=1) from exc
