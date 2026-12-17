# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Offline feed loading and legacy-safe snapshot reconciliation helpers for MCP re-enrich diff."""

from __future__ import annotations

from hashlib import sha256
import io
import json
import math
import os
from typing import Any, Dict, List, Optional, Set, Tuple

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.mcp.handlers.common import _read_bounded_bytes
from vulnparse_pin.storage.repositories import _table_columns, _table_exists


def _finite_float_or_none(value: Any) -> Optional[float]:
    """Return a finite float or None (rejecting bool, NaN, Inf, and non-numeric values)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _merge_preserved_pre_kev_reasons(stored_raw: Any, cur_raw: Any) -> str:
    """Merge stored Pre-KEV reasons with fresh VulnCheck/EUVD corroboration tags without dropping either."""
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


def load_offline_re_enrich_sources(
    *,
    paths: Any,
    bundle: Any,
    cache_pfh: PermFileHandler,
    feed_cache: Any,
    v2_ctx: RunContext,
    cves: Set[str],
    stored_snaps: List[Dict[str, Any]],
    stored_intel_meta: Dict[str, Any],
) -> Tuple[Dict[str, Any], bool]:
    """Load strictly offline local threat-intel caches and preserve stored snapshot intel when absent."""
    from vulnparse_pin.utils.enricher import (
        MAX_DECOMPRESSED_FEED_BYTES,
        MAX_REMOTE_FEED_BYTES,
        _normalize_ransomware_flag,
        _parse_epss_csv_stream,
        _parse_kev_payload,
    )
    from vulnparse_pin.utils.exploit_enrichment_service import _parse_exploit_csv
    from vulnparse_pin.utils.feed_cache import BoundedDecompressStream
    from vulnparse_pin.utils.vulncheck_euvd import (
        DEFAULT_CACHE_FILENAME as _VC_EUVD_CACHE_FILENAME,
        VulnCheckEuvdCache,
    )

    kev_cache_path, _, _ = feed_cache.resolve("kev")
    kev_data: Any = {}
    kev_local_present = False
    if os.path.lexists(str(kev_cache_path)):
        feed_cache.verify_feed_checksum_ro("kev")
        kev_max_bytes = min(int(MAX_REMOTE_FEED_BYTES), int(MAX_DECOMPRESSED_FEED_BYTES))
        with cache_pfh.open_for_read(kev_cache_path, mode="rb", label="Local KEV Cache", log=False) as fh:
            raw_kev = _read_bounded_bytes(
                fh,
                max_bytes=kev_max_bytes,
                label="Local KEV Cache",
            )
        parsed_kev = json.loads(raw_kev.decode("utf-8"))
        if not isinstance(parsed_kev, dict):
            raise RuntimeError("Local KEV JSON must be an object at top-level.")
        kev_data, _ = _parse_kev_payload(parsed_kev, target_cves=cves or None)
        kev_data.source_sha256 = sha256(raw_kev).hexdigest()
        kev_local_present = True
    elif kev_cache_path.parent.exists() and any(
        kev_cache_path.parent.glob(f"{kev_cache_path.name}.tampered.*")
    ):
        raise VppError(
            f"Refusing to continue: quarantined tampered KEV cache detected in {kev_cache_path.parent}. Re-sync a verified feed.",
            exit_code=1,
        )

    epss_cache_path, _, _ = feed_cache.resolve("epss")
    epss_data: Any = {}
    epss_local_present = False
    if os.path.lexists(str(epss_cache_path)):
        feed_cache.verify_feed_checksum_ro("epss")
        epss_sha = feed_cache.compute_checksum("epss")
        with cache_pfh.open_for_read(
            epss_cache_path, mode="rb", label="EPSS Cache (.csv)", log=False
        ) as raw_fh:
            bounded_epss = BoundedDecompressStream(
                raw_fh,
                max_bytes=int(MAX_DECOMPRESSED_FEED_BYTES),
                label="EPSS Cache (.csv)",
            )
            with io.TextIOWrapper(bounded_epss, encoding="utf-8", newline="") as fh:
                epss_data, _ = _parse_epss_csv_stream(fh, target_cves=cves or None)
        epss_data.source_sha256 = epss_sha
        epss_local_present = True
    elif epss_cache_path.parent.exists() and any(
        epss_cache_path.parent.glob(f"{epss_cache_path.name}.tampered.*")
    ):
        raise VppError(
            f"Refusing to continue: quarantined tampered EPSS cache detected in {epss_cache_path.parent}. Re-sync a verified feed.",
            exit_code=1,
        )

    edb_cache_path, _, _ = feed_cache.resolve("exploit_db")
    exploit_data: Dict[str, Any] = {}
    edb_local_present = False
    if os.path.lexists(str(edb_cache_path)):
        feed_cache.verify_feed_checksum_ro("exploit_db")
        exploit_data = _parse_exploit_csv(v2_ctx, edb_cache_path)
        edb_local_present = True
    elif edb_cache_path.parent.exists() and any(
        edb_cache_path.parent.glob(f"{edb_cache_path.name}.tampered.*")
    ):
        raise VppError(
            f"Refusing to continue: quarantined tampered Exploit-DB cache detected in {edb_cache_path.parent}. Re-sync a verified feed.",
            exit_code=1,
        )

    vulncheck_euvd_cache: Optional[Any] = None
    vc_local_present = False
    euvd_local_present = False
    vc_cache_path = paths.cache_dir / _VC_EUVD_CACHE_FILENAME
    has_vc_cache_or_sidecar = (
        os.path.lexists(str(vc_cache_path))
        or os.path.lexists(f"{vc_cache_path}.sig.json")
        or any(os.path.lexists(f"{vc_cache_path}{sfx}") for sfx in ("-wal", "-shm", "-journal"))
    )
    if has_vc_cache_or_sidecar:
        try:
            vulncheck_euvd_cache = VulnCheckEuvdCache(
                cache_dir=paths.cache_dir,
                pfh=cache_pfh,
                create_if_missing=False,
            )
            vc_meta = vulncheck_euvd_cache.metadata()
            vc_local_present = int(vc_meta.get("vulncheck_kev_count") or 0) > 0
            euvd_local_present = int(vc_meta.get("euvd_count") or 0) > 0
        except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(
                f"Local VulnCheck/EUVD SQLite cache integrity or load failure ({vc_cache_path}): {exc}",
                exit_code=1,
            ) from exc

    enrich_cfg = (
        bundle.global_config.get("enrichment", {})
        if isinstance(bundle.global_config, dict)
        else {}
    )
    confidence_policy = enrich_cfg.get("confidence") if isinstance(enrich_cfg, dict) else None
    sources: Dict[str, Any] = {
        "nvd_cache": None,
        "nvd_status": stored_intel_meta.get("nvd_status") or "Offline (Preserved)",
        "kev_data": kev_data,
        "epss_data": epss_data,
        "exploit_data": exploit_data,
        "ghsa_source": None,
        "osv_source": None,
        "vulncheck_records": None,
        "euvd_records": None,
        "vulncheck_euvd_cache": vulncheck_euvd_cache,
        "confidence_policy": confidence_policy,
        "ml_policy": getattr(bundle, "ml_policy", None),
        "sources": {
            "nvd": stored_intel_meta.get("nvd_status") or "Offline (Preserved)",
            "kev": bool(kev_data),
            "kev_catalog_version": getattr(kev_data, "catalog_version", None),
            "kev_date_released": getattr(kev_data, "date_released", None),
            "kev_sha256": getattr(kev_data, "source_sha256", None),
            "epss": bool(epss_data),
            "epss_model_version": getattr(epss_data, "model_version", None),
            "epss_score_date": getattr(epss_data, "score_date", None),
            "epss_sha256": getattr(epss_data, "source_sha256", None),
            "exploitdb": bool(exploit_data),
            "ghsa": bool(stored_intel_meta.get("ghsa_enabled", False)),
            "osv": bool(stored_intel_meta.get("osv_enabled", False)),
            "vulncheck_kev": vc_local_present,
            "euvd": euvd_local_present,
        },
    }

    if stored_snaps:
        if not kev_local_present:
            preserved_kev: Dict[str, Dict[str, Any]] = {}
            for snap in stored_snaps:
                if bool(snap.get("in_kev")):
                    cve_u = str(snap["cve_id"]).strip().upper()
                    preserved_kev[cve_u] = {
                        "cve_id": cve_u,
                        "date_added": snap.get("kev_date_added"),
                        "due_date": snap.get("kev_due_date"),
                        "known_ransomware": _normalize_ransomware_flag(snap.get("kev_ransomware")),
                        "required_action": snap.get("kev_required_action"),
                    }
            if preserved_kev:
                sources["kev_data"] = preserved_kev
                sources["sources"]["kev"] = True
                for mk in ("kev_catalog_version", "kev_date_released", "kev_sha256"):
                    if not sources["sources"].get(mk) and stored_intel_meta.get(mk):
                        sources["sources"][mk] = stored_intel_meta.get(mk)

        if not epss_local_present:
            preserved_epss: Dict[str, Dict[str, Any]] = {}
            stored_epss_model_ver: Optional[str] = None
            stored_epss_date: Optional[str] = None
            for snap in stored_snaps:
                if snap.get("epss_score") is not None:
                    cve_u = str(snap["cve_id"]).strip().upper()
                    epss_rec: Dict[str, Any] = {
                        "epss_score": snap["epss_score"],
                        "epss_percentile": snap.get("epss_percentile"),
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

        if not edb_local_present:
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
                vc_ransomware = _normalize_ransomware_flag(snap.get("vulncheck_ransomware"))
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
                if (
                    has_euvd_id
                    or bool(snap.get("euvd_exploited"))
                    or snap.get("euvd_score") is not None
                ):
                    cve_u = str(snap["cve_id"]).strip().upper()
                    preserved_euvd[cve_u] = {
                        "euvd_id": raw_euvd_id,
                        "euvd_exploited": bool(snap.get("euvd_exploited")),
                        "euvd_score": snap.get("euvd_score"),
                    }
            if preserved_euvd:
                sources["euvd_records"] = preserved_euvd
                sources["sources"]["euvd"] = True

    return sources, epss_local_present


def reconcile_post_enrichment_snapshots(
    db: Any,
    re_id: str,
    stored_snaps: List[Dict[str, Any]],
    *,
    epss_local_present: bool,
    ml_enabled: bool = True,
) -> None:
    """Restore preserved CVSS/advisory/EPSS/Pre-KEV fields post-enrichment with legacy schema guards (R4-14)."""
    table_exists_fn = _tools_attr("_table_exists", _table_exists)
    table_cols_fn = _tools_attr("_table_columns", _table_columns)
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
        cur_snap = db.execute(post_select_sql, [re_id, cve_u]).fetchone()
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

        stored_cvss = snap.get("cvss_score")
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

        stored_d7 = _finite_float_or_none(snap.get("epss_delta_7d"))
        cur_d7_f = _finite_float_or_none(cur_d7)
        if (
            "epss_delta_7d" in post_snap_cols
            and stored_d7 is not None
            and (
                cur_d7 is None
                or (not epss_local_present and cur_d7_f == 0.0 and stored_d7 != 0.0)
            )
        ):
            set_clauses.append("epss_delta_7d = ?")
            set_params.append(stored_d7)
        stored_d30 = _finite_float_or_none(snap.get("epss_delta_30d"))
        cur_d30_f = _finite_float_or_none(cur_d30)
        if (
            "epss_delta_30d" in post_snap_cols
            and stored_d30 is not None
            and (
                cur_d30 is None
                or (not epss_local_present and cur_d30_f == 0.0 and stored_d30 != 0.0)
            )
        ):
            set_clauses.append("epss_delta_30d = ?")
            set_params.append(stored_d30)
        stored_slope = _finite_float_or_none(snap.get("epss_slope"))
        cur_slope_f = _finite_float_or_none(cur_slope)
        if (
            "epss_slope" in post_snap_cols
            and stored_slope is not None
            and (
                cur_slope is None
                or (not epss_local_present and cur_slope_f == 0.0 and stored_slope != 0.0)
            )
        ):
            set_clauses.append("epss_slope = ?")
            set_params.append(stored_slope)

        if ml_enabled and not bool(cur_in_kev):
            stored_pk_score = _finite_float_or_none(snap.get("pre_kev_score"))
            stored_pk_prob = _finite_float_or_none(snap.get("pre_kev_prob"))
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
                    cur_pk_score = stored_pk_score
                if "pre_kev_prob" in post_snap_cols and stored_pk_prob is not None:
                    set_clauses.append("pre_kev_prob = ?")
                    set_params.append(stored_pk_prob)
                    cur_pk_prob = stored_pk_prob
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
                    and cur_pk_score is None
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
                    and cur_pk_prob is None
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
            set_params.extend([re_id, cve_u])
            db.execute(
                f"UPDATE enrichment_snapshots SET {', '.join(set_clauses)} WHERE run_id = ? AND UPPER(cve_id) = ?",
                set_params,
            )
