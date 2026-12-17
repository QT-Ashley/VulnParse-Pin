# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import dataclass
import concurrent.futures as cf
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from vulnparse_pin.core.classes.dataclass import ScanResult, RunContext
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.utils.enricher import (
    _extract_advisory_cve_ids,
    _extract_advisory_ids,
    _get_stats,
    _is_valid_cve_id,
    _normalize_confidence_policy,
    _parse_bounded_prob,
    _score_confidence_from_sources,
    enrich_scan_results,
    normalize_ransomware_flag,
    resolve_cvss_with_provenance,
    update_enrichment_status,
)
from vulnparse_pin.utils.exploit_enrichment_service import (
    apply_heuristic_exploit_tags_batch,
    enrich_exploit_availability,
    is_heuristic_exploit_mention,
)
from vulnparse_pin.app.enrichment_source_loader import (
    EnrichmentSourceLoader,
    EnrichmentSourcePlan,
    EnrichmentSourceResult,
)
from vulnparse_pin.app.enrichment_handoff import EnrichmentHandoffBuilder


@dataclass(frozen=True)
class EnrichmentPipelineState:
    scan_result: ScanResult
    sources: dict
    nvd_status: str


@dataclass(frozen=True)
class EnrichmentApplyResult:
    scan_result: ScanResult
    stats_summary: dict


class EnrichmentApplicator:
    """
    Stage 2 seam boundary: applies loaded enrichment sources to findings.
    """

    @staticmethod
    def apply(
        args,
        ctx: RunContext,
        scan_result: ScanResult,
        source_result: EnrichmentSourceResult,
        *,
        nvd_cache,
        confidence_policy: dict | None = None,
    ) -> EnrichmentApplyResult:
        logger = ctx.logger
        kev_data = source_result.kev_data
        epss_data = source_result.epss_data
        exploit_data = source_result.exploit_data
        ghsa_data = source_result.ghsa_data
        ghsa_package_data = source_result.ghsa_package_data
        osv_data = getattr(source_result, "osv_data", None)
        osv_package_data = getattr(source_result, "osv_package_data", None)
        run_stats = _get_stats(ctx)

        logger.phase("Exploit Enrichment")
        if (not args.no_exploit) and exploit_data:
            from vulnparse_pin.utils.banner import print_section_header

            print_section_header("Exploit Enrichment Results")

            # Parallel exploit enrichment with batch logging
            asset_stats: List[Dict[str, int]] = []
            num_assets = len(scan_result.assets)

            # Use parallel processing for large asset counts
            if num_assets > 10:
                max_workers = min(8, num_assets)
                logger.print_info(
                    f"Enriching {num_assets:,} assets in parallel (workers={max_workers})...",
                    label="Exploit Enrichment",
                )

                def enrich_asset(asset):
                    enriched, asset_stat = enrich_exploit_availability(ctx, asset.findings, exploit_data, asset.asset_id)
                    return asset, enriched, asset_stat

                with cf.ThreadPoolExecutor(max_workers=max_workers) as executor:
                    futures = {executor.submit(enrich_asset, asset): asset for asset in scan_result.assets}

                    for future in cf.as_completed(futures):
                        asset, enriched_findings, asset_stat = future.result()
                        asset.findings = enriched_findings
                        asset_stats.append(asset_stat)
            else:
                # Sequential processing for small asset counts
                for asset in scan_result.assets:
                    enriched_findings, asset_stat = enrich_exploit_availability(ctx, asset.findings, exploit_data, asset.asset_id)
                    asset.findings = enriched_findings
                    asset_stats.append(asset_stat)

            # Aggregate and log summary
            total_exploits = sum(s["exploit_found"] for s in asset_stats)
            total_no_exploit = sum(s["no_exploit"] for s in asset_stats)
            total_no_cves = sum(s["no_cves"] for s in asset_stats)
            total_kev_marked = sum(s["kev_marked"] for s in asset_stats)
            total_findings = sum(s["total_findings"] for s in asset_stats)

            logger.print_success(
                f"Exploit enrichment complete: {total_exploits:,} exploits found, "
                f"{total_no_exploit:,} not found, {total_no_cves:,} no CVEs, "
                f"{total_kev_marked:,} KEV-marked across {num_assets:,} assets ({total_findings:,} findings)",
                label="Enrichment",
            )

        apply_heuristic_exploit_tags_batch(ctx, scan_result)

        logger.phase("Enrichment Pipeline")
        kev_enabled = (not args.no_kev)
        epss_enabled = (not args.no_epss)
        nvd_enabled = (not args.no_nvd)
        if (
            (kev_enabled and kev_data is not None)
            or (epss_enabled and epss_data is not None)
            or (ghsa_data is not None)
            or (osv_data is not None)
            or nvd_enabled
        ):
            offline_mode = (
                bool(getattr(args, "offline", False))
                if hasattr(args, "offline")
                else (getattr(args, "kev_source", None) == "offline" and getattr(args, "epss_source", None) == "offline")
            )
            enrich_scan_results(
                ctx,
                scan_result,
                kev_data,
                epss_data,
                offline_mode=offline_mode,
                nvd_cache=nvd_cache,
                ghsa_data=ghsa_data,
                ghsa_package_data=ghsa_package_data,
                confidence_policy=confidence_policy,
                osv_data=osv_data,
                osv_package_data=osv_package_data,
            )
            logger.print_success("All enrichments Applied")

        for asset in scan_result.assets:
            for finding in asset.findings:
                update_enrichment_status(finding)

        stats_summary = {
            "kev_hits": run_stats.kev_hits,
            "kev_total": run_stats.total_cves,
            "epss_hits": (run_stats.total_cves - run_stats.epss_misses),
            "epss_total": run_stats.total_cves,
            "nvd_vectors": run_stats.cvss_vectors_assigned,
            "nvd_validated": run_stats.cvss_vectors_validated,
            "exploit_hits": run_stats.exploitdb_hits,
            "ghsa_auth_token_rejections": int(source_result.sources.get("ghsa_auth_token_rejections", 0) or 0),
        }

        return EnrichmentApplyResult(scan_result=scan_result, stats_summary=stats_summary)


def _resolve_duckdb_conn(db: Any) -> Any:
    for attr in ("conn", "connection", "_conn"):
        candidate = getattr(db, attr, None)
        if candidate is not None and hasattr(candidate, "execute"):
            return candidate
    if hasattr(db, "execute"):
        return db
    raise TypeError("Expected VppDatabase or DuckDB connection with execute().")


def _extract_source_value(sources: Any, *keys: str, default: Any = None) -> Any:
    if isinstance(sources, dict):
        for key in keys:
            if key in sources and sources[key] is not None:
                return sources[key]
        return default
    for key in keys:
        val = getattr(sources, key, None)
        if val is not None:
            return val
    return default


def _safe_extended_euvd_score(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f < 0.0 or f > 10.0:
        return None
    return 0.0 if f == 0.0 else f


def _coerce_bool_strict(val: Any, *, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val == 1:
            return True
        if val == 0:
            return False
        return default
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "y", "known"):
            return True
        if low in ("false", "0", "no", "n", "unknown"):
            return False
        return default
    return default


def _normalize_euvd_id_text(val: Any) -> Optional[str]:
    if not isinstance(val, str):
        return None
    cleaned = val.strip()
    if not cleaned:
        return None
    return cleaned.upper() if cleaned.lower().startswith("euvd-") else cleaned


def _extract_vulncheck_fields(rec: Any) -> Tuple[bool, bool]:
    if rec is None:
        return False, False
    if isinstance(rec, Mapping):
        in_vc = _coerce_bool_strict(rec.get("in_vulncheck_kev", True), default=True)
        ransom = _coerce_bool_strict(rec.get("vulncheck_ransomware", False), default=False)
        return in_vc, ransom
    in_vc = _coerce_bool_strict(getattr(rec, "in_vulncheck_kev", True), default=True)
    ransom = _coerce_bool_strict(getattr(rec, "vulncheck_ransomware", False), default=False)
    return in_vc, ransom


def _extract_euvd_fields(rec: Any) -> Tuple[Optional[str], bool, Optional[float]]:
    if rec is None:
        return None, False, None
    if isinstance(rec, Mapping):
        euvd_id = _normalize_euvd_id_text(rec.get("euvd_id"))
        exploited = _coerce_bool_strict(rec.get("euvd_exploited", False), default=False)
        score = _safe_extended_euvd_score(rec.get("euvd_score"))
        return euvd_id, exploited, score
    euvd_id = _normalize_euvd_id_text(getattr(rec, "euvd_id", None))
    exploited = _coerce_bool_strict(getattr(rec, "euvd_exploited", False), default=False)
    score = _safe_extended_euvd_score(getattr(rec, "euvd_score", None))
    return euvd_id, exploited, score


def populate_enrichment_snapshots(
    db: Any,
    run_id: str,
    ctx: RunContext,
    sources: Any,
    target_cves: Optional[Iterable[str]] = None,
    target_purls: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """
    Hydrate ONLY matched CVEs/PURLs from NVD, GHSA, OSV, EPSS v5, KEV, and Exploit-DB,
    compute unified CVSS provenance + confidence, and bulk-insert into `.vpp.db`'s
    `enrichment_snapshots` table (plus update `runs.intel_metadata_json`).
    """
    conn = _resolve_duckdb_conn(db)
    from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
    from vulnparse_pin.ml import PreKEVModel, compute_epss_velocity, resolve_ml_policy
    from vulnparse_pin.storage.repositories import _db_transaction, ensure_v21_schema
    from vulnparse_pin.utils.enricher import EPSSFeedCache

    ensure_v21_schema(conn)

    # 1. Resolve target CVEs from parameter or .vpp.db tables
    raw_cves: Set[str] = set()
    passed_list = list(target_cves) if target_cves is not None else []
    if passed_list:
        for c in passed_list:
            if isinstance(c, str) and _is_valid_cve_id(c):
                raw_cves.add(c.strip().upper())
    else:
        for query in (
            "SELECT DISTINCT cve_id FROM finding_cves WHERE run_id = ?",
            "SELECT DISTINCT primary_cve FROM findings WHERE run_id = ? AND primary_cve IS NOT NULL",
        ):
            try:
                for (cve_val,) in conn.execute(query, [run_id]).fetchall():
                    if isinstance(cve_val, str) and _is_valid_cve_id(cve_val):
                        raw_cves.add(cve_val.strip().upper())
            except Exception:
                continue

    # Resolve target PURLs from parameter or .vpp.db findings
    raw_purls: Set[str] = set()
    if target_purls is not None:
        for p in target_purls:
            if isinstance(p, str) and p.strip():
                raw_purls.add(p.strip())
    else:
        try:
            for (purl_val,) in conn.execute(
                "SELECT DISTINCT package_purl FROM findings WHERE run_id = ? AND package_purl IS NOT NULL",
                [run_id],
            ).fetchall():
                if isinstance(purl_val, str) and purl_val.strip():
                    raw_purls.add(purl_val.strip())
        except Exception:
            pass

    # Query negation-aware heuristic mention and PURLs from .vpp.db if available.
    # NOTE: Scanner-supplied CVSS is intentionally NOT aggregated per CVE here;
    # each finding resolves its own scanner_cvss_score/scanner_cvss_vector independently.
    heuristic_by_cve: Dict[str, bool] = {}
    purls_by_cve: Dict[str, Set[str]] = {}
    cwes_by_cve: Dict[str, Set[str]] = {}
    text_by_cve: Dict[str, str] = {}
    try:
        rows = conn.execute(
            """
            SELECT fc.cve_id, f.title, f.description, f.plugin_output, f.package_purl, f.cwes_json
            FROM finding_cves fc
            JOIN findings f ON f.run_id = fc.run_id AND f.finding_id = fc.finding_id
            WHERE fc.run_id = ?
            """,
            [run_id],
        ).fetchall()
        for cve_val, title, desc, plugin_out, purl_val, cwes_raw in rows:
            if not isinstance(cve_val, str) or not _is_valid_cve_id(cve_val):
                continue
            c_up = cve_val.strip().upper()
            if not heuristic_by_cve.get(c_up):
                combined_text = "\n".join(str(x) for x in (title, desc, plugin_out) if x)
                if is_heuristic_exploit_mention(combined_text):
                    heuristic_by_cve[c_up] = True
            if c_up not in text_by_cve:
                snippet = " ".join(str(x) for x in (title, desc) if x).strip()
                if snippet:
                    text_by_cve[c_up] = snippet[:512]
            if isinstance(purl_val, str) and purl_val.strip():
                purls_by_cve.setdefault(c_up, set()).add(purl_val.strip())
            if isinstance(cwes_raw, str) and cwes_raw != "[]":
                try:
                    parsed_cwes = json.loads(cwes_raw)
                    if isinstance(parsed_cwes, list):
                        for item in parsed_cwes:
                            if item:
                                cwes_by_cve.setdefault(c_up, set()).add(str(item).strip().upper())
                except Exception:
                    pass
    except Exception:
        pass

    # 2. Extract / normalize enrichment sources
    services = getattr(ctx, "services", None)
    nvd_cache = _extract_source_value(sources, "nvd_cache") or (
        getattr(services, "nvd_cache", None) if services is not None else None
    )
    if nvd_cache is not None and raw_cves and hasattr(nvd_cache, "_sqlite_hydrate_targets"):
        nvd_cache._sqlite_hydrate_targets(raw_cves)

    kev_data = _extract_source_value(sources, "kev_data", "kev") or {}
    epss_data = _extract_source_value(sources, "epss_data", "epss") or {}
    exploit_data = _extract_source_value(sources, "exploit_data", "exploitdb") or {}

    ghsa_source_obj = _extract_source_value(sources, "ghsa_source")
    ghsa_data = _extract_source_value(sources, "ghsa_data")
    if ghsa_data is None and ghsa_source_obj is not None and hasattr(ghsa_source_obj, "ghsa_by_cve"):
        if raw_cves and hasattr(ghsa_source_obj, "_sqlite_hydrate_targets"):
            ghsa_source_obj._sqlite_hydrate_targets(raw_cves)
        if raw_purls and hasattr(ghsa_source_obj, "_sqlite_hydrate_packages"):
            ghsa_source_obj._sqlite_hydrate_packages(target_purls=raw_purls)
        ghsa_data = ghsa_source_obj.ghsa_by_cve
    ghsa_data = ghsa_data or {}

    osv_source_obj = _extract_source_value(sources, "osv_source", "osv")
    if isinstance(osv_source_obj, dict) and not hasattr(osv_source_obj, "lookup_by_cve"):
        osv_data = _extract_source_value(sources, "osv_data") or osv_source_obj
        osv_source_obj = None
    else:
        osv_data = _extract_source_value(sources, "osv_data")
        if osv_data is None and osv_source_obj is not None and hasattr(osv_source_obj, "osv_by_cve"):
            if (raw_cves or raw_purls) and hasattr(osv_source_obj, "_sqlite_hydrate_targets"):
                osv_source_obj._sqlite_hydrate_targets(
                    target_cves=raw_cves or None,
                    target_purls=raw_purls or None,
                )
            osv_data = osv_source_obj.osv_by_cve
    osv_data = osv_data or {}

    confidence_policy = _normalize_confidence_policy(
        _extract_source_value(sources, "confidence_policy")
    )

    # Normalize KEV records & EPSS records
    kev_records: Dict[str, Dict[str, Any]] = {}
    if isinstance(getattr(kev_data, "records", None), dict):
        for c, rec in kev_data.records.items():
            kev_records[str(c).strip().upper()] = dict(rec)
    for c, v in (kev_data or {}).items():
        cu = str(c).strip().upper()
        if isinstance(v, dict):
            kev_records.setdefault(cu, dict(v))
        elif v:
            kev_records.setdefault(cu, {"cve_id": cu})

    source_summary = _extract_source_value(sources, "sources", default={}) or {}
    epss_scores: Dict[str, float] = {}
    epss_percentiles: Dict[str, Optional[float]] = {}
    epss_dates_by_cve: Dict[str, str] = {}
    epss_model_version = getattr(epss_data, "model_version", None) or source_summary.get("epss_model_version")
    epss_score_date = getattr(epss_data, "score_date", None) or source_summary.get("epss_score_date")
    if isinstance(getattr(epss_data, "percentiles", None), dict):
        for c, pct in epss_data.percentiles.items():
            pct_val = _parse_bounded_prob(pct, allow_percent=True)
            if pct_val is not None:
                epss_percentiles[str(c).strip().upper()] = pct_val
    for c, val in (epss_data or {}).items():
        cu = str(c).strip().upper()
        if isinstance(val, dict):
            s_raw = val.get("epss_score") if val.get("epss_score") is not None else val.get("epss")
            s_val = _parse_bounded_prob(s_raw, allow_percent=False)
            if s_val is not None:
                epss_scores[cu] = s_val
            p_raw = val.get("epss_percentile") if val.get("epss_percentile") is not None else val.get("percentile")
            p_val = _parse_bounded_prob(p_raw, allow_percent=True)
            if p_val is not None:
                epss_percentiles[cu] = p_val
            d_raw = val.get("epss_date") or val.get("score_date")
            if isinstance(d_raw, str) and d_raw.strip():
                epss_dates_by_cve[cu] = d_raw.strip()[:10]
        elif val is not None:
            s_val = _parse_bounded_prob(val, allow_percent=False)
            if s_val is not None:
                epss_scores[cu] = s_val

    # Gather EPSS trailing history from signed SQLite cache + prior DuckDB snapshots fallback
    epss_history_by_cve: Dict[str, List[Tuple[str, float, Optional[float]]]] = {}
    explicit_history = _extract_source_value(sources, "epss_history")
    if isinstance(explicit_history, dict):
        for c, items in explicit_history.items():
            if isinstance(items, list):
                epss_history_by_cve[str(c).strip().upper()] = list(items)

    epss_disabled = bool(_extract_source_value(sources, "epss_disabled", default=False))
    if raw_cves:
        if not epss_disabled:
            cache_dir = getattr(getattr(ctx, "paths", None), "cache_dir", None)
            if cache_dir and isinstance(cache_dir, (str, os.PathLike)):
                epss_sq_path = Path(cache_dir) / "epss_cache.sqlite3"
                has_epss_sq_or_sidecar = os.path.lexists(str(epss_sq_path)) or any(
                    os.path.lexists(f"{epss_sq_path}{sfx}") for sfx in ("-wal", "-shm", "-journal")
                )
                if has_epss_sq_or_sidecar and getattr(ctx, "pfh", None) is not None:
                    try:
                        sqlite_hist = EPSSFeedCache(ctx, read_only=True).query_history(raw_cves)
                        for c_up, pts in sqlite_hist.items():
                            if c_up not in epss_history_by_cve:
                                epss_history_by_cve[c_up] = list(pts)
                            else:
                                seen_dates = {str(p[0])[:10] for p in epss_history_by_cve[c_up]}
                                for pt in pts:
                                    if str(pt[0])[:10] not in seen_dates:
                                        epss_history_by_cve[c_up].append(pt)
                    except (PermissionError, FilePathError, FilePermissionError):
                        raise
                    except Exception:
                        pass

        need_duckdb_hist = [
            c for c in raw_cves if len({str(p[0])[:10] for p in epss_history_by_cve.get(c, ())}) < 2
        ]
        if need_duckdb_hist:
            try:
                placeholders = ",".join("?" for _ in need_duckdb_hist)
                prior_rows = conn.execute(
                    f"""
                    SELECT UPPER(e.cve_id) AS cve_id,
                           COALESCE(NULLIF(substr(e.epss_date, 1, 10), ''), substr(r.created_at_utc, 1, 10)) AS score_date,
                           e.epss_score,
                           e.epss_percentile
                    FROM enrichment_snapshots e
                    LEFT JOIN runs r ON r.run_id = e.run_id
                    WHERE e.run_id != ?
                      AND e.epss_score IS NOT NULL
                      AND UPPER(e.cve_id) IN ({placeholders})
                    ORDER BY score_date ASC
                    """,
                    [run_id, *need_duckdb_hist],
                ).fetchall()
                for c_up, s_date, s_val, p_val in prior_rows:
                    if not c_up or not s_date or s_val is None:
                        continue
                    pts = epss_history_by_cve.setdefault(str(c_up), [])
                    day_key = str(s_date)[:10]
                    if all(str(pt[0])[:10] != day_key for pt in pts):
                        pts.append((day_key, float(s_val), float(p_val) if p_val is not None else None))
            except Exception:
                pass

    ml_pol = resolve_ml_policy(_extract_source_value(sources, "ml_policy"), ctx=ctx)
    pre_kev_model = (
        PreKEVModel.load(ml_pol.pre_kev_model_path, provider=ml_pol.provider)
        if ml_pol.mode != "off"
        else None
    )
    pre_kev_flagged_count = 0

    # Extract optional VulnCheck KEV++ and ENISA EUVD extended intelligence overlays
    # (advisory/supplementary only; CISA KEV remains the sole statutory `in_kev` source).
    raw_vc_records = _extract_source_value(sources, "vulncheck_records", "vulncheck_kev")
    vc_records_map: Dict[str, Any] = {}
    if isinstance(raw_vc_records, Mapping):
        for c, rec in raw_vc_records.items():
            if isinstance(c, str) and _is_valid_cve_id(c):
                vc_records_map[c.strip().upper()] = rec
    elif isinstance(raw_vc_records, (list, tuple)):
        for rec in raw_vc_records:
            rec_cve = rec.get("cve_id") if isinstance(rec, Mapping) else getattr(rec, "cve_id", None)
            if isinstance(rec_cve, str) and _is_valid_cve_id(rec_cve):
                vc_records_map[rec_cve.strip().upper()] = rec

    raw_euvd_records = _extract_source_value(sources, "euvd_records", "euvd")
    euvd_records_map: Dict[str, Any] = {}
    if isinstance(raw_euvd_records, Mapping):
        for c, rec in raw_euvd_records.items():
            if isinstance(c, str) and _is_valid_cve_id(c):
                euvd_records_map[c.strip().upper()] = rec
    elif isinstance(raw_euvd_records, (list, tuple)):
        for rec in raw_euvd_records:
            rec_cve = rec.get("cve_id") if isinstance(rec, Mapping) else getattr(rec, "cve_id", None)
            if isinstance(rec_cve, str) and _is_valid_cve_id(rec_cve):
                euvd_records_map[rec_cve.strip().upper()] = rec

    vc_euvd_cache = _extract_source_value(sources, "vulncheck_euvd_cache")
    extended_overlay_map: Dict[str, Any] = {}
    if vc_euvd_cache is not None and raw_cves and hasattr(vc_euvd_cache, "lookup_many"):
        extended_overlay_map = dict(vc_euvd_cache.lookup_many(sorted(raw_cves)) or {})

    vulncheck_kev_hits = 0
    euvd_hits = 0
    euvd_exploited_hits = 0

    # 3. Build bulk rows for matched CVEs ONLY
    sorted_cves = sorted(raw_cves)
    snapshot_rows: List[tuple[Any, ...]] = []
    for cve in sorted_cves:
        nvd_rec = nvd_cache.get(cve) if nvd_cache is not None and hasattr(nvd_cache, "get") else None
        ghsa_advs = list(ghsa_data.get(cve, []) or [])
        if not ghsa_advs and ghsa_source_obj is not None and hasattr(ghsa_source_obj, "lookup_by_purl"):
            seen_ghsa_ids: Set[str] = set()
            for p in sorted(purls_by_cve.get(cve, ())):
                for adv in ghsa_source_obj.lookup_by_purl(p) or []:
                    if cve not in _extract_advisory_cve_ids(adv):
                        continue
                    aid = str(adv.get("id") or adv.get("ghsa_id") or "") if isinstance(adv, Mapping) else ""
                    if aid and aid in seen_ghsa_ids:
                        continue
                    if aid:
                        seen_ghsa_ids.add(aid)
                    ghsa_advs.append(adv)
        osv_advs = list(osv_data.get(cve, []) or [])
        if not osv_advs and osv_source_obj is not None:
            if hasattr(osv_source_obj, "lookup_by_cve"):
                osv_advs = list(osv_source_obj.lookup_by_cve(cve) or [])
            if not osv_advs and hasattr(osv_source_obj, "lookup_by_purl"):
                seen_osv_ids: Set[str] = set()
                for p in sorted(purls_by_cve.get(cve, ())):
                    for adv in osv_source_obj.lookup_by_purl(p) or []:
                        if cve not in _extract_advisory_cve_ids(adv):
                            continue
                        aid = str(adv.get("id") or adv.get("osv_id") or "") if isinstance(adv, Mapping) else ""
                        if aid and aid in seen_osv_ids:
                            continue
                        if aid:
                            seen_osv_ids.add(aid)
                        osv_advs.append(adv)

        resolved_cvss = resolve_cvss_with_provenance(
            ctx,
            scanner_vector=None,
            scanner_score=None,
            auth_cve=cve,
            nvd_record=nvd_rec,
            ghsa_advisories=ghsa_advs,
            osv_advisories=osv_advs,
        )
        snap_cvss_score = resolved_cvss["cvss_score"]
        snap_cvss_vector = resolved_cvss["resolved_vector"]
        snap_cvss_version = resolved_cvss["cvss_version"]
        snap_cvss_provenance = resolved_cvss["cvss_provenance"]
        if snap_cvss_provenance == "Scanner-Supplied":
            snap_cvss_score = None
            snap_cvss_vector = None
            snap_cvss_version = None
            snap_cvss_provenance = "Missing"

        in_kev = cve in kev_records
        kev_rec = kev_records.get(cve, {})
        epss_score = epss_scores.get(cve)
        epss_pct = epss_percentiles.get(cve)

        # Merge extended threat-intel overlay (VulnCheck KEV++ and ENISA EUVD) without touching CISA in_kev
        overlay = extended_overlay_map.get(cve)
        if isinstance(overlay, Mapping):
            in_vulncheck_kev = _coerce_bool_strict(overlay.get("in_vulncheck_kev", False), default=False)
            vulncheck_ransomware = _coerce_bool_strict(overlay.get("vulncheck_ransomware", False), default=False)
            euvd_id: Optional[str] = _normalize_euvd_id_text(overlay.get("euvd_id"))
            euvd_exploited = _coerce_bool_strict(overlay.get("euvd_exploited", False), default=False)
            euvd_score = _safe_extended_euvd_score(overlay.get("euvd_score"))
        elif overlay is not None:
            in_vulncheck_kev = _coerce_bool_strict(getattr(overlay, "in_vulncheck_kev", False), default=False)
            vulncheck_ransomware = _coerce_bool_strict(getattr(overlay, "vulncheck_ransomware", False), default=False)
            euvd_id = _normalize_euvd_id_text(getattr(overlay, "euvd_id", None))
            euvd_exploited = _coerce_bool_strict(getattr(overlay, "euvd_exploited", False), default=False)
            euvd_score = _safe_extended_euvd_score(getattr(overlay, "euvd_score", None))
        else:
            in_vulncheck_kev = False
            vulncheck_ransomware = False
            euvd_id = None
            euvd_exploited = False
            euvd_score = None

        vc_rec = vc_records_map.get(cve)
        if vc_rec is not None:
            vc_in, vc_ransom = _extract_vulncheck_fields(vc_rec)
            in_vulncheck_kev = in_vulncheck_kev or vc_in
            vulncheck_ransomware = vulncheck_ransomware or vc_ransom

        euvd_rec = euvd_records_map.get(cve)
        if euvd_rec is not None:
            rec_euvd_id, rec_euvd_exp, rec_euvd_score = _extract_euvd_fields(euvd_rec)
            if rec_euvd_id is not None:
                euvd_id = rec_euvd_id
            euvd_exploited = euvd_exploited or rec_euvd_exp
            if rec_euvd_score is not None:
                euvd_score = max(euvd_score, rec_euvd_score) if euvd_score is not None else rec_euvd_score

        if in_vulncheck_kev:
            vulncheck_kev_hits += 1
        if euvd_id is not None or euvd_exploited or euvd_score is not None:
            euvd_hits += 1
        if euvd_exploited:
            euvd_exploited_hits += 1

        raw_exploit_refs = exploit_data.get(cve, []) if isinstance(exploit_data, dict) else []
        exploit_refs = [dict(r) for r in raw_exploit_refs if isinstance(r, dict)] if isinstance(raw_exploit_refs, list) else []
        verified_exploit = bool(exploit_refs)
        heuristic_mention = bool(heuristic_by_cve.get(cve, False))

        ghsa_ids = _extract_advisory_ids(ghsa_advs)
        osv_ids = _extract_advisory_ids(osv_advs)

        used_sources: List[str] = ["scanner"]
        if snap_cvss_provenance in ("NVD", "CNA"):
            used_sources.append("nvd")
        if in_kev:
            used_sources.append("kev")
        if epss_score is not None:
            used_sources.append("epss")
        if verified_exploit:
            used_sources.append("exploitdb")
        if ghsa_ids:
            used_sources.append("ghsa")
        if osv_ids:
            used_sources.append("osv")
        if in_vulncheck_kev:
            used_sources.append("vulncheck_kev")
        if euvd_id is not None or euvd_exploited or euvd_score is not None:
            used_sources.append("euvd")
        used_sources = sorted(set(used_sources))

        confidence, _ = _score_confidence_from_sources(
            used_sources,
            confidence_policy,
            ghsa_advisory_count=len(ghsa_advs),
        )

        cve_epss_date = epss_dates_by_cve.get(cve) or epss_score_date
        velocity = compute_epss_velocity(
            epss_history_by_cve.get(cve, ()),
            current_score=epss_score,
            current_percentile=epss_pct,
            current_date=cve_epss_date,
        )
        if pre_kev_model is not None and epss_score is not None:
            pk_pred = pre_kev_model.predict_cve(
                velocity=velocity,
                in_kev=in_kev,
                cvss_score=snap_cvss_score,
                verified_exploit=verified_exploit,
                heuristic_exploit=heuristic_mention,
                has_advisory=bool(ghsa_ids or osv_ids),
                cwes=sorted(cwes_by_cve.get(cve, ())),
                text=text_by_cve.get(cve, ""),
                threshold=ml_pol.pre_kev_threshold,
                top_k=ml_pol.top_k_attributions,
            )
            pre_kev_score: Optional[float] = pk_pred.pre_kev_score
            pre_kev_flag = bool(pk_pred.pre_kev_flag)
            pre_kev_reasons = list(pk_pred.pre_kev_reasons)
            if pre_kev_flag:
                pre_kev_flagged_count += 1
        else:
            pre_kev_score = None
            pre_kev_flag = False
            pre_kev_reasons = []

        if not in_kev:
            if in_vulncheck_kev and "vulncheck_kev_corroborated" not in pre_kev_reasons:
                pre_kev_reasons.append("vulncheck_kev_corroborated")
            if euvd_exploited and "euvd_exploited_corroborated" not in pre_kev_reasons:
                pre_kev_reasons.append("euvd_exploited_corroborated")

        snapshot_rows.append(
            (
                run_id,
                cve,
                snap_cvss_score,
                snap_cvss_vector,
                snap_cvss_version,
                snap_cvss_provenance,
                epss_score,
                epss_pct,
                epss_model_version,
                cve_epss_date,
                in_kev,
                kev_rec.get("date_added") if in_kev else None,
                kev_rec.get("due_date") if in_kev else None,
                ("true" if normalize_ransomware_flag(kev_rec.get("known_ransomware")) else "false") if in_kev else None,
                kev_rec.get("required_action") if in_kev else None,
                verified_exploit,
                heuristic_mention,
                json.dumps(exploit_refs, allow_nan=False),
                json.dumps(ghsa_ids, allow_nan=False),
                json.dumps(osv_ids, allow_nan=False),
                confidence,
                json.dumps(used_sources, allow_nan=False),
                velocity.epss_delta_7d,
                velocity.epss_delta_30d,
                velocity.epss_slope,
                pre_kev_score,
                pre_kev_flag,
                json.dumps(pre_kev_reasons, ensure_ascii=True, allow_nan=False),
                in_vulncheck_kev,
                vulncheck_ransomware,
                euvd_id,
                euvd_exploited,
                euvd_score,
            )
        )

    if snapshot_rows:
        with _db_transaction(db) as tx_conn:
            tx_conn.execute(
                """
                CREATE TEMP TABLE _stg_enrich_snap (
                    run_id VARCHAR, cve_id VARCHAR, cvss_score DOUBLE, cvss_vector VARCHAR,
                    cvss_version VARCHAR, cvss_provenance VARCHAR, epss_score DOUBLE,
                    epss_percentile DOUBLE, epss_model_version VARCHAR, epss_date VARCHAR,
                    in_kev BOOLEAN, kev_date_added VARCHAR, kev_due_date VARCHAR,
                    kev_ransomware VARCHAR, kev_required_action VARCHAR, verified_exploit BOOLEAN,
                    heuristic_exploit_mention BOOLEAN, exploit_refs_json VARCHAR, ghsa_ids_json VARCHAR,
                    osv_ids_json VARCHAR, enrichment_confidence DOUBLE, sources_json VARCHAR,
                    epss_delta_7d DOUBLE, epss_delta_30d DOUBLE, epss_slope DOUBLE,
                    pre_kev_score DOUBLE, pre_kev_flag BOOLEAN, pre_kev_reasons_json VARCHAR,
                    in_vulncheck_kev BOOLEAN, vulncheck_ransomware BOOLEAN, euvd_id VARCHAR,
                    euvd_exploited BOOLEAN, euvd_score DOUBLE
                )
                """
            )
            with tx_conn.appender("_stg_enrich_snap") as app:
                app.append_rows(snapshot_rows)
            tx_conn.execute(
                """
                INSERT OR REPLACE INTO enrichment_snapshots (
                    run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
                    epss_score, epss_percentile, epss_model_version, epss_date, in_kev,
                    kev_date_added, kev_due_date, kev_ransomware, kev_required_action,
                    verified_exploit, heuristic_exploit_mention, exploit_refs_json,
                    ghsa_ids_json, osv_ids_json, enrichment_confidence, sources_json,
                    epss_delta_7d, epss_delta_30d, epss_slope, pre_kev_score,
                    pre_kev_flag, pre_kev_reasons_json,
                    in_vulncheck_kev, vulncheck_ransomware, euvd_id, euvd_exploited, euvd_score
                )
                SELECT
                    run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
                    epss_score, epss_percentile, epss_model_version, epss_date, in_kev,
                    kev_date_added, kev_due_date, kev_ransomware, kev_required_action,
                    verified_exploit, heuristic_exploit_mention, exploit_refs_json,
                    ghsa_ids_json, osv_ids_json, enrichment_confidence, sources_json,
                    epss_delta_7d, epss_delta_30d, epss_slope, pre_kev_score,
                    pre_kev_flag, pre_kev_reasons_json,
                    in_vulncheck_kev, vulncheck_ransomware, euvd_id, euvd_exploited, euvd_score
                FROM _stg_enrich_snap
                """
            )
            tx_conn.execute("DROP TABLE _stg_enrich_snap")

    vc_cache_sha256: Optional[str] = None
    if vc_euvd_cache is not None and hasattr(vc_euvd_cache, "metadata"):
        cache_meta = vc_euvd_cache.metadata()
        if isinstance(cache_meta, Mapping) and cache_meta.get("sha256"):
            vc_cache_sha256 = str(cache_meta["sha256"])

    pre_kev_model_entry: Optional[Dict[str, Any]] = None
    if pre_kev_model is not None:
        pre_kev_model_entry = {
            "model_id": pre_kev_model.artifact.model_id,
            "sha256": pre_kev_model.artifact.sha256,
            "path": str(pre_kev_model.artifact.path),
            "provider": pre_kev_model.artifact.provider,
            "onnx_sha256": pre_kev_model.artifact.onnx_sha256,
        }

    intel_metadata: Dict[str, Any] = {
        "epss_model_version": epss_model_version or source_summary.get("epss_model_version"),
        "epss_score_date": epss_score_date or source_summary.get("epss_score_date"),
        "epss_sha256": getattr(epss_data, "source_sha256", None) or source_summary.get("epss_sha256"),
        "kev_catalog_version": getattr(kev_data, "catalog_version", None) or source_summary.get("kev_catalog_version"),
        "kev_date_released": getattr(kev_data, "date_released", None) or source_summary.get("kev_date_released"),
        "kev_sha256": getattr(kev_data, "source_sha256", None) or source_summary.get("kev_sha256"),
        "nvd_status": _extract_source_value(sources, "nvd_status") or source_summary.get("nvd"),
        "ghsa_enabled": bool(ghsa_data or ghsa_source_obj is not None),
        "osv_enabled": bool(osv_data or osv_source_obj is not None),
        "vulncheck_kev_enabled": bool(vc_records_map or vc_euvd_cache is not None),
        "euvd_enabled": bool(euvd_records_map or vc_euvd_cache is not None),
        "vulncheck_kev_hits": vulncheck_kev_hits,
        "euvd_hits": euvd_hits,
        "euvd_exploited_hits": euvd_exploited_hits,
        "vulncheck_euvd_cache_sha256": vc_cache_sha256,
        "populated_cves": len(snapshot_rows),
        "pre_kev_flagged_cves": pre_kev_flagged_count,
        "ml_mode": ml_pol.mode,
        "ml_provider": ml_pol.provider,
        "pre_kev_model_id": pre_kev_model.artifact.model_id if pre_kev_model is not None else None,
        "pre_kev_model_sha256": pre_kev_model.artifact.sha256 if pre_kev_model is not None else None,
        "pre_kev_model_path": str(pre_kev_model.artifact.path) if pre_kev_model is not None else None,
        "pre_kev_model_provider": pre_kev_model.artifact.provider if pre_kev_model is not None else None,
        "pre_kev_model_onnx_sha256": pre_kev_model.artifact.onnx_sha256 if pre_kev_model is not None else None,
        "updated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if pre_kev_model_entry is not None:
        intel_metadata["ml_models"] = {"pre_kev": dict(pre_kev_model_entry)}

    try:
        row_meta = conn.execute(
            "SELECT intel_metadata_json FROM runs WHERE run_id = ?",
            [run_id],
        ).fetchone()
        merged_meta: Dict[str, Any] = {}
        if row_meta and row_meta[0]:
            parsed_meta = json.loads(str(row_meta[0]))
            if isinstance(parsed_meta, dict):
                merged_meta.update(parsed_meta)
        existing_ml_models = merged_meta.get("ml_models")
        merged_ml_models: Dict[str, Any] = dict(existing_ml_models) if isinstance(existing_ml_models, dict) else {}
        merged_meta.update(intel_metadata)
        if pre_kev_model_entry is not None:
            merged_ml_models["pre_kev"] = dict(pre_kev_model_entry)
            merged_meta["ml_models"] = merged_ml_models
            intel_metadata["ml_models"] = dict(merged_ml_models)
        elif merged_ml_models:
            merged_meta["ml_models"] = merged_ml_models
        conn.execute(
            "UPDATE runs SET intel_metadata_json = ? WHERE run_id = ?",
            [json.dumps(merged_meta, allow_nan=False), run_id],
        )
    except Exception:
        pass

    return {
        "run_id": run_id,
        "target_cve_count": len(sorted_cves),
        "snapshots_written": len(snapshot_rows),
        "intel_metadata": intel_metadata,
    }


def run_enrichment_pipeline(
    args,
    ctx,
    scan_result,
    cfg_yaml,
    nvdpol_start_y: int,
    nvdpol_end_y: int,
    feed_cache,
    nvd_cache,
    passes_list,
    pass_orchestrator,
    exploit_db,
    kev_source,
    epss_source,
) -> EnrichmentPipelineState:
    logger = ctx.logger
    ledger = getattr(getattr(ctx, "services", None), "ledger", None)

    if ledger is not None:
        ledger.append_event(
            component="Enrichment",
            event_type="phase_start",
            subject_ref="phase:enrichment",
            reason_code=DecisionReasonCodes.ENRICHMENT_PHASE_STARTED,
            reason_text="Enrichment pipeline started.",
            factor_refs=["kev", "epss", "nvd", "exploit_db"],
        )

    logger.phase("Threat-Intel Enrichment Feeds")
    enrichment_cfg = cfg_yaml.get("enrichment", {}) if isinstance(cfg_yaml, dict) else {}
    ghsa_cfg = enrichment_cfg if isinstance(enrichment_cfg, dict) else {}
    ghsa_source = getattr(args, "ghsa", None)
    ghsa_budget = getattr(args, "ghsa_budget", None)
    ghsa_token_env = ghsa_cfg.get("ghsa_token_env") if isinstance(ghsa_cfg, dict) else None
    if ghsa_budget is None and isinstance(ghsa_cfg, dict):
        ghsa_budget = ghsa_cfg.get("ghsa_online_prefetch_budget")
    confidence_policy = enrichment_cfg.get("confidence") if isinstance(enrichment_cfg, dict) else None

    osv_source = getattr(args, "osv", None)
    if not osv_source and isinstance(enrichment_cfg, dict):
        osv_source = enrichment_cfg.get("osv_source")
    offline_mode = (
        bool(getattr(args, "offline", False))
        if hasattr(args, "offline")
        else (getattr(args, "kev_source", None) == "offline" and getattr(args, "epss_source", None) == "offline")
    )

    source_plan = EnrichmentSourcePlan(
        kev_enabled=(not args.no_kev),
        epss_enabled=(not args.no_epss),
        exploit_enabled=(not args.no_exploit),
        nvd_enabled=(not args.no_nvd),
        kev_source=str(kev_source) if kev_source is not None else None,
        epss_source=str(epss_source) if epss_source is not None else None,
        exploit_source=(
            str(exploit_db)
            if (args.exploit_source == "offline" or offline_mode) and exploit_db is not None
            else args.exploit_source
        ),
        refresh_cache=args.refresh_cache,
        allow_regen=args.allow_regen,
        ghsa_enabled=bool(ghsa_source),
        ghsa_source=str(ghsa_source) if ghsa_source else None,
        ghsa_budget=int(ghsa_budget) if ghsa_budget is not None else None,
        ghsa_token_env=str(ghsa_token_env) if ghsa_token_env else None,
        offline=offline_mode,
        osv_enabled=bool(osv_source),
        osv_source=str(osv_source) if osv_source else None,
    )
    source_result = EnrichmentSourceLoader.load_sources(
        ctx=ctx,
        scan=scan_result,
        cfg_yaml=cfg_yaml,
        nvd_cache=nvd_cache,
        feed_cache=feed_cache,
        plan=source_plan,
        nvdpol_start_y=nvdpol_start_y,
        nvdpol_end_y=nvdpol_end_y,
        args=args,
    )
    apply_result = EnrichmentApplicator.apply(
        args=args,
        ctx=ctx,
        scan_result=scan_result,
        source_result=source_result,
        nvd_cache=nvd_cache,
        confidence_policy=confidence_policy,
    )
    scan_result = apply_result.scan_result

    handoff = EnrichmentHandoffBuilder.build(ctx=ctx, scan_result=scan_result)
    ctx = handoff.ctx
    scan_result = handoff.scan_result

    logger.phase("Derived Pass Pipeline")
    logger.print_info(
        f"Executing derived passes pipeline — Passes: {[getattr(p, 'name') for p in passes_list] if len(passes_list) > 1 else passes_list[0]}",
        label="Pass Pipeline",
    )
    scan_result = pass_orchestrator.run_all(ctx=ctx, scan=scan_result)
    logger.print_success("Derived Passes Pipeline complete.", label="Pass Pipeline")

    sources = dict(source_result.sources)
    sources["stats"] = dict(apply_result.stats_summary)

    if ledger is not None:
        ledger.append_event(
            component="Enrichment",
            event_type="phase_end",
            subject_ref="phase:enrichment",
            reason_code=DecisionReasonCodes.ENRICHMENT_PHASE_COMPLETED,
            reason_text="Enrichment pipeline completed and index was built.",
            factor_refs=["stats.kev_hits", "stats.epss_hits", "stats.exploit_hits"],
            evidence={"stats": dict(sources.get("stats", {}))},
        )

    return EnrichmentPipelineState(
        scan_result=scan_result,
        sources=sources,
        nvd_status=source_result.nvd_status,
    )
