# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import ExitStack, closing, redirect_stdout
from dataclasses import asdict, is_dataclass, replace
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
from hashlib import sha256
import hmac
from importlib import resources
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set
from uuid import uuid4

import duckdb
from jinja2 import TemplateError

from vulnparse_pin import __version__
from vulnparse_pin.app.bootstrap import RuntimeBootstrapState, build_pfh, initialize_runtime
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.app.output import (
    export_v2_outputs,
    invoke_duckdb_csv_export,
    invoke_duckdb_json_export,
    record_deferral_db_update,
    validate_webhook_runtime_config,
    write_text_via_pfh,
)
from vulnparse_pin.app.runtime_helpers import (
    authorize_output_dir,
    authorize_output_path,
    build_feed_cache_policy,
    build_run_log,
)
from vulnparse_pin.cli.args import parse_nvd_years_spec
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    atomic_write_yaml_bytes,
    locked_yaml_file,
    make_deterministic_decision_id,
    merge_decisions_registries,
    upsert_decision,
)
from vulnparse_pin.core.classes.dataclass import FeedSpec, RunContext, Services
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.deferral_tx import DeferralTxRequest, execute_transactional_deferral
from vulnparse_pin.core.diff_engine import (
    DiffEngine,
    _evaluate_assumed_state_predicates,
    clone_run_for_re_enrichment,
    evaluate_fail_gate,
    resolve_re_enrich_run_ids,
)
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import (
    delete_run,
    ensure_run,
    get_run_summary_counts,
    get_shadow_assets,
    insert_ledger_events,
    list_runs,
)
from vulnparse_pin.utils.cvss_utils import compute_cvss_base_score, resolve_effective_cvss_fields
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache, nvd_policy_from_config

KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_FEED = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
_CVE_RE = re.compile(r"^CVE-(\d{4})-\d{4,}$", re.IGNORECASE)


def _stream_file_sha256(path: Optional[Path]) -> Optional[str]:
    if path is None or not path.exists() or not path.is_file():
        return None
    h = sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


from vulnparse_pin.app.io_resolution import (
    has_url_scheme as _has_url_scheme,
    is_http_url as _is_http_url,
    validate_feed_override_url_policy,
)


def _resolve_feed_override_source(
    ctx: RunContext,
    raw_override: Any,
    *,
    eff_mode: str,
    feed_name: str,
    flag_name: str,
) -> str:
    source_flag = f"--{feed_name.lower()}-source"
    try:
        normalized, is_remote = validate_feed_override_url_policy(
            raw_override,
            eff_mode=eff_mode,
            feed_name=feed_name,
            source_flag=source_flag,
            feed_flag=flag_name,
        )
    except ValueError as exc:
        raise VppError(str(exc), exit_code=2) from exc

    if is_remote:
        return normalized

    try:
        return str(ctx.pfh.ensure_readable_file(normalized, label=f"{feed_name} Local File"))
    except (FilePathError, FilePermissionError) as exc:
        raise VppError(
            f"Invalid or missing {feed_name} file for {flag_name} '{normalized}': {exc}",
            exit_code=1,
        ) from exc


def _select_nvd_en_description(cve: Dict[str, Any]) -> str:
    descs = cve.get("descriptions") or []
    if not descs:
        return ""
    en_desc = next(
        (
            (d or {}).get("value")
            for d in descs
            if isinstance(d, dict) and str(d.get("lang", "")).lower() == "en"
        ),
        None,
    )
    if en_desc is not None:
        return str(en_desc)
    first = descs[0]
    return str((first or {}).get("value", "") or "") if isinstance(first, dict) else ""


def _build_v2_ctx(base_ctx: RunContext, *, db: Any, run_id: str, asset_matcher: Any = None, decisions_registry: Any = None) -> RunContext:
    services = getattr(base_ctx, "services", None)
    if services is not None and is_dataclass(services):
        updated_services = replace(
            services,
            db=db,
            run_id=run_id,
            asset_matcher=asset_matcher,
            decisions_registry=decisions_registry,
        )
    else:
        updated_services = Services(
            db=db,
            run_id=run_id,
            asset_matcher=asset_matcher,
            decisions_registry=decisions_registry,
        )
    return replace(
        base_ctx,
        services=updated_services,
        db=db,
        run_id=run_id,
        asset_matcher=asset_matcher,
        decisions_registry=decisions_registry,
    )


def _flush_ledger_to_db(db: Any, run_id: str, ctx: RunContext) -> int:
    services = getattr(ctx, "services", None)
    ledger = getattr(services, "ledger", None) if services is not None else None
    if ledger is None:
        return 0
    snap = ledger.snapshot()
    rows = [asdict(entry) for entry in snap.entries]
    db.execute("DELETE FROM ledger_events WHERE run_id = ?", [run_id])
    if not rows:
        return 0
    return insert_ledger_events(db, run_id, rows)


def _instantiate_parser(parser_cls: Any, ctx: RunContext, scan_path: Path, *, allow_large: bool) -> Any:
    try:
        sig = inspect.signature(parser_cls.__init__)
        params = sig.parameters
        accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if accepts_kw or "allow_large" in params:
            return parser_cls(ctx, scan_path, allow_large=allow_large)
    except (TypeError, ValueError):
        pass
    return parser_cls(ctx, scan_path)


def _stream_files_to_db(
    ctx: RunContext,
    detector: SchemaDetector,
    db: VppDatabase,
    run_id: str,
    input_files: Sequence[Path],
    *,
    asset_matcher: Optional[AssetContextMatcher] = None,
    allow_large: bool = False,
    allow_degraded_input: bool = True,
    strict_ingestion: bool = False,
    min_ingestion_confidence: float = 0.0,
    show_ingestion_summary: bool = False,
) -> Dict[str, int]:
    from vulnparse_pin.app.normalization import enforce_batch_ingestion_gates, validate_scanner_input

    totals = {
        "assets_ingested": 0,
        "shadow_assets": 0,
        "raw_findings_ingested": 0,
        "unique_findings_ingested": 0,
        "deduplicated_findings": 0,
    }
    for scan_path in input_files:
        valid_path = validate_scanner_input(ctx, Path(scan_path), allow_large=allow_large)
        try:
            det = detector.select(ctx, valid_path, allow_large=allow_large)
            parser = _instantiate_parser(det.parser_cls, ctx, valid_path, allow_large=allow_large)
            raw_batches = parser.iter_batches(batch_size=10_000)
            gated = enforce_batch_ingestion_gates(
                ctx,
                raw_batches,
                allow_degraded_input=allow_degraded_input,
                strict_ingestion=strict_ingestion,
                min_ingestion_confidence=min_ingestion_confidence,
                show_ingestion_summary=show_ingestion_summary,
            )
            stats = db.ingest_normalized_batches(run_id, gated, asset_matcher=asset_matcher)
        except VppError:
            raise
        except (ValueError, TypeError, OSError, RuntimeError) as exc:
            raise VppError(f"Failed to ingest scan file '{valid_path.name}': {exc}", exit_code=1) from exc

        for k in totals:
            if k == "raw_findings_ingested":
                totals[k] += int(stats.get(k, 0) or 0)
            else:
                totals[k] = max(totals[k], int(stats.get(k, 0) or 0))
    return totals


def _load_local_nvd_into_cache(
    ctx: RunContext,
    nvd_cache: NVDFeedCache,
    nvd_source: Path,
    *,
    target_cves: Optional[Set[str]] = None,
) -> int:
    """Load local NVD 2.0 JSON, .json.gz, or directory into NVDFeedCache + SQLite."""
    files: List[Path] = []
    forbid_sym_read = bool(getattr(ctx.pfh, "forbid_symlinks_read", True))
    if forbid_sym_read:
        _check_no_symlinks_or_loops(nvd_source, label="Local NVD source")
    if not os.path.lexists(str(nvd_source)):
        raise VppError(f"NVD source path not found: {nvd_source}", exit_code=1)
    if nvd_source.is_dir():
        for p in sorted(nvd_source.iterdir()):
            if not (p.name.endswith(".json") or p.name.endswith(".json.gz")):
                continue
            if forbid_sym_read:
                _check_no_symlinks_or_loops(p, label="Local NVD feed")
            checked = ctx.pfh.ensure_readable_file(p, label="Local NVD feed", log=False)
            files.append(checked)
    elif nvd_source.is_file():
        checked = ctx.pfh.ensure_readable_file(nvd_source, label="Local NVD feed", log=False)
        files = [checked]
    else:
        raise VppError(f"NVD source path not found: {nvd_source}", exit_code=1)

    loaded_count = 0
    for fpath in files:
        if fpath.name.endswith(".json.gz"):
            if forbid_sym_read:
                _check_no_symlinks_or_loops(fpath, label="Local NVD gzip feed")
            before_count = len(nvd_cache.lookup)
            nvd_cache.target_cves = set(target_cves) if target_cves else None
            nvd_cache._parse_feed(str(fpath))
            loaded_count += max(0, len(nvd_cache.lookup) - before_count)
            continue

        # Plain .json NVD 2.0 feed
        with ctx.pfh.open_for_read(fpath, mode="rb", label="Local NVD JSON", log=False) as raw_fh:
            try:
                import ijson
                items = ijson.items(raw_fh, "vulnerabilities.item")
                records: List[Dict[str, Any]] = []
                for item in items:
                    cve = (item or {}).get("cve", {}) or {}
                    raw_id = cve.get("id")
                    if not raw_id:
                        continue
                    cve_id = str(raw_id).strip().upper()
                    if target_cves and cve_id not in target_cves:
                        continue
                    desc = _select_nvd_en_description(cve)
                    cve_src = str(cve.get("sourceIdentifier") or "").strip() or None
                    cvss, vec, ver, prov, m_src = nvd_cache._choose_cvss(
                        cve.get("metrics") or {}, default_source_identifier=cve_src
                    )
                    rec = {
                        "id": cve_id,
                        "description": desc,
                        "cvss_score": cvss,
                        "cvss_vector": vec,
                        "cvss_version": ver,
                        "cvss_provenance": prov,
                        "source_identifier": m_src or cve_src,
                        "published": cve.get("published"),
                        "last_modified": cve.get("lastModified"),
                    }
                    nvd_cache.lookup[cve_id] = rec
                    records.append(rec)
                if records:
                    nvd_cache._sqlite_upsert(records)
                    loaded_count += len(records)
            except ImportError:
                raw_fh.seek(0)
                payload = json.loads(raw_fh.read().decode("utf-8"))
                records = []
                for item in payload.get("vulnerabilities", []) or []:
                    cve = (item or {}).get("cve", {}) or {}
                    raw_id = cve.get("id")
                    if not raw_id:
                        continue
                    cve_id = str(raw_id).strip().upper()
                    if target_cves and cve_id not in target_cves:
                        continue
                    desc = _select_nvd_en_description(cve)
                    cve_src = str(cve.get("sourceIdentifier") or "").strip() or None
                    cvss, vec, ver, prov, m_src = nvd_cache._choose_cvss(
                        cve.get("metrics") or {}, default_source_identifier=cve_src
                    )
                    rec = {
                        "id": cve_id,
                        "description": desc,
                        "cvss_score": cvss,
                        "cvss_vector": vec,
                        "cvss_version": ver,
                        "cvss_provenance": prov,
                        "source_identifier": m_src or cve_src,
                        "published": cve.get("published"),
                        "last_modified": cve.get("lastModified"),
                    }
                    nvd_cache.lookup[cve_id] = rec
                    records.append(rec)
                if records:
                    nvd_cache._sqlite_upsert(records)
                    loaded_count += len(records)
    return loaded_count


def _collect_run_cves_and_purls(db: VppDatabase, run_id: str) -> tuple[Set[str], Set[str]]:
    cves: Set[str] = set()
    purls: Set[str] = set()
    for (cve_val,) in db.execute(
        "SELECT DISTINCT cve_id FROM finding_cves WHERE run_id = ?", [run_id]
    ).fetchall():
        if isinstance(cve_val, str) and _CVE_RE.match(cve_val.strip()):
            cves.add(cve_val.strip().upper())
    for (purl_val,) in db.execute(
        "SELECT DISTINCT package_purl FROM findings WHERE run_id = ? AND package_purl IS NOT NULL",
        [run_id],
    ).fetchall():
        if isinstance(purl_val, str) and purl_val.strip():
            purls.add(purl_val.strip())
    return cves, purls


def _load_duckdb_sources(
    ctx: RunContext,
    db: VppDatabase,
    run_id: str,
    args: Any,
    runtime: RuntimeBootstrapState,
) -> Dict[str, Any]:
    from vulnparse_pin.utils.enricher import load_epss, load_kev
    from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
    from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource

    target_cves, target_purls = _collect_run_cves_and_purls(db, run_id)
    offline_mode = bool(getattr(args, "offline", False))
    cfg_yaml = runtime.cfg_yaml or {}
    enrich_cfg = cfg_yaml.get("enrichment", {}) if isinstance(cfg_yaml, dict) else {}
    confidence_policy = enrich_cfg.get("confidence") if isinstance(enrich_cfg, dict) else None
    fc = runtime.feed_cache

    # Exploit-DB
    exploit_data: Dict[str, Any] = {}
    if not bool(getattr(args, "no_exploit", False)):
        edb_arg = getattr(args, "exploit_db", None)
        edb_source_mode = str(getattr(args, "exploit_source", "online") or "online").strip().lower()
        eff_edb_mode = "offline" if (offline_mode or edb_source_mode == "offline") else "online"
        if edb_arg:
            if _is_http_url(str(edb_arg)) or _has_url_scheme(str(edb_arg)):
                raise VppError(
                    f"--exploit-db expects a local CSV path, not a URL: {edb_arg}",
                    exit_code=2,
                )
            try:
                src_path = ctx.pfh.ensure_readable_file(edb_arg, label="Exploit-DB Input File")
                exploit_data = load_exploit_data(
                    ctx,
                    source=str(src_path),
                    force_refresh=bool(getattr(args, "refresh_cache", False)),
                    allow_regen=bool(getattr(args, "allow_regen", False)),
                )
            except VppError:
                raise
            except (FilePathError, FilePermissionError, OSError, RuntimeError, ValueError) as exc:
                raise VppError(f"Failed to load Exploit-DB file '{edb_arg}': {exc}", exit_code=1) from exc
        elif eff_edb_mode == "offline":
            cache_edb, _, _ = fc.resolve("exploit_db")
            if os.path.lexists(str(cache_edb)):
                try:
                    exploit_data = load_exploit_data(
                        ctx,
                        source=str(cache_edb),
                        force_refresh=False,
                        allow_regen=bool(getattr(args, "allow_regen", False)),
                    )
                except VppError:
                    raise
                except (FilePathError, FilePermissionError, OSError, RuntimeError, ValueError) as exc:
                    raise VppError(
                        f"Offline Exploit-DB cache integrity or load failure ({cache_edb}): {exc}",
                        exit_code=1,
                    ) from exc
            elif cache_edb.parent.exists() and any(cache_edb.parent.glob(f"{cache_edb.name}.tampered.*")):
                raise VppError(
                    f"Refusing to continue: quarantined tampered Exploit-DB cache detected in {cache_edb.parent}. Re-sync a verified feed.",
                    exit_code=1,
                )
            elif edb_source_mode == "offline" and not offline_mode:
                raise VppError("Offline Exploit-DB source requires --exploit-db PATH.", exit_code=2)
            else:
                ctx.logger.warning(
                    "Offline mode: default local Exploit-DB cache not found (%s); continuing with empty Exploit-DB data.",
                    cache_edb,
                )
        else:
            exploit_data = load_exploit_data(
                ctx,
                source="online",
                force_refresh=bool(getattr(args, "refresh_cache", False)),
                allow_regen=bool(getattr(args, "allow_regen", False)),
            )

    # NVD
    nvd_cache = runtime.nvd_cache
    nvd_status = runtime.nvd_status
    nvd_override_raw = getattr(args, "nvd_source", None)
    if nvd_override_raw is not None and not str(nvd_override_raw).strip():
        raise VppError("--nvd/--nvd-source path must not be empty or whitespace.", exit_code=2)
    nvd_override = str(nvd_override_raw).strip() if nvd_override_raw is not None else None
    if not bool(getattr(args, "no_nvd", False)) and nvd_cache is not None:
        if nvd_override:
            nvd_path = Path(nvd_override)
            if not nvd_path.exists():
                raise VppError(f"NVD source path does not exist: {nvd_override}", exit_code=1)
            loaded_n = _load_local_nvd_into_cache(ctx, nvd_cache, nvd_path, target_cves=target_cves or None)
            nvd_status = f"Offline ({loaded_n} CVEs)"
        elif target_cves:
            years_seen = {int(m.group(1)) for c in target_cves if (m := _CVE_RE.match(c))}
            nvd_pol = nvd_policy_from_config(cfg_yaml)
            start_y = int(nvd_pol.get("start_year", 2002))
            end_y = int(nvd_pol.get("end_year", datetime.now(timezone.utc).year))
            years_to_load = {max(2002, y) for y in years_seen if start_y <= max(2002, y) <= end_y}
            if offline_mode:
                # Hydrate warm SQLite + only any locally cached year/modified feeds
                unresolved = nvd_cache._sqlite_hydrate_targets(target_cves)
                if unresolved:
                    mod_path, _, _ = fc.resolve("nvd.modified")
                    have_any_feed = mod_path.exists() or any(fc.resolve(f"nvd.year.{y}")[0].exists() for y in years_to_load)
                    if have_any_feed:
                        nvd_cache.refresh(
                            config=cfg_yaml,
                            feed_cache=fc,
                            refresh_cache=bool(getattr(args, "refresh_cache", False)),
                            offline=True,
                            years=years_to_load,
                            include_modified=True,
                            target_cves=target_cves,
                        )
                nvd_status = "Offline (Local/SQLite)"
            elif years_to_load:
                nvd_cache.refresh(
                    config=cfg_yaml,
                    feed_cache=fc,
                    refresh_cache=bool(getattr(args, "refresh_cache", False)),
                    offline=False,
                    years=years_to_load,
                    include_modified=any(y >= (end_y - 1) for y in years_to_load),
                    target_cves=target_cves,
                )
                nvd_status = "Enabled"

    # KEV
    kev_data: Any = {}
    if not bool(getattr(args, "no_kev", False)):
        kev_override = getattr(args, "kev_feed", None)
        kev_source_mode = str(getattr(args, "kev_source", "online") or "online").strip().lower()
        eff_kev_mode = "offline" if (offline_mode or kev_source_mode == "offline") else "online"
        kev_cache_path, _, _ = fc.resolve("kev")
        if kev_override is not None:
            kev_src = _resolve_feed_override_source(
                ctx,
                kev_override,
                eff_mode=eff_kev_mode,
                feed_name="KEV",
                flag_name="--kev-feed",
            )
            try:
                kev_data = load_kev(
                    ctx,
                    kev_src,
                    force_refresh=bool(getattr(args, "refresh_cache", False)),
                    allow_regen=bool(getattr(args, "allow_regen", False)),
                    target_cves=target_cves or None,
                )
            except VppError:
                raise
            except (FilePathError, FilePermissionError, OSError, RuntimeError, ValueError) as exc:
                raise VppError(f"Failed to load KEV feed '{kev_override}': {exc}", exit_code=1) from exc
        elif eff_kev_mode == "offline":
            if os.path.lexists(str(kev_cache_path)):
                try:
                    kev_data = load_kev(
                        ctx,
                        str(kev_cache_path),
                        force_refresh=False,
                        allow_regen=bool(getattr(args, "allow_regen", False)),
                        target_cves=target_cves or None,
                    )
                except VppError:
                    raise
                except (FilePathError, FilePermissionError, OSError, RuntimeError, ValueError) as exc:
                    raise VppError(
                        f"Offline KEV cache integrity or load failure ({kev_cache_path}): {exc}",
                        exit_code=1,
                    ) from exc
            elif kev_cache_path.parent.exists() and any(kev_cache_path.parent.glob(f"{kev_cache_path.name}.tampered.*")):
                raise VppError(
                    f"Refusing to continue: quarantined tampered KEV cache detected in {kev_cache_path.parent}. Re-sync a verified feed.",
                    exit_code=1,
                )
            elif not offline_mode:
                raise VppError(f"Missing offline KEV cache: {kev_cache_path}", exit_code=1)
            else:
                ctx.logger.warning(
                    "Offline mode: default local KEV cache not found (%s); continuing with empty KEV data.",
                    kev_cache_path,
                )
        else:
            kev_data = load_kev(
                ctx,
                KEV_FEED,
                force_refresh=bool(getattr(args, "refresh_cache", False)),
                allow_regen=bool(getattr(args, "allow_regen", False)),
                target_cves=target_cves or None,
            )

    # EPSS
    epss_data: Any = {}
    if not bool(getattr(args, "no_epss", False)):
        epss_override = getattr(args, "epss_feed", None)
        epss_source_mode = str(getattr(args, "epss_source", "online") or "online").strip().lower()
        eff_epss_mode = "offline" if (offline_mode or epss_source_mode == "offline") else "online"
        epss_cache_path, _, _ = fc.resolve("epss")
        if epss_override is not None:
            epss_src = _resolve_feed_override_source(
                ctx,
                epss_override,
                eff_mode=eff_epss_mode,
                feed_name="EPSS",
                flag_name="--epss-feed",
            )
            try:
                epss_data = load_epss(
                    ctx,
                    path_url=epss_src,
                    force_refresh=bool(getattr(args, "refresh_cache", False)),
                    allow_regen=bool(getattr(args, "allow_regen", False)),
                    target_cves=target_cves or None,
                )
            except VppError:
                raise
            except (FilePathError, FilePermissionError, OSError, RuntimeError, ValueError) as exc:
                raise VppError(f"Failed to load EPSS feed '{epss_override}': {exc}", exit_code=1) from exc
        elif eff_epss_mode == "offline":
            if os.path.lexists(str(epss_cache_path)):
                try:
                    epss_data = load_epss(
                        ctx,
                        path_url=str(epss_cache_path),
                        force_refresh=False,
                        allow_regen=bool(getattr(args, "allow_regen", False)),
                        target_cves=target_cves or None,
                    )
                except VppError:
                    raise
                except (FilePathError, FilePermissionError, OSError, RuntimeError, ValueError) as exc:
                    raise VppError(
                        f"Offline EPSS cache integrity or load failure ({epss_cache_path}): {exc}",
                        exit_code=1,
                    ) from exc
            elif epss_cache_path.parent.exists() and any(epss_cache_path.parent.glob(f"{epss_cache_path.name}.tampered.*")):
                raise VppError(
                    f"Refusing to continue: quarantined tampered EPSS cache detected in {epss_cache_path.parent}. Re-sync a verified feed.",
                    exit_code=1,
                )
            elif not offline_mode:
                raise VppError(f"Missing offline EPSS cache: {epss_cache_path}", exit_code=1)
            else:
                ctx.logger.warning(
                    "Offline mode: default local EPSS cache not found (%s); continuing with empty EPSS data.",
                    epss_cache_path,
                )
        else:
            epss_data = load_epss(
                ctx,
                path_url=EPSS_FEED,
                force_refresh=bool(getattr(args, "refresh_cache", False)),
                allow_regen=bool(getattr(args, "allow_regen", False)),
                target_cves=target_cves or None,
            )

    # GHSA
    ghsa_source_obj = None
    ghsa_raw = getattr(args, "ghsa", None)
    if ghsa_raw is not None:
        ghsa_arg = str(ghsa_raw).strip()
        if not ghsa_arg:
            raise VppError("--ghsa value must not be empty or whitespace.", exit_code=2)
        ghsa_token_env = enrich_cfg.get("ghsa_token_env") if isinstance(enrich_cfg, dict) else None
        ghsa_source_obj = GHSAEnrichmentSource(ctx, token_env_name=ghsa_token_env)
        if ghsa_arg.lower() == "online":
            if offline_mode:
                raise VppError("Online --ghsa mode cannot be combined with --offline.", exit_code=2)
            budget = getattr(args, "ghsa_budget", None) or enrich_cfg.get("ghsa_online_prefetch_budget") or 25
            ghsa_source_obj.preload_online_for_cves(target_cves, max_lookups=int(budget))
        else:
            ghsa_source_obj.load_offline(
                db_path=ghsa_arg,
                target_cves=target_cves,
                target_purls=target_purls or None,
                force_reindex=bool(getattr(args, "refresh_cache", False)),
            )

    # OSV
    osv_source_obj = None
    osv_raw = getattr(args, "osv", None)
    if osv_raw is not None and not str(osv_raw).strip():
        raise VppError("--osv path must not be empty or whitespace.", exit_code=2)
    osv_arg = (
        str(osv_raw).strip()
        if osv_raw is not None
        else (enrich_cfg.get("osv_source") if isinstance(enrich_cfg, dict) else None)
    )
    if osv_arg:
        osv_source_obj = OSVEnrichmentSource(ctx)
        osv_source_obj.load_offline(
            db_path=str(osv_arg),
            target_cves=target_cves or None,
            target_purls=target_purls or None,
            force_reindex=bool(getattr(args, "refresh_cache", False)),
        )

    return {
        "nvd_cache": nvd_cache,
        "nvd_status": nvd_status,
        "kev_data": kev_data,
        "epss_data": epss_data,
        "exploit_data": exploit_data,
        "ghsa_source": ghsa_source_obj,
        "osv_source": osv_source_obj,
        "confidence_policy": confidence_policy,
        "sources": {
            "nvd": nvd_status,
            "kev": bool(kev_data),
            "kev_catalog_version": getattr(kev_data, "catalog_version", None),
            "kev_date_released": getattr(kev_data, "date_released", None),
            "kev_sha256": getattr(kev_data, "source_sha256", None),
            "epss": bool(epss_data),
            "epss_model_version": getattr(epss_data, "model_version", None),
            "epss_score_date": getattr(epss_data, "score_date", None),
            "epss_sha256": getattr(epss_data, "source_sha256", None),
            "exploitdb": bool(exploit_data),
            "ghsa": ghsa_source_obj is not None,
            "osv": osv_source_obj is not None,
        },
    }


def _print_v2_summary(
    db: VppDatabase,
    run_id: str,
    *,
    profile: str,
    diff_report: Optional[Any] = None,
    outputs: Optional[Dict[str, Optional[Path]]] = None,
    db_path: Optional[Path] = None,
) -> None:
    counts = get_run_summary_counts(db, run_id)
    shadows = get_shadow_assets(db, run_id)
    by_tier = counts.get("by_priority_tier", {})
    by_sla = counts.get("by_sla_bucket", {})
    by_status = counts.get("by_decision_status", {})

    inv_count = sum(
        int(by_status.get(k, 0) or 0)
        for k in ("deferred_invalidated", "accepted_invalidated", "mitigated_invalidated")
    )

    print("\n" + "=" * 64)
    print(f"  VulnParse-Pin v{__version__} Summary  |  run={run_id}  |  profile={profile}")
    print("=" * 64)
    print(
        f"  Assets: {counts['total_assets']} total "
        f"({counts['matched_assets']} matched, {counts['shadow_assets']} UNMATCHED SHADOW)"
    )
    print(
        f"  Findings: {counts['total_findings']} total "
        f"({counts['cve_findings']} cve_threat, {counts['exposure_findings']} exposure_weakness, "
        f"{counts['deduplicated_findings']} deduplicated across scanners)"
    )
    print(f"  KEV Matches: {counts['kev_findings']}")
    print(
        f"  Priority Tiers: P1={by_tier.get('P1', 0)}  P1B={by_tier.get('P1B', 0)}  "
        f"P2={by_tier.get('P2', 0)}  P3={by_tier.get('P3', 0)}  P4={by_tier.get('P4', 0)}"
    )
    if by_sla:
        sla_str = "  |  ".join(f"{k}: {v}" for k, v in sorted(by_sla.items()))
        print(f"  SLA Buckets: {sla_str}")
    if shadows:
        print(f"  [ALERT] Unmatched Shadow Assets ({len(shadows)}):")
        for s in shadows[:5]:
            ident = s.get("ip_address") or s.get("hostname") or s.get("canonical_key")
            print(
                f"    - {ident} (findings={s.get('finding_count', 0)}, "
                f"kev={s.get('kev_count', 0)}, internet_facing={s.get('internet_facing')})"
            )
    if inv_count > 0 or (diff_report is not None and getattr(diff_report, "invalidated_assumptions", None)):
        items = getattr(diff_report, "invalidated_assumptions", []) if diff_report is not None else []
        print(f"  [ALERT] Invalidated Deferrals/Assumptions: {max(inv_count, len(items))}")
        for item in items[:5]:
            print(
                f"    - {item.primary_cve or item.finding_id} ({item.decision_id or item.invalidation_kind}): "
                f"{', '.join(item.violated_predicates)}"
            )
    if diff_report is not None:
        sm = diff_report.summary
        print(
            f"  Diff ({diff_report.base_run_id} -> {diff_report.target_run_id}): "
            f"+{sm.newly_introduced_high_risk} high-risk | "
            f"{sm.threat_intel_escalated} escalated | "
            f"{sm.verified_remediated} remediated | "
            f"{sm.invalidated_assumptions} invalidated"
        )
    if db_path is not None:
        print(f"  Workspace DB: {db_path}")
        try:
            is_default_db = Path(db_path).name == ".vpp.db" and Path(db_path).resolve().parent == Path.cwd().resolve()
        except OSError:
            is_default_db = False
        print("  Open in TUI: vpp ui" if is_default_db else f"  Open in TUI: vpp ui --db {db_path}")
    if outputs:
        for k, v in outputs.items():
            if v is not None:
                print(f"  Export ({k}): {v}")
    print("=" * 64 + "\n")


def _verify_sqlite_caches_fail_closed(
    paths: AppPaths,
    *,
    skip_dbs: Optional[Set[str]] = None,
) -> None:
    """Verify existing threat-intel SQLite caches read-only and fail closed before runtime init."""
    skipped = set(skip_dbs or ())
    for sq_name in (
        "nvd_cache.sqlite3",
        "kev_cache.sqlite3",
        "epss_cache.sqlite3",
        "ghsa_cache.sqlite3",
        "osv_cache.sqlite3",
    ):
        if sq_name in skipped:
            continue
        sq_path = paths.cache_dir / sq_name
        if os.path.lexists(str(sq_path)):
            health = _verify_sqlite_sig_ro(sq_path, Path(f"{sq_path}.sig.json"))
            if health != "valid":
                raise VppError(
                    f"Threat-intel SQLite cache integrity check failed for '{sq_name}': {health}",
                    exit_code=1,
                )


def _apply_ml_mode_override(bundle: Any, args: Any) -> tuple[Any, Optional[str]]:
    """Apply CLI --ml-mode override onto RuntimeConfigBundle when provided."""
    raw_mode = getattr(args, "ml_mode", None)
    if not raw_mode:
        ml_pol = getattr(bundle, "ml_policy", None)
        return bundle, (getattr(ml_pol, "mode", None) if ml_pol is not None else None)

    ml_mode = str(raw_mode).strip().lower()
    if ml_mode not in ("off", "shadow", "active"):
        raise VppError(f"Unsupported --ml-mode '{raw_mode}'.", exit_code=2)

    g_cfg = dict(getattr(bundle, "global_config", {}) or {})
    ml_block = dict(g_cfg.get("ml") or {}) if isinstance(g_cfg.get("ml"), dict) else {}
    ml_block["mode"] = ml_mode
    g_cfg["ml"] = ml_block

    ml_pol = getattr(bundle, "ml_policy", None)
    if ml_pol is not None and is_dataclass(ml_pol):
        ml_pol = replace(ml_pol, mode=ml_mode)
    v2_cfg = getattr(bundle, "v2_config", None)
    if v2_cfg is not None and is_dataclass(v2_cfg) and ml_pol is not None:
        v2_cfg = replace(v2_cfg, ml=ml_pol)

    if is_dataclass(bundle):
        bundle = replace(bundle, global_config=g_cfg, ml_policy=ml_pol, v2_config=v2_cfg)
    return bundle, ml_mode


def _apply_ml_mode_to_ctx(base_ctx: RunContext, bundle: Any) -> RunContext:
    """Propagate overridden bundle global_config onto RunContext services."""
    cfg_yaml = getattr(bundle, "global_config", None)
    if not isinstance(cfg_yaml, dict):
        return base_ctx
    services = getattr(base_ctx, "services", None)
    if services is not None and is_dataclass(services):
        updated_services = replace(services, global_config=cfg_yaml)
        return replace(base_ctx, services=updated_services)
    return base_ctx


def _call_v2_duckdb_pipeline(
    v2_ctx: RunContext,
    *,
    bundle: Any,
    profile: Optional[str],
    nmap_path: Optional[str] = None,
    decisions_registry: Optional[Any] = None,
    now_utc: Optional[Any] = None,
    ml_mode: Optional[str] = None,
) -> Any:
    kwargs: Dict[str, Any] = {
        "bundle": bundle,
        "profile": profile,
        "decisions_registry": decisions_registry,
    }
    if nmap_path is not None:
        kwargs["nmap_path"] = nmap_path
    if now_utc is not None:
        kwargs["now_utc"] = now_utc
    try:
        if ml_mode is not None and "ml_mode" in inspect.signature(run_v2_duckdb_pipeline).parameters:
            kwargs["ml_mode"] = ml_mode
    except (TypeError, ValueError):
        pass
    return run_v2_duckdb_pipeline(v2_ctx, **kwargs)


def run_scan_command(args: Any) -> int:
    # Enforce unsafe CSV guard immediately before bootstrapping directories/logs
    if getattr(args, "no_csv_sanitize", False) and not getattr(args, "confirm_unsafe_csv", False):
        raise VppError(
            "Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv.",
            exit_code=2,
        )

    if (
        not bool(getattr(args, "debug_path_policy", False))
        and not bool(getattr(args, "allow_regen", False))
        and not bool(getattr(args, "refresh_cache", False))
    ):
        pre_paths = AppPaths.resolve(portable=getattr(args, "portable", None))
        skip_dbs: Set[str] = set()
        if bool(getattr(args, "no_nvd", False)):
            skip_dbs.add("nvd_cache.sqlite3")
        if bool(getattr(args, "no_kev", False)):
            skip_dbs.add("kev_cache.sqlite3")
        if bool(getattr(args, "no_epss", False)):
            skip_dbs.add("epss_cache.sqlite3")
        _verify_sqlite_caches_fail_closed(pre_paths, skip_dbs=skip_dbs)

    runtime = initialize_runtime(args)
    if runtime.debug_path_policy_only:
        return 0

    ctx = runtime.ctx
    pfh = runtime.pfh
    validate_webhook_runtime_config(ctx)

    db_path = authorize_output_path(pfh, args.db, label="DuckDB Workspace")
    try:
        _validate_duckdb_paths(db_path)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    asset_matcher: Optional[AssetContextMatcher] = None
    assets_sha: Optional[str] = None
    if getattr(args, "assets", None):
        asset_file = ctx.pfh.ensure_readable_file(args.assets, label="Assets Config")
        try:
            asset_matcher = AssetContextMatcher.from_file(asset_file, pfh=pfh)
        except Exception as exc:
            raise VppError(f"Invalid assets.yaml '{asset_file}': {exc}", exit_code=1) from exc
        assets_sha = _stream_file_sha256(asset_file)

    decisions_reg: Optional[DecisionsRegistry] = None
    decisions_sha: Optional[str] = None
    if getattr(args, "decisions", None):
        dec_file = ctx.pfh.ensure_readable_file(args.decisions, label="Decisions Config")
        try:
            decisions_reg = DecisionsRegistry.from_file(dec_file, pfh=pfh)
        except Exception as exc:
            raise VppError(f"Invalid decisions.yaml '{dec_file}': {exc}", exit_code=1) from exc
        decisions_sha = _stream_file_sha256(dec_file)
    if asset_matcher is not None and asset_matcher.inline_decisions:
        decisions_reg = merge_decisions_registries(decisions_reg, asset_matcher.inline_decisions_registry())

    run_id = getattr(args, "run_id", None) or (
        f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
    )
    config_hashes = {
        "config_yaml_sha256": _stream_file_sha256(runtime.cfg_yaml_path),
        "scoring_json_sha256": _stream_file_sha256(runtime.cfg_score_path),
        "tn_triage_json_sha256": _stream_file_sha256(runtime.cfg_topn_path),
        "assets_sha256": assets_sha,
        "decisions_sha256": decisions_sha,
    }

    try:
        db_ctx = VppDatabase(db_path)
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    with db_ctx as db:
        baseline_id = getattr(args, "baseline_run_id", None)
        if baseline_id:
            if db.execute("SELECT 1 FROM runs WHERE run_id = ?", [baseline_id]).fetchone() is None:
                raise VppError(f"Baseline run '{baseline_id}' does not exist in {db_path}.", exit_code=1)

        had_existing_run = db.execute("SELECT 1 FROM runs WHERE run_id = ?", [run_id]).fetchone() is not None
        diff_report = None
        try:
            ensure_run(
                db,
                run_id,
                vpp_version=__version__,
                profile=args.profile,
                config_sha256=config_hashes["config_yaml_sha256"],
                assets_sha256=assets_sha,
                decisions_sha256=decisions_sha,
                input_files=[str(p) for p in args.input_files],
                baseline_run_id=baseline_id,
                overwrite=bool(getattr(args, "run_id", None)),
            )

            _stream_files_to_db(
                ctx,
                runtime.detector,
                db,
                run_id,
                args.input_files,
                asset_matcher=asset_matcher,
                allow_large=bool(getattr(args, "allow_large", False)),
                allow_degraded_input=bool(getattr(args, "allow_degraded_input", True)),
                strict_ingestion=bool(getattr(args, "strict_ingestion", False)) or bool(getattr(args, "strict_schema", False)),
                min_ingestion_confidence=float(getattr(args, "min_ingestion_confidence", 0.0) or 0.0),
                show_ingestion_summary=bool(getattr(args, "show_ingestion_summary", False)),
            )

            eff_bundle, eff_ml_mode = _apply_ml_mode_override(runtime.config_bundle, args)
            ctx = _apply_ml_mode_to_ctx(ctx, eff_bundle)
            sources = _load_duckdb_sources(ctx, db, run_id, args, runtime)
            target_cves, target_purls = _collect_run_cves_and_purls(db, run_id)
            populate_enrichment_snapshots(
                db,
                run_id,
                ctx,
                sources,
                target_cves=target_cves,
                target_purls=target_purls,
            )

            v2_ctx = _build_v2_ctx(
                ctx,
                db=db,
                run_id=run_id,
                asset_matcher=asset_matcher,
                decisions_registry=decisions_reg,
            )
            _call_v2_duckdb_pipeline(
                v2_ctx,
                bundle=eff_bundle,
                profile=args.profile,
                nmap_path=str(args.nmap_ctx) if getattr(args, "nmap_ctx", None) else None,
                decisions_registry=decisions_reg,
                ml_mode=eff_ml_mode,
            )
            _flush_ledger_to_db(db, run_id, v2_ctx)

            if baseline_id:
                try:
                    diff_report = DiffEngine(db, decisions_registry=decisions_reg).compare(
                        baseline_id, run_id, persist=True
                    )
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
        except Exception:
            if not had_existing_run:
                try:
                    delete_run(db, run_id)
                except Exception:
                    pass
            raise

        try:
            written = export_v2_outputs(
                ctx=v2_ctx,
                db=db,
                run_id=run_id,
                args=args,
                diff_report=diff_report,
                config_hashes=config_hashes,
            )
        except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Failed to export scan outputs: {exc}", exit_code=1) from exc
        _print_v2_summary(
            db,
            run_id,
            profile=args.profile,
            diff_report=diff_report,
            outputs=written,
            db_path=db_path,
        )
    return 0


def run_demo_command(args: Any) -> int:
    if bool(getattr(args, "debug_path_policy", False)):
        import logging

        paths = AppPaths.resolve(portable=getattr(args, "portable", None))
        demo_logger = logging.getLogger("vulnparse_pin.demo.cli")
        if not demo_logger.handlers:
            demo_logger.addHandler(logging.NullHandler())
        demo_logger.propagate = False
        pfh = build_pfh(paths, demo_logger, args)
        print(f"\n[Path Policy]\n{pfh.describe_policy()}", file=sys.stderr)
        return 0

    from vulnparse_pin.reporting import renderer as _renderer
    from vulnparse_pin.utils.enricher import load_epss, load_kev
    from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
    from vulnparse_pin.utils import runmanifest as _rm

    with ExitStack() as stack:
        demo_root = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        temp_work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vpp-demo-")))

        # Isolated AppPaths inside temp_work so demo never touches user cache or makes network calls
        cache_dir = temp_work / "cache"
        iso_paths = AppPaths(
            portable=True,
            base_dir=temp_work,
            config_dir=temp_work / "config",
            data_dir=temp_work,
            cache_dir=cache_dir,
            log_dir=temp_work / "logs",
            output_dir=temp_work / "outputs",
            nvd_dir=cache_dir / "nvd",
            nvd_feeds_dir=cache_dir / "nvd" / "feeds",
            kev_dir=cache_dir / "kev",
            epss_dir=cache_dir / "epss",
            exploitdb_dir=cache_dir / "exploit_db",
        )
        files = ConfigSource.ensure_files(iso_paths)

        bootstrap_log = iso_paths.log_dir / "demo.log"
        logger = LoggerWrapper(str(bootstrap_log), log_level=str(getattr(args, "log_level", "INFO") or "INFO"))
        pfh = build_pfh(iso_paths, logger, args)

        if bool(getattr(args, "debug_path_policy", False)):
            logger.print_info(f"\n{pfh.describe_policy()}", label="Path Policy")
            return 0

        db_path = authorize_output_path(pfh, args.db, label="Demo DuckDB Workspace")
        try:
            _validate_duckdb_paths(db_path)
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(db_path)):
            db_path.unlink()
        wal_path = Path(f"{db_path}.wal")
        if os.path.lexists(str(wal_path)):
            wal_path.unlink()

        out_dir = authorize_output_dir(pfh, args.output_dir, label="Demo Output Directory")

        init_ctx = RunContext(paths=iso_paths, pfh=pfh, logger=logger, services=None)
        payloads = ConfigSource.read_payloads(init_ctx, files)
        validation = ConfigValidator.validate(init_ctx, payloads)
        bundle = ConfigProjector.project(validation)
        eff_bundle, eff_ml_mode = _apply_ml_mode_override(bundle, args)
        cfg_yaml = eff_bundle.global_config
        feed_policy = build_feed_cache_policy(cfg_yaml)
        feed_specs = {
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        }
        feed_cache = FeedCacheManager.from_ctx(init_ctx, specs=feed_specs, policy=feed_policy)
        nvd_cache = NVDFeedCache(init_ctx)
        detector = SchemaDetector(PARSER_SPECS)

        def _make_run_ctx() -> RunContext:
            svc = Services(
                feed_cache=feed_cache,
                nvd_cache=nvd_cache,
                scoring_config=bundle.scoring_policy.to_v1_policy(),
                topn_config=None,
                ledger=LedgerService(),
                runmanifest_mode="compact",
                global_config=cfg_yaml,
            )
            return RunContext(paths=iso_paths, pfh=pfh, logger=logger, services=svc)

        assets_path = demo_root / "assets.yaml"
        decisions_path = demo_root / "decisions.yaml"
        asset_matcher = AssetContextMatcher.from_file(assets_path, pfh=pfh)
        decisions_reg = DecisionsRegistry.from_file(decisions_path, pfh=pfh)

        config_hashes = {
            "config_yaml_sha256": _stream_file_sha256(files.global_yaml),
            "scoring_json_sha256": _stream_file_sha256(files.scoring_json),
            "tn_triage_json_sha256": _stream_file_sha256(files.topn_json),
            "assets_sha256": _stream_file_sha256(assets_path),
            "decisions_sha256": _stream_file_sha256(decisions_path),
        }

        intel_dir = demo_root / "intel_snapshot"
        now_dt = datetime.now(timezone.utc)
        base_dt = now_dt - timedelta(days=7)

        with VppDatabase(db_path) as db:
            # 1. Baseline run (prior state before CVE-2024-3094 entered KEV and before Log4Shell/Nuclei/Shadow assets)
            base_run_id = "demo-baseline"
            ctx_base = _make_run_ctx()
            ensure_run(
                db,
                base_run_id,
                created_at_utc=base_dt.isoformat().replace("+00:00", "Z"),
                vpp_version=__version__,
                profile=args.profile,
                config_sha256=config_hashes["config_yaml_sha256"],
                assets_sha256=config_hashes["assets_sha256"],
                decisions_sha256=config_hashes["decisions_sha256"],
                input_files=["demo_baseline.nessus"],
                overwrite=True,
            )
            _stream_files_to_db(
                ctx_base,
                detector,
                db,
                base_run_id,
                [demo_root / "demo_baseline.nessus"],
                asset_matcher=asset_matcher,
            )
            base_cves, base_purls = _collect_run_cves_and_purls(db, base_run_id)
            _load_local_nvd_into_cache(ctx_base, nvd_cache, intel_dir / "nvd.json", target_cves=base_cves)
            base_sources = {
                "nvd_cache": nvd_cache,
                "nvd_status": "Offline (Demo Baseline Snapshot)",
                "kev_data": {},
                "epss_data": {
                    "CVE-2024-3094": {"epss_score": 0.005, "epss_percentile": 0.52},
                    "CVE-2023-38545": {"epss_score": 0.0021, "epss_percentile": 0.42},
                    "CVE-2023-4863": {"epss_score": 0.015, "epss_percentile": 0.72},
                },
                "exploit_data": {},
                "sources": {
                    "nvd": "Offline (Demo Baseline Snapshot)",
                    "kev": False,
                    "epss": True,
                    "epss_model_version": "v2025.03.14",
                    "epss_score_date": "2026-10-25",
                },
            }
            populate_enrichment_snapshots(
                db, base_run_id, ctx_base, base_sources, target_cves=base_cves, target_purls=base_purls
            )
            v2_base_ctx = _build_v2_ctx(
                ctx_base, db=db, run_id=base_run_id, asset_matcher=asset_matcher, decisions_registry=decisions_reg
            )
            _call_v2_duckdb_pipeline(
                v2_base_ctx,
                bundle=eff_bundle,
                profile=args.profile,
                decisions_registry=decisions_reg,
                now_utc=base_dt,
                ml_mode=eff_ml_mode,
            )
            _flush_ledger_to_db(db, base_run_id, v2_base_ctx)

            # 2. Current multi-scanner run (Nessus + Trivy SARIF + Nuclei JSONL + Semgrep SARIF + Nmap)
            curr_run_id = "demo-current"
            ctx_curr = _make_run_ctx()
            demo_scan_files = [
                demo_root / "demo.nessus",
                demo_root / "demo_trivy.sarif",
                demo_root / "demo_nuclei.jsonl",
                demo_root / "demo_semgrep.sarif",
            ]
            ensure_run(
                db,
                curr_run_id,
                created_at_utc=now_dt.isoformat().replace("+00:00", "Z"),
                vpp_version=__version__,
                profile=args.profile,
                config_sha256=config_hashes["config_yaml_sha256"],
                assets_sha256=config_hashes["assets_sha256"],
                decisions_sha256=config_hashes["decisions_sha256"],
                input_files=[p.name for p in demo_scan_files],
                baseline_run_id=base_run_id,
                overwrite=True,
            )
            _stream_files_to_db(
                ctx_curr,
                detector,
                db,
                curr_run_id,
                demo_scan_files,
                asset_matcher=asset_matcher,
            )
            curr_cves, curr_purls = _collect_run_cves_and_purls(db, curr_run_id)
            _load_local_nvd_into_cache(ctx_curr, nvd_cache, intel_dir / "nvd.json", target_cves=curr_cves)
            kev_data = load_kev(
                ctx_curr, str(intel_dir / "kev.json"), force_refresh=True, allow_regen=True, target_cves=curr_cves
            )
            epss_data = load_epss(
                ctx_curr, path_url=str(intel_dir / "epss.csv"), force_refresh=True, allow_regen=True, target_cves=curr_cves
            )
            exploit_data = load_exploit_data(
                ctx_curr, source=str(intel_dir / "exploitdb.csv"), force_refresh=True, allow_regen=True
            )
            ghsa_src = GHSAEnrichmentSource(ctx_curr)
            ghsa_src.load_offline(
                db_path=str(intel_dir / "ghsa"),
                target_cves=curr_cves,
                target_purls=curr_purls or None,
                force_reindex=True,
            )
            curr_sources = {
                "nvd_cache": nvd_cache,
                "nvd_status": "Offline (Demo Intel Snapshot)",
                "kev_data": kev_data,
                "epss_data": epss_data,
                "exploit_data": exploit_data,
                "ghsa_source": ghsa_src,
                "sources": {
                    "nvd": "Offline (Demo Intel Snapshot)",
                    "kev": True,
                    "kev_catalog_version": getattr(kev_data, "catalog_version", None),
                    "kev_date_released": getattr(kev_data, "date_released", None),
                    "kev_sha256": getattr(kev_data, "source_sha256", None),
                    "epss": True,
                    "epss_model_version": getattr(epss_data, "model_version", None),
                    "epss_score_date": getattr(epss_data, "score_date", None),
                    "epss_sha256": getattr(epss_data, "source_sha256", None),
                    "exploitdb": True,
                    "ghsa": True,
                    "osv": False,
                },
            }
            populate_enrichment_snapshots(
                db, curr_run_id, ctx_curr, curr_sources, target_cves=curr_cves, target_purls=curr_purls
            )
            v2_curr_ctx = _build_v2_ctx(
                ctx_curr, db=db, run_id=curr_run_id, asset_matcher=asset_matcher, decisions_registry=decisions_reg
            )
            _call_v2_duckdb_pipeline(
                v2_curr_ctx,
                bundle=eff_bundle,
                profile=args.profile,
                nmap_path=str(demo_root / "demo_nmap.xml"),
                decisions_registry=decisions_reg,
                now_utc=now_dt,
                ml_mode=eff_ml_mode,
            )
            _flush_ledger_to_db(db, curr_run_id, v2_curr_ctx)

            diff_report = DiffEngine(
                db, decisions_registry=decisions_reg, now_utc=now_dt
            ).compare(base_run_id, curr_run_id, persist=True)

            template_dir = getattr(args, "template_dir", None)
            try:
                dossier_paths = _renderer.export_dossier_bundle(
                    db,
                    curr_run_id,
                    out_dir,
                    diff_report=diff_report,
                    template_dir=template_dir,
                    pfh=pfh,
                )
                roadmap_html = _renderer.render_executive_roadmap_html(
                    db,
                    curr_run_id,
                    diff_report=diff_report,
                    template_dir=template_dir,
                )
                simulator_html = _renderer.render_simulator_html(db, curr_run_id)
            except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(f"Failed to render demo report templates: {exc}", exit_code=1) from exc
            roadmap_path = write_text_via_pfh(
                pfh, out_dir / "executive_roadmap.html", roadmap_html, label="Executive Roadmap HTML"
            )
            simulator_path = write_text_via_pfh(
                pfh, out_dir / "remediation_simulator.html", simulator_html, label="Interactive Remediation Simulator HTML"
            )

            rm_path = authorize_output_path(pfh, out_dir / "runmanifest.json", label="Demo RunManifest")
            outputs_meta = {
                "json": None,
                "csv": None,
                "executive_markdown": str(dossier_paths["markdown"]),
                "technical_markdown": str(dossier_paths["markdown"]),
                "dossier_html": str(dossier_paths["html"]),
                "executive_roadmap_html": str(roadmap_path),
            }
            build_rm_db = getattr(_rm, "build_runmanifest_from_db", None)
            if callable(build_rm_db):
                rm_kwargs: Dict[str, Any] = {
                    "config_hashes": config_hashes,
                    "outputs": outputs_meta,
                    "mode": "compact",
                }
                try:
                    if "manifest_dir" in inspect.signature(build_rm_db).parameters:
                        rm_kwargs["manifest_dir"] = rm_path.parent
                except (TypeError, ValueError):
                    pass
                manifest = build_rm_db(
                    db,
                    curr_run_id,
                    **rm_kwargs,
                )
                _rm.write_runmanifest(v2_curr_ctx, manifest, rm_path)
                digest = (manifest.get("verification") or {}).get("manifest_digest")
                if digest:
                    db.execute("UPDATE runs SET manifest_digest = ? WHERE run_id = ?", [digest, curr_run_id])
            else:
                rm_path = None

            _print_v2_summary(
                db,
                curr_run_id,
                profile=args.profile,
                diff_report=diff_report,
                outputs={
                    "dossier_md": Path(dossier_paths["markdown"]),
                    "dossier_html": Path(dossier_paths["html"]),
                    "roadmap_html": roadmap_path,
                    "simulator_html": simulator_path,
                    "runmanifest": rm_path,
                },
                db_path=db_path,
            )

    if bool(getattr(args, "gui", False)):
        gui_args = SimpleNamespace(
            db=str(db_path),
            run_id="demo-current",
            host="127.0.0.1",
            port=8787,
            no_open=not sys.stdout.isatty(),
            allow_write=False,
            auth_token_env=None,
            assets=None,
            decisions=None,
            workspace_root=str(db_path.resolve().parent),
            template_dir=getattr(args, "template_dir", None),
            portable=getattr(args, "portable", None),
            forbid_symlinks_read=getattr(args, "forbid_symlinks_read", True),
            forbid_symlinks_write=getattr(args, "forbid_symlinks_write", True),
            enforce_root_read=getattr(args, "enforce_root_read", False),
            enforce_root_write=getattr(args, "enforce_root_write", True),
            file_mode=getattr(args, "file_mode", 0o600),
            dir_mode=getattr(args, "dir_mode", 0o700),
            debug_path_policy=False,
            log_level=getattr(args, "log_level", "INFO"),
            log_file=getattr(args, "log_file", "vulnparse_pin.log"),
        )
        return run_gui_command(gui_args)

    if not bool(getattr(args, "no_ui", False)) and sys.stdout.isatty():
        import logging

        try:
            import textual  # noqa: F401
            from vulnparse_pin.ui.app import VppApp
        except ImportError:
            print('Interactive TUI skipped (optional dependency missing). Install with: pip install "vulnparse-pin[ui]"')
            return 0
        demo_ui_logger = logging.getLogger("vulnparse_pin.demo.ui")
        if not demo_ui_logger.handlers:
            demo_ui_logger.addHandler(logging.NullHandler())
        demo_ui_logger.propagate = False
        demo_ui_roots = [out_dir.resolve(), db_path.resolve().parent]
        demo_ui_pfh = PermFileHandler(
            logger=demo_ui_logger,
            root_dir=demo_ui_roots[0],
            allowed_roots=list(dict.fromkeys(demo_ui_roots)),
            max_log_path_chars=80,
            hide_home=True,
            forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
            forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
            enforce_roots_on_read=bool(getattr(args, "enforce_root_read", False)),
            enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
            file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
            dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
        )
        demo_ui_paths = AppPaths.resolve(portable=getattr(args, "portable", None))
        app = VppApp(
            db_path=db_path,
            run_id="demo-current",
            output_dir=out_dir,
            template_dir=getattr(args, "template_dir", None),
            pfh=demo_ui_pfh,
            config_bundle=eff_bundle,
            app_paths=demo_ui_paths,
        )
        app.run()
        if getattr(app, "_exception", None) is not None:
            raise VppError(f"TUI error: {app._exception}", exit_code=1)

    return 0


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


def _copy_file_to_temp_0600(pfh: Any, src_path: Path, dst_path: Path, *, label: str) -> None:
    with pfh.open_for_read(src_path, mode="rb", label=label, log=False) as src_fh:
        fd = os.open(
            str(dst_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        fd_owned = True
        try:
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            dst_fh = os.fdopen(fd, "wb")
            fd_owned = False
            with dst_fh:
                shutil.copyfileobj(src_fh, dst_fh, length=1024 * 1024)
        except Exception:
            if fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if os.path.lexists(str(dst_path)):
                    os.unlink(dst_path)
            except OSError:
                pass
            raise


def _copy_db_to_temp_for_re_enrich(pfh: Any, db_path: Path, tmp_dir: Path) -> Path:
    """Copy a DuckDB workspace (and WAL if present) into tmp_dir via PFH read validation at 0o600."""
    temp_db = tmp_dir / db_path.name
    _copy_file_to_temp_0600(pfh, db_path, temp_db, label="DuckDB Workspace")
    wal_path = Path(f"{db_path}.wal")
    if os.path.lexists(str(wal_path)):
        _check_no_symlinks_or_loops(wal_path, label="DuckDB WAL sidecar")
        temp_wal = tmp_dir / wal_path.name
        try:
            _copy_file_to_temp_0600(pfh, wal_path, temp_wal, label="DuckDB WAL sidecar")
        except Exception:
            try:
                if os.path.lexists(str(temp_db)):
                    os.unlink(temp_db)
            except OSError:
                pass
            raise
    return temp_db


def _re_evaluate_stored_triage_assumptions(
    db: VppDatabase,
    source_run_id: str,
    target_run_id: str,
) -> None:
    """When no decisions.yaml was supplied to --re-enrich, re-evaluate stored DB decision assumptions."""
    rows = db.execute(
        """
        SELECT
            src_td.finding_id,
            src_td.decision_status,
            src_td.decision_id,
            src_td.assumed_state_json,
            src_td.rationale_summary,
            a.internet_facing,
            e.in_kev,
            e.epss_score,
            e.epss_percentile,
            e.cvss_score,
            e.cvss_provenance,
            e.cvss_vector,
            fc_agg.fc_in_kev,
            fc_agg.fc_epss_score,
            fc_agg.fc_epss_percentile,
            fc_agg.fc_cvss_score,
            f.scanner_cvss_score,
            f.scanner_cvss_vector,
            s.score_trace_json
        FROM triage_decisions src_td
        JOIN findings f
          ON f.run_id = ? AND f.finding_id = src_td.finding_id
        LEFT JOIN assets a
          ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN scores s
          ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e
          ON e.run_id = f.run_id
         AND UPPER(e.cve_id) = COALESCE(
             UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
             UPPER(f.primary_cve)
         )
        LEFT JOIN (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev,
                MAX(es.epss_score) AS fc_epss_score,
                MAX(es.epss_percentile) AS fc_epss_percentile,
                MAX(es.cvss_score) AS fc_cvss_score
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.finding_id
        ) fc_agg
          ON fc_agg.finding_id = f.finding_id
        WHERE src_td.run_id = ?
          AND LOWER(COALESCE(src_td.decision_status, '')) IN (
              'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted',
              'deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated'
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
        t_in_kev,
        t_epss,
        t_epss_pct,
        snap_cvss,
        snap_prov,
        snap_vec,
        fc_in_kev,
        fc_epss,
        fc_epss_pct,
        fc_cvss,
        scan_cvss,
        scan_vec,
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
        epss_vals = [float(v) for v in (t_epss, fc_epss) if v is not None]
        eff_epss = max(epss_vals) if epss_vals else None
        pct_vals = [float(v) for v in (t_epss_pct, fc_epss_pct) if v is not None]
        eff_epss_pct = max(pct_vals) if pct_vals else None
        snap_cvss_vals = [float(v) for v in (snap_cvss, fc_cvss) if v is not None]
        agg_snap_cvss = max(snap_cvss_vals) if snap_cvss_vals else None

        eff_cvss, _, _, _ = resolve_effective_cvss_fields(
            snap_cvss=agg_snap_cvss,
            snap_prov=snap_prov,
            snap_vec=snap_vec,
            scanner_cvss=scan_cvss,
            scanner_vec=scan_vec,
            score_trace=score_trace,
        )
        if eff_cvss is None and scan_vec:
            eff_cvss = compute_cvss_base_score(scan_vec)

        violated, reasons = _evaluate_assumed_state_predicates(
            eval_assumed,
            target_in_kev=eff_in_kev,
            target_epss=eff_epss,
            target_epss_pct=eff_epss_pct,
            target_facing=bool(t_facing) if t_facing is not None else None,
            target_cvss=float(eff_cvss) if eff_cvss is not None else None,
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
                json.dumps(payload, sort_keys=True, ensure_ascii=True),
                new_rationale,
                target_run_id,
                fid,
            ],
        )


def run_diff_command(args: Any) -> int:
    args._quiet_banner = True
    args._read_only_bootstrap = True
    re_enrich = bool(getattr(args, "re_enrich", False))

    if re_enrich and not bool(getattr(args, "debug_path_policy", False)):
        pre_paths = AppPaths.resolve(portable=getattr(args, "portable", None))
        _verify_sqlite_caches_fail_closed(pre_paths)

    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    ctx = runtime.ctx
    pfh = runtime.pfh

    if re_enrich:
        for feed_key in ("kev", "epss", "exploit_db"):
            data_path, _, _ = runtime.feed_cache.resolve(feed_key)
            if os.path.lexists(str(data_path)):
                try:
                    runtime.feed_cache.ensure_feed_checksum(feed_key, allow_regen=False)
                except Exception as exc:
                    raise VppError(
                        f"Threat-intel feed cache integrity check failed for '{feed_key}': {exc}",
                        exit_code=1,
                    ) from exc

    base_arg = getattr(args, "base", None)
    target_arg = getattr(args, "target", None)
    decisions_sha: Optional[str] = None
    decisions_reg = None
    if getattr(args, "decisions", None):
        dec_file = pfh.ensure_readable_file(args.decisions, label="Decisions Config")
        try:
            decisions_reg = DecisionsRegistry.from_file(dec_file, pfh=pfh)
        except Exception as exc:
            raise VppError(f"Invalid decisions.yaml '{dec_file}': {exc}", exit_code=1) from exc
        decisions_sha = _stream_file_sha256(dec_file)

    def _is_file_or_symlink(raw_val: Optional[str]) -> bool:
        if not raw_val:
            return False
        try:
            st = os.lstat(raw_val)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            pfh.ensure_readable_file(raw_val, label="Diff Input")
            return True
        return stat.S_ISREG(st.st_mode)

    base_is_file = _is_file_or_symlink(base_arg)
    target_is_file = _is_file_or_symlink(target_arg)
    if base_arg is not None and target_arg is not None and (base_is_file != target_is_file):
        raise VppError(
            f"Cannot diff a scan file with a missing path or run ID ('{base_arg}' vs '{target_arg}'). "
            "Provide two existing scan files or two run IDs.",
            exit_code=2,
        )

    is_file_pair = base_is_file and target_is_file
    if is_file_pair and re_enrich:
        raise VppError(
            "--re-enrich cannot be combined with scan file paths; pass run IDs from --db instead.",
            exit_code=2,
        )

    if is_file_pair:
        diff_profile = getattr(args, "profile", None) or "default"
        asset_matcher = None
        if getattr(args, "assets", None):
            try:
                asset_matcher = AssetContextMatcher.from_file(args.assets, pfh=pfh)
            except Exception as exc:
                raise VppError(f"Invalid assets.yaml '{args.assets}': {exc}", exit_code=1) from exc
            if asset_matcher.inline_decisions:
                decisions_reg = merge_decisions_registries(decisions_reg, asset_matcher.inline_decisions_registry())
        with VppDatabase(":memory:") as db:
            base_id = "diff-base"
            target_id = "diff-target"
            now_dt = datetime.now(timezone.utc)
            base_dt = now_dt - timedelta(seconds=5)
            for rid, fpath, ts in ((base_id, Path(base_arg), base_dt), (target_id, Path(target_arg), now_dt)):
                ensure_run(
                    db,
                    rid,
                    created_at_utc=ts.isoformat().replace("+00:00", "Z"),
                    vpp_version=__version__,
                    profile=diff_profile,
                    input_files=[str(fpath)],
                    overwrite=True,
                )
                _stream_files_to_db(ctx, runtime.detector, db, rid, [fpath], asset_matcher=asset_matcher)
                sources = _load_duckdb_sources(ctx, db, rid, args, runtime)
                cves, purls = _collect_run_cves_and_purls(db, rid)
                populate_enrichment_snapshots(db, rid, ctx, sources, target_cves=cves, target_purls=purls)
                v2_ctx = _build_v2_ctx(ctx, db=db, run_id=rid, asset_matcher=asset_matcher, decisions_registry=decisions_reg)
                run_v2_duckdb_pipeline(v2_ctx, bundle=runtime.config_bundle, profile=diff_profile, decisions_registry=decisions_reg, now_utc=ts)
            report = DiffEngine(db, decisions_registry=decisions_reg).compare(base_id, target_id, persist=False)
    elif re_enrich:
        db_path = _authorize_existing_db_path(pfh, args.db, read_only=True)
        with tempfile.TemporaryDirectory(prefix="vpp-re-enrich-") as tmp_str:
            temp_db_path = _copy_db_to_temp_for_re_enrich(pfh, db_path, Path(tmp_str))
            try:
                db_ctx = VppDatabase(temp_db_path)
            except (duckdb.Error, OSError, ValueError) as exc:
                raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
            with db_ctx as db:
                try:
                    base_id, target_source_id = resolve_re_enrich_run_ids(db, base_arg, target_arg)
                except (ValueError, duckdb.Error) as exc:
                    raise VppError(str(exc), exit_code=1) from exc

                stored_row = db.execute(
                    "SELECT profile, intel_metadata_json FROM runs WHERE run_id = ?",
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

                stored_snaps = db.execute(
                    """
                    SELECT cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
                           epss_score, epss_percentile, in_kev, kev_date_added, kev_due_date,
                           kev_ransomware, kev_required_action, verified_exploit, exploit_refs_json,
                           ghsa_ids_json, osv_ids_json
                    FROM enrichment_snapshots
                    WHERE run_id = ?
                    """,
                    [target_source_id],
                ).fetchall()

                re_enriched_id = f"{target_source_id}__re_enriched_{uuid4().hex[:8]}"
                clone_run_for_re_enrichment(
                    db,
                    target_source_id,
                    re_enriched_id,
                    baseline_run_id=base_id,
                    decisions_sha256=decisions_sha,
                    profile=effective_profile,
                )

                offline_args = _make_offline_re_enrich_args(args)
                try:
                    sources = _load_duckdb_sources(ctx, db, re_enriched_id, offline_args, runtime)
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
                kev_local_present = bool(getattr(args, "kev_feed", None)) or kev_cache_path.exists()
                epss_local_present = bool(getattr(args, "epss_feed", None)) or epss_cache_path.exists()
                edb_local_present = bool(getattr(args, "exploit_db", None)) or edb_cache_path.exists()

                # When local feed caches are absent, preserve stored enrichment snapshots
                # from the target run instead of silently wiping KEV/EPSS/Exploit-DB/CVSS intel.
                if stored_snaps:
                    if not kev_local_present and not bool(getattr(args, "no_kev", False)):
                        preserved_kev: Dict[str, Dict[str, Any]] = {}
                        for row in stored_snaps:
                            if bool(row[7]):
                                cve_u = str(row[0]).strip().upper()
                                preserved_kev[cve_u] = {
                                    "cve_id": cve_u,
                                    "date_added": row[8],
                                    "due_date": row[9],
                                    "known_ransomware": row[10],
                                    "required_action": row[11],
                                }
                        if preserved_kev:
                            sources["kev_data"] = preserved_kev
                            sources["sources"]["kev"] = True
                            for mk in ("kev_catalog_version", "kev_date_released", "kev_sha256"):
                                if not sources["sources"].get(mk) and stored_intel_meta.get(mk):
                                    sources["sources"][mk] = stored_intel_meta.get(mk)

                    if not epss_local_present and not bool(getattr(args, "no_epss", False)):
                        preserved_epss: Dict[str, Dict[str, Any]] = {}
                        for row in stored_snaps:
                            if row[5] is not None:
                                cve_u = str(row[0]).strip().upper()
                                preserved_epss[cve_u] = {
                                    "epss_score": row[5],
                                    "epss_percentile": row[6],
                                }
                        if preserved_epss:
                            sources["epss_data"] = preserved_epss
                            sources["sources"]["epss"] = True
                            for mk in ("epss_model_version", "epss_score_date", "epss_sha256"):
                                if not sources["sources"].get(mk) and stored_intel_meta.get(mk):
                                    sources["sources"][mk] = stored_intel_meta.get(mk)

                    if not edb_local_present and not bool(getattr(args, "no_exploit", False)):
                        preserved_edb: Dict[str, List[Dict[str, Any]]] = {}
                        for row in stored_snaps:
                            if bool(row[12]):
                                cve_u = str(row[0]).strip().upper()
                                try:
                                    refs = json.loads(row[13]) if row[13] else []
                                except Exception:
                                    refs = []
                                if isinstance(refs, list) and refs:
                                    preserved_edb[cve_u] = [r for r in refs if isinstance(r, dict)]
                                else:
                                    preserved_edb[cve_u] = [{"source": "stored_snapshot"}]
                        if preserved_edb:
                            sources["exploit_data"] = preserved_edb
                            sources["sources"]["exploitdb"] = True

                cves, purls = _collect_run_cves_and_purls(db, re_enriched_id)
                populate_enrichment_snapshots(db, re_enriched_id, ctx, sources, target_cves=cves, target_purls=purls)

                if stored_snaps:
                    for row in stored_snaps:
                        cve_u = str(row[0]).strip().upper()
                        stored_cvss, stored_vec, stored_ver, stored_prov = row[1], row[2], row[3], row[4]
                        if stored_prov in ("NVD", "CNA", "GHSA", "OSV") and stored_cvss is not None:
                            cur_snap = db.execute(
                                "SELECT cvss_provenance FROM enrichment_snapshots WHERE run_id = ? AND UPPER(cve_id) = ?",
                                [re_enriched_id, cve_u],
                            ).fetchone()
                            if cur_snap and str(cur_snap[0] or "").strip().lower() in ("", "missing"):
                                db.execute(
                                    """
                                    UPDATE enrichment_snapshots
                                    SET cvss_score = ?, cvss_vector = ?, cvss_version = ?, cvss_provenance = ?,
                                        ghsa_ids_json = COALESCE(NULLIF(ghsa_ids_json, '[]'), ?),
                                        osv_ids_json = COALESCE(NULLIF(osv_ids_json, '[]'), ?)
                                    WHERE run_id = ? AND UPPER(cve_id) = ?
                                    """,
                                    [stored_cvss, stored_vec, stored_ver, stored_prov, row[14], row[15], re_enriched_id, cve_u],
                                )

                v2_ctx = _build_v2_ctx(ctx, db=db, run_id=re_enriched_id, decisions_registry=decisions_reg)
                run_v2_duckdb_pipeline(
                    v2_ctx,
                    bundle=runtime.config_bundle,
                    profile=effective_profile,
                    decisions_registry=decisions_reg,
                )
                if decisions_reg is None:
                    _re_evaluate_stored_triage_assumptions(db, target_source_id, re_enriched_id)

                report = DiffEngine(db, decisions_registry=decisions_reg).compare(
                    base_id, re_enriched_id, persist=False
                )
    else:
        db_path = _authorize_existing_db_path(pfh, args.db, read_only=False)
        try:
            db_ctx = VppDatabase(db_path)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
        with db_ctx as db:
            try:
                report = DiffEngine(db, decisions_registry=decisions_reg).compare(
                    base_arg, target_arg, persist=True
                )
            except (ValueError, duckdb.Error) as exc:
                raise VppError(str(exc), exit_code=1) from exc

    sm = report.summary
    print(f"VPP Diff: {report.base_run_id} -> {report.target_run_id}")
    print(f"  Newly Introduced High Risk : {sm.newly_introduced_high_risk} (all new: {sm.newly_introduced_all})")
    print(f"  Threat Intel Escalated     : {sm.threat_intel_escalated}")
    print(
        f"  Verified Remediated        : {sm.verified_remediated} "
        f"(patched={sm.verified_remediated_confirmed}, asset_missing={sm.verified_remediated_asset_missing})"
    )
    print(f"  Invalidated Assumptions    : {sm.invalidated_assumptions}")
    print(
        f"  Shadow Assets Delta        : +{sm.shadow_assets_new} new / -{sm.shadow_assets_resolved} resolved"
    )

    template_dir = getattr(args, "template_dir", None)
    if getattr(args, "output_pr_comment", None):
        from vulnparse_pin.reporting import renderer as _renderer
        try:
            pr_md = _renderer.render_diff_pr_comment(report, template_dir=template_dir)
        except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Failed to render PR diff comment: {exc}", exit_code=1) from exc
        write_text_via_pfh(pfh, Path(args.output_pr_comment), pr_md, label="PR Diff Comment")

    if getattr(args, "output_md", None):
        from vulnparse_pin.reporting import renderer as _renderer
        try:
            diff_md = _renderer.render_diff_pr_comment(report, template_dir=template_dir)
        except (TemplateError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Failed to render Markdown diff report: {exc}", exit_code=1) from exc
        write_text_via_pfh(pfh, Path(args.output_md), diff_md, label="Markdown Diff Report")

    if getattr(args, "output_json", None):
        out_json = authorize_output_path(pfh, args.output_json, label="JSON Diff Report")
        with pfh.open_for_write(out_json, mode="w", encoding="utf-8", label="JSON Diff Report") as fh:
            json.dump(report.to_dict(), fh, indent=2, allow_nan=False)
            fh.write("\n")

    fail_on_val = getattr(args, "fail_on", "none")
    try:
        return evaluate_fail_gate(report, fail_on_val)
    except ValueError as exc:
        if str(fail_on_val).strip().lower() == "pre-kev":
            from vulnparse_pin.mcp.tools import _evaluate_fail_gate_compat

            return _evaluate_fail_gate_compat(report, fail_on_val)
        raise VppError(str(exc), exit_code=2) from exc


def _authorize_existing_db_path(pfh: Any, raw_db: Any, *, read_only: bool) -> Path:
    raw_path = Path(raw_db)
    try:
        _validate_duckdb_paths(raw_path)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    if not os.path.lexists(str(raw_path)):
        raise VppError(
            f"DuckDB workspace not found: {raw_path}. Run 'vpp scan' or 'vpp demo' first.",
            exit_code=1,
        )

    try:
        checked = pfh.ensure_readable_file(raw_path, label="DuckDB Workspace")
        if read_only:
            return checked
        return authorize_output_path(pfh, raw_path, label="DuckDB Workspace")
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Invalid DuckDB workspace path '{raw_path}': {exc}", exit_code=1) from exc


def run_ui_command(args: Any) -> int:
    try:
        import textual  # noqa: F401
        from vulnparse_pin.ui.app import VppApp
    except ImportError as exc:
        msg = 'Textual UI dependencies are not installed. Install with: pip install "vulnparse-pin[ui]"'
        raise VppError(msg, exit_code=1) from exc

    args._quiet_banner = True
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    raw_db = Path(args.db)
    try:
        _check_no_symlinks_or_loops(raw_db, label="DuckDB Workspace")
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc
    db_path = _authorize_existing_db_path(pfh, raw_db, read_only=False)

    requested_run_id = getattr(args, "run_id", None)
    try:
        with VppDatabase(db_path, read_only=True) as db:
            runs = list_runs(db)
            if requested_run_id and not any(r["run_id"] == requested_run_id for r in runs):
                raise VppError(f"Run '{requested_run_id}' does not exist in {db_path}.", exit_code=1)
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    decisions_arg = getattr(args, "decisions", None)
    decisions_path: Optional[Path] = None
    if decisions_arg:
        raw_dec = Path(decisions_arg)
        try:
            _check_no_symlinks_or_loops(raw_dec, label="Decisions Config")
            dec_file = pfh.ensure_readable_file(raw_dec, label="Decisions Config")
            DecisionsRegistry.from_file(dec_file, pfh=pfh)
            decisions_path = authorize_output_path(pfh, raw_dec, label="Decisions Config")
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Invalid decisions.yaml '{decisions_arg}': {exc}", exit_code=1) from exc

    assets_arg = getattr(args, "assets", None)
    assets_path: Optional[Path] = None
    if assets_arg:
        raw_assets = Path(assets_arg)
        try:
            if getattr(pfh, "forbid_symlinks_read", True):
                _check_no_symlinks_or_loops(raw_assets, label="Assets Config")
            assets_path = pfh.ensure_readable_file(raw_assets, label="Assets Config")
            AssetContextMatcher.from_file(assets_path, pfh=pfh)
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Invalid assets.yaml '{assets_arg}': {exc}", exit_code=1) from exc

    app = VppApp(
        db_path=db_path,
        run_id=requested_run_id,
        assets_path=assets_path,
        decisions_path=decisions_path,
        output_dir=getattr(args, "output_dir", "."),
        template_dir=getattr(args, "template_dir", None),
        pfh=pfh,
        config_bundle=runtime.config_bundle,
        app_paths=runtime.paths,
    )
    app.run()
    if getattr(app, "_exception", None) is not None:
        raise VppError(f"TUI error: {app._exception}", exit_code=1)
    return 0


def run_export_command(args: Any) -> int:
    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_path = _authorize_existing_db_path(pfh, args.db, read_only=True)

    cfg_yaml = runtime.cfg_yaml if isinstance(runtime.cfg_yaml, dict) else {}
    cfg_decisions_blk = cfg_yaml.get("decisions") if isinstance(cfg_yaml.get("decisions"), dict) else {}
    cfg_assets_blk = cfg_yaml.get("assets") if isinstance(cfg_yaml.get("assets"), dict) else {}
    cli_decisions_arg = getattr(args, "decisions", None)
    cli_assets_arg = getattr(args, "assets", None)
    cfg_decisions_path = cfg_decisions_blk.get("path") if cfg_decisions_blk else None
    cfg_assets_path = cfg_assets_blk.get("path") if cfg_assets_blk else None

    decisions_reg: Optional[DecisionsRegistry] = None
    raw_dec_candidate = cli_decisions_arg
    if raw_dec_candidate is None and isinstance(cfg_decisions_path, str) and cfg_decisions_path.strip():
        expanded_dec = Path(cfg_decisions_path.strip()).expanduser()
        if os.path.lexists(str(expanded_dec)):
            raw_dec_candidate = expanded_dec
    if raw_dec_candidate is not None:
        raw_dec = Path(raw_dec_candidate)
        try:
            if getattr(pfh, "forbid_symlinks_read", True):
                _check_no_symlinks_or_loops(raw_dec, label="Decisions Config")
            dec_file = pfh.ensure_readable_file(raw_dec, label="Decisions Config")
            decisions_reg = DecisionsRegistry.from_file(dec_file, pfh=pfh)
        except Exception as exc:
            raise VppError(f"Invalid decisions.yaml '{raw_dec_candidate}': {exc}", exit_code=1) from exc

    raw_assets_candidate = cli_assets_arg
    if raw_assets_candidate is None and isinstance(cfg_assets_path, str) and cfg_assets_path.strip():
        expanded_assets = Path(cfg_assets_path.strip()).expanduser()
        if os.path.lexists(str(expanded_assets)):
            raw_assets_candidate = expanded_assets
    if raw_assets_candidate is not None:
        raw_assets = Path(raw_assets_candidate)
        try:
            if getattr(pfh, "forbid_symlinks_read", True):
                _check_no_symlinks_or_loops(raw_assets, label="Assets Config")
            asset_file = pfh.ensure_readable_file(raw_assets, label="Assets Config")
            asset_matcher = AssetContextMatcher.from_file(asset_file, pfh=pfh)
        except Exception as exc:
            raise VppError(f"Invalid assets.yaml '{raw_assets_candidate}': {exc}", exit_code=1) from exc
        if asset_matcher.inline_decisions:
            decisions_reg = merge_decisions_registries(decisions_reg, asset_matcher.inline_decisions_registry())

    try:
        db_ctx = VppDatabase(db_path, read_only=True)
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    with db_ctx as db:
        try:
            runs = list_runs(db)
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to query DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc
        if not runs:
            raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
        run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
        if not any(r["run_id"] == run_id for r in runs):
            raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)

        diff_report = None
        if len(runs) >= 2:
            try:
                diff_report = DiffEngine(db, decisions_registry=decisions_reg).compare(target_run_id=run_id)
            except Exception:
                diff_report = None

        fmt = str(args.format)
        template_dir = getattr(args, "template_dir", None)
        finding_id = getattr(args, "finding_id", None)
        out_arg = getattr(args, "output", None)

        if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html"):
            from vulnparse_pin.reporting import renderer as _renderer
            try:
                if fmt == "dossier-md":
                    content = _renderer.render_dossier_markdown(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=template_dir
                    )
                elif fmt == "dossier-html":
                    content = _renderer.render_dossier_html(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=template_dir
                    )
                elif fmt == "roadmap-md":
                    content = _renderer.render_executive_roadmap_markdown(
                        db, run_id, diff_report=diff_report, template_dir=template_dir
                    )
                else:
                    content = _renderer.render_executive_roadmap_html(
                        db, run_id, diff_report=diff_report, template_dir=template_dir
                    )
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render '{fmt}' export: {exc}", exit_code=1) from exc

            if out_arg:
                written = write_text_via_pfh(pfh, Path(out_arg), content, label=f"Export ({fmt})")
                print(f"[OK] Exported {fmt}: {written}")
            else:
                print(content)
            return 0

        if fmt in ("remediation-json", "remediation-md", "simulator-html"):
            from vulnparse_pin.reporting.renderer import (
                render_remediation_json,
                render_remediation_markdown,
                render_simulator_html,
            )

            try:
                if fmt == "remediation-json":
                    content = render_remediation_json(db, run_id)
                elif fmt == "remediation-md":
                    content = render_remediation_markdown(db, run_id)
                else:
                    content = render_simulator_html(db, run_id)
            except (TemplateError, FileNotFoundError, ValueError, OSError, duckdb.Error) as exc:
                raise VppError(f"Failed to render '{fmt}' export: {exc}", exit_code=1) from exc

            if out_arg:
                written = write_text_via_pfh(pfh, Path(out_arg), content, label=f"Export ({fmt})")
                print(f"[OK] Exported {fmt}: {written}")
            else:
                print(content)
            return 0

        if fmt == "csv":
            csv_sanitization = not bool(getattr(args, "no_csv_sanitize", False))
            if not csv_sanitization and not bool(getattr(args, "confirm_unsafe_csv", False)):
                msg = (
                    "Refusing to disable CSV cell sanitization without explicit --confirm-unsafe-csv "
                    "(spreadsheet formula injection protection)."
                )
                raise VppError(msg, exit_code=2)
            from vulnparse_pin.utils import csv_exporter as _csv_exp
            target = authorize_output_path(
                pfh, out_arg or f"vpp_{run_id}.csv", label="CSV Export File"
            )
            invoke_duckdb_csv_export(
                _csv_exp.export_duckdb_csv,
                db,
                run_id,
                target,
                profile=args.csv_profile,
                pfh=pfh,
                csv_sanitization=csv_sanitization,
            )
            print(f"[OK] Exported csv: {target}")
            return 0

        if fmt == "json":
            from vulnparse_pin.utils import reportgen as _reportgen
            target = authorize_output_path(
                pfh, out_arg or f"vpp_{run_id}.json", label="JSON Export File"
            )
            invoke_duckdb_json_export(
                _reportgen.export_duckdb_json,
                db,
                run_id,
                target,
                presentation=args.overlay_mode,
                pfh=pfh,
                pretty_print=bool(getattr(args, "pretty_print", False)),
            )
            print(f"[OK] Exported json: {target}")
            return 0

    raise VppError(f"Unsupported export format: {args.format}", exit_code=2)


def _build_verify_pfh(args: Any) -> PermFileHandler:
    import logging

    paths = AppPaths.resolve(portable=getattr(args, "portable", None))
    log_level = str(getattr(args, "log_level", "INFO") or "INFO").upper()
    silent_logger = logging.getLogger("vulnparse_pin.verify")
    if not silent_logger.handlers:
        silent_logger.addHandler(logging.NullHandler())
    silent_logger.propagate = False
    silent_logger.setLevel(getattr(logging, log_level, logging.INFO))

    pfh = build_pfh(paths, silent_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(f"\n[Path Policy]\n{pfh.describe_policy()}", file=sys.stderr)
        return pfh

    raw_log_file = getattr(args, "log_file", None)
    custom_log_requested = bool(
        raw_log_file
        and str(raw_log_file).strip()
        and str(raw_log_file).strip() != "vulnparse_pin.log"
    )
    if custom_log_requested:
        paths.ensure_dirs()
        run_log_name = build_run_log(str(raw_log_file).strip())
        run_log_path = pfh.ensure_writable_file(
            paths.log_dir / Path(run_log_name).name,
            label="Verify Log File",
            create_parents=True,
            overwrite=True,
        )
        pfh.logger = LoggerWrapper(str(run_log_path), log_level=log_level)

    return pfh


def _resolve_manifest_output_path(
    raw_path: Any,
    *,
    key: str,
    manifest_dir: Optional[Path],
    check_symlinks: bool,
    pfh: Optional[PermFileHandler],
    rel_path: Optional[str] = None,
) -> Path:
    from vulnparse_pin.utils.runmanifest import _resolve_output_artifact_path

    candidate = _resolve_output_artifact_path(
        str(raw_path),
        rel_path=rel_path,
        base_dir=manifest_dir,
        allow_relocated=True,
        allow_external=False,
    )

    if check_symlinks:
        _check_no_symlinks_or_loops(candidate, label=f"output artifact '{key}'")
    if pfh is not None:
        candidate = Path(pfh.ensure_readable_file(candidate, label=f"output artifact '{key}'"))
    if not candidate.is_file():
        raise ValueError(f"Listed output artifact '{key}' is missing: {candidate}")
    return candidate


def _verify_listed_manifest_outputs(
    manifest: Dict[str, Any],
    rm_module: Any,
    *,
    pfh: Optional[PermFileHandler] = None,
    manifest_dir: Optional[Path] = None,
) -> None:
    """Verify non-null manifest output files exist on disk and match recorded SHA-256 hashes."""
    verify_outputs_fn = getattr(rm_module, "verify_runmanifest_outputs", None)
    if callable(verify_outputs_fn):
        verify_outputs_fn(manifest, base_dir=manifest_dir, pfh=pfh)
        return

    outputs = manifest.get("outputs") or {}
    outputs_rel = manifest.get("outputs_rel") or {}
    output_hashes = manifest.get("output_hashes") or manifest.get("outputs_sha256") or {}
    if not isinstance(outputs, dict):
        return
    if not isinstance(outputs_rel, dict):
        raise ValueError("RunManifest validation failed: outputs_rel must be an object.")

    check_symlinks = True if pfh is None else bool(getattr(pfh, "forbid_symlinks_read", True))
    file_sha_fn = getattr(rm_module, "_file_sha256", None)
    checked_paths: Dict[str, Path] = {}
    for key, raw_path in outputs.items():
        if not raw_path:
            continue
        checked_paths[str(key)] = _resolve_manifest_output_path(
            raw_path,
            key=str(key),
            manifest_dir=manifest_dir,
            check_symlinks=check_symlinks,
            pfh=pfh,
            rel_path=str(outputs_rel[key]) if outputs_rel.get(key) else None,
        )

    if isinstance(output_hashes, dict):
        for key, expected_hash in output_hashes.items():
            if not expected_hash:
                continue
            out_path = checked_paths.get(str(key))
            if out_path is None:
                raw_path = outputs.get(key)
                if not raw_path:
                    raise ValueError(f"Output hash recorded for missing output key '{key}'.")
                out_path = _resolve_manifest_output_path(
                    raw_path,
                    key=str(key),
                    manifest_dir=manifest_dir,
                    check_symlinks=check_symlinks,
                    pfh=pfh,
                    rel_path=str(outputs_rel[key]) if outputs_rel.get(key) else None,
                )
            actual_hash = file_sha_fn(out_path) if callable(file_sha_fn) else None
            if not actual_hash or not hmac.compare_digest(str(expected_hash), str(actual_hash)):
                raise ValueError(
                    f"Output artifact '{key}' digest mismatch: expected {expected_hash}, got {actual_hash}"
                )


def run_verify_command(args: Any) -> int:
    import vulnparse_pin.utils.runmanifest as _rm

    if bool(getattr(args, "debug_path_policy", False)):
        _build_verify_pfh(args)
        return 0

    verify_path = Path(args.runmanifest)
    verify_fn = getattr(_rm, "verify_runmanifest", None) or getattr(_rm, "verify_runmanifest_file")
    try:
        pfh = _build_verify_pfh(args)
        if getattr(pfh, "forbid_symlinks_read", True):
            _check_no_symlinks_or_loops(verify_path, label="RunManifest file")
        readable_verify_path = Path(pfh.ensure_readable_file(verify_path, label="RunManifest file"))
        try:
            manifest = verify_fn(readable_verify_path, pfh=pfh)
        except TypeError:
            try:
                manifest = verify_fn(readable_verify_path)
            except TypeError:
                manifest = _rm.verify_runmanifest_file(readable_verify_path, pfh=pfh)
        _verify_listed_manifest_outputs(
            manifest, _rm, pfh=pfh, manifest_dir=readable_verify_path.parent
        )
        entry_count = manifest.get("decision_ledger", {}).get("entry_count", 0)
        print(f"[OK] RunManifest verified: {verify_path} (entries={entry_count})")
        return 0
    except (ValueError, OSError, FilePathError, FilePermissionError) as exc:
        print(f"[FAIL] RunManifest verification failed: {verify_path}: {exc}", file=sys.stderr)
        return 1


def run_defer_command(args: Any) -> int:
    args._quiet_banner = True
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_path: Optional[Path] = None
    if getattr(args, "db", None):
        db_path = _authorize_existing_db_path(pfh, args.db, read_only=False)
        try:
            with VppDatabase(db_path) as _probe_db:
                pass
        except (duckdb.Error, OSError, ValueError) as exc:
            raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    decisions_target = authorize_output_path(pfh, args.decisions, label="Decisions Config")
    dec_id = getattr(args, "decision_id", None) or make_deterministic_decision_id(
        args.cve_or_rule_id, args.asset_pattern
    )

    entry: Dict[str, Any] = {
        "id": dec_id,
        "asset_pattern": str(args.asset_pattern),
        "cve_or_rule_id": str(args.cve_or_rule_id),
        "status": str(args.status),
        "rationale": str(args.rationale),
        "owner": str(args.owner),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }
    if getattr(args, "expires_at", None):
        entry["expires_at"] = str(args.expires_at)

    assumptions: Dict[str, Any] = {}
    if getattr(args, "in_kev", None) is not None:
        assumptions["in_kev"] = bool(args.in_kev)
    if getattr(args, "max_epss", None) is not None:
        assumptions["max_epss"] = float(args.max_epss)
    if getattr(args, "max_epss_percentile", None) is not None:
        assumptions["max_epss_percentile"] = float(args.max_epss_percentile)
    if getattr(args, "internet_facing", None) is not None:
        assumptions["internet_facing"] = bool(args.internet_facing)
    if getattr(args, "max_cvss", None) is not None:
        assumptions["max_cvss"] = float(args.max_cvss)
    if assumptions:
        entry["assumptions"] = assumptions

    requested_run_id = getattr(args, "run_id", None)
    try:
        tx_result = execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_target,
                entry=entry,
                decisions_pfh=pfh,
                ctx_pfh=pfh,
                db_opener=(lambda: VppDatabase(db_path, read_only=False)) if db_path is not None else None,
                requested_run_id=requested_run_id if db_path is not None else None,
                bundle=runtime.config_bundle,
                paths=runtime.paths,
                logger=runtime.logger,
                label="Decisions Config",
                ledger_component="Triage",
                ledger_event_type="DECISION_UPSERT",
                lock_fn=locked_yaml_file,
                upsert_fn=upsert_decision,
                db_record_fn=record_deferral_db_update,
                triage_pass_cls=TriageDecisionPass,
                remediation_pass_cls=RemediationPass,
                skip_passes_if_no_findings=False,
            )
        )
    except VppError:
        raise
    except Exception as exc:
        if db_path is not None:
            raise VppError(
                f"Failed to refresh triage decisions in '{db_path}': {exc}",
                exit_code=1,
            ) from exc
        raise VppError(f"Failed to upsert decision: {exc}", exit_code=1) from exc

    saved = tx_result.decision
    refreshed_run_id = tx_result.run_id

    print(
        f"[OK] Upserted decision '{saved['id']}' ({saved['status']}) for "
        f"{saved['cve_or_rule_id']} on '{saved['asset_pattern']}' -> {decisions_target}"
    )
    if refreshed_run_id is not None:
        print(f"[OK] Refreshed triage decisions and remediation actions for run '{refreshed_run_id}' in {db_path}")
    return 0


_ALLOWED_SQLITE_TABLES = frozenset(
    {"nvd_records", "epss_records", "kev_records", "ghsa_cve_index", "osv_advisories"}
)


def _compute_file_sha256_ro(path: Path, pfh: Any = None) -> str:
    digest = sha256()
    if pfh is not None and hasattr(pfh, "open_for_read"):
        with pfh.open_for_read(path, mode="rb", label="SQLite Index", log=False) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    else:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()


def _verify_sqlite_sig_ro(db_path: Path, sig_path: Path, pfh: Any = None) -> str:
    """Strictly read-only SQLite signature/permission/symlink verification."""
    try:
        _check_no_symlinks_or_loops(db_path, label="SQLite Index")
        for suffix in (".sig.json", "-wal", "-shm"):
            sidecar = Path(f"{db_path}{suffix}")
            if os.path.lexists(str(sidecar)):
                _check_no_symlinks_or_loops(sidecar, label=f"SQLite sidecar ({suffix})")
    except ValueError:
        return "symlink"

    if os.name == "posix":
        st_db = os.lstat(db_path)
        if bool(st_db.st_mode & stat.S_IWOTH):
            return "world-writable"
        if os.path.lexists(str(sig_path)):
            st_sig = os.lstat(sig_path)
            if bool(st_sig.st_mode & stat.S_IWOTH):
                return "world-writable"

    if not os.path.lexists(str(sig_path)):
        return "no-signature"

    try:
        if pfh is not None and hasattr(pfh, "open_for_read"):
            with pfh.open_for_read(sig_path, mode="r", encoding="utf-8", label="SQLite Signature", log=False) as fh:
                payload = json.load(fh)
        else:
            with open(sig_path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        if not isinstance(payload, dict):
            return "tampered"

        mode = str(payload.get("mode", "sha256"))
        expected_sig = str(payload.get("signature", ""))
        expected_digest = str(payload.get("digest", ""))
        current_digest = _compute_file_sha256_ro(db_path, pfh=pfh)
        if not current_digest or not hmac.compare_digest(expected_digest, current_digest):
            return "tampered"

        secret_raw = os.getenv("VP_SQLITE_HMAC_KEY")
        if secret_raw:
            if mode != "hmac-sha256":
                return "tampered"
            expected_hmac = hmac.new(
                secret_raw.encode("utf-8"), current_digest.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            return "valid" if hmac.compare_digest(expected_sig, expected_hmac) else "tampered"

        if mode == "hmac-sha256":
            return "tampered"
        return "valid" if (mode == "sha256" and hmac.compare_digest(expected_sig, current_digest)) else "tampered"
    except PermissionError:
        return "world-writable"
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return "tampered"


def _inspect_sqlite_health(
    db_path: Path, table_name: str, *, sig_fn: Any = None, pfh: Any = None
) -> Dict[str, Any]:
    if table_name not in _ALLOWED_SQLITE_TABLES:
        raise ValueError(f"Unsupported SQLite table name: {table_name}")

    sig_path = Path(f"{db_path}.sig.json")
    try:
        st_db = os.lstat(db_path)
    except FileNotFoundError:
        return {"present": False, "health": "missing", "rows": 0, "path": str(db_path)}
    except OSError:
        return {"present": True, "health": "error", "rows": 0, "path": str(db_path)}

    if stat.S_ISLNK(st_db.st_mode):
        return {"present": True, "health": "symlink", "rows": 0, "path": str(db_path)}

    if callable(sig_fn):
        if not os.path.lexists(str(sig_path)):
            health = "no-signature"
        else:
            try:
                health = "valid" if sig_fn() else "tampered"
            except PermissionError:
                health = "world-writable"
            except Exception:
                health = "error"
    else:
        health = _verify_sqlite_sig_ro(db_path, sig_path, pfh=pfh)

    rows = 0
    if health == "valid":
        try:
            ro_uri = f"{Path(os.path.abspath(str(db_path))).as_uri()}?mode=ro"
            with closing(sqlite3.connect(ro_uri, uri=True)) as conn:
                rows = int(conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0])
        except Exception:
            health = "corrupt"

    return {
        "present": True,
        "health": health,
        "rows": rows,
        "path": str(db_path),
        "updated_at": datetime.fromtimestamp(st_db.st_mtime, tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
    }


def _check_feed_health(fc: FeedCacheManager, key: str) -> Dict[str, Any]:
    data_path, sha_path, _ = fc.resolve(key)
    if not os.path.lexists(str(data_path)):
        return {
            "present": False,
            "fresh": False,
            "health": "missing",
            "last_updated": None,
            "path": str(data_path),
        }
    if os.path.islink(str(data_path)) or (sha_path and os.path.islink(str(sha_path))):
        return {
            "present": True,
            "fresh": False,
            "health": "symlink",
            "last_updated": None,
            "path": str(data_path),
        }
    meta = fc.load_meta(key) or {}
    fresh = fc.is_fresh(key)
    had_sha_before = bool(sha_path and os.path.lexists(str(sha_path)))
    health = "valid"
    try:
        if hasattr(fc, "verify_feed_checksum_ro"):
            fc.verify_feed_checksum_ro(key)
        else:
            fc.ensure_feed_checksum(key, allow_regen=False)
    except PermissionError:
        health = "world-writable"
    except Exception as exc:
        if "symlink" in str(exc).lower():
            health = "symlink"
        else:
            health = "tampered" if had_sha_before else "missing-checksum"
    return {
        "present": True,
        "fresh": fresh,
        "health": health,
        "last_updated": meta.get("last_updated") or meta.get("created_at"),
        "path": str(data_path),
    }


def _parse_nvd_years(raw_years: Optional[str]) -> Optional[Set[int]]:
    """Parse --years (single year, range, or comma list) into a validated set of ints."""
    if raw_years is None:
        return None
    try:
        return parse_nvd_years_spec(raw_years)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=2) from exc


_INTEL_FEED_SQLITE_MAP: Dict[str, str] = {
    "nvd": "nvd_cache.sqlite3",
    "epss": "epss_cache.sqlite3",
    "kev": "kev_cache.sqlite3",
    "ghsa": "ghsa_cache.sqlite3",
    "osv": "osv_cache.sqlite3",
}


def run_intel_command(args: Any) -> int:
    args._quiet_banner = True
    action = str(getattr(args, "action", "status") or "status").lower()
    feed_sel = str(getattr(args, "feed", "all") or "all").lower()
    if action == "status":
        args._read_only_bootstrap = True
        args.no_nvd = True
        args._suppress_nvd_warning = True
    elif (
        action == "sync"
        and not bool(getattr(args, "allow_regen", False))
        and not bool(getattr(args, "refresh", False))
        and not bool(getattr(args, "debug_path_policy", False))
    ):
        pre_paths = AppPaths.resolve(portable=getattr(args, "portable", None))
        if feed_sel == "all":
            skip_dbs: Set[str] = set()
        else:
            selected_db = _INTEL_FEED_SQLITE_MAP.get(feed_sel)
            skip_dbs = {
                db_name for db_name in _INTEL_FEED_SQLITE_MAP.values() if db_name != selected_db
            }
        _verify_sqlite_caches_fail_closed(pre_paths, skip_dbs=skip_dbs)
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    ctx = runtime.ctx
    paths = runtime.paths
    fc = runtime.feed_cache
    pfh = runtime.pfh

    if action == "status":
        report: Dict[str, Any] = {}
        if feed_sel in ("all", "nvd"):
            nvd_files = sorted(paths.nvd_feeds_dir.glob("*.json.gz")) if paths.nvd_feeds_dir.exists() else []
            nvd_sq = _inspect_sqlite_health(
                paths.cache_dir / "nvd_cache.sqlite3",
                "nvd_records",
                pfh=pfh,
            )
            nvd_sq["feed_files"] = len(nvd_files)
            report["nvd"] = nvd_sq

        if feed_sel in ("all", "epss"):
            info = _check_feed_health(fc, "epss")
            info["sqlite"] = _inspect_sqlite_health(
                paths.cache_dir / "epss_cache.sqlite3", "epss_records", pfh=pfh
            )
            report["epss"] = info

        if feed_sel in ("all", "kev"):
            info = _check_feed_health(fc, "kev")
            info["sqlite"] = _inspect_sqlite_health(
                paths.cache_dir / "kev_cache.sqlite3", "kev_records", pfh=pfh
            )
            report["kev"] = info

        if feed_sel in ("all", "exploit_db"):
            report["exploit_db"] = _check_feed_health(fc, "exploit_db")

        if feed_sel in ("all", "ghsa"):
            report["ghsa"] = _inspect_sqlite_health(
                paths.cache_dir / "ghsa_cache.sqlite3", "ghsa_cve_index", pfh=pfh
            )

        if feed_sel in ("all", "osv"):
            report["osv"] = _inspect_sqlite_health(
                paths.cache_dir / "osv_cache.sqlite3", "osv_advisories", pfh=pfh
            )

        if getattr(args, "json_output", False):
            print(json.dumps(report, indent=2))
        else:
            print(f"Threat-Intel Cache Status ({paths.cache_dir}):")
            for k, v in report.items():
                present = "present" if v.get("present") else "missing"
                health = v.get("health", "unknown")
                fresh = v.get("fresh")
                fresh_str = f" | fresh={fresh}" if fresh is not None else ""
                rows_str = f" | rows={v['rows']}" if "rows" in v else ""
                sq = v.get("sqlite")
                sq_str = f" | sqlite={sq.get('health')}(rows={sq.get('rows', 0)})" if isinstance(sq, dict) else ""
                print(f"  - {k:<10} : {present} | integrity={health}{fresh_str}{rows_str}{sq_str}")
        return 0

    # action == "sync"
    ghsa_raw = getattr(args, "ghsa", None)
    osv_raw = getattr(args, "osv", None)
    nvd_raw = getattr(args, "nvd_source", None)
    if ghsa_raw is not None and not str(ghsa_raw).strip():
        raise VppError("--ghsa path must not be empty or whitespace.", exit_code=2)
    if osv_raw is not None and not str(osv_raw).strip():
        raise VppError("--osv path must not be empty or whitespace.", exit_code=2)
    if nvd_raw is not None and not str(nvd_raw).strip():
        raise VppError("--nvd path must not be empty or whitespace.", exit_code=2)
    ghsa_arg = str(ghsa_raw).strip() if ghsa_raw is not None else ""
    osv_arg = str(osv_raw).strip() if osv_raw is not None else ""
    nvd_override = str(nvd_raw).strip() if nvd_raw is not None else ""

    if feed_sel == "ghsa" and not ghsa_arg:
        raise VppError("'vpp intel sync --feed ghsa' requires --ghsa PATH.", exit_code=2)
    if feed_sel == "osv" and not osv_arg:
        raise VppError("'vpp intel sync --feed osv' requires --osv PATH.", exit_code=2)
    if feed_sel == "nvd" and (bool(getattr(args, "no_nvd", False)) or runtime.nvd_cache is None):
        raise VppError("'vpp intel sync --feed nvd' cannot run when NVD is disabled (--no-nvd).", exit_code=2)

    from vulnparse_pin.utils.enricher import load_epss, load_kev
    from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
    from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource

    force = bool(getattr(args, "refresh", False))
    allow_regen = bool(getattr(args, "allow_regen", False))
    raw_years = getattr(args, "years", None)
    parsed_years = _parse_nvd_years(raw_years) if raw_years is not None else None
    synced: List[str] = []

    if feed_sel in ("all", "kev"):
        src = getattr(args, "kev_feed", None) or KEV_FEED
        load_kev(ctx, str(src), force_refresh=force, allow_regen=allow_regen)
        synced.append("kev")

    if feed_sel in ("all", "epss"):
        src = getattr(args, "epss_feed", None) or EPSS_FEED
        load_epss(ctx, path_url=str(src), force_refresh=force, allow_regen=allow_regen)
        synced.append("epss")

    if feed_sel in ("all", "exploit_db"):
        src = getattr(args, "exploit_db", None) or "online"
        load_exploit_data(ctx, source=str(src), force_refresh=force, allow_regen=allow_regen)
        synced.append("exploit_db")

    if feed_sel in ("all", "nvd") and runtime.nvd_cache is not None:
        if nvd_override:
            _load_local_nvd_into_cache(ctx, runtime.nvd_cache, Path(nvd_override))
        else:
            years_to_sync = (
                parsed_years
                if parsed_years is not None
                else set(range(runtime.nvdpol_start_y, runtime.nvdpol_end_y + 1))
            )
            runtime.nvd_cache.refresh(
                config=runtime.cfg_yaml,
                feed_cache=fc,
                refresh_cache=force,
                offline=False,
                years=years_to_sync,
                include_modified=True,
            )
        synced.append("nvd")

    if feed_sel in ("all", "ghsa") and ghsa_arg:
        ghsa_src = GHSAEnrichmentSource(ctx)
        if not ghsa_src.load_offline(db_path=ghsa_arg, force_reindex=force):
            raise VppError(
                f"Failed to sync GHSA offline feed from '{ghsa_arg}': source was empty, unreadable, or invalid.",
                exit_code=1,
            )
        synced.append("ghsa")

    if feed_sel in ("all", "osv") and osv_arg:
        osv_src = OSVEnrichmentSource(ctx)
        if not osv_src.load_offline(db_path=osv_arg, force_reindex=force):
            raise VppError(
                f"Failed to sync OSV offline feed from '{osv_arg}': source was empty, unreadable, or invalid.",
                exit_code=1,
            )
        synced.append("osv")

    print(f"[OK] Synced intel feeds: {', '.join(synced) if synced else 'none'}")
    return 0


def _invoke_ml_fn(fn: Any, **candidates: Any) -> Any:
    try:
        sig_params = inspect.signature(fn).parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
        if accepts_var_kw:
            return fn(**{k: v for k, v in candidates.items() if v is not None})
        filtered = {k: v for k, v in candidates.items() if k in sig_params and v is not None}
        return fn(**filtered)
    except (TypeError, ValueError):
        return fn()


def _reject_corpus_nan_constant(val: str) -> Any:
    raise ValueError(f"Invalid non-finite JSON constant '{val}' in ML corpus.")


def _load_ml_corpus_records(pfh: PermFileHandler, corpus_path: Optional[Path]) -> List[Dict[str, Any]]:
    if corpus_path is None:
        return []
    with pfh.open_for_read(corpus_path, mode="r", encoding="utf-8", label="ML Corpus") as fh:
        raw = fh.read().strip()
    if not raw:
        return []
    if corpus_path.suffix.lower() in (".jsonl", ".ndjson") or (raw.startswith("{") and "\n{" in raw):
        records: List[Dict[str, Any]] = []
        for ln in raw.splitlines():
            s = ln.strip()
            if s:
                obj = json.loads(s, parse_constant=_reject_corpus_nan_constant)
                if not isinstance(obj, dict):
                    raise ValueError("JSONL ML corpus lines must be JSON objects.")
                records.append(obj)
        return records
    parsed = json.loads(raw, parse_constant=_reject_corpus_nan_constant)
    if isinstance(parsed, list):
        return [r for r in parsed if isinstance(r, dict)]
    if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
        return [r for r in parsed["records"] if isinstance(r, dict)]
    raise ValueError("ML corpus JSON must be a list of objects or {'records': [...]}.")


_ML_BUILTIN_ACI_ALIASES = frozenset({"aci", "aci_v3", "aci_v3_core", "aci@3.0"})
_ML_BUILTIN_PRE_KEV_ALIASES = frozenset({"pre_kev", "pre-kev", "pre_kev_v1", "pre_kev_v1_core", "pre_kev@1.0"})
_ML_BUILTIN_ALIASES = _ML_BUILTIN_ACI_ALIASES | _ML_BUILTIN_PRE_KEV_ALIASES


def _inspect_ml_workspace_summary(
    pfh: PermFileHandler,
    raw_db: Any,
    requested_run_id: Optional[str],
) -> Dict[str, Any]:
    from vulnparse_pin.storage.repositories import _table_columns, _table_exists
    from vulnparse_pin.utils.runmanifest import _resolve_ml_governance_from_db

    db_path = _authorize_existing_db_path(pfh, raw_db, read_only=True)
    try:
        with VppDatabase(db_path, read_only=True) as db:
            runs = list_runs(db)
            req_rid = str(requested_run_id).strip() if requested_run_id is not None and str(requested_run_id).strip() else None
            if req_rid is not None:
                if not any(str(r["run_id"]) == req_rid for r in runs):
                    raise VppError(f"Run '{req_rid}' does not exist in {db_path}.", exit_code=1)
                target_run_id = req_rid
            elif runs:
                target_run_id = str(runs[0]["run_id"])
            else:
                return {
                    "db_path": str(db_path),
                    "run_id": None,
                    "ml_governance": None,
                    "aci_signals_count": 0,
                    "pre_kev_alert_count": 0,
                }

            run_row = db.execute(
                "SELECT intel_metadata_json FROM runs WHERE run_id = ?",
                [target_run_id],
            ).fetchone()
            intel_meta: Dict[str, Any] = {}
            if run_row and run_row[0]:
                try:
                    parsed_meta = json.loads(str(run_row[0]))
                    if isinstance(parsed_meta, dict):
                        intel_meta = parsed_meta
                except Exception:
                    intel_meta = {}

            ml_governance: Optional[Dict[str, Any]]
            try:
                ml_governance = _resolve_ml_governance_from_db(db.conn, target_run_id, intel_meta)
            except Exception as exc:
                ml_governance = {"error": str(exc)}

            aci_signals_count = 0
            if _table_exists(db.conn, "aci_signals"):
                aci_row = db.execute(
                    "SELECT COUNT(*) FROM aci_signals WHERE run_id = ?",
                    [target_run_id],
                ).fetchone()
                aci_signals_count = int(aci_row[0] or 0) if aci_row else 0

            summary_counts = get_run_summary_counts(db, target_run_id)
            pre_kev_alert_count = int(summary_counts.get("pre_kev_findings") or 0)
            if pre_kev_alert_count == 0 and int(summary_counts.get("total_findings") or 0) == 0:
                if "pre_kev_flag" in _table_columns(db.conn, "enrichment_snapshots"):
                    pk_snap = db.execute(
                        "SELECT COUNT(*) FROM enrichment_snapshots WHERE run_id = ? AND COALESCE(pre_kev_flag, FALSE)",
                        [target_run_id],
                    ).fetchone()
                    pre_kev_alert_count = int(pk_snap[0] or 0) if pk_snap else 0

            return {
                "db_path": str(db_path),
                "run_id": target_run_id,
                "ml_governance": ml_governance,
                "aci_signals_count": aci_signals_count,
                "pre_kev_alert_count": pre_kev_alert_count,
            }
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to inspect DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc


def run_ml_command(args: Any) -> int:
    args._quiet_banner = True
    action = str(getattr(args, "action", "status") or "status").strip().lower()
    if action == "status":
        args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0

    try:
        import vulnparse_pin.ml as _ml_mod
        from vulnparse_pin.ml import (
            calibrate_ml_model,
            evaluate_ml_corpus,
            get_ml_status,
            train_ml_model,
        )
    except ImportError as exc:
        raise VppError(f"VulnParse-Pin ML module is unavailable: {exc}", exit_code=1) from exc

    def _get_load_signed_model() -> Any:
        fn = getattr(_ml_mod, "load_signed_model", None)
        if callable(fn):
            return fn
        from vulnparse_pin.ml.registry import load_signed_model as _reg_load

        return _reg_load

    def _get_discover_signed_models() -> Any:
        fn = getattr(_ml_mod, "discover_signed_models_in_dir", None)
        if callable(fn):
            return fn
        from vulnparse_pin.ml.registry import discover_signed_models_in_dir as _reg_discover

        return _reg_discover

    action = str(getattr(args, "action", "status") or "status").strip().lower()
    pfh = runtime.pfh
    corpus_arg_raw = getattr(args, "corpus", None)
    corpus_arg = str(corpus_arg_raw).strip() if corpus_arg_raw is not None else ""
    is_shipped_corpus = corpus_arg.lower() == "shipped"
    corpus_path = (
        pfh.ensure_readable_file(corpus_arg, label="ML Corpus")
        if (corpus_arg and not is_shipped_corpus)
        else None
    )
    out_arg = getattr(args, "output", None)
    out_path = authorize_output_path(pfh, out_arg, label="ML Output") if out_arg else None
    model_dir_arg = getattr(args, "model_dir", None)
    model_arg = str(getattr(args, "model", "aci") or "aci").strip()
    model_arg_lower = model_arg.lower()
    provider_arg = str(getattr(args, "provider", "auto") or "auto").strip()
    task_arg = str(getattr(args, "task", "pre_kev_breakout") or "pre_kev_breakout").strip()

    def _load_records_for_task(task_hint: str) -> List[Dict[str, Any]]:
        if is_shipped_corpus:
            resolver_fn = getattr(_ml_mod, "resolve_corpus_records", None)
            if callable(resolver_fn):
                return list(resolver_fn("shipped", task=task_hint, pfh=pfh))
            from vulnparse_pin.ml.corpus import resolve_corpus_records as _corpus_resolve

            return _corpus_resolve("shipped", task=task_hint, pfh=pfh)
        return _load_ml_corpus_records(pfh, corpus_path)

    def _resolve_custom_model(raw_model: str, model_dir_path: Optional[Path]) -> tuple[Path, Any, str]:
        candidate = Path(raw_model).expanduser()
        if model_dir_path is not None and not candidate.is_absolute() and not os.path.lexists(str(candidate)):
            in_dir = model_dir_path / candidate
            if os.path.lexists(str(in_dir)):
                candidate = in_dir
        readable = Path(pfh.ensure_readable_file(candidate, label="ML Model Artifact"))
        loader = _get_load_signed_model()
        loaded_art = loader(readable, provider=provider_arg)
        art_task = str(getattr(loaded_art, "task", "") or "").strip()
        if art_task == "aci_capabilities":
            inferred_model = "aci"
        elif art_task == "pre_kev_breakout":
            inferred_model = "pre_kev"
        else:
            raise VppError(
                f"Unsupported ML model task '{art_task}' in artifact '{readable}'.",
                exit_code=1,
            )
        return readable, loaded_art, inferred_model

    try:
        if action == "status":
            result = _invoke_ml_fn(
                get_ml_status,
                config_or_policy=runtime.config_bundle,
                ctx=runtime.ctx,
                provider=provider_arg,
            )
            if isinstance(result, dict):
                result = dict(result)
                if model_dir_arg:
                    model_dir_path = Path(pfh.ensure_readable_dir(model_dir_arg, label="ML Model Directory"))
                    discover_fn = _get_discover_signed_models()
                    result["model_dir"] = str(model_dir_path)
                    result["model_dir_artifacts"] = discover_fn(
                        model_dir_path,
                        provider=provider_arg,
                        pfh=pfh,
                    )

                raw_db_arg = getattr(args, "db", None)
                run_id_arg = getattr(args, "run_id", None)
                db_explicit = bool(raw_db_arg is not None and str(raw_db_arg) != ".vpp.db")
                run_id_explicit = bool(run_id_arg is not None and str(run_id_arg).strip())
                db_lexists = bool(raw_db_arg) and os.path.lexists(str(raw_db_arg))
                if db_explicit or run_id_explicit or db_lexists:
                    result["workspace_summary"] = _inspect_ml_workspace_summary(
                        pfh,
                        raw_db_arg or ".vpp.db",
                        run_id_arg,
                    )
        elif action == "eval":
            if not corpus_arg:
                raise VppError("'vpp ml eval' requires --corpus PATH (or --corpus shipped).", exit_code=2)
            model_dir_path = (
                Path(pfh.ensure_readable_dir(model_dir_arg, label="ML Model Directory"))
                if model_dir_arg
                else None
            )
            if model_arg_lower in _ML_BUILTIN_ALIASES:
                eval_model = "aci" if model_arg_lower in _ML_BUILTIN_ACI_ALIASES else "pre_kev"
                records = _load_records_for_task(eval_model)
                result = _invoke_ml_fn(
                    evaluate_ml_corpus,
                    corpus=records,
                    model=eval_model,
                    provider=provider_arg,
                )
            else:
                custom_path, _, inferred_model = _resolve_custom_model(model_arg, model_dir_path)
                records = _load_records_for_task(inferred_model)
                result = _invoke_ml_fn(
                    evaluate_ml_corpus,
                    corpus=records,
                    model=inferred_model,
                    model_path=custom_path,
                    provider=provider_arg,
                )
        elif action == "calibrate":
            if not corpus_arg:
                raise VppError("'vpp ml calibrate' requires --corpus PATH (or --corpus shipped).", exit_code=2)
            model_dir_path: Optional[Path] = None
            if model_dir_arg:
                model_dir_path = (
                    authorize_output_dir(pfh, model_dir_arg, label="ML Model Directory")
                    if out_path is None
                    else Path(pfh.ensure_readable_dir(model_dir_arg, label="ML Model Directory"))
                )
            if model_arg_lower in _ML_BUILTIN_ALIASES:
                cal_task = "aci" if model_arg_lower in _ML_BUILTIN_ACI_ALIASES else "pre_kev"
                cal_target: Any = (
                    "aci_v3_core"
                    if cal_task == "aci"
                    else "pre_kev_v1_core"
                )
                cal_stem = str(cal_target)
            else:
                custom_path, loaded_art, cal_task = _resolve_custom_model(model_arg, model_dir_path)
                cal_target = custom_path
                cal_stem = str(getattr(loaded_art, "model_id", None) or custom_path.stem)
            records = _load_records_for_task(cal_task)
            if out_path is None and model_dir_path is not None:
                out_path = authorize_output_path(
                    pfh,
                    model_dir_path / f"{cal_stem}_calibrated.json",
                    label="ML Output",
                )
            result = calibrate_ml_model(
                cal_target,
                records,
                output_path=out_path,
                provider=provider_arg,
            )
        elif action == "train":
            if not corpus_arg:
                raise VppError("'vpp ml train' requires --corpus PATH (or --corpus shipped).", exit_code=2)
            if model_dir_arg:
                model_dir_path = authorize_output_dir(pfh, model_dir_arg, label="ML Model Directory")
                if out_path is None:
                    default_fname = (
                        "aci_v3_custom.json"
                        if task_arg == "aci_capabilities"
                        else "pre_kev_v1_custom.json"
                    )
                    out_path = authorize_output_path(
                        pfh,
                        model_dir_path / default_fname,
                        label="ML Output",
                    )
            records = _load_records_for_task(task_arg)
            result = train_ml_model(
                records,
                task=task_arg,
                output_path=out_path,
            )
        else:
            raise VppError(f"Unsupported ml action: {action}", exit_code=2)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"ML '{action}' failed: {exc}", exit_code=1) from exc

    payload = asdict(result) if is_dataclass(result) else result
    if isinstance(payload, dict) and "payload" in payload and out_path is None:
        payload = {k: v for k, v in payload.items() if k != "payload"}
    if getattr(args, "json_output", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        if isinstance(payload, dict):
            print(f"VulnParse-Pin ML ({action}):")
            for k, v in payload.items():
                if action == "status" and k == "shipped_corpus" and isinstance(v, dict):
                    if v.get("verified"):
                        tot_b = v.get("total_bytes")
                        bud_b = v.get("budget_bytes")
                        mode_s = v.get("mode") or "unknown"
                        sv = v.get("schema_version")
                        print(
                            f"  - shipped_corpus: verified=True mode={mode_s} "
                            f"bytes={tot_b}/{bud_b} schema=v{sv}"
                        )
                        tasks_map = v.get("tasks")
                        if isinstance(tasks_map, dict):
                            for tname, tinfo in sorted(tasks_map.items()):
                                if isinstance(tinfo, dict):
                                    rcnt = tinfo.get("record_count", 0)
                                    tsha = str(tinfo.get("sha256") or "")[:16]
                                    print(f"    * {tname}: records={rcnt} sha256={tsha}...")
                    else:
                        print(f"  - shipped_corpus: verified=False error={v.get('error', 'unknown')}")
                else:
                    print(f"  - {k}: {v}")
        else:
            print(payload)
    return 0


def run_mcp_command(args: Any) -> int:
    import logging
    from vulnparse_pin.mcp.server import VppMcpServer, serve_http, validate_http_security
    from vulnparse_pin.mcp.tools import McpServerConfig

    args._quiet_banner = True
    paths = AppPaths.resolve(portable=getattr(args, "portable", None))
    mcp_logger = logging.getLogger("vulnparse_pin.mcp.cli")
    if not mcp_logger.handlers:
        mcp_logger.addHandler(logging.NullHandler())
    mcp_logger.propagate = False
    pfh = build_pfh(paths, mcp_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(pfh.describe_policy(), file=sys.stderr)
        return 0

    allow_write = bool(getattr(args, "allow_write", False))
    transport = str(getattr(args, "transport", "stdio") or "stdio").strip().lower()
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1").strip()
    raw_port = getattr(args, "port", None)
    port = int(raw_port) if raw_port is not None else 8765
    auth_token_env = getattr(args, "auth_token_env", None)

    if transport == "streamable-http":
        try:
            validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc

    if allow_write:
        raw_db = Path(args.db)
        try:
            _validate_duckdb_paths(raw_db)
        except ValueError as exc:
            raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_db)):
            db_path = _authorize_existing_db_path(pfh, raw_db, read_only=False)
        else:
            db_path = authorize_output_path(pfh, raw_db, label="DuckDB Workspace")
    else:
        db_path = _authorize_existing_db_path(pfh, args.db, read_only=True)

    ws_root_arg = getattr(args, "workspace_root", None)
    ws_root: Optional[Path] = None
    if ws_root_arg:
        ws_root = pfh.allow_workspace_root(ws_root_arg)

    assets_arg = getattr(args, "assets", None)
    assets_path: Optional[Path] = None
    if assets_arg:
        raw_assets = Path(assets_arg)
        if allow_write or getattr(pfh, "forbid_symlinks_read", True):
            try:
                _check_no_symlinks_or_loops(raw_assets, label="Assets Config")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        assets_path = pfh.ensure_readable_file(raw_assets, label="Assets Config")
    decisions_arg = getattr(args, "decisions", None)
    decisions_path: Optional[Path] = None
    if decisions_arg:
        raw_dec = Path(decisions_arg)
        if allow_write or getattr(pfh, "forbid_symlinks_read", True):
            try:
                _check_no_symlinks_or_loops(raw_dec, label="Decisions Config")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_dec)):
            decisions_path = pfh.ensure_readable_file(raw_dec, label="Decisions Config")
        elif allow_write:
            decisions_path = authorize_output_path(pfh, raw_dec, label="Decisions Config")
        else:
            decisions_path = pfh.ensure_readable_file(raw_dec, label="Decisions Config")

    if ws_root is not None:
        dedup_roots: List[Path] = [ws_root.resolve()]
        eff_enforce_root_read = True
    else:
        mcp_pfh_roots: List[Path] = [db_path.resolve().parent]
        if assets_path is not None:
            mcp_pfh_roots.append(assets_path.resolve().parent)
        if decisions_path is not None:
            mcp_pfh_roots.append(decisions_path.resolve().parent)
        if bool(getattr(args, "portable", False)):
            mcp_pfh_roots.append(Path.cwd().resolve())

        dedup_roots = []
        for root in mcp_pfh_roots:
            if root not in dedup_roots:
                dedup_roots.append(root)
        eff_enforce_root_read = bool(getattr(args, "enforce_root_read", False))

    mcp_pfh = PermFileHandler(
        logger=mcp_logger,
        root_dir=dedup_roots[0],
        allowed_roots=dedup_roots,
        max_log_path_chars=80,
        hide_home=True,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_roots_on_read=eff_enforce_root_read,
        enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
        file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
        dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
    )

    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=allow_write,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=ws_root,
        pfh=mcp_pfh,
        portable=bool(getattr(args, "portable", False)),
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_root_read=eff_enforce_root_read,
        enforce_root_write=bool(getattr(args, "enforce_root_write", True)),
    )

    if transport == "stdio":
        return VppMcpServer(cfg).serve_stdio()
    if transport == "streamable-http":
        return serve_http(cfg, host=host, port=port, auth_token_env=auth_token_env)
    raise VppError(f"Unsupported MCP transport: {transport}", exit_code=2)


def run_gui_command(args: Any) -> int:
    import logging
    from vulnparse_pin.mcp.server import validate_http_security
    from vulnparse_pin.ui.gui_server import GuiServerConfig, serve_gui

    args._quiet_banner = True
    paths = AppPaths.resolve(portable=getattr(args, "portable", None))
    gui_logger = logging.getLogger("vulnparse_pin.gui.cli")
    if not gui_logger.handlers:
        gui_logger.addHandler(logging.NullHandler())
    gui_logger.propagate = False
    pfh = build_pfh(paths, gui_logger, args)

    if bool(getattr(args, "debug_path_policy", False)):
        print(pfh.describe_policy(), file=sys.stderr)
        return 0

    allow_write = bool(getattr(args, "allow_write", False))
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1").strip()
    port = int(getattr(args, "port", 8787) if getattr(args, "port", None) is not None else 8787)
    auth_token_env = getattr(args, "auth_token_env", None)

    try:
        validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
    except ValueError as exc:
        raise VppError(str(exc), exit_code=1) from exc

    db_path = _authorize_existing_db_path(pfh, args.db, read_only=not allow_write)
    requested_run_id = getattr(args, "run_id", None)
    try:
        with VppDatabase(db_path, read_only=True) as db:
            runs = list_runs(db)
            if requested_run_id and not any(r["run_id"] == requested_run_id for r in runs):
                raise VppError(f"Run '{requested_run_id}' does not exist in {db_path}.", exit_code=1)
    except VppError:
        raise
    except (duckdb.Error, OSError, ValueError) as exc:
        raise VppError(f"Failed to open DuckDB workspace '{db_path}': {exc}", exit_code=1) from exc

    ws_root_arg = getattr(args, "workspace_root", None)
    ws_root: Optional[Path] = pfh.allow_workspace_root(ws_root_arg) if ws_root_arg else None

    assets_arg = getattr(args, "assets", None)
    assets_path: Optional[Path] = None
    if assets_arg:
        raw_assets = Path(assets_arg)
        if allow_write or getattr(pfh, "forbid_symlinks_read", True):
            try:
                _check_no_symlinks_or_loops(raw_assets, label="Assets Config")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_assets)):
            assets_path = pfh.ensure_readable_file(raw_assets, label="Assets Config")
            try:
                AssetContextMatcher.from_file(assets_path, pfh=pfh)
            except Exception as exc:
                raise VppError(f"Invalid assets.yaml '{assets_path}': {exc}", exit_code=1) from exc
        elif allow_write:
            assets_path = authorize_output_path(pfh, raw_assets, label="Assets Config")
        else:
            assets_path = pfh.ensure_readable_file(raw_assets, label="Assets Config")

    decisions_arg = getattr(args, "decisions", None)
    decisions_path: Optional[Path] = None
    if decisions_arg:
        raw_dec = Path(decisions_arg)
        if allow_write or getattr(pfh, "forbid_symlinks_read", True):
            try:
                _check_no_symlinks_or_loops(raw_dec, label="Decisions Config")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        if os.path.lexists(str(raw_dec)):
            decisions_path = pfh.ensure_readable_file(raw_dec, label="Decisions Config")
            try:
                DecisionsRegistry.from_file(decisions_path, pfh=pfh)
            except Exception as exc:
                raise VppError(f"Invalid decisions.yaml '{decisions_path}': {exc}", exit_code=1) from exc
        elif allow_write:
            decisions_path = authorize_output_path(pfh, raw_dec, label="Decisions Config")
        else:
            decisions_path = pfh.ensure_readable_file(raw_dec, label="Decisions Config")

    template_dir_arg = getattr(args, "template_dir", None)
    template_dir: Optional[Path] = None
    if template_dir_arg:
        raw_tpl = Path(template_dir_arg).expanduser()
        if getattr(pfh, "forbid_symlinks_read", True):
            try:
                _check_no_symlinks_or_loops(raw_tpl, label="Template Directory")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
        template_dir = raw_tpl

    if ws_root is not None:
        dedup_roots: List[Path] = [ws_root.resolve()]
        eff_enforce_root_read = True
    else:
        gui_roots: List[Path] = [db_path.resolve().parent]
        if assets_path is not None:
            gui_roots.append(assets_path.resolve().parent)
        if decisions_path is not None:
            gui_roots.append(decisions_path.resolve().parent)
        if template_dir is not None and template_dir.exists():
            gui_roots.append(template_dir.resolve())
        if bool(getattr(args, "portable", False)):
            gui_roots.append(Path.cwd().resolve())
        dedup_roots = list(dict.fromkeys(gui_roots))
        eff_enforce_root_read = bool(getattr(args, "enforce_root_read", False))

    gui_pfh = PermFileHandler(
        logger=gui_logger,
        root_dir=dedup_roots[0],
        allowed_roots=dedup_roots,
        max_log_path_chars=80,
        hide_home=True,
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_roots_on_read=eff_enforce_root_read,
        enforce_roots_on_write=bool(getattr(args, "enforce_root_write", True)),
        file_mode=0o600 if getattr(args, "file_mode", None) is None else int(getattr(args, "file_mode")),
        dir_mode=0o700 if getattr(args, "dir_mode", None) is None else int(getattr(args, "dir_mode")),
    )

    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=requested_run_id,
        allow_write=allow_write,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=ws_root,
        template_dir=template_dir,
        pfh=gui_pfh,
        portable=bool(getattr(args, "portable", False)),
        forbid_symlinks_read=bool(getattr(args, "forbid_symlinks_read", True)),
        forbid_symlinks_write=bool(getattr(args, "forbid_symlinks_write", True)),
        enforce_root_read=eff_enforce_root_read,
        enforce_root_write=bool(getattr(args, "enforce_root_write", True)),
    )
    return serve_gui(
        cfg,
        host=host,
        port=port,
        auth_token_env=auth_token_env,
        open_browser=not bool(getattr(args, "no_open", False)),
    )


def run_assets_command(args: Any) -> int:
    from io import StringIO
    from ruamel.yaml import YAML
    from vulnparse_pin.core.inventory_compiler import (
        audit_assets_against_db,
        bootstrap_shadow_stubs,
        compile_inventory_sources,
        merge_compiled_rules,
        render_assets_audit_markdown,
        write_assets_yaml,
    )

    args._quiet_banner = True
    action = str(getattr(args, "action", "") or "").strip().lower()
    if action == "audit":
        args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    json_output = bool(getattr(args, "json_output", False))

    if action == "compile":
        col_map: Dict[str, str] = {}
        for item in getattr(args, "column_map", None) or []:
            k, v = str(item).split("=", 1)
            col_map[k.strip().lower()] = v.strip()

        checked_inputs: List[Path] = []
        for inp in getattr(args, "inputs", None) or []:
            # Raw inventory export sources are unconditionally fail-closed on symlinks
            # (matching inventory_compiler._read_bytes_safe Pillar 4 invariant).
            try:
                _check_no_symlinks_or_loops(Path(inp).expanduser(), label="Inventory Export")
            except ValueError as exc:
                raise VppError(str(exc), exit_code=1) from exc
            checked_inputs.append(pfh.ensure_readable_file(inp, label="Inventory Export"))
        try:
            compiled = compile_inventory_sources(
                checked_inputs,
                source=str(getattr(args, "source", "auto") or "auto"),
                column_map=col_map or None,
                include_inactive=bool(getattr(args, "include_inactive", False)),
                default_private_exposure=getattr(args, "default_private_exposure", None),
                pfh=pfh,
            )
        except Exception as exc:
            raise VppError(f"Failed to compile inventory sources: {exc}", exit_code=1) from exc

        stats = dict(compiled.get("stats") or {})
        out_doc: Dict[str, Any] = {"version": "v2", "rules": list(compiled.get("rules") or [])}
        merge_arg = getattr(args, "merge", None)
        merge_stats: Optional[Dict[str, int]] = None
        if merge_arg:
            if getattr(pfh, "forbid_symlinks_read", True):
                try:
                    _check_no_symlinks_or_loops(Path(merge_arg).expanduser(), label="Existing Assets Config")
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
            merge_file = pfh.ensure_readable_file(merge_arg, label="Existing Assets Config")
            try:
                safe_y = YAML(typ="safe", pure=True)
                with pfh.open_for_read(merge_file, mode="r", encoding="utf-8", label="Existing Assets Config") as fh:
                    existing_doc = safe_y.load(fh.read()) or {}
                if not isinstance(existing_doc, dict):
                    raise ValueError("Existing assets.yaml root must be a mapping/object.")
                out_doc, merge_stats = merge_compiled_rules(
                    existing_doc,
                    out_doc["rules"],
                    overwrite_pinned=bool(getattr(args, "overwrite_pinned", False)),
                )
            except Exception as exc:
                raise VppError(f"Failed to merge compiled rules with '{merge_arg}': {exc}", exit_code=1) from exc

        out_arg = getattr(args, "output", None)
        if out_arg:
            out_path = authorize_output_path(pfh, out_arg, label="Compiled Assets YAML")
            try:
                written = write_assets_yaml(out_path, out_doc, pfh=pfh)
            except Exception as exc:
                raise VppError(f"Failed to write compiled assets.yaml: {exc}", exit_code=1) from exc
            if json_output:
                print(
                    json.dumps(
                        {
                            "action": "compile",
                            "output_path": str(written),
                            "rule_count": len(out_doc.get("rules") or []),
                            "stats": stats,
                            "merge_stats": merge_stats,
                        },
                        indent=2,
                        allow_nan=False,
                    )
                )
            else:
                print(
                    f"[OK] Compiled {len(out_doc.get('rules') or [])} asset rule(s) -> {written}"
                    + (f" (merge: +{merge_stats['added']} added, ~{merge_stats['updated']} updated)" if merge_stats else "")
                )
            return 0

        if json_output:
            print(
                json.dumps(
                    {
                        "action": "compile",
                        "assets": out_doc,
                        "stats": stats,
                        "merge_stats": merge_stats,
                    },
                    indent=2,
                    allow_nan=False,
                )
            )
            return 0

        y_out = YAML()
        y_out.indent(mapping=2, sequence=4, offset=2)
        buf = StringIO()
        y_out.dump(out_doc, buf)
        print(buf.getvalue(), end="")
        return 0

    if action == "audit":
        db_path = _authorize_existing_db_path(pfh, args.db, read_only=True)
        asset_matcher: Optional[AssetContextMatcher] = None
        assets_arg = getattr(args, "assets", None)
        if assets_arg:
            if getattr(pfh, "forbid_symlinks_read", True):
                try:
                    _check_no_symlinks_or_loops(Path(assets_arg).expanduser(), label="Assets Config")
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
            asset_file = pfh.ensure_readable_file(assets_arg, label="Assets Config")
            try:
                asset_matcher = AssetContextMatcher.from_file(asset_file, pfh=pfh)
            except Exception as exc:
                raise VppError(f"Invalid assets.yaml '{asset_file}': {exc}", exit_code=1) from exc

        try:
            with VppDatabase(db_path, read_only=True) as db:
                runs = list_runs(db)
                if not runs:
                    raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
                run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
                if not any(r["run_id"] == run_id for r in runs):
                    raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)
                audit = audit_assets_against_db(db, run_id, asset_matcher=asset_matcher)
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Assets audit failed: {exc}", exit_code=1) from exc

        if getattr(args, "output_md", None):
            md_text = render_assets_audit_markdown(audit)
            written_md = write_text_via_pfh(pfh, Path(args.output_md), md_text, label="Assets Audit Markdown")
            if not json_output:
                print(f"[OK] Wrote assets audit report: {written_md}")

        if json_output:
            print(json.dumps(audit, indent=2, allow_nan=False))
        else:
            print(f"VPP Assets Audit ({audit['run_id']}):")
            print(
                f"  Assets: {audit['total_assets']} total | {audit['matched_assets']} matched | "
                f"{audit['shadow_assets_count']} unmatched shadow ({audit['coverage_pct']:.1f}% coverage)"
            )
            print(
                f"  Unknown Exposure (internet_facing=null): {audit['unknown_exposure_count']} | "
                f"Stale assets.yaml Rules: {audit['stale_rules_count']}"
            )
            for sa in audit.get("shadow_assets", [])[:10]:
                print(
                    f"    [SHADOW] {sa.get('label') or sa.get('asset_id')} "
                    f"(findings={sa.get('finding_count', 0)}, kev={sa.get('kev_count', 0)})"
                )
            for sr in audit.get("stale_rules", [])[:10]:
                print(f"    [STALE RULE] {sr.get('rule_id')} (owner={sr.get('owner') or 'unassigned'})")

        fail_on = str(getattr(args, "fail_on", "none") or "none").strip().lower()
        if fail_on == "shadow" and int(audit.get("shadow_assets_count") or 0) > 0:
            return 2
        if fail_on == "stale-rules" and int(audit.get("stale_rules_count") or 0) > 0:
            return 2
        if fail_on == "any" and (
            int(audit.get("shadow_assets_count") or 0) > 0 or int(audit.get("stale_rules_count") or 0) > 0
        ):
            return 2
        return 0

    if action == "bootstrap":
        db_path = _authorize_existing_db_path(pfh, args.db, read_only=True)
        try:
            with VppDatabase(db_path, read_only=True) as db:
                runs = list_runs(db)
                if not runs:
                    raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
                run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
                if not any(r["run_id"] == run_id for r in runs):
                    raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)
                out_doc = bootstrap_shadow_stubs(
                    db, run_id, include_matched=bool(getattr(args, "all_assets", False))
                )
        except VppError:
            raise
        except Exception as exc:
            raise VppError(f"Assets bootstrap failed: {exc}", exit_code=1) from exc

        merge_arg = getattr(args, "merge", None)
        merge_stats = None
        if merge_arg:
            if getattr(pfh, "forbid_symlinks_read", True):
                try:
                    _check_no_symlinks_or_loops(Path(merge_arg).expanduser(), label="Existing Assets Config")
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=1) from exc
            merge_file = pfh.ensure_readable_file(merge_arg, label="Existing Assets Config")
            try:
                safe_y = YAML(typ="safe", pure=True)
                with pfh.open_for_read(merge_file, mode="r", encoding="utf-8", label="Existing Assets Config") as fh:
                    existing_doc = safe_y.load(fh.read()) or {}
                out_doc, merge_stats = merge_compiled_rules(
                    existing_doc,
                    out_doc.get("rules") or [],
                    overwrite_pinned=bool(getattr(args, "overwrite_pinned", False)),
                )
            except Exception as exc:
                raise VppError(f"Failed to merge bootstrapped stubs with '{merge_arg}': {exc}", exit_code=1) from exc

        out_arg = getattr(args, "output", None)
        if out_arg:
            out_path = authorize_output_path(pfh, out_arg, label="Bootstrapped Assets YAML")
            written = write_assets_yaml(out_path, out_doc, pfh=pfh)
            if json_output:
                print(
                    json.dumps(
                        {
                            "action": "bootstrap",
                            "output_path": str(written),
                            "rule_count": len(out_doc.get("rules") or []),
                            "merge_stats": merge_stats,
                        },
                        indent=2,
                        allow_nan=False,
                    )
                )
            else:
                print(f"[OK] Bootstrapped {len(out_doc.get('rules') or [])} reviewable asset stub(s) -> {written}")
            return 0

        if json_output:
            print(json.dumps({"action": "bootstrap", "assets": out_doc, "merge_stats": merge_stats}, indent=2, allow_nan=False))
            return 0

        y_out = YAML()
        y_out.indent(mapping=2, sequence=4, offset=2)
        buf = StringIO()
        y_out.dump(out_doc, buf)
        print(buf.getvalue(), end="")
        return 0

    raise VppError(f"Unsupported assets action: {action}", exit_code=2)


def run_simulate_command(args: Any) -> int:
    from vulnparse_pin.core.passes.Remediation.remediation_pass import simulate_remediation
    from vulnparse_pin.reporting.renderer import render_simulation_markdown, render_simulator_html

    args._quiet_banner = True
    args._read_only_bootstrap = True
    args.no_nvd = True
    args._suppress_nvd_warning = True
    runtime = initialize_runtime(args, quiet_banner=True)
    if runtime.debug_path_policy_only:
        return 0
    pfh = runtime.pfh

    db_path = _authorize_existing_db_path(pfh, args.db, read_only=True)
    action_ids = [str(x).strip() for x in (getattr(args, "action_id", None) or []) if str(x).strip()]
    top_n = getattr(args, "top", None)
    action_types = [str(x).strip() for x in (getattr(args, "action_type", None) or []) if str(x).strip()]
    target_filter = getattr(args, "target", None)
    goal = getattr(args, "goal", None)
    target_risk_pct = getattr(args, "target_risk_pct", None)

    if not action_ids and top_n is None and not action_types and not target_filter and not goal:
        top_n = 3

    try:
        with VppDatabase(db_path, read_only=True) as db:
            runs = list_runs(db)
            if not runs:
                raise VppError(f"No runs recorded in DuckDB workspace: {db_path}.", exit_code=1)
            run_id = getattr(args, "run_id", None) or runs[0]["run_id"]
            if not any(r["run_id"] == run_id for r in runs):
                raise VppError(f"Run '{run_id}' does not exist in {db_path}.", exit_code=1)

            sim = simulate_remediation(
                db,
                run_id,
                action_ids=action_ids or None,
                top_n=top_n,
                action_types=action_types or None,
                target_filter=target_filter,
                goal=goal,
                target_risk_pct=target_risk_pct,
            )

            if getattr(args, "output_html", None):
                sim_html = render_simulator_html(db, run_id)
                written_html = write_text_via_pfh(
                    pfh, Path(args.output_html), sim_html, label="Interactive Simulator HTML"
                )
                if not getattr(args, "json_output", False):
                    print(f"[OK] Exported simulator-html: {written_html}")
    except VppError:
        raise
    except Exception as exc:
        raise VppError(f"Remediation simulation failed: {exc}", exit_code=1) from exc

    if getattr(args, "output_md", None):
        md_text = render_simulation_markdown(sim)
        written_md = write_text_via_pfh(pfh, Path(args.output_md), md_text, label="Simulation QBR Markdown")
        if not getattr(args, "json_output", False):
            print(f"[OK] Exported simulation Markdown: {written_md}")

    if getattr(args, "output_json", None):
        out_json = authorize_output_path(pfh, args.output_json, label="Simulation JSON")
        with pfh.open_for_write(out_json, mode="w", encoding="utf-8", label="Simulation JSON") as fh:
            json.dump(sim, fh, indent=2, sort_keys=True, allow_nan=False)
            fh.write("\n")
        if not getattr(args, "json_output", False):
            print(f"[OK] Exported simulation JSON: {out_json}")

    if getattr(args, "json_output", False):
        print(json.dumps(sim, indent=2, sort_keys=True, allow_nan=False))
        return 0

    before = sim.get("before") or {}
    after = sim.get("after") or {}
    delta = sim.get("delta") or {}
    selected = sim.get("selected_actions") or []
    print(f"VPP Counterfactual Remediation Simulation ({sim['run_id']}):")
    print(f"  Selected Actions : {len(selected)}")
    print(
        f"  Operational Risk : {before.get('total_operational_risk', 0.0):.2f} -> "
        f"{after.get('total_operational_risk', 0.0):.2f} "
        f"(-{delta.get('total_operational_risk', 0.0):.2f} / -{sim.get('risk_reduction_pct', 0.0):.2f}%)"
    )
    print(
        f"  Active Findings  : {before.get('finding_count', 0)} -> {after.get('finding_count', 0)} "
        f"(-{delta.get('finding_count', 0)})"
    )
    print(
        f"  KEV / P1 / PreKEV: "
        f"KEV {before.get('kev_count', 0)}->{after.get('kev_count', 0)} | "
        f"P1 {before.get('p1_count', 0)}->{after.get('p1_count', 0)} | "
        f"Pre-KEV {before.get('pre_kev_count', 0)}->{after.get('pre_kev_count', 0)}"
    )
    if sim.get("goal_summary"):
        gs = sim["goal_summary"]
        print(f"  Goal             : {gs.get('goal')} (met={gs.get('goal_met')}, selected={gs.get('selected_count')})")
    for act in selected[:10]:
        print(
            f"    #{act.get('rank')} [{act.get('action_id')}] ({act.get('action_type')}) "
            f"{act.get('title')} (-{float(act.get('operational_risk_reduced') or 0.0):.2f} risk, "
            f"{act.get('finding_count', 0)} findings)"
        )
    unresolved_kevs = sim.get("unresolved_kevs") or []
    if unresolved_kevs:
        print(f"  [ALERT] Remaining Unresolved KEVs ({len(unresolved_kevs)}): {', '.join(unresolved_kevs[:10])}")
    return 0


