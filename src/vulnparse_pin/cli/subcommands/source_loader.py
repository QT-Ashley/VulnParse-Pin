# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any, Dict, Optional, Set

from vulnparse_pin.app.bootstrap import RuntimeBootstrapState
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import (
    EPSS_FEED,
    KEV_FEED,
    _CVE_RE,
    _has_url_scheme,
    _is_http_url,
)
from vulnparse_pin.cli.subcommands.source_validation import (
    _load_local_nvd_into_cache,
    _prevalidate_duckdb_source_args,
    _prevalidate_local_intel_source_path,
    _resolve_feed_override_source,
)
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.utils.nvdcacher import nvd_policy_from_config


def _collect_run_cves_and_purls(db: VppDatabase, run_id: str) -> tuple[Set[str], Set[str]]:
    cves: Set[str] = set()
    purls: Set[str] = set()
    for (cve_val,) in db.execute(
        "SELECT DISTINCT cve_id FROM finding_cves WHERE run_id = ?", [run_id]
    ).fetchall():
        if isinstance(cve_val, str) and _CVE_RE.match(cve_val.strip()):
            cves.add(cve_val.strip().upper())
    for (cve_val,) in db.execute(
        "SELECT DISTINCT primary_cve FROM findings WHERE run_id = ? AND primary_cve IS NOT NULL",
        [run_id],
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

    prevalidate_args_fn = _cmd_attr("_prevalidate_duckdb_source_args", _prevalidate_duckdb_source_args)
    collect_cves_fn = _cmd_attr("_collect_run_cves_and_purls", _collect_run_cves_and_purls)
    prevalidate_path_fn = _cmd_attr("_prevalidate_local_intel_source_path", _prevalidate_local_intel_source_path)
    load_nvd_fn = _cmd_attr("_load_local_nvd_into_cache", _load_local_nvd_into_cache)
    resolve_override_fn = _cmd_attr("_resolve_feed_override_source", _resolve_feed_override_source)

    prevalidate_args_fn(ctx, args, runtime)
    target_cves, target_purls = collect_cves_fn(db, run_id)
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
                src_path = prevalidate_path_fn(
                    ctx.pfh,
                    str(edb_arg).strip(),
                    label="Exploit-DB Input File",
                    require_regular_file=True,
                )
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
            loaded_n = load_nvd_fn(ctx, nvd_cache, nvd_path, target_cves=target_cves or None)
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
                    have_any_feed = mod_path.exists() or any(
                        fc.resolve(f"nvd.year.{y}")[0].exists() for y in years_to_load
                    )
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
            kev_src = resolve_override_fn(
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
            epss_src = resolve_override_fn(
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
            elif epss_cache_path.parent.exists() and any(
                epss_cache_path.parent.glob(f"{epss_cache_path.name}.tampered.*")
            ):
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

    # Extended Threat Intel: VulnCheck KEV++ & ENISA EUVD (offline snapshots or existing signed local cache)
    from vulnparse_pin.utils.vulncheck_euvd import (
        DEFAULT_CACHE_FILENAME,
        VulnCheckEuvdCache,
        load_euvd_snapshot,
        load_vulncheck_kev_snapshot,
    )

    vulncheck_records: Optional[Dict[str, Any]] = None
    vc_raw = getattr(args, "vulncheck_kev", None)
    if vc_raw is not None:
        vc_arg = str(vc_raw).strip()
        if not vc_arg or "\x00" in vc_arg:
            raise VppError("--vulncheck-kev path must not be empty or whitespace.", exit_code=2)
        if _is_http_url(vc_arg) or _has_url_scheme(vc_arg):
            raise VppError(
                f"--vulncheck-kev expects a local snapshot path, not a URL: {vc_arg}",
                exit_code=2,
            )
        try:
            vc_file = prevalidate_path_fn(
                ctx.pfh,
                vc_arg,
                label="VulnCheck KEV++ Snapshot",
                forbid_symlinks_always=True,
                require_regular_file=True,
            )
            vulncheck_records = load_vulncheck_kev_snapshot(
                vc_file,
                pfh=ctx.pfh,
                target_cves=target_cves or None,
            )
        except VppError:
            raise
        except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Failed to load VulnCheck KEV++ snapshot '{vc_arg}': {exc}", exit_code=1) from exc
    else:
        vc_arg = ""

    euvd_records: Optional[Dict[str, Any]] = None
    euvd_raw = getattr(args, "euvd", None)
    if euvd_raw is not None:
        euvd_arg = str(euvd_raw).strip()
        if not euvd_arg or "\x00" in euvd_arg:
            raise VppError("--euvd path must not be empty or whitespace.", exit_code=2)
        if _is_http_url(euvd_arg) or _has_url_scheme(euvd_arg):
            raise VppError(
                f"--euvd expects a local snapshot path, not a URL: {euvd_arg}",
                exit_code=2,
            )
        try:
            euvd_file = prevalidate_path_fn(
                ctx.pfh,
                euvd_arg,
                label="ENISA EUVD Snapshot",
                forbid_symlinks_always=True,
                require_regular_file=True,
            )
            euvd_records = load_euvd_snapshot(
                euvd_file,
                pfh=ctx.pfh,
                target_cves=target_cves or None,
            )
        except VppError:
            raise
        except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
            raise VppError(f"Failed to load ENISA EUVD snapshot '{euvd_arg}': {exc}", exit_code=1) from exc
    else:
        euvd_arg = ""

    vulncheck_euvd_cache: Optional[Any] = None
    if not vc_arg and not euvd_arg:
        vc_cache_path = runtime.paths.cache_dir / DEFAULT_CACHE_FILENAME
        has_vc_cache_or_sidecar = (
            os.path.lexists(str(vc_cache_path))
            or os.path.lexists(f"{vc_cache_path}.sig.json")
            or any(os.path.lexists(f"{vc_cache_path}{sfx}") for sfx in ("-wal", "-shm", "-journal"))
        )
        if has_vc_cache_or_sidecar:
            try:
                vulncheck_euvd_cache = VulnCheckEuvdCache(
                    cache_dir=runtime.paths.cache_dir,
                    pfh=ctx.pfh,
                    create_if_missing=False,
                )
                vulncheck_euvd_cache.metadata()
            except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(
                    f"Local VulnCheck/EUVD SQLite cache integrity or load failure ({vc_cache_path}): {exc}",
                    exit_code=1,
                ) from exc

    return {
        "nvd_cache": nvd_cache,
        "nvd_status": nvd_status,
        "kev_data": kev_data,
        "epss_data": epss_data,
        "epss_disabled": bool(getattr(args, "no_epss", False)),
        "exploit_data": exploit_data,
        "ghsa_source": ghsa_source_obj,
        "osv_source": osv_source_obj,
        "vulncheck_records": vulncheck_records,
        "euvd_records": euvd_records,
        "vulncheck_euvd_cache": vulncheck_euvd_cache,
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
            "vulncheck_kev": bool(vulncheck_records) or (vulncheck_euvd_cache is not None),
            "euvd": bool(euvd_records) or (vulncheck_euvd_cache is not None),
        },
    }
