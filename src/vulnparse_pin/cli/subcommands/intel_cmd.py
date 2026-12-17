# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.io_resolution import (
    has_url_scheme as _has_url_scheme,
    is_http_url as _is_http_url,
    validate_feed_override_url_policy,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.intel_health import (
    _INTEL_ENV_NAME_RE,
    _INTEL_FEED_SQLITE_MAP,
    _check_feed_health,
    _inspect_sqlite_health,
    _inspect_vulncheck_euvd_cache_status,
    _parse_nvd_years,
    _verify_sqlite_caches_fail_closed,
)
from vulnparse_pin.cli.subcommands.shared import EPSS_FEED, KEV_FEED
from vulnparse_pin.cli.subcommands.source_validation import (
    _load_local_nvd_into_cache,
    _prevalidate_local_intel_source_path,
    _resolve_feed_override_source,
)
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError


def run_intel_command(args: Any) -> int:
    verify_caches_fn = _cmd_attr("_verify_sqlite_caches_fail_closed", _verify_sqlite_caches_fail_closed)
    app_paths_cls = _cmd_attr("AppPaths", AppPaths)
    init_rt_fn = _cmd_attr("initialize_runtime", initialize_runtime)
    inspect_sq_fn = _cmd_attr("_inspect_sqlite_health", _inspect_sqlite_health)
    check_feed_fn = _cmd_attr("_check_feed_health", _check_feed_health)
    inspect_vc_fn = _cmd_attr("_inspect_vulncheck_euvd_cache_status", _inspect_vulncheck_euvd_cache_status)
    parse_years_fn = _cmd_attr("_parse_nvd_years", _parse_nvd_years)
    resolve_override_fn = _cmd_attr("_resolve_feed_override_source", _resolve_feed_override_source)
    prevalidate_path_fn = _cmd_attr("_prevalidate_local_intel_source_path", _prevalidate_local_intel_source_path)
    load_nvd_fn = _cmd_attr("_load_local_nvd_into_cache", _load_local_nvd_into_cache)
    validate_url_fn = _cmd_attr("validate_feed_override_url_policy", validate_feed_override_url_policy)

    args._quiet_banner = True
    action = str(getattr(args, "action", "status") or "status").lower()
    if action == "refresh":
        action = "sync"
        try:
            args.action = "sync"
        except Exception:
            pass
    feed_sel = str(getattr(args, "feed", "all") or "all").lower()
    offline_mode = bool(getattr(args, "offline", False))

    vc_raw = getattr(args, "vulncheck_kev", None)
    euvd_raw = getattr(args, "euvd", None)
    vc_online = bool(getattr(args, "vulncheck_online", False))
    euvd_online = bool(getattr(args, "euvd_online", False))
    vc_auth_env_raw = getattr(args, "vulncheck_token_env", None)

    if vc_raw is not None and (not str(vc_raw).strip() or "\x00" in str(vc_raw)):
        raise VppError("--vulncheck-kev path must not be empty or whitespace.", exit_code=2)
    if euvd_raw is not None and (not str(euvd_raw).strip() or "\x00" in str(euvd_raw)):
        raise VppError("--euvd path must not be empty or whitespace.", exit_code=2)
    vc_arg = str(vc_raw).strip() if vc_raw is not None else ""
    euvd_arg = str(euvd_raw).strip() if euvd_raw is not None else ""

    if vc_auth_env_raw is not None:
        vc_auth_env = str(vc_auth_env_raw).strip()
        if not vc_auth_env or _INTEL_ENV_NAME_RE.fullmatch(vc_auth_env) is None:
            raise VppError(
                "--vulncheck-token-env must be a valid environment variable name (never a raw credential).",
                exit_code=2,
            )
    else:
        vc_auth_env = "VULNCHECK_API_TOKEN"

    if action == "sync" and not bool(getattr(args, "debug_path_policy", False)):
        if vc_arg and vc_online:
            raise VppError("--vulncheck-kev cannot be combined with --vulncheck-online.", exit_code=2)
        if euvd_arg and euvd_online:
            raise VppError("--euvd cannot be combined with --euvd-online.", exit_code=2)
        if offline_mode and (vc_online or euvd_online):
            raise VppError(
                "Refusing online VulnCheck KEV++ / ENISA EUVD refresh in --offline mode.",
                exit_code=2,
            )

    has_ext_intel_flags = bool(vc_arg or euvd_arg or vc_online or euvd_online)
    has_legacy_source_flags = bool(
        getattr(args, "kev_feed", None)
        or getattr(args, "epss_feed", None)
        or getattr(args, "exploit_db", None)
        or getattr(args, "nvd_source", None)
        or getattr(args, "ghsa", None)
        or getattr(args, "osv", None)
        or getattr(args, "years", None) is not None
    )
    ext_only_mode = (feed_sel in ("vulncheck", "euvd")) or (
        feed_sel == "all" and has_ext_intel_flags and not has_legacy_source_flags
    )

    if action == "status":
        args._read_only_bootstrap = True
        args.no_nvd = True
        args._suppress_nvd_warning = True
    elif action == "sync":
        if ext_only_mode or feed_sel not in ("all", "nvd"):
            args.no_nvd = True
            args._suppress_nvd_warning = True
        if not bool(getattr(args, "debug_path_policy", False)):
            pre_paths = app_paths_cls.resolve(portable=getattr(args, "portable", None))
            if ext_only_mode:
                skip_dbs: Set[str] = set(_INTEL_FEED_SQLITE_MAP.values()) | {"vulncheck_euvd_cache.sqlite3"}
            elif feed_sel == "all":
                skip_dbs = set()
            else:
                selected_db = _INTEL_FEED_SQLITE_MAP.get(feed_sel)
                skip_dbs = {
                    db_name for db_name in _INTEL_FEED_SQLITE_MAP.values() if db_name != selected_db
                } | {"vulncheck_euvd_cache.sqlite3"}
            allow_stale_sig = bool(getattr(args, "allow_regen", False)) or bool(
                getattr(args, "refresh", False)
            )
            verify_caches_fn(
                pre_paths,
                skip_dbs=skip_dbs,
                allow_stale_sig=allow_stale_sig,
            )
    runtime = init_rt_fn(args, quiet_banner=True)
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
            nvd_sq = inspect_sq_fn(
                paths.cache_dir / "nvd_cache.sqlite3",
                "nvd_records",
                pfh=pfh,
            )
            nvd_sq["feed_files"] = len(nvd_files)
            report["nvd"] = nvd_sq

        if feed_sel in ("all", "epss"):
            info = check_feed_fn(fc, "epss")
            info["sqlite"] = inspect_sq_fn(
                paths.cache_dir / "epss_cache.sqlite3", "epss_records", pfh=pfh
            )
            report["epss"] = info

        if feed_sel in ("all", "kev"):
            info = check_feed_fn(fc, "kev")
            info["sqlite"] = inspect_sq_fn(
                paths.cache_dir / "kev_cache.sqlite3", "kev_records", pfh=pfh
            )
            report["kev"] = info

        if feed_sel in ("all", "exploit_db"):
            report["exploit_db"] = check_feed_fn(fc, "exploit_db")

        if feed_sel in ("all", "ghsa"):
            report["ghsa"] = inspect_sq_fn(
                paths.cache_dir / "ghsa_cache.sqlite3", "ghsa_cve_index", pfh=pfh
            )

        if feed_sel in ("all", "osv"):
            report["osv"] = inspect_sq_fn(
                paths.cache_dir / "osv_cache.sqlite3", "osv_advisories", pfh=pfh
            )

        if feed_sel in ("all", "vulncheck", "euvd"):
            report["vulncheck_euvd"] = inspect_vc_fn(paths.cache_dir, pfh=pfh)

        if getattr(args, "json_output", False):
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            print(f"Threat-Intel Cache Status ({paths.cache_dir}):")
            for k, v in report.items():
                present = "present" if v.get("present") else "missing"
                health = v.get("health", "unknown")
                fresh = v.get("fresh")
                fresh_str = f" | fresh={fresh}" if fresh is not None else ""
                rows_str = f" | rows={v['rows']}" if "rows" in v else ""
                if k == "vulncheck_euvd" and v.get("present"):
                    extra_str = (
                        f" (vulncheck_kev={int(v.get('vulncheck_kev_count') or 0)}, "
                        f"euvd={int(v.get('euvd_count') or 0)}, "
                        f"euvd_exploited={int(v.get('euvd_exploited_count') or 0)})"
                    )
                else:
                    extra_str = ""
                sq = v.get("sqlite")
                sq_str = f" | sqlite={sq.get('health')}(rows={sq.get('rows', 0)})" if isinstance(sq, dict) else ""
                print(f"  - {k:<14} : {present} | integrity={health}{fresh_str}{rows_str}{extra_str}{sq_str}")
        return 0

    # action == "sync"
    ghsa_raw = getattr(args, "ghsa", None)
    osv_raw = getattr(args, "osv", None)
    nvd_raw = getattr(args, "nvd_source", None)
    for flag_label, raw_val in (
        ("--ghsa", ghsa_raw),
        ("--osv", osv_raw),
        ("--nvd", nvd_raw),
        ("--vulncheck-kev", vc_raw),
        ("--euvd", euvd_raw),
    ):
        if raw_val is None:
            continue
        if "\x00" in str(raw_val):
            raise VppError(f"{flag_label} path contains forbidden NUL byte.", exit_code=2)
        stripped = str(raw_val).strip()
        if not stripped:
            raise VppError(f"{flag_label} path must not be empty or whitespace.", exit_code=2)
        if stripped.lower() == "online" or _is_http_url(stripped) or _has_url_scheme(stripped):
            expected_kind = "local snapshot path" if flag_label in ("--vulncheck-kev", "--euvd") else "local path"
            raise VppError(
                f"{flag_label} expects a {expected_kind}, not a URL or 'online': {stripped}",
                exit_code=2,
            )
    ghsa_arg = str(ghsa_raw).strip() if ghsa_raw is not None else ""
    osv_arg = str(osv_raw).strip() if osv_raw is not None else ""
    nvd_override = str(nvd_raw).strip() if nvd_raw is not None else ""

    if feed_sel == "ghsa" and not ghsa_arg:
        raise VppError("'vpp intel sync --feed ghsa' requires --ghsa PATH.", exit_code=2)
    if feed_sel == "osv" and not osv_arg:
        raise VppError("'vpp intel sync --feed osv' requires --osv PATH.", exit_code=2)
    if feed_sel == "nvd" and (bool(getattr(args, "no_nvd", False)) or runtime.nvd_cache is None):
        raise VppError("'vpp intel sync --feed nvd' cannot run when NVD is disabled (--no-nvd).", exit_code=2)
    if feed_sel == "vulncheck" and not (vc_arg or vc_online):
        raise VppError(
            "'vpp intel sync --feed vulncheck' requires --vulncheck-kev PATH or --vulncheck-online.",
            exit_code=2,
        )
    if feed_sel == "euvd" and not (euvd_arg or euvd_online):
        raise VppError(
            "'vpp intel sync --feed euvd' requires --euvd PATH or --euvd-online.",
            exit_code=2,
        )

    from vulnparse_pin.utils.enricher import load_epss, load_kev
    from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
    from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource

    force = bool(getattr(args, "refresh", False))
    allow_regen = bool(getattr(args, "allow_regen", False))
    raw_years = getattr(args, "years", None)
    parsed_years = parse_years_fn(raw_years) if raw_years is not None else None
    synced: List[str] = []

    if not ext_only_mode:
        resolved_kev_src: Optional[str] = None
        if feed_sel in ("all", "kev"):
            kev_override = getattr(args, "kev_feed", None)
            if kev_override is not None:
                if offline_mode and str(kev_override).strip().lower() == "online":
                    raise VppError("Refusing online KEV feed sync under --offline mode.", exit_code=2)
                resolved_kev_src = resolve_override_fn(
                    ctx,
                    kev_override,
                    eff_mode="offline" if offline_mode else "online",
                    feed_name="KEV",
                    flag_name="--kev-feed",
                )
            else:
                if offline_mode:
                    raise VppError("Refusing online KEV feed sync under --offline mode.", exit_code=2)
                resolved_kev_src = KEV_FEED

        resolved_epss_src: Optional[str] = None
        if feed_sel in ("all", "epss"):
            epss_override = getattr(args, "epss_feed", None)
            if epss_override is not None:
                if offline_mode and str(epss_override).strip().lower() == "online":
                    raise VppError("Refusing online EPSS feed sync under --offline mode.", exit_code=2)
                resolved_epss_src = resolve_override_fn(
                    ctx,
                    epss_override,
                    eff_mode="offline" if offline_mode else "online",
                    feed_name="EPSS",
                    flag_name="--epss-feed",
                )
            else:
                if offline_mode:
                    raise VppError("Refusing online EPSS feed sync under --offline mode.", exit_code=2)
                resolved_epss_src = EPSS_FEED

        resolved_edb_src: Optional[str] = None
        if feed_sel in ("all", "exploit_db"):
            edb_override = getattr(args, "exploit_db", None)
            if edb_override is not None:
                try:
                    edb_norm, _ = validate_url_fn(
                        edb_override,
                        eff_mode="offline",
                        feed_name="Exploit-DB",
                        source_flag="--exploit-source",
                        feed_flag="--exploit-db",
                    )
                except ValueError as exc:
                    raise VppError(str(exc), exit_code=2) from exc
                if edb_norm.lower() == "online":
                    if offline_mode:
                        raise VppError("Refusing online Exploit-DB sync under --offline mode.", exit_code=2)
                    raise VppError(
                        "--exploit-db expects a local CSV path, not 'online' (omit --exploit-db for online sync).",
                        exit_code=2,
                    )
                resolved_edb_src = str(
                    prevalidate_path_fn(
                        ctx.pfh,
                        edb_norm,
                        label="Exploit-DB Input File",
                        require_regular_file=True,
                    )
                )
            else:
                if offline_mode:
                    raise VppError("Refusing online Exploit-DB sync under --offline mode.", exit_code=2)
                resolved_edb_src = "online"

        if feed_sel in ("all", "nvd") and runtime.nvd_cache is not None and not nvd_override and offline_mode:
            raise VppError("Refusing online NVD sync under --offline mode.", exit_code=2)

        if nvd_override:
            prevalidate_path_fn(pfh, nvd_override, label="NVD Source")
        if ghsa_arg:
            prevalidate_path_fn(pfh, ghsa_arg, label="GHSA Offline Source")
        if osv_arg:
            prevalidate_path_fn(pfh, osv_arg, label="OSV Offline Source")

        if vc_arg:
            prevalidate_path_fn(
                pfh,
                vc_arg,
                label="VulnCheck KEV++ Snapshot",
                forbid_symlinks_always=True,
                require_regular_file=True,
            )
        if euvd_arg:
            prevalidate_path_fn(
                pfh,
                euvd_arg,
                label="ENISA EUVD Snapshot",
                forbid_symlinks_always=True,
                require_regular_file=True,
            )

        if resolved_kev_src is not None:
            load_kev(ctx, str(resolved_kev_src), force_refresh=force, allow_regen=allow_regen)
            synced.append("kev")

        if resolved_epss_src is not None:
            load_epss(ctx, path_url=str(resolved_epss_src), force_refresh=force, allow_regen=allow_regen)
            synced.append("epss")

        if resolved_edb_src is not None:
            load_exploit_data(ctx, source=str(resolved_edb_src), force_refresh=force, allow_regen=allow_regen)
            synced.append("exploit_db")

        if feed_sel in ("all", "nvd") and runtime.nvd_cache is not None:
            if nvd_override:
                load_nvd_fn(ctx, runtime.nvd_cache, Path(nvd_override))
            else:
                if offline_mode:
                    raise VppError("Refusing online NVD sync under --offline mode.", exit_code=2)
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

    if vc_arg or euvd_arg or vc_online or euvd_online:
        from vulnparse_pin.utils.vulncheck_euvd import (
            VulnCheckEuvdCache,
            load_euvd_snapshot,
            load_vulncheck_kev_snapshot,
            refresh_euvd_online,
            refresh_vulncheck_kev_online,
        )

        if offline_mode and (vc_online or euvd_online):
            raise VppError(
                "Refusing online VulnCheck KEV++ / ENISA EUVD refresh in --offline mode.",
                exit_code=2,
            )

        if vc_arg:
            if _is_http_url(vc_arg) or _has_url_scheme(vc_arg):
                raise VppError(
                    f"--vulncheck-kev expects a local snapshot path, not a URL: {vc_arg}",
                    exit_code=2,
                )
            prevalidate_path_fn(
                pfh,
                vc_arg,
                label="VulnCheck KEV++ Snapshot",
                forbid_symlinks_always=True,
                require_regular_file=True,
            )
        if euvd_arg:
            if _is_http_url(euvd_arg) or _has_url_scheme(euvd_arg):
                raise VppError(
                    f"--euvd expects a local snapshot path, not a URL: {euvd_arg}",
                    exit_code=2,
                )
            prevalidate_path_fn(
                pfh,
                euvd_arg,
                label="ENISA EUVD Snapshot",
                forbid_symlinks_always=True,
                require_regular_file=True,
            )

        try:
            vc_cache = VulnCheckEuvdCache(cache_dir=paths.cache_dir, pfh=pfh, create_if_missing=True)
        except (FilePathError, FilePermissionError, OSError, ValueError) as exc:
            raise VppError(f"Failed to open VulnCheck/EUVD cache: {exc}", exit_code=1) from exc

        if vc_arg:
            try:
                vc_file = prevalidate_path_fn(
                    pfh,
                    vc_arg,
                    label="VulnCheck KEV++ Snapshot",
                    forbid_symlinks_always=True,
                    require_regular_file=True,
                )
                vc_recs = load_vulncheck_kev_snapshot(vc_file, pfh=pfh)
                vc_cache.save_vulncheck_records(vc_recs, source=vc_file.name)
            except VppError:
                raise
            except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(f"Failed to import VulnCheck KEV++ snapshot '{vc_arg}': {exc}", exit_code=1) from exc
            synced.append("vulncheck_kev")

        if euvd_arg:
            try:
                euvd_file = prevalidate_path_fn(
                    pfh,
                    euvd_arg,
                    label="ENISA EUVD Snapshot",
                    forbid_symlinks_always=True,
                    require_regular_file=True,
                )
                euvd_recs = load_euvd_snapshot(euvd_file, pfh=pfh)
                vc_cache.save_euvd_records(euvd_recs, source=euvd_file.name)
            except VppError:
                raise
            except (FilePathError, FilePermissionError, FileNotFoundError, OSError, ValueError) as exc:
                raise VppError(f"Failed to import ENISA EUVD snapshot '{euvd_arg}': {exc}", exit_code=1) from exc
            synced.append("euvd")

        if vc_online:
            try:
                refresh_vulncheck_kev_online(
                    cache=vc_cache,
                    api_token_env=vc_auth_env,
                    offline=offline_mode,
                )
            except (RuntimeError, ValueError, OSError) as exc:
                raise VppError(f"VulnCheck KEV++ online refresh failed: {exc}", exit_code=1) from exc
            synced.append("vulncheck_kev")

        if euvd_online:
            try:
                refresh_euvd_online(
                    cache=vc_cache,
                    offline=offline_mode,
                )
            except (RuntimeError, ValueError, OSError) as exc:
                raise VppError(f"ENISA EUVD online refresh failed: {exc}", exit_code=1) from exc
            synced.append("euvd")

    print(f"[OK] Synced intel feeds: {', '.join(synced) if synced else 'none'}")
    return 0
