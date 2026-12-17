# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional, Set

from vulnparse_pin.app.io_resolution import (
    has_url_scheme as _has_url_scheme,
    is_http_url as _is_http_url,
    validate_feed_override_url_policy,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import _cmd_attr
from vulnparse_pin.cli.subcommands.shared import _select_nvd_en_description
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.utils.nvdcacher import NVDFeedCache


def _prevalidate_local_intel_source_path(
    pfh: Any,
    raw_path: str,
    *,
    label: str,
    forbid_symlinks_always: bool = False,
    require_regular_file: bool = False,
) -> Path:
    """Validate a local threat-intel file or directory via PFH fail-closed BEFORE any network egress."""
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    cand = Path(raw_path).expanduser()
    forbid_sym = True if forbid_symlinks_always else bool(getattr(pfh, "forbid_symlinks_read", True))
    if forbid_sym:
        try:
            check_sym_fn(cand, label=label)
        except ValueError as exc:
            raise VppError(f"Invalid {label} '{raw_path}': {exc}", exit_code=1) from exc
    try:
        st = os.lstat(str(cand))
    except OSError as exc:
        raise VppError(f"{label} does not exist or cannot be accessed: {raw_path}", exit_code=1) from exc
    if stat.S_ISLNK(st.st_mode):
        if forbid_sym:
            raise VppError(f"{label} is a forbidden symlink: {raw_path}", exit_code=1)
        try:
            st = os.stat(str(cand))
        except OSError as exc:
            raise VppError(f"{label} target does not exist: {raw_path}", exit_code=1) from exc
    if require_regular_file and not stat.S_ISREG(st.st_mode):
        raise VppError(f"{label} must be a regular file: {raw_path}", exit_code=1)
    if os.name == "posix" and (st.st_mode & 0o444) == 0:
        raise VppError(f"{label} is not readable: {raw_path}", exit_code=1)
    try:
        if stat.S_ISDIR(st.st_mode):
            return pfh.ensure_readable_dir(cand, label=label)
        return pfh.ensure_readable_file(cand, label=label)
    except (FilePathError, FilePermissionError, OSError, ValueError) as exc:
        raise VppError(f"Invalid {label} '{raw_path}': {exc}", exit_code=1) from exc


def _resolve_feed_override_source(
    ctx: RunContext,
    raw_override: Any,
    *,
    eff_mode: str,
    feed_name: str,
    flag_name: str,
) -> str:
    source_flag = f"--{feed_name.lower()}-source"
    validate_fn = _cmd_attr("validate_feed_override_url_policy", validate_feed_override_url_policy)
    prevalidate_fn = _cmd_attr("_prevalidate_local_intel_source_path", _prevalidate_local_intel_source_path)
    try:
        normalized, is_remote = validate_fn(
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

    return str(
        prevalidate_fn(
            ctx.pfh,
            normalized,
            label=f"{feed_name} Local File",
            require_regular_file=True,
        )
    )


def _load_local_nvd_into_cache(
    ctx: RunContext,
    nvd_cache: NVDFeedCache,
    nvd_source: Path,
    *,
    target_cves: Optional[Set[str]] = None,
) -> int:
    """Load local NVD 2.0 JSON, .json.gz, or directory into NVDFeedCache + SQLite."""
    check_sym_fn = _cmd_attr("_check_no_symlinks_or_loops", _check_no_symlinks_or_loops)
    select_desc_fn = _cmd_attr("_select_nvd_en_description", _select_nvd_en_description)
    files: List[Path] = []
    forbid_sym_read = bool(getattr(ctx.pfh, "forbid_symlinks_read", True))
    if forbid_sym_read:
        check_sym_fn(nvd_source, label="Local NVD source")
    if not os.path.lexists(str(nvd_source)):
        raise VppError(f"NVD source path not found: {nvd_source}", exit_code=1)
    if nvd_source.is_dir():
        for p in sorted(nvd_source.iterdir()):
            if not (p.name.endswith(".json") or p.name.endswith(".json.gz")):
                continue
            if forbid_sym_read:
                check_sym_fn(p, label="Local NVD feed")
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
                check_sym_fn(fpath, label="Local NVD gzip feed")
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
                    desc = select_desc_fn(cve)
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
                    desc = select_desc_fn(cve)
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


def _prevalidate_duckdb_source_args(
    ctx: RunContext,
    args: Any,
    runtime: Any,
) -> None:
    """Validate all local/remote enrichment source overrides fail-closed BEFORE any DB write or network egress."""
    prevalidate_fn = _cmd_attr("_prevalidate_local_intel_source_path", _prevalidate_local_intel_source_path)
    resolve_override_fn = _cmd_attr("_resolve_feed_override_source", _resolve_feed_override_source)
    offline_mode = bool(getattr(args, "offline", False))
    cfg_yaml = getattr(runtime, "cfg_yaml", None) or {}
    enrich_cfg = cfg_yaml.get("enrichment", {}) if isinstance(cfg_yaml, dict) else {}
    fc = getattr(runtime, "feed_cache", None)

    # Exploit-DB
    if not bool(getattr(args, "no_exploit", False)):
        edb_raw = getattr(args, "exploit_db", None)
        edb_source_mode = str(getattr(args, "exploit_source", "online") or "online").strip().lower()
        if edb_raw is not None:
            if "\x00" in str(edb_raw):
                raise VppError("--exploit-db path contains forbidden NUL byte.", exit_code=2)
            edb_s = str(edb_raw).strip()
            if not edb_s:
                raise VppError("--exploit-db path must not be empty or whitespace.", exit_code=2)
            if edb_s.lower() == "online" or _is_http_url(edb_s) or _has_url_scheme(edb_s):
                raise VppError(
                    f"--exploit-db expects a local CSV path, not a URL or 'online': {edb_s}",
                    exit_code=2,
                )
            prevalidate_fn(
                ctx.pfh,
                edb_s,
                label="Exploit-DB Input File",
                require_regular_file=True,
            )
        elif edb_source_mode == "offline" and not offline_mode and fc is not None:
            cache_edb, _, _ = fc.resolve("exploit_db")
            if not os.path.lexists(str(cache_edb)) and not (
                cache_edb.parent.exists() and any(cache_edb.parent.glob(f"{cache_edb.name}.tampered.*"))
            ):
                raise VppError("Offline Exploit-DB source requires --exploit-db PATH.", exit_code=2)

    # NVD
    nvd_override_raw = getattr(args, "nvd_source", None)
    if nvd_override_raw is not None:
        if "\x00" in str(nvd_override_raw):
            raise VppError("--nvd/--nvd-source path contains forbidden NUL byte.", exit_code=2)
        nvd_s = str(nvd_override_raw).strip()
        if not nvd_s:
            raise VppError("--nvd/--nvd-source path must not be empty or whitespace.", exit_code=2)
        if nvd_s.lower() == "online" or _is_http_url(nvd_s) or _has_url_scheme(nvd_s):
            raise VppError(
                f"--nvd expects a local path, not a URL or 'online': {nvd_s}",
                exit_code=2,
            )
        if not bool(getattr(args, "no_nvd", False)) and getattr(runtime, "nvd_cache", None) is not None:
            prevalidate_fn(ctx.pfh, nvd_s, label="NVD Source")

    # KEV
    if not bool(getattr(args, "no_kev", False)):
        kev_override = getattr(args, "kev_feed", None)
        if kev_override is not None:
            if "\x00" in str(kev_override):
                raise VppError("--kev-feed contains forbidden NUL byte.", exit_code=2)
            kev_source_mode = str(getattr(args, "kev_source", "online") or "online").strip().lower()
            eff_kev_mode = "offline" if (offline_mode or kev_source_mode == "offline") else "online"
            if eff_kev_mode == "offline" and str(kev_override).strip().lower() == "online":
                raise VppError(
                    "Online --kev-feed mode cannot be combined with --offline / --kev-source offline.",
                    exit_code=2,
                )
            resolve_override_fn(
                ctx,
                kev_override,
                eff_mode=eff_kev_mode,
                feed_name="KEV",
                flag_name="--kev-feed",
            )

    # EPSS
    if not bool(getattr(args, "no_epss", False)):
        epss_override = getattr(args, "epss_feed", None)
        if epss_override is not None:
            if "\x00" in str(epss_override):
                raise VppError("--epss-feed contains forbidden NUL byte.", exit_code=2)
            epss_source_mode = str(getattr(args, "epss_source", "online") or "online").strip().lower()
            eff_epss_mode = "offline" if (offline_mode or epss_source_mode == "offline") else "online"
            if eff_epss_mode == "offline" and str(epss_override).strip().lower() == "online":
                raise VppError(
                    "Online --epss-feed mode cannot be combined with --offline / --epss-source offline.",
                    exit_code=2,
                )
            resolve_override_fn(
                ctx,
                epss_override,
                eff_mode=eff_epss_mode,
                feed_name="EPSS",
                flag_name="--epss-feed",
            )

    # GHSA
    ghsa_raw = getattr(args, "ghsa", None)
    if ghsa_raw is not None:
        if "\x00" in str(ghsa_raw):
            raise VppError("--ghsa value contains forbidden NUL byte.", exit_code=2)
        ghsa_arg = str(ghsa_raw).strip()
        if not ghsa_arg:
            raise VppError("--ghsa value must not be empty or whitespace.", exit_code=2)
        if ghsa_arg.lower() == "online":
            if offline_mode:
                raise VppError("Online --ghsa mode cannot be combined with --offline.", exit_code=2)
        elif _is_http_url(ghsa_arg) or _has_url_scheme(ghsa_arg):
            raise VppError(
                f"--ghsa expects a local path or 'online', not a URL: {ghsa_arg}",
                exit_code=2,
            )
        else:
            prevalidate_fn(ctx.pfh, ghsa_arg, label="GHSA Offline Source")

    # OSV
    osv_raw = getattr(args, "osv", None)
    if osv_raw is not None:
        if "\x00" in str(osv_raw):
            raise VppError("--osv path contains forbidden NUL byte.", exit_code=2)
        if not str(osv_raw).strip():
            raise VppError("--osv path must not be empty or whitespace.", exit_code=2)
    osv_cfg = enrich_cfg.get("osv_source") if isinstance(enrich_cfg, dict) else None
    osv_eff = str(osv_raw).strip() if osv_raw is not None else (str(osv_cfg).strip() if osv_cfg is not None else "")
    if osv_eff:
        if "\x00" in osv_eff:
            raise VppError("--osv path contains forbidden NUL byte.", exit_code=2)
        if osv_eff.lower() == "online" or _is_http_url(osv_eff) or _has_url_scheme(osv_eff):
            raise VppError(
                f"--osv expects a local path, not a URL or 'online': {osv_eff}",
                exit_code=2,
            )
        prevalidate_fn(ctx.pfh, osv_eff, label="OSV Offline Source")

    # Extended Intel local snapshot flags (VulnCheck KEV++ & ENISA EUVD)
    for flag_label, raw_val, pfh_label in (
        ("--vulncheck-kev", getattr(args, "vulncheck_kev", None), "VulnCheck KEV++ Snapshot"),
        ("--euvd", getattr(args, "euvd", None), "ENISA EUVD Snapshot"),
    ):
        if raw_val is None:
            continue
        if "\x00" in str(raw_val):
            raise VppError(f"{flag_label} path contains forbidden NUL byte.", exit_code=2)
        val_s = str(raw_val).strip()
        if not val_s:
            raise VppError(f"{flag_label} path must not be empty or whitespace.", exit_code=2)
        if val_s.lower() == "online" or _is_http_url(val_s) or _has_url_scheme(val_s):
            raise VppError(
                f"{flag_label} expects a local snapshot path, not a URL or 'online': {val_s}",
                exit_code=2,
            )
        prevalidate_fn(
            ctx.pfh,
            val_s,
            label=pfh_label,
            forbid_symlinks_always=True,
            require_regular_file=True,
        )
