# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import os
import re
import stat
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional, Tuple

from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.classes.dataclass import FeedCachePolicy
from vulnparse_pin.core.classes.scoring_pol import ScoringPolicyV1
from vulnparse_pin.io.pfhandler import (
    _UMASK_LOCK,
    FilePathError,
    FilePermissionError,
    PathLike,
    _is_trusted_darwin_root_symlink,
)

NVD_MIN_YEAR = 2002


def format_runtime(seconds: float) -> str:
    minutes = int(seconds // 60)
    secs = seconds % 60
    if minutes > 0:
        return f"{minutes}m {secs:.2f}s"
    return f"{secs:.2f}s"


def build_run_log(input_path: PathLike) -> str:
    """Helper to create a log filename with timestamp."""
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = Path(input_path).stem
    return f"vulnparse-{stem}-{ts}.log"


def _require(condition: bool, msg: str) -> None:
    if not condition:
        raise ValueError(msg)


def _to_unresolved_abs(pfh: Any, raw_path: PathLike) -> Path:
    if hasattr(pfh, "_to_unresolved_abs_path"):
        return pfh._to_unresolved_abs_path(raw_path)
    p = raw_path if isinstance(raw_path, Path) else Path(raw_path)
    p = p.expanduser()
    if not p.is_absolute():
        p = Path(os.getcwd()) / p
    return p


def _nearest_existing_ancestor(path: Path) -> Path:
    cur = Path(os.path.normpath(str(path)))
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return cur


def authorize_output_path(
    pfh: Any,
    raw_path: PathLike,
    *,
    label: str = "Output File",
    overwrite: bool = True,
) -> Path:
    """
    Validate and authorize an explicit user-supplied output path via
    ``pfh.allow_workspace_root(...)`` without stripping parent directories,
    while preserving symlink and filesystem-root escape checks.
    """
    if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
        raise FilePathError(f"{label} path must not be empty.")

    unresolved = _to_unresolved_abs(pfh, raw_path)

    if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
        pfh._inspect_raw_symlinks(unresolved, label=label, op="write", raise_on_error=True)

    if hasattr(pfh, "allow_workspace_root"):
        anc = _nearest_existing_ancestor(unresolved.parent)
        if anc.parent == anc:
            raise FilePathError(
                f"{label} parent directory cannot be authorized at filesystem root: {unresolved}"
            )
        pfh.allow_workspace_root(anc)

    if hasattr(pfh, "ensure_writable_file"):
        return pfh.ensure_writable_file(
            unresolved,
            label=label,
            create_parents=True,
            overwrite=overwrite,
        )

    from vulnparse_pin.storage.db import _check_no_symlinks_or_loops, mkdir_parents_pinned

    try:
        _check_no_symlinks_or_loops(unresolved, label=label)
    except ValueError as exc:
        raise FilePathError(str(exc)) from exc

    parent = unresolved.parent
    if not parent.exists():
        dir_mode = getattr(pfh, "dir_mode", None)
        dmode = int(dir_mode) if (os.name == "posix" and dir_mode is not None) else None
        mkdir_parents_pinned(
            parent,
            mode=dmode,
            label=f"{label} parent directory",
            error_cls=FilePathError,
        )
    elif not parent.is_dir():
        raise FilePathError(f"{label} parent is not a directory: {parent}")

    try:
        st_target = os.lstat(str(unresolved))
    except FileNotFoundError:
        st_target = None
    except OSError as exc:
        raise FilePathError(f"Could not inspect {label}: {unresolved}") from exc

    if st_target is not None:
        if not overwrite:
            raise FilePathError(f"{label} already exists and overwrite is disabled: {unresolved}")
        if getattr(pfh, "forbid_symlinks_write", True) and stat.S_ISLNK(st_target.st_mode):
            raise FilePathError(f"Refusing symlink for {label}: {unresolved}")
        if not stat.S_ISREG(st_target.st_mode):
            raise FilePathError(f"Refusing non-regular file for {label}: {unresolved}")
        if os.name == "posix" and getattr(st_target, "st_nlink", 1) > 1:
            raise FilePathError(
                f"Refusing hardlinked file for {label} (st_nlink={st_target.st_nlink}): {unresolved}"
            )

    return pfh.normalize(unresolved) if hasattr(pfh, "normalize") else unresolved


def validate_uncreated_ancestor(
    raw_path: PathLike,
    *,
    label: str,
    require_write: bool = True,
    forbid_symlinks: bool = True,
    is_dir_target: bool = False,
) -> Tuple[Path, Path]:
    """
    Walk up to the nearest existing ancestor of an uncreated path without calling ``mkdir``.

    Recognizes macOS's three immutable Signed System Volume root symlinks
    (``/var``, ``/tmp``, ``/etc``) strictly via ``_is_trusted_darwin_root_symlink`` while
    rejecting all other symlinks, filesystem roots, non-directories, and non-writable/non-readable dirs.
    """
    p = raw_path if isinstance(raw_path, Path) else Path(raw_path)
    p = p.expanduser()
    abs_path = p if p.is_absolute() else (Path(os.getcwd()) / p)
    norm_abs = Path(os.path.normpath(str(abs_path)))
    anc = norm_abs if is_dir_target else norm_abs.parent
    while not os.path.lexists(str(anc)):
        parent = anc.parent
        if parent == anc:
            break
        anc = parent
    if anc.parent == anc:
        raise FilePathError(
            f"{label} parent directory cannot be authorized at filesystem root: {norm_abs}"
        )
    if not os.path.lexists(str(anc)):
        raise FilePathError(f"Parent directory does not exist for {label}: {norm_abs.parent}")
    st_anc = os.lstat(anc)
    if stat.S_ISLNK(st_anc.st_mode):
        darwin_target = _is_trusted_darwin_root_symlink(anc, st_anc)
        if darwin_target is not None:
            anc = darwin_target
            st_anc = os.stat(anc)
        elif forbid_symlinks:
            raise FilePathError(f"Parent directory is a forbidden symlink for {label}: {anc}")
        else:
            st_anc = os.stat(anc)
    if not stat.S_ISDIR(st_anc.st_mode):
        raise FilePathError(f"Parent path for {label} is not a directory: {anc}")
    if require_write:
        if not os.access(anc, os.W_OK | os.X_OK):
            raise FilePermissionError(f"Parent directory is not writable for {label}: {anc}")
    else:
        if not os.access(anc, os.R_OK | os.X_OK):
            raise FilePermissionError(f"Parent directory is not readable for {label}: {anc}")
    return norm_abs, anc


def assert_within_workspace_root_if_confined(
    pfh: Any,
    raw_path: Path,
    *,
    ws_root: Optional[Path],
    enforce_root_read: bool,
    label: str,
    op: str,
    check_sym_fn: Callable[..., Any],
) -> None:
    """Confine uncreated paths or --enforce-root-read startup paths strictly within --workspace-root."""
    if ws_root is None:
        return
    if os.path.lexists(str(raw_path)) and not enforce_root_read:
        return
    ws_root_res = ws_root.resolve()
    try:
        check_sym_fn(raw_path, label=label)
        if hasattr(pfh, "_assert_not_forbidden_symlink"):
            pfh._assert_not_forbidden_symlink(raw_path, label, op=op)
        raw_ws_abs = raw_path if raw_path.is_absolute() else (Path(os.getcwd()) / raw_path)
        raw_ws_abs.resolve(strict=False).relative_to(ws_root_res)
    except VppError:
        raise
    except Exception as exc:
        raise VppError(
            f"{label} path '{raw_path}' escapes --workspace-root '{ws_root_res}': {exc}",
            exit_code=1,
        ) from exc


def authorize_uncreated_output_path(
    pfh: Any,
    raw_path: PathLike,
    *,
    label: str = "Output File",
) -> Path:
    """
    Validate and authorize a non-existent explicit output file path via
    ``pfh.allow_workspace_root(...)`` without creating parent directories.
    """
    if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
        raise FilePathError(f"{label} path must not be empty.")

    unresolved = _to_unresolved_abs(pfh, raw_path)

    if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
        pfh._inspect_raw_symlinks(unresolved, label=label, op="write", raise_on_error=True)

    if not hasattr(pfh, "ensure_writable_file"):
        from vulnparse_pin.storage.db import _check_no_symlinks_or_loops

        try:
            _check_no_symlinks_or_loops(unresolved, label=label)
        except ValueError as exc:
            raise FilePathError(str(exc)) from exc
        try:
            st_target = os.lstat(str(unresolved))
        except FileNotFoundError:
            st_target = None
        except OSError as exc:
            raise FilePathError(f"Could not inspect {label}: {unresolved}") from exc
        if st_target is not None:
            if getattr(pfh, "forbid_symlinks_write", True) and stat.S_ISLNK(st_target.st_mode):
                raise FilePathError(f"Refusing symlink for {label}: {unresolved}")
            if not stat.S_ISREG(st_target.st_mode):
                raise FilePathError(f"Refusing non-regular file for {label}: {unresolved}")
            if os.name == "posix" and getattr(st_target, "st_nlink", 1) > 1:
                raise FilePathError(
                    f"Refusing hardlinked file for {label} (st_nlink={st_target.st_nlink}): {unresolved}"
                )

    _, anc = validate_uncreated_ancestor(
        unresolved,
        label=label,
        require_write=True,
        forbid_symlinks=getattr(pfh, "forbid_symlinks_write", True),
        is_dir_target=False,
    )

    if hasattr(pfh, "allow_workspace_root"):
        pfh.allow_workspace_root(anc)

    return pfh.normalize(unresolved) if hasattr(pfh, "normalize") else unresolved.resolve(strict=False)


def authorize_uncreated_overlay_dir(
    pfh: Any,
    raw_dir: PathLike,
    *,
    label: str = "Overlay Directory",
) -> Path:
    """Validate and authorize a non-existent `*.d` overlay directory without creating it on disk."""
    if raw_dir is None or (isinstance(raw_dir, str) and not raw_dir.strip()):
        raise FilePathError(f"{label} path must not be empty.")

    unresolved = _to_unresolved_abs(pfh, raw_dir)

    if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
        pfh._inspect_raw_symlinks(unresolved, label=label, op="write", raise_on_error=True)

    _, anc = validate_uncreated_ancestor(
        unresolved,
        label=label,
        require_write=True,
        forbid_symlinks=getattr(pfh, "forbid_symlinks_write", True),
        is_dir_target=True,
    )

    if hasattr(pfh, "allow_workspace_root"):
        pfh.allow_workspace_root(anc)

    return pfh.normalize(unresolved) if hasattr(pfh, "normalize") else unresolved.resolve(strict=False)


def authorize_output_dir(pfh: Any, raw_dir: PathLike, *, label: str = "Output Directory") -> Path:
    """Validate, create if needed, and authorize an explicit directory via ``pfh.allow_workspace_root``."""
    if raw_dir is None or (isinstance(raw_dir, str) and not raw_dir.strip()):
        raise FilePathError(f"{label} path must not be empty.")

    unresolved = _to_unresolved_abs(pfh, raw_dir)

    if getattr(pfh, "forbid_symlinks_write", True) and hasattr(pfh, "_inspect_raw_symlinks"):
        pfh._inspect_raw_symlinks(unresolved, label=label, op="write", raise_on_error=True)

    if hasattr(pfh, "allow_workspace_root"):
        anc = _nearest_existing_ancestor(unresolved)
        if anc.parent == anc:
            raise FilePathError(
                f"{label} cannot be authorized at filesystem root: {unresolved}"
            )
        pfh.allow_workspace_root(anc)

    if not unresolved.exists():
        from vulnparse_pin.storage.db import mkdir_parents_pinned

        dir_mode = getattr(pfh, "dir_mode", None)
        dmode = int(dir_mode) if (os.name == "posix" and dir_mode is not None) else None
        mkdir_parents_pinned(
            unresolved,
            mode=dmode,
            label=label,
            error_cls=FilePathError,
        )
        if hasattr(pfh, "_apply_dir_mode"):
            pfh._apply_dir_mode(unresolved)

    if hasattr(pfh, "allow_workspace_root"):
        return pfh.allow_workspace_root(unresolved)
    return unresolved.resolve()


def extract_cve_years(ctx, scan_result) -> set[int]:
    _CVE_RE = re.compile(r"^CVE-(\d{4})-\d+$", re.IGNORECASE)
    years: set[int] = set()
    for asset in scan_result.assets:
        for f in asset.findings:
            for cve in (f.cves or []):
                m = _CVE_RE.match(str(cve).strip())
                if m:
                    years.add(int(m.group(1)))
    if len(years) < 1:
        ctx.logger.debug("No CVEs could properly be extracted from the input file. Years is None; Years: %s", years, extra={"vp_label": "CVE Year Extraction"})
    else:
        ctx.logger.debug("Years seen: %s", years, extra={"vp_label": "CVE Year Extraction"})
    return years


def select_years(ctx, years_seen: set[int]) -> set[int]:
    normalized_years: set[int] = set()

    for y in years_seen:
        if y < NVD_MIN_YEAR:
            y = NVD_MIN_YEAR
            normalized_years.add(y)
        normalized_years.add(y)
    if normalized_years:
        ctx.logger.debug("Normalized years: %s", normalized_years, extra={"vp_label": "CVE Year Normalization"})
        return normalized_years
    raise RuntimeError("Unable to normalize years. Killswitching for failure mode.")


def load_score_policy(config: dict, nmap_port_bonus: float = 0.0) -> ScoringPolicyV1:
    epss = config.get("epss", {})
    evp = config.get("evidence_points", {})
    bands = config.get("bands", {})
    agg = config.get("aggregation", {})
    weights = config.get("weights", {})
    risk_ceiling = config.get("risk_ceiling", {})

    return ScoringPolicyV1(
        epss_scale=float(epss.get("scale", 10.0)),
        epss_min=float(epss.get("min", 0.0)),
        epss_max=float(epss.get("max", 1.0)),
        kev_evd=float(evp.get("kev", 9.5)),
        exploit_evd=float(evp.get("exploit", 9.0)),
        band_critical=float(bands.get("critical", 8.9)),
        band_high=float(bands.get("high", 7.9)),
        band_medium=float(bands.get("medium", 4.0)),
        band_low=float(bands.get("low", 2.0)),
        asset_aggregation=str(agg.get("asset_score", "max")),
        w_epss_high=float(weights.get("epss_high", 2.0)),
        w_epss_medium=float(weights.get("epss_medium", 1.0)),
        w_kev=float(weights.get("kev", 1.25)),
        w_exploit=float(weights.get("exploit", 2)),
        max_raw_risk=float(risk_ceiling.get("max_raw_risk", 15)),
        max_op_risk=float(risk_ceiling.get("max_operational_risk", 10.0)),
        cve_aggregation_mode=str(agg.get("finding_cve_score", "stacked_decay")),
        cve_aggregation_decay=float(agg.get("finding_cve_decay", 0.35)),
        cve_aggregation_max_contributors=int(agg.get("finding_cve_max_contributors", 8)),
        nmap_port_bonus=float(nmap_port_bonus),
    )


def resolve_feed_path(arg_val, offline_mode: bool, default_online: PathLike, default_offline: PathLike) -> Any | str:
    """Resolve feed source based on explicit override and online/offline mode."""
    if arg_val:
        return arg_val
    if offline_mode:
        return default_offline
    return default_online


def build_feed_cache_policy(config: dict) -> FeedCachePolicy:
    fc = config.get("feed_cache", {}) or {}
    defaults = fc.get("defaults", {}) or {}
    default_ttl = int(defaults.get("ttl_hours", 24))

    ttl_map = fc.get("ttl_hours", {}) or {}
    ttl_map = {str(k): int(v) for k, v in ttl_map.items()}

    return FeedCachePolicy(default_ttl_hours=default_ttl, ttl_hours=ttl_map)
