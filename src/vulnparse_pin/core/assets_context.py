# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
import errno
import fnmatch
import hashlib
from importlib import resources
import inspect
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlsplit

fcntl: Any
try:
    import fcntl as _fcntl
    fcntl = _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from ruamel.yaml import YAML

from vulnparse_pin.core.id import (
    CloudResourceIdentity,
    canonicalize_target_key,
    extract_cloud_resource_identity,
    make_asset_id_v2,
    normalize_cloud_resource_id,
    normalize_hostname_value,
    normalize_image_or_repo,
    normalize_ip_value,
    normalize_target_uri,
)
from vulnparse_pin.io.pfhandler import (
    FilePathError,
    _UMASK_LOCK,
    _is_trusted_darwin_root_symlink,
)
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    _dir_fd_supported,
    ensure_safe_dir_non_pfh,
    mkdir_parents_pinned,
    open_dir_pinned_nofollow,
    open_for_write_non_pfh,
)

_WILDCARD_CHAR = chr(42)
_GLOB_CHARS = frozenset("\x2a?[")
_ALLOWED_XDG_HIDDEN_DIRS = frozenset({".local", ".config", ".cache", ".vulnparse-pin"})
_SAFE_YAML = YAML(typ="safe", pure=True)
_MAX_YAML_CONFIG_BYTES = 32 * 1024 * 1024
MAX_YAML_OVERLAY_DIR_BYTES = 64 * 1024 * 1024
_SAFE_FRAGMENT_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_YAML_OVERLAY_EXTENSIONS = (".yaml", ".yml")
_PROTECTED_FRAGMENT_FILENAMES = frozenset(
    {
        "config.yaml",
        "config.yml",
        "scoring.json",
        "tn_triage.json",
        "decisions.yaml",
        "decisions.yml",
        "assets.yaml",
        "assets.yml",
    }
)
_PROTECTED_NON_DECISION_FILENAMES = frozenset(
    {
        "assets.yaml",
        "assets.yml",
        "config.yaml",
        "config.yml",
        "scoring.json",
        "tn_triage.json",
    }
)
_PROTECTED_FRAGMENT_SUFFIXES = (
    ".vpp.db",
    ".db",
    ".duckdb",
    ".sqlite",
    ".sqlite3",
    ".wal",
    ".shm",
    ".journal",
    "-wal",
    "-shm",
    "-journal",
    ".tmp",
    ".lock",
    ".json",
    ".tar",
    ".gz",
    ".tgz",
    ".zip",
)
_DECISION_FIELD_ORDER: Tuple[str, ...] = (
    "id",
    "asset_id",
    "asset_pattern",
    "cve_or_rule_id",
    "status",
    "rationale",
    "owner",
    "created_at",
    "expires_at",
    "assumptions",
    "forensic_evidence",
)
_FORENSIC_EVIDENCE_FIELD_ORDER: Tuple[str, ...] = (
    "triage_id",
    "manifest_sha256",
    "verdict",
    "verified_at_utc",
    "bundle_ref",
)
_FORENSIC_TRIAGE_ID_RE = re.compile(r"\Atrg_v1_[0-9a-f]{16}\Z")
_FORENSIC_MANIFEST_SHA256_RE = re.compile(r"\A(?:sha256:)?[0-9a-fA-F]{64}\Z")
_FORENSIC_CLEAN_VERDICT = "CLEAN_NO_IOC_DETECTED"


def _normalize_forensic_evidence(raw: Any) -> Optional[Dict[str, Any]]:
    """Normalize a forensic_evidence mapping into deterministic key order."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return None
    out: Dict[str, Any] = {}
    for key in _FORENSIC_EVIDENCE_FIELD_ORDER:
        val = raw.get(key)
        if val is None:
            continue
        text = str(val).strip()
        if text:
            out[key] = text
    for key in sorted(raw.keys()):
        if key not in out and raw[key] is not None:
            out[str(key)] = raw[key]
    return out if out else None


def make_deterministic_decision_id(cve_or_rule_id: str, asset_pattern: str) -> str:
    """Generate a deterministic, collision-resistant decision ID with a short SHA-256 suffix."""
    raw_key = f"{str(cve_or_rule_id).strip().lower()}|{str(asset_pattern).strip().lower()}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:8]
    raw_slug = re.sub(
        r"[^a-z0-9]+",
        "-",
        f"{cve_or_rule_id}-{asset_pattern}".lower(),
    ).strip("-")[:36]
    if raw_slug:
        return f"dec-{raw_slug}-{digest}"
    return f"dec-{digest}"


def _validate_raw_yaml_path(path: Union[Path, str], *, label: str) -> Path:
    """Validate that a YAML file or overlay directory path is non-empty, NUL-free, and symlink-free."""
    if path is None:
        raise ValueError(f"{label} path must not be None.")
    raw_str = str(path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"{label} path must be a non-empty string without NUL bytes.")
    raw_path = Path(raw_str).expanduser()
    _check_no_symlinks_or_loops(raw_path, label=label)
    return raw_path


def _assert_same_inode_non_symlink(
    checked_path: Path,
    expected_st: os.stat_result,
    *,
    expect_dir: bool,
    label: str,
    raw_path: Path,
) -> None:
    """Verify `checked_path` is symlink-free, of expected type, and matches `(st_dev, st_ino)` of `expected_st`."""
    _check_no_symlinks_or_loops(raw_path, label=label)
    _check_no_symlinks_or_loops(checked_path, label=label)
    try:
        checked_st = os.lstat(checked_path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {checked_path}") from exc
        raise ValueError(f"Could not inspect {label}: {checked_path} ({exc})") from exc
    if stat.S_ISLNK(checked_st.st_mode):
        raise ValueError(f"Refusing symlink {label}: {checked_path}")
    if expect_dir:
        if not stat.S_ISDIR(checked_st.st_mode):
            raise ValueError(f"Refusing non-directory for {label}: {checked_path}")
    else:
        if not stat.S_ISREG(checked_st.st_mode):
            raise ValueError(f"Refusing non-regular file for {label}: {checked_path}")
    if (checked_st.st_dev, checked_st.st_ino) != (expected_st.st_dev, expected_st.st_ino):
        raise ValueError(
            f"Concurrent replacement or symlink redirection detected while validating {label}: {raw_path}"
        )


def assert_fragment_target_not_protected(
    target_path: Union[Path, str],
    *,
    label: str = "Fragment Output",
    protected_paths: Sequence[Optional[Union[Path, str]]] = (),
    protected_dirs: Sequence[Optional[Union[Path, str]]] = (),
    base_dir: Optional[Union[Path, str]] = None,
    allow_dir_target: bool = False,
) -> Path:
    """
    Fail-closed guard preventing GitOps fragment outputs/directories from overwriting dotfiles,
    non-YAML files, database/state files, monolithic config files, or protected workspace paths.
    """
    raw_path = _validate_raw_yaml_path(target_path, label=label)
    if raw_path.name in ("", ".", "..") or raw_path.name.startswith("."):
        raise ValueError(f"Refusing hidden or invalid {label} path: {raw_path}")

    abs_target = raw_path.resolve(strict=False)
    if not abs_target.name:
        raise ValueError(f"Refusing root path for {label}: {abs_target}")

    rel_parts = abs_target.parts[1:] if abs_target.anchor else abs_target.parts
    if any(part.lower() == ".git" for part in rel_parts):
        raise ValueError(f"Refusing '.git' path component for {label}: {abs_target}")

    if base_dir is not None and str(base_dir).strip():
        base_abs = Path(str(base_dir)).expanduser().resolve(strict=False)
        try:
            under_base = abs_target.relative_to(base_abs)
        except ValueError as rel_exc:
            raise ValueError(
                f"Refusing {label} outside base directory {base_abs}: {abs_target}"
            ) from rel_exc
        for part in under_base.parts:
            if part.startswith("."):
                raise ValueError(
                    f"Refusing hidden dotfile or hidden parent component '{part}' for {label}: {abs_target}"
                )
    else:
        if not raw_path.is_absolute():
            for part in raw_path.parts:
                if part not in (".", "..") and part.startswith("."):
                    raise ValueError(
                        f"Refusing hidden dotfile or hidden parent component '{part}' for {label}: {abs_target}"
                    )
        else:
            parent_parts = (
                abs_target.parent.parts[1:] if abs_target.parent.anchor else abs_target.parent.parts
            )
            for part in parent_parts:
                if part.startswith(".") and part not in _ALLOWED_XDG_HIDDEN_DIRS:
                    raise ValueError(
                        f"Refusing hidden parent directory '{part}' for {label}: {abs_target}"
                    )

    existing_st: Optional[os.stat_result] = None
    try:
        existing_st = os.lstat(abs_target)
    except FileNotFoundError:
        existing_st = None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {abs_target}") from exc
        raise ValueError(f"Could not inspect {label}: {abs_target} ({exc})") from exc

    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode):
            raise ValueError(f"Refusing symlink for {label}: {abs_target}")
        if allow_dir_target:
            if not stat.S_ISDIR(existing_st.st_mode):
                raise ValueError(f"Expected directory for {label}, found non-directory: {abs_target}")
        else:
            if not stat.S_ISREG(existing_st.st_mode):
                raise ValueError(f"Refusing non-regular file for {label}: {abs_target}")

    name_low = abs_target.name.lower()
    if name_low in _PROTECTED_FRAGMENT_FILENAMES:
        raise ValueError(f"Refusing protected config filename '{abs_target.name}' for {label}: {abs_target}")
    if any(name_low.endswith(suf) for suf in _PROTECTED_FRAGMENT_SUFFIXES):
        raise ValueError(f"Refusing protected database/state file suffix for {label}: {abs_target}")
    if not allow_dir_target and not name_low.endswith(_YAML_OVERLAY_EXTENSIONS):
        raise ValueError(f"{label} must end with .yaml or .yml: {abs_target}")

    for raw_prot in protected_paths:
        if raw_prot is None or not str(raw_prot).strip():
            continue
        p_exp = Path(str(raw_prot)).expanduser()
        candidates = (Path(os.path.abspath(str(p_exp))), p_exp.resolve(strict=False))
        for norm_pp in candidates:
            if abs_target == norm_pp or abs_target.is_relative_to(norm_pp):
                raise ValueError(
                    f"Refusing protected path for {label}: {abs_target} conflicts with {norm_pp}"
                )

    for raw_pdir in protected_dirs:
        if raw_pdir is None or not str(raw_pdir).strip():
            continue
        d_exp = Path(str(raw_pdir)).expanduser()
        candidates = (Path(os.path.abspath(str(d_exp))), d_exp.resolve(strict=False))
        for norm_pd in candidates:
            if abs_target == norm_pd or abs_target.is_relative_to(norm_pd):
                raise ValueError(
                    f"Refusing protected directory for {label}: {abs_target} conflicts with {norm_pd}"
                )

    return abs_target


def collect_cfg_yaml_protected_targets(
    cfg_yaml: Any,
    *,
    anchor_bases: Sequence[Optional[Union[Path, str]]] = (),
) -> Tuple[List[Path], List[Path], List[Path]]:
    """Extract custom protected asset/monolithic-decision paths and allowed decision overlay dirs from config.yaml."""
    protected_paths: List[Path] = []
    protected_dirs: List[Path] = []
    allowed_decisions_dirs: List[Path] = []
    if not isinstance(cfg_yaml, dict):
        return protected_paths, protected_dirs, allowed_decisions_dirs

    resolved_bases: List[Path] = []
    seen_bases: Set[Path] = set()
    for raw_base in anchor_bases:
        if raw_base is None or not str(raw_base).strip():
            continue
        b_res = Path(str(raw_base)).expanduser().resolve(strict=False)
        if b_res not in seen_bases:
            seen_bases.add(b_res)
            resolved_bases.append(b_res)
    if not resolved_bases:
        resolved_bases.append(Path.cwd().resolve(strict=False))

    def _expand_cfg_candidates(raw_cfg_path: str) -> List[Path]:
        p_raw = Path(raw_cfg_path.strip()).expanduser()
        if p_raw.is_absolute():
            cands = [Path(os.path.abspath(str(p_raw))), p_raw.resolve(strict=False)]
            out_abs: List[Path] = []
            for c in cands:
                if c not in out_abs:
                    out_abs.append(c)
            return out_abs
        seen_c: Set[Path] = set()
        out_c: List[Path] = []
        for base in resolved_bases:
            cand_c = (base / p_raw).resolve(strict=False)
            if cand_c not in seen_c:
                seen_c.add(cand_c)
                out_c.append(cand_c)
        return out_c

    def _path_is_dir_or_dot_d(cand: Path) -> bool:
        if cand.name.endswith(".d"):
            return True
        try:
            return stat.S_ISDIR(os.lstat(str(cand)).st_mode)
        except OSError:
            return False

    assets_blk = cfg_yaml.get("assets")
    if isinstance(assets_blk, dict):
        raw_ap = assets_blk.get("path")
        if isinstance(raw_ap, str) and raw_ap.strip():
            for ap in _expand_cfg_candidates(raw_ap):
                if ap not in protected_paths:
                    protected_paths.append(ap)
                if _path_is_dir_or_dot_d(ap) or not ap.name.lower().endswith(_YAML_OVERLAY_EXTENSIONS):
                    if ap not in protected_dirs:
                        protected_dirs.append(ap)

    decisions_blk = cfg_yaml.get("decisions")
    if isinstance(decisions_blk, dict):
        raw_dp = decisions_blk.get("path")
        if isinstance(raw_dp, str) and raw_dp.strip():
            for dp in _expand_cfg_candidates(raw_dp):
                if _path_is_dir_or_dot_d(dp):
                    if dp not in protected_paths and dp not in protected_dirs and dp not in allowed_decisions_dirs:
                        allowed_decisions_dirs.append(dp)
                elif dp not in protected_paths:
                    protected_paths.append(dp)

    return protected_paths, protected_dirs, allowed_decisions_dirs


def load_cfg_yaml_protected_targets_from_dir(
    search_dirs: Sequence[Optional[Union[Path, str]]],
    *,
    anchor_bases: Sequence[Optional[Union[Path, str]]] = (),
    skip_paths: Sequence[Optional[Union[Path, str]]] = (),
) -> Tuple[List[Path], List[Path], List[Path]]:
    """Safely load any config.yaml in ``search_dirs`` and collect custom protected asset/decision targets."""
    protected_paths: List[Path] = []
    protected_dirs: List[Path] = []
    allowed_decisions_dirs: List[Path] = []
    seen_cfgs: Set[Path] = set()
    for sp in skip_paths:
        if sp is not None and str(sp).strip():
            seen_cfgs.add(Path(str(sp)).expanduser().resolve(strict=False))

    for raw_dir in search_dirs:
        if raw_dir is None or not str(raw_dir).strip():
            continue
        dir_res = Path(str(raw_dir)).expanduser().resolve(strict=False)
        cfg_p = (dir_res / "config.yaml").resolve(strict=False)
        if cfg_p in seen_cfgs:
            continue
        seen_cfgs.add(cfg_p)
        try:
            os.lstat(str(cfg_p))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise FilePathError(f"Could not inspect workspace config.yaml: {cfg_p} ({exc})") from exc
        raw_bytes = read_regular_yaml_bytes_safe(cfg_p, label="Workspace config.yaml")
        parsed = _SAFE_YAML.load(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            continue
        p_paths, p_dirs, d_dirs = collect_cfg_yaml_protected_targets(
            parsed,
            anchor_bases=(*anchor_bases, cfg_p.parent),
        )
        for p in p_paths:
            if p not in protected_paths:
                protected_paths.append(p)
        for d in p_dirs:
            if d not in protected_dirs:
                protected_dirs.append(d)
        for dd in d_dirs:
            if dd not in protected_paths and dd not in protected_dirs and dd not in allowed_decisions_dirs:
                allowed_decisions_dirs.append(dd)

    return protected_paths, protected_dirs, allowed_decisions_dirs


def load_cfg_yaml_assets_targets_from_dir(
    search_dirs: Sequence[Optional[Union[Path, str]]],
    *,
    anchor_bases: Sequence[Optional[Union[Path, str]]] = (),
    skip_paths: Sequence[Optional[Union[Path, str]]] = (),
) -> Tuple[List[Path], List[Path]]:
    """Safely load config.yaml/config.yml in ``search_dirs`` and return ONLY custom assets paths/dirs (never decisions.path)."""
    assets_paths: List[Path] = []
    assets_dirs: List[Path] = []
    seen_cfgs: Set[Path] = set()
    for sp in skip_paths:
        if sp is not None and str(sp).strip():
            seen_cfgs.add(Path(str(sp)).expanduser().resolve(strict=False))

    for raw_dir in search_dirs:
        if raw_dir is None or not str(raw_dir).strip():
            continue
        dir_res = Path(str(raw_dir)).expanduser().resolve(strict=False)
        for cfg_name in ("config.yaml", "config.yml"):
            cfg_p = (dir_res / cfg_name).resolve(strict=False)
            if cfg_p in seen_cfgs:
                continue
            seen_cfgs.add(cfg_p)
            try:
                os.lstat(str(cfg_p))
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise FilePathError(f"Could not inspect workspace {cfg_name}: {cfg_p} ({exc})") from exc
            raw_bytes = read_regular_yaml_bytes_safe(cfg_p, label=f"Workspace {cfg_name}")
            parsed = _SAFE_YAML.load(raw_bytes.decode("utf-8"))
            if not isinstance(parsed, dict):
                continue
            assets_only = {"assets": parsed.get("assets")} if isinstance(parsed.get("assets"), dict) else {}
            if not assets_only:
                continue
            p_paths, p_dirs, _ = collect_cfg_yaml_protected_targets(
                assets_only,
                anchor_bases=(*anchor_bases, cfg_p.parent),
            )
            for p in p_paths:
                if p not in assets_paths:
                    assets_paths.append(p)
            for d in p_dirs:
                if d not in assets_dirs:
                    assets_dirs.append(d)

    return assets_paths, assets_dirs


def assert_decision_target_not_protected(
    target_path: Union[Path, str],
    *,
    label: str = "Decisions Config",
    allow_dir_target: bool = True,
    require_dir_target: bool = False,
    protected_paths: Sequence[Optional[Union[Path, str]]] = (),
    protected_dirs: Sequence[Optional[Union[Path, str]]] = (),
    db_path: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    assets_path: Optional[Union[Path, str]] = None,
    config_dirs: Sequence[Optional[Union[Path, str]]] = (),
) -> Path:
    """
    Shared fail-closed guard for ALL decision writers (CLI, MCP, GUI, fragment/upsert helpers):
    - Allows valid decisions.yaml / decisions.yml / decisions.d/ / custom decisions targets.
    - Blocks assets.yaml/yml, config.yaml/yml, scoring.json, tn_triage.json (even uncreated),
      any path inside or equal to assets.d, custom config.yaml assets.path files/dirs,
      configured assets_path, DB/lock/archive/JSON suffixes, dotfiles, .git, and non-YAML file targets.
    """
    from vulnparse_pin import __version__ as _vpp_version
    from vulnparse_pin.core.apppaths import AppPaths

    raw_str = str(target_path).strip()
    raw_path = _validate_raw_yaml_path(target_path, label=label)
    if raw_path.name in ("", ".", "..") or raw_path.name.startswith("."):
        raise ValueError(f"Refusing hidden or invalid {label} path: {raw_path}")

    abs_target = raw_path.resolve(strict=False)
    norm_abs = Path(os.path.normpath(os.path.abspath(str(raw_path))))
    if not abs_target.name:
        raise ValueError(f"Refusing root path for {label}: {abs_target}")

    for cand_t in (abs_target, norm_abs):
        rel_parts = cand_t.parts[1:] if cand_t.anchor else cand_t.parts
        if any(part.lower() == ".git" for part in rel_parts):
            raise ValueError(f"Refusing '.git' path component for {label}: {cand_t}")
        if any(part.lower() == "assets.d" for part in rel_parts):
            raise ValueError(f"Refusing protected 'assets.d' target for {label}: {cand_t}")

    name_low = abs_target.name.lower()
    if name_low in _PROTECTED_NON_DECISION_FILENAMES:
        raise ValueError(f"Refusing protected config filename '{abs_target.name}' for {label}: {abs_target}")
    if any(name_low.endswith(suf) for suf in _PROTECTED_FRAGMENT_SUFFIXES):
        raise ValueError(f"Refusing protected database/state/archive file suffix for {label}: {abs_target}")

    existing_st: Optional[os.stat_result] = None
    try:
        existing_st = os.lstat(abs_target)
    except FileNotFoundError:
        existing_st = None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {abs_target}") from exc
        raise ValueError(f"Could not inspect {label}: {abs_target} ({exc})") from exc

    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode):
            raise ValueError(f"Refusing symlink for {label}: {abs_target}")
        if stat.S_ISDIR(existing_st.st_mode):
            if not (allow_dir_target or require_dir_target):
                raise ValueError(f"Expected YAML file for {label}, found directory: {abs_target}")
        elif stat.S_ISREG(existing_st.st_mode):
            if require_dir_target:
                raise ValueError(f"Expected directory for {label}, found file: {abs_target}")
            if not name_low.endswith(_YAML_OVERLAY_EXTENSIONS):
                raise ValueError(f"{label} must end with .yaml or .yml: {abs_target}")
        else:
            raise ValueError(f"Refusing non-regular file for {label}: {abs_target}")
    else:
        looks_like_dir = require_dir_target or (
            allow_dir_target
            and (
                name_low.endswith(".d")
                or raw_str.endswith("/")
                or (os.sep != "/" and raw_str.endswith(os.sep))
            )
        )
        if not looks_like_dir and not name_low.endswith(_YAML_OVERLAY_EXTENSIONS):
            raise ValueError(f"{label} must end with .yaml or .yml: {abs_target}")

    search_dirs: List[Path] = []
    seen_sdirs: Set[Path] = set()

    def _add_sdir(raw_d: Optional[Union[Path, str]]) -> None:
        if raw_d is None or not str(raw_d).strip():
            return
        dr = Path(str(raw_d)).expanduser().resolve(strict=False)
        if dr not in seen_sdirs:
            seen_sdirs.add(dr)
            search_dirs.append(dr)

    _add_sdir(Path.cwd())
    _add_sdir(abs_target.parent)
    if db_path is not None and str(db_path).strip():
        db_res = Path(str(db_path)).expanduser().resolve(strict=False)
        _add_sdir(db_res.parent)
        _add_sdir(db_res.parent / "data" / "versions" / _vpp_version / "config")
    else:
        db_res = None
    if workspace_root is not None and str(workspace_root).strip():
        ws_res = Path(str(workspace_root)).expanduser().resolve(strict=False)
        _add_sdir(ws_res)
        _add_sdir(ws_res / "data" / "versions" / _vpp_version / "config")
    for raw_cd in config_dirs:
        _add_sdir(raw_cd)
    for is_port in (False, True):
        try:
            ap_cfg = AppPaths.resolve(portable=is_port).config_dir
            _add_sdir(ap_cfg)
        except Exception:
            pass

    prot_paths_all: List[Union[Path, str]] = [p for p in protected_paths if p is not None and str(p).strip()]
    prot_dirs_all: List[Union[Path, str]] = [d for d in protected_dirs if d is not None and str(d).strip()]
    for sdir in search_dirs:
        for fname in _PROTECTED_NON_DECISION_FILENAMES:
            prot_paths_all.append(sdir / fname)
        prot_dirs_all.append(sdir / "assets.d")
    if db_res is not None:
        prot_paths_all.extend((db_res, Path(f"{db_res}.wal"), Path(f"{db_res}.tmp")))
    if assets_path is not None and str(assets_path).strip():
        ap_raw = Path(str(assets_path)).expanduser()
        ap_res = ap_raw.resolve(strict=False)
        prot_paths_all.append(ap_res)
        if ap_res.name.lower().endswith(".d") or not ap_res.name.lower().endswith(_YAML_OVERLAY_EXTENSIONS):
            prot_dirs_all.append(ap_res)
        else:
            try:
                if stat.S_ISDIR(os.lstat(str(ap_res)).st_mode):
                    prot_dirs_all.append(ap_res)
            except OSError:
                pass

    cfg_a_paths, cfg_a_dirs = load_cfg_yaml_assets_targets_from_dir(
        search_dirs,
        anchor_bases=search_dirs,
    )
    prot_paths_all.extend(cfg_a_paths)
    prot_dirs_all.extend(cfg_a_dirs)

    target_cands = (abs_target, norm_abs)
    for raw_prot in prot_paths_all:
        p_exp = Path(str(raw_prot)).expanduser()
        for norm_pp in (Path(os.path.normpath(os.path.abspath(str(p_exp)))), p_exp.resolve(strict=False)):
            for tc in target_cands:
                if tc == norm_pp or tc.is_relative_to(norm_pp):
                    raise ValueError(
                        f"Refusing protected path for {label}: {abs_target} conflicts with {norm_pp}"
                    )

    for raw_pdir in prot_dirs_all:
        d_exp = Path(str(raw_pdir)).expanduser()
        for norm_pd in (Path(os.path.normpath(os.path.abspath(str(d_exp)))), d_exp.resolve(strict=False)):
            for tc in target_cands:
                if tc == norm_pd or tc.is_relative_to(norm_pd):
                    raise ValueError(
                        f"Refusing protected directory for {label}: {abs_target} conflicts with {norm_pd}"
                    )

    return abs_target


def prevalidate_emit_decision_target(
    emit_target: Any,
    *,
    runtime: Any,
    pfh: Any,
    db_arg: Optional[str],
    check_sym_fn: Any = _check_no_symlinks_or_loops,
    assert_frag_fn: Any = assert_fragment_target_not_protected,
    authorize_write: bool = True,
) -> Tuple[Path, bool, List[Any], List[Any], Optional[Path]]:
    """Fail-closed pre-validation of `--emit-decision-fragment` without mkdir or snapshotting protected files."""
    from vulnparse_pin.app.runtime_helpers import (
        authorize_uncreated_output_path,
        authorize_uncreated_overlay_dir,
    )

    if not isinstance(emit_target, str) or not emit_target.strip() or "\x00" in emit_target:
        raise ValueError("path must be a non-empty string without NUL bytes.")
    raw_target = Path(emit_target).expanduser()
    check_sym_fn(raw_target, label="Decision Fragment Target")
    try:
        st_t: Optional[os.stat_result] = os.lstat(raw_target)
    except FileNotFoundError:
        st_t = None
    except OSError as exc:
        raise FilePathError(f"Could not inspect --emit-decision-fragment target: {raw_target} ({exc})") from exc
    if st_t is not None:
        if stat.S_ISLNK(st_t.st_mode):
            raise ValueError(f"Refusing symlink --emit-decision-fragment target: {raw_target}")
        if stat.S_ISDIR(st_t.st_mode):
            is_dir_target = True
        elif stat.S_ISREG(st_t.st_mode):
            if os.name == "posix" and int(getattr(st_t, "st_nlink", 1)) > 1:
                raise ValueError(
                    f"Refusing hardlinked --emit-decision-fragment target "
                    f"(st_nlink={st_t.st_nlink}): {raw_target}"
                )
            is_dir_target = False
        else:
            raise ValueError(
                f"--emit-decision-fragment target is not a regular file or directory: {raw_target}"
            )
    else:
        is_dir_target = raw_target.name.endswith(".d")

    protected_paths: List[Any] = [
        db_arg,
        getattr(runtime, "cfg_yaml_path", None),
        getattr(runtime, "cfg_score_path", None),
        getattr(runtime, "cfg_topn_path", None),
    ]
    protected_dirs: List[Any] = [Path.cwd() / "assets.d"]
    rt_paths = getattr(runtime, "paths", None)
    if rt_paths is not None and getattr(rt_paths, "config_dir", None) is not None:
        protected_dirs.append(rt_paths.config_dir / "assets.d")
    cfg_yaml = getattr(runtime, "cfg_yaml", None)
    cfg_yaml_p = getattr(runtime, "cfg_yaml_path", None)
    anchor_bases: List[Optional[Path]] = [
        Path.cwd(),
        Path(cfg_yaml_p).expanduser().resolve(strict=False).parent if cfg_yaml_p is not None else None,
        Path(rt_paths.config_dir).expanduser().resolve(strict=False)
        if rt_paths is not None and getattr(rt_paths, "config_dir", None) is not None
        else None,
        Path(pfh.root_dir).expanduser().resolve(strict=False)
        if getattr(pfh, "root_dir", None) is not None
        else None,
    ]
    cfg_p_paths, cfg_p_dirs, _ = collect_cfg_yaml_protected_targets(
        cfg_yaml,
        anchor_bases=anchor_bases,
    )
    protected_paths.extend(cfg_p_paths)
    for d in cfg_p_dirs:
        if d not in protected_dirs:
            protected_dirs.append(d)
    disk_p_paths, disk_p_dirs, _ = load_cfg_yaml_protected_targets_from_dir(
        search_dirs=(
            Path.cwd(),
            Path(db_arg).expanduser().parent if db_arg else None,
            getattr(pfh, "root_dir", None),
        ),
        anchor_bases=anchor_bases,
        skip_paths=(cfg_yaml_p,) if isinstance(cfg_yaml, dict) and cfg_yaml_p is not None else (),
    )
    for p in disk_p_paths:
        if p not in protected_paths:
            protected_paths.append(p)
    for d in disk_p_dirs:
        if d not in protected_dirs:
            protected_dirs.append(d)
    cand_abs = raw_target.expanduser().resolve(strict=False)
    for anc in (cand_abs, *cand_abs.parents):
        if anc.name.lower() == "assets.d":
            protected_dirs.append(anc)
            break
    sib_assets = cand_abs.parent / "assets.d"
    if sib_assets not in protected_dirs:
        protected_dirs.append(sib_assets)
    base_dir: Optional[Path] = None
    pfh_root = getattr(pfh, "root_dir", None)
    if pfh_root is not None:
        root_abs = Path(pfh_root).expanduser().resolve(strict=False)
        if cand_abs.is_relative_to(root_abs):
            base_dir = root_abs

    assert_frag_fn(
        raw_target,
        label="Decision Fragment Directory" if is_dir_target else "Decision Fragment",
        protected_paths=protected_paths,
        protected_dirs=protected_dirs,
        base_dir=base_dir,
        allow_dir_target=is_dir_target,
    )
    if authorize_write:
        if is_dir_target:
            authorize_uncreated_overlay_dir(pfh, raw_target, label="Decision Fragment Directory")
        else:
            authorize_uncreated_output_path(pfh, raw_target, label="Decision Fragment")
    return raw_target, is_dir_target, protected_paths, protected_dirs, base_dir


def _raise_symlink_rejection(message: str, pfh: Optional[Any], cause: Optional[BaseException] = None) -> None:
    """Raise FilePathError when PFH enforces forbid_symlinks_read, else ValueError."""
    if pfh is not None and bool(getattr(pfh, "forbid_symlinks_read", True)):
        from vulnparse_pin.io.pfhandler import FilePathError

        if cause is not None:
            raise FilePathError(message) from cause
        raise FilePathError(message)
    if cause is not None:
        raise ValueError(message) from cause
    raise ValueError(message)


def discover_yaml_overlay_files(
    path: Union[Path, str],
    *,
    label: str,
    pfh: Optional[Any] = None,
) -> Tuple[bool, Tuple[Path, ...]]:
    """
    Discover either a single YAML file or immediate `.yaml`/`.yml` fragments in a GitOps overlay directory.

    Security invariants (fail-closed):
    - Rejects empty paths, NUL bytes, and any symlink/loop along the target path BEFORE PFH resolution
      (defense in depth even if ``--allow-symlinks-read`` / ``forbid_symlinks_read=False`` is enabled).
    - Enforces PFH root confinement via ``ensure_readable_file`` / ``ensure_readable_dir`` when supplied,
      and verifies `(st_dev, st_ino)` parity so PFH resolution can never silently follow a swapped symlink.
    - Inside directories: ignores hidden entries starting with ``.`` (e.g. ``.vpp.lock``, ``.gitkeep``,
      ``.DS_Store``), rejects any non-hidden symlink (fragment or subdir) fail-closed, rejects any
      non-regular file (dir/FIFO/socket/device) with a ``.yaml``/``.yml`` suffix, ignores non-YAML
      regular files cleanly, and enforces both per-file (32 MiB) and aggregate (64 MiB) size caps.
    """
    try:
        raw_path = _validate_raw_yaml_path(path, label=label)
    except ValueError as exc:
        if "symlink" in str(exc).lower():
            _raise_symlink_rejection(str(exc), pfh, cause=exc)
        raise
    try:
        st = os.lstat(raw_path)
    except FileNotFoundError as exc:
        if pfh is not None:
            pfh.ensure_readable_file(raw_path, label=label, log=False)
        raise FileNotFoundError(f"{label} does not exist: {raw_path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            _raise_symlink_rejection(f"Refusing symlink loop in {label}: {raw_path}", pfh, cause=exc)
        raise ValueError(f"Could not inspect {label}: {raw_path} ({exc})") from exc

    if stat.S_ISLNK(st.st_mode):
        _raise_symlink_rejection(f"Refusing symlink {label}: {raw_path}", pfh)

    if stat.S_ISREG(st.st_mode):
        if os.name == "posix" and int(getattr(st, "st_nlink", 1)) > 1:
            raise ValueError(
                f"Refusing hardlinked regular file for {label} (st_nlink={st.st_nlink}): {raw_path}"
            )
        if st.st_size > _MAX_YAML_CONFIG_BYTES:
            raise ValueError(f"{label} exceeds {_MAX_YAML_CONFIG_BYTES} byte limit: {raw_path}")
        if pfh is not None:
            checked_file = Path(pfh.ensure_readable_file(raw_path, label=label, log=False))
            _assert_same_inode_non_symlink(
                checked_file,
                st,
                expect_dir=False,
                label=label,
                raw_path=raw_path,
            )
            return (False, (checked_file,))
        return (False, (raw_path,))

    if stat.S_ISDIR(st.st_mode):
        if pfh is not None:
            checked_dir = Path(pfh.ensure_readable_dir(raw_path, label=label, log=False))
            _assert_same_inode_non_symlink(
                checked_dir,
                st,
                expect_dir=True,
                label=label,
                raw_path=raw_path,
            )
        else:
            checked_dir = raw_path

        with os.scandir(checked_dir) as entries_iter:
            entries = sorted(list(entries_iter), key=lambda e: e.name)

        yaml_files: List[Path] = []
        total_bytes = 0
        for entry in entries:
            name = entry.name
            if name.startswith("."):
                continue
            child = checked_dir / name
            try:
                child_st = os.lstat(child)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"Refusing symlink loop in {label} directory: {child}") from exc
                raise ValueError(f"Could not inspect entry in {label} directory: {child} ({exc})") from exc
            if stat.S_ISLNK(child_st.st_mode):
                raise ValueError(f"Refusing symlink in {label} directory: {child}")
            if name.lower().endswith(_YAML_OVERLAY_EXTENSIONS):
                if not stat.S_ISREG(child_st.st_mode):
                    raise ValueError(f"Refusing non-regular file in {label} directory: {child}")
                if os.name == "posix" and int(getattr(child_st, "st_nlink", 1)) > 1:
                    raise ValueError(
                        f"Refusing hardlinked regular file in {label} directory "
                        f"(st_nlink={child_st.st_nlink}): {child}"
                    )
                if child_st.st_size > _MAX_YAML_CONFIG_BYTES:
                    raise ValueError(
                        f"{label} fragment exceeds {_MAX_YAML_CONFIG_BYTES} byte limit: {child}"
                    )
                total_bytes += int(child_st.st_size)
                if total_bytes > MAX_YAML_OVERLAY_DIR_BYTES:
                    raise ValueError(
                        f"{label} directory exceeds {MAX_YAML_OVERLAY_DIR_BYTES} byte aggregate limit: {checked_dir}"
                    )
                if pfh is not None:
                    checked_child = Path(pfh.ensure_readable_file(child, label=label, log=False))
                    _assert_same_inode_non_symlink(
                        checked_child,
                        child_st,
                        expect_dir=False,
                        label=label,
                        raw_path=child,
                    )
                    if checked_child.name != child.name or checked_child.parent != checked_dir:
                        raise ValueError(
                            f"Symlink redirection detected in {label} directory: {child}"
                        )
                yaml_files.append(child)

        yaml_files.sort(key=lambda p: p.name)
        return (True, tuple(yaml_files))

    raise ValueError(f"Refusing non-regular file for {label}: {raw_path}")


def read_regular_yaml_bytes_safe(
    path: Union[Path, str],
    *,
    label: str = "YAML Config",
    pfh: Optional[Any] = None,
    aggregate_remaining: Optional[int] = None,
    aggregate_dir_path: Optional[Path] = None,
) -> bytes:
    """
    Read a regular YAML file as bytes with unconditional symlink rejection, PFH confinement,
    `O_NOFOLLOW | O_NONBLOCK` opening, `fstat` `(st_dev, st_ino)` identity verification, and
    strict 32 MiB per-file / 64 MiB aggregate byte caps (even under `--allow-symlinks-read`).
    """
    try:
        raw_path = _validate_raw_yaml_path(path, label=label)
    except ValueError as exc:
        if "symlink" in str(exc).lower():
            _raise_symlink_rejection(str(exc), pfh, cause=exc)
        raise
    try:
        lst = os.lstat(raw_path)
    except FileNotFoundError as exc:
        if pfh is not None:
            pfh.ensure_readable_file(raw_path, label=label, log=False)
        raise FileNotFoundError(f"{label} does not exist: {raw_path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            _raise_symlink_rejection(f"Refusing symlink loop in {label}: {raw_path}", pfh, cause=exc)
        raise ValueError(f"Could not inspect {label}: {raw_path} ({exc})") from exc

    if stat.S_ISLNK(lst.st_mode):
        _raise_symlink_rejection(f"Refusing symlink {label}: {raw_path}", pfh)
    if not stat.S_ISREG(lst.st_mode):
        raise ValueError(f"Refusing non-regular file for {label}: {raw_path}")
    if os.name == "posix" and stat.S_ISREG(lst.st_mode) and int(getattr(lst, "st_nlink", 1)) > 1:
        raise ValueError(
            f"Refusing hardlinked regular file for {label} (st_nlink={lst.st_nlink}): {raw_path}"
        )
    if lst.st_size > _MAX_YAML_CONFIG_BYTES:
        raise ValueError(f"{label} exceeds {_MAX_YAML_CONFIG_BYTES} byte limit: {raw_path}")
    if aggregate_remaining is not None and lst.st_size > aggregate_remaining:
        raise ValueError(
            f"{label} directory exceeds {MAX_YAML_OVERLAY_DIR_BYTES} byte aggregate limit: "
            f"{aggregate_dir_path or raw_path.parent}"
        )

    if pfh is not None:
        checked_path = Path(pfh.ensure_readable_file(raw_path, label=label, log=False))
        _assert_same_inode_non_symlink(
            checked_path,
            lst,
            expect_dir=False,
            label=label,
            raw_path=raw_path,
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    pin_err_cls: type[Exception] = FilePathError if pfh is not None else ValueError
    parent_fd = -1
    parent_st_pre: Optional[os.stat_result] = None
    try:
        if os.name == "posix":
            parent_fd = open_dir_pinned_nofollow(
                raw_path.parent, label=f"{label} parent", error_cls=pin_err_cls
            )
            parent_st_pre = os.fstat(parent_fd)
        try:
            if parent_fd >= 0 and _dir_fd_supported(os.open):
                fd = os.open(raw_path.name, flags, dir_fd=parent_fd)
            else:
                fd = os.open(str(raw_path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                _raise_symlink_rejection(f"Refusing symlink {label}: {raw_path}", pfh, cause=exc)
            raise
    finally:
        if parent_fd >= 0:
            try:
                os.close(parent_fd)
            except OSError:
                pass

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular file for {label}: {raw_path}")
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise ValueError(f"Concurrent file replacement detected while reading {label}: {raw_path}")
        if os.name == "posix" and stat.S_ISREG(fst.st_mode) and int(getattr(fst, "st_nlink", 1)) > 1:
            raise ValueError(
                f"Refusing hardlinked regular file for {label} (st_nlink={fst.st_nlink}): {raw_path}"
            )
        if parent_st_pre is not None:
            chk_fd = open_dir_pinned_nofollow(
                raw_path.parent, label=f"{label} parent", error_cls=pin_err_cls
            )
            try:
                parent_st_post = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if (parent_st_post.st_dev, parent_st_post.st_ino) != (
                parent_st_pre.st_dev,
                parent_st_pre.st_ino,
            ):
                raise pin_err_cls(
                    f"Concurrent parent directory replacement detected while reading {label}: {raw_path}"
                )
        if fst.st_size > _MAX_YAML_CONFIG_BYTES:
            raise ValueError(f"{label} exceeds {_MAX_YAML_CONFIG_BYTES} byte limit: {raw_path}")
        if aggregate_remaining is not None and fst.st_size > aggregate_remaining:
            raise ValueError(
                f"{label} directory exceeds {MAX_YAML_OVERLAY_DIR_BYTES} byte aggregate limit: "
                f"{aggregate_dir_path or raw_path.parent}"
            )
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

    effective_cap = (
        min(_MAX_YAML_CONFIG_BYTES, max(0, aggregate_remaining))
        if aggregate_remaining is not None
        else _MAX_YAML_CONFIG_BYTES
    )
    chunks: List[bytes] = []
    total = 0
    with fh:
        while True:
            to_read = min(1024 * 1024, (effective_cap + 1) - total)
            if to_read <= 0:
                break
            chunk = fh.read(to_read)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_YAML_CONFIG_BYTES:
                raise ValueError(f"{label} exceeds {_MAX_YAML_CONFIG_BYTES} byte limit: {raw_path}")
            if aggregate_remaining is not None and total > aggregate_remaining:
                raise ValueError(
                    f"{label} directory exceeds {MAX_YAML_OVERLAY_DIR_BYTES} byte aggregate limit: "
                    f"{aggregate_dir_path or raw_path.parent}"
                )
    return b"".join(chunks)


_read_regular_yaml_bytes_safe = read_regular_yaml_bytes_safe


def compute_yaml_target_sha256(
    path: Union[Path, str],
    *,
    label: str = "YAML Config",
    pfh: Optional[Any] = None,
    prefixed: bool = False,
) -> str:
    """
    Compute deterministic SHA-256 of a single YAML file (exact file bytes) or an overlay directory
    (SHA-256 of canonical JSON ``[[filename, sha256_hex], ...]`` in lexicographic filename order).
    """
    is_dir, files = discover_yaml_overlay_files(path, label=label, pfh=pfh)
    if not is_dir:
        raw = _read_regular_yaml_bytes_safe(files[0], label=label, pfh=pfh)
        digest_hex = hashlib.sha256(raw).hexdigest()
    else:
        dir_path = Path(str(path)).expanduser()
        manifest_entries: List[List[str]] = []
        aggregate_bytes = 0
        for frag in files:
            raw = _read_regular_yaml_bytes_safe(
                frag,
                label=label,
                pfh=pfh,
                aggregate_remaining=MAX_YAML_OVERLAY_DIR_BYTES - aggregate_bytes,
                aggregate_dir_path=dir_path,
            )
            aggregate_bytes += len(raw)
            manifest_entries.append([frag.name, hashlib.sha256(raw).hexdigest()])
        canonical = json.dumps(manifest_entries, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        digest_hex = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest_hex}" if prefixed else digest_hex


def _read_yaml_non_pfh_safe(path: Path, *, label: str) -> str:
    """Read a YAML config without PFH while rejecting symlinks, non-regular files, and >32 MiB files."""
    return _read_regular_yaml_bytes_safe(path, label=label, pfh=None).decode("utf-8")


def _parse_finite_float_strict(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return num if math.isfinite(num) else None


def _to_json_compatible(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _to_json_compatible(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_json_compatible(v) for v in value]
    if isinstance(value, tuple):
        return [_to_json_compatible(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Non-finite numeric value is not allowed: {value!r}")
    return value


def _load_schema(filename: str) -> Dict[str, Any]:
    return json.loads(
        resources.files("vulnparse_pin.core.schemas").joinpath(filename).read_text(encoding="utf-8")
    )


def _validate_against_schema(payload: Dict[str, Any], schema_filename: str, label: str) -> None:
    schema = _load_schema(schema_filename)
    validator = Draft202012Validator(schema)
    clean_payload = _to_json_compatible(payload)
    try:
        validator.validate(clean_payload)
    except JsonSchemaValidationError as exc:
        path = "/".join(str(p) for p in exc.path) if exc.path else "<root>"
        raise ValueError(f"{label} schema validation failed at {path}: {exc.message}") from exc


def _validate_decision_entry(entry: Dict[str, Any]) -> None:
    schema = _load_schema("decisions.schema.json")
    entry_schema = {
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": "#/$defs/DecisionEntry",
    }
    validator = Draft202012Validator(entry_schema)
    clean_entry = _to_json_compatible(entry)
    try:
        validator.validate(clean_entry)
    except JsonSchemaValidationError as exc:
        path = "/".join(str(p) for p in exc.path) if exc.path else "<root>"
        raise ValueError(f"Decision entry schema validation failed at {path}: {exc.message}") from exc
    for ts_field in ("created_at", "expires_at"):
        ts_val = clean_entry.get(ts_field)
        if ts_val is not None and str(ts_val).strip():
            try:
                _parse_iso_datetime(ts_val, end_of_day_for_date=(ts_field == "expires_at"))
            except ValueError as exc:
                raise ValueError(f"Decision entry schema validation failed at {ts_field}: {exc}") from exc


def _is_glob_pattern(pattern: str) -> bool:
    return any(ch in pattern for ch in _GLOB_CHARS)


def _pattern_specificity_rank(pattern: str) -> int:
    """
    Classify a decision selector pattern by specificity:
      2 = exact match (no glob metacharacters)
      1 = partial / non-catch-all glob
      0 = catch-all wildcard (only wildcard characters)
    """
    pat = pattern.strip().lower()
    if not pat or all(ch == _WILDCARD_CHAR for ch in pat):
        return 0
    if _is_glob_pattern(pat):
        return 1
    return 2


def _normalize_env_list(val: Any) -> Tuple[str, ...]:
    if val is None:
        return ()
    if isinstance(val, str):
        s = val.strip()
        return (s,) if s else ()
    if isinstance(val, (list, tuple)):
        return tuple(str(x).strip() for x in val if x is not None and str(x).strip())
    return ()


def _normalize_alias_value(raw: str) -> Tuple[str, ...]:
    """Return normalized comparison forms for an alias string (cloud ID, IP, URI, image/repo, hostname)."""
    s = str(raw).strip()
    if not s:
        return ()
    forms: List[str] = [s.lower()]
    cloud_ident = extract_cloud_resource_identity(s)
    if cloud_ident is not None:
        if cloud_ident.canonical_id not in forms:
            forms.append(cloud_ident.canonical_id)
        if cloud_ident.relative_path and cloud_ident.relative_path not in forms:
            forms.append(cloud_ident.relative_path)
        return tuple(dict.fromkeys(forms))
    nip = normalize_ip_value(s)
    if nip:
        forms.append(nip)
    nhost = normalize_hostname_value(s)
    if nhost and nhost not in forms:
        forms.append(nhost)
    if "://" in s:
        try:
            nuri = normalize_target_uri(s)
        except ValueError:
            nuri = None
        if nuri and nuri not in forms:
            forms.append(nuri)
    try:
        nimg = normalize_image_or_repo(s)
    except ValueError:
        nimg = None
    if nimg and nimg not in forms:
        forms.append(nimg)
    return tuple(dict.fromkeys(forms))


def _cloud_identity_conflicts_with_rule(
    cloud_ident: Optional[CloudResourceIdentity],
    rule: "AssetRule",
) -> bool:
    """Return True if a rule's explicit cloud tags contradict the incoming cloud resource identity."""
    if cloud_ident is None:
        return False
    tags_low = {str(k).strip().lower(): str(v).strip().lower() for k, v in rule.tags.items()}
    if cloud_ident.provider == "aws":
        rule_inst = tags_low.get("aws_instance_id")
        if rule_inst and cloud_ident.resource_type == "instance" and cloud_ident.resource_id:
            if rule_inst != cloud_ident.resource_id.lower():
                return True
    elif cloud_ident.provider == "gcp":
        rule_zone = tags_low.get("gcp_zone")
        if rule_zone and cloud_ident.region and rule_zone != cloud_ident.region.lower():
            return True
    elif cloud_ident.provider == "azure":
        rule_rg = tags_low.get("azure_resource_group")
        if rule_rg and cloud_ident.resource_group and rule_rg != cloud_ident.resource_group.lower():
            return True
    return False


def _glob_specificity(pattern: str) -> Tuple[int, int]:
    """Higher tuple means more specific glob pattern (more literal chars, fewer wildcards)."""
    literal_chars = sum(1 for ch in pattern if ch not in _GLOB_CHARS)
    wildcard_count = sum(1 for ch in pattern if ch in _GLOB_CHARS)
    return (literal_chars, -wildcard_count)


@dataclass(frozen=True)
class AssetRule:
    rule_id: str
    order_idx: int
    asset_id: Optional[str]
    aliases: Tuple[str, ...]
    cidrs: Tuple[str, ...]
    hostnames: Tuple[str, ...]
    uris: Tuple[str, ...]
    images: Tuple[str, ...]
    repos: Tuple[str, ...]
    internet_facing: Optional[bool]
    criticality: Optional[str]
    owner: Optional[str]
    env_tags: Tuple[str, ...]
    tags: Dict[str, str]


@dataclass(frozen=True)
class AssetContext:
    asset_id: str
    canonical_key: str
    declared_criticality: Optional[str]
    internet_facing: Optional[bool]
    owner: Optional[str]
    env_tags: Tuple[str, ...]
    tags: Dict[str, str]
    inventory_status: str
    matched_rule_id: Optional[str]
    match_tier: str
    aliases: Tuple[str, ...] = ()


class AssetContextMatcher:
    """
    Pattern-based asset inventory context matcher for assets.yaml (v1/v2).

    Resolution precedence:
      1. Explicit alias / canonical asset_id match
      2. Exact IP / FQDN / URI / image / repo match
      3. Longest-prefix CIDR match
      4. Glob match (fnmatchcase lowercased)
      5. Unmatched -> inventory_status = "unmatched_shadow", declared_criticality = default, internet_facing = None
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        cfg = dict(config or {})
        if cfg:
            _validate_against_schema(cfg, "assets.schema.json", "Assets config")

        defaults = cfg.get("defaults") or {}
        self.default_criticality: Optional[str] = (
            str(defaults.get("criticality")).strip().lower()
            if defaults.get("criticality") is not None
            else "medium"
        )
        self.default_internet_facing: Optional[bool] = defaults.get("internet_facing")
        self.default_owner: Optional[str] = defaults.get("owner")
        self.default_env_tags: Tuple[str, ...] = _normalize_env_list(defaults.get("env"))
        self.default_tags: Dict[str, str] = {
            str(k): str(v) for k, v in (defaults.get("tags") or {}).items()
        }

        self.rules: List[AssetRule] = []
        self.inline_decisions: List[Dict[str, Any]] = [
            _to_json_compatible(d) for d in (cfg.get("decisions") or []) if isinstance(d, dict)
        ]
        for inline_dec in self.inline_decisions:
            _validate_decision_entry(inline_dec)

        # Lookup structures for deterministic precedence matching
        self._rule_by_explicit_id: Dict[str, AssetRule] = {}
        self._alias_map: Dict[str, AssetRule] = {}
        self._cloud_aws_instance_id: Dict[str, AssetRule] = {}
        self._cloud_gcp_id: Dict[str, AssetRule] = {}
        self._cloud_gcp_zone_host: Dict[Tuple[str, str], AssetRule] = {}
        self._cloud_azure_vm_id: Dict[str, AssetRule] = {}
        self._cloud_azure_rg_host: Dict[Tuple[str, str], AssetRule] = {}
        self._exact_ips: Dict[str, AssetRule] = {}
        self._exact_hosts: Dict[str, AssetRule] = {}
        self._exact_uris: Dict[str, AssetRule] = {}
        self._exact_images: Dict[str, AssetRule] = {}
        self._cidr_networks: List[Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], AssetRule]] = []
        self._glob_hosts: List[Tuple[str, AssetRule]] = []
        self._glob_uris: List[Tuple[str, AssetRule]] = []
        self._glob_images: List[Tuple[str, AssetRule]] = []

        for idx, raw_rule in enumerate(cfg.get("rules") or []):
            rule = AssetRule(
                rule_id=str(raw_rule["id"]).strip(),
                order_idx=idx,
                asset_id=str(raw_rule["asset_id"]).strip() if raw_rule.get("asset_id") else None,
                aliases=tuple(str(a).strip() for a in (raw_rule.get("aliases") or []) if str(a).strip()),
                cidrs=tuple(str(c).strip() for c in (raw_rule.get("cidrs") or []) if str(c).strip()),
                hostnames=tuple(str(h).strip() for h in (raw_rule.get("hostnames") or []) if str(h).strip()),
                uris=tuple(str(u).strip() for u in (raw_rule.get("uris") or []) if str(u).strip()),
                images=tuple(str(i).strip() for i in (raw_rule.get("images") or []) if str(i).strip()),
                repos=tuple(str(r).strip() for r in (raw_rule.get("repos") or []) if str(r).strip()),
                internet_facing=raw_rule.get("internet_facing"),
                criticality=(
                    str(raw_rule["criticality"]).strip().lower()
                    if raw_rule.get("criticality") is not None
                    else None
                ),
                owner=str(raw_rule["owner"]).strip() if raw_rule.get("owner") else None,
                env_tags=_normalize_env_list(raw_rule.get("env")),
                tags={str(k): str(v) for k, v in (raw_rule.get("tags") or {}).items()},
            )
            self.rules.append(rule)

            if rule.asset_id:
                self._rule_by_explicit_id.setdefault(rule.asset_id.lower(), rule)
            self._rule_by_explicit_id.setdefault(rule.rule_id.lower(), rule)

            for alias in rule.aliases:
                for norm_form in _normalize_alias_value(alias):
                    self._alias_map.setdefault(norm_form, rule)

            tags_low = {str(k).strip().lower(): str(v).strip().lower() for k, v in rule.tags.items() if str(v).strip()}
            if tags_low.get("aws_instance_id"):
                self._cloud_aws_instance_id.setdefault(tags_low["aws_instance_id"], rule)
            if tags_low.get("gcp_id"):
                self._cloud_gcp_id.setdefault(tags_low["gcp_id"], rule)
            if tags_low.get("azure_vm_id"):
                self._cloud_azure_vm_id.setdefault(tags_low["azure_vm_id"], rule)

            gcp_zone = tags_low.get("gcp_zone")
            azure_rg = tags_low.get("azure_resource_group")
            for host_pat in rule.hostnames:
                if not _is_glob_pattern(host_pat):
                    nhost_tag = normalize_hostname_value(host_pat)
                    if nhost_tag:
                        if gcp_zone:
                            self._cloud_gcp_zone_host.setdefault((gcp_zone, nhost_tag), rule)
                        if azure_rg:
                            self._cloud_azure_rg_host.setdefault((azure_rg, nhost_tag), rule)

            for cidr_str in rule.cidrs:
                if "/" not in cidr_str:
                    nip = normalize_ip_value(cidr_str)
                    if nip:
                        self._exact_ips.setdefault(nip, rule)
                        continue
                try:
                    net = ipaddress.ip_network(cidr_str, strict=False)
                except ValueError as exc:
                    raise ValueError(f"Invalid CIDR '{cidr_str}' in assets rule '{rule.rule_id}': {exc}") from exc
                self._cidr_networks.append((net, rule))

            for host_pat in rule.hostnames:
                if _is_glob_pattern(host_pat):
                    self._glob_hosts.append((host_pat.lower().rstrip("."), rule))
                else:
                    nip = normalize_ip_value(host_pat)
                    if nip:
                        self._exact_ips.setdefault(nip, rule)
                    nhost = normalize_hostname_value(host_pat)
                    if nhost:
                        self._exact_hosts.setdefault(nhost, rule)

            for uri_pat in rule.uris:
                if _is_glob_pattern(uri_pat):
                    self._glob_uris.append((uri_pat.lower().rstrip("/"), rule))
                else:
                    nuri = normalize_target_uri(uri_pat)
                    if nuri:
                        self._exact_uris.setdefault(nuri, rule)
                    self._exact_uris.setdefault(uri_pat.lower().rstrip("/"), rule)

            for img_pat in (*rule.images, *rule.repos):
                if _is_glob_pattern(img_pat):
                    self._glob_images.append((img_pat.lower().rstrip("/"), rule))
                else:
                    nimg = normalize_image_or_repo(img_pat)
                    if nimg:
                        self._exact_images.setdefault(nimg, rule)
                    self._exact_images.setdefault(img_pat.lower().rstrip("/"), rule)

        # Longest prefix first, then rule order
        self._cidr_networks.sort(key=lambda item: (-item[0].prefixlen, item[1].order_idx))
        # Most specific glob first, then rule order
        self._glob_hosts.sort(key=lambda item: (-_glob_specificity(item[0])[0], -_glob_specificity(item[0])[1], item[1].order_idx))
        self._glob_uris.sort(key=lambda item: (-_glob_specificity(item[0])[0], -_glob_specificity(item[0])[1], item[1].order_idx))
        self._glob_images.sort(key=lambda item: (-_glob_specificity(item[0])[0], -_glob_specificity(item[0])[1], item[1].order_idx))

    @classmethod
    def from_yaml_text(cls, text: str) -> "AssetContextMatcher":
        loaded = _SAFE_YAML.load(text) if text.strip() else {}
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError("assets.yaml root must be a mapping/object.")
        return cls(loaded)

    @classmethod
    def from_file_with_sha256(
        cls,
        path: Union[Path, str],
        *,
        pfh: Optional[Any] = None,
        prefixed: bool = True,
    ) -> Tuple["AssetContextMatcher", str]:
        """
        Single-pass atomic load + SHA-256 of an `assets.yaml` file or `assets.d/` overlay directory.

        Reads each file ONCE via `read_regular_yaml_bytes_safe` and computes the exact SHA-256
        directly from those parsed bytes so returned digest and parsed matcher can never diverge.
        """
        is_dir, files = discover_yaml_overlay_files(path, label="Assets Config", pfh=pfh)
        if not is_dir:
            raw_bytes = read_regular_yaml_bytes_safe(files[0], label="Assets Config", pfh=pfh)
            digest_hex = hashlib.sha256(raw_bytes).hexdigest()
            matcher = cls.from_yaml_text(raw_bytes.decode("utf-8"))
            sha_out = f"sha256:{digest_hex}" if prefixed else digest_hex
            return matcher, sha_out
        if not files:
            empty_hex = hashlib.sha256(b"[]").hexdigest()
            sha_out = f"sha256:{empty_hex}" if prefixed else empty_hex
            return cls({}), sha_out

        dir_path = Path(str(path)).expanduser()
        aggregate_bytes = 0
        manifest_entries: List[List[str]] = []
        merged_version: Optional[str] = None
        merged_defaults: Dict[str, Any] = {}
        defaults_sources: Dict[str, Tuple[str, Any]] = {}
        merged_default_tags: Dict[str, str] = {}
        default_tags_sources: Dict[str, Tuple[str, str]] = {}
        merged_rules: List[Dict[str, Any]] = []
        seen_rules: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        merged_decisions: List[Dict[str, Any]] = []
        seen_decisions: Dict[str, Tuple[str, Dict[str, Any]]] = {}

        for frag in files:
            raw_bytes = read_regular_yaml_bytes_safe(
                frag,
                label="Assets Config",
                pfh=pfh,
                aggregate_remaining=MAX_YAML_OVERLAY_DIR_BYTES - aggregate_bytes,
                aggregate_dir_path=dir_path,
            )
            aggregate_bytes += len(raw_bytes)
            manifest_entries.append([frag.name, hashlib.sha256(raw_bytes).hexdigest()])
            text = raw_bytes.decode("utf-8")
            loaded = _SAFE_YAML.load(text) if text.strip() else {}
            if loaded is None:
                loaded = {}
            if not isinstance(loaded, dict):
                raise ValueError(f"Assets config fragment '{frag.name}' root must be a mapping/object.")
            clean_frag = _to_json_compatible(loaded)
            if clean_frag:
                _validate_against_schema(
                    clean_frag,
                    "assets.schema.json",
                    f"Assets config fragment '{frag.name}'",
                )

            frag_version = clean_frag.get("version")
            if frag_version is not None:
                if merged_version is None or frag_version == "v2":
                    merged_version = str(frag_version)

            frag_defaults = clean_frag.get("defaults") or {}
            for dkey, dval in frag_defaults.items():
                if dkey == "tags":
                    for tk, tv in (dval or {}).items():
                        tk_s, tv_s = str(tk), str(tv)
                        if tk_s in default_tags_sources:
                            prev_file, prev_val = default_tags_sources[tk_s]
                            if prev_val != tv_s:
                                raise ValueError(
                                    f"Conflicting defaults key 'tags.{tk_s}' between assets fragments "
                                    f"'{prev_file}' and '{frag.name}'."
                                )
                        else:
                            default_tags_sources[tk_s] = (frag.name, tv_s)
                            merged_default_tags[tk_s] = tv_s
                    continue

                norm_dval = _normalize_asset_default_value(dkey, dval)
                if dkey in defaults_sources:
                    prev_file, prev_norm = defaults_sources[dkey]
                    if prev_norm != norm_dval:
                        raise ValueError(
                            f"Conflicting defaults key '{dkey}' between assets fragments "
                            f"'{prev_file}' and '{frag.name}'."
                        )
                else:
                    defaults_sources[dkey] = (frag.name, norm_dval)
                    merged_defaults[dkey] = dval

            for raw_rule in clean_frag.get("rules") or []:
                norm_rule = _normalize_asset_rule_for_compare(raw_rule)
                rule_id = norm_rule["id"]
                rule_key = rule_id.lower()
                if rule_key in seen_rules:
                    prev_file, prev_norm = seen_rules[rule_key]
                    if prev_norm != norm_rule:
                        raise ValueError(
                            f"Conflicting asset rule id '{rule_id}' between assets fragments "
                            f"'{prev_file}' and '{frag.name}'."
                        )
                    continue
                seen_rules[rule_key] = (frag.name, norm_rule)
                merged_rules.append(raw_rule)

            for raw_dec in clean_frag.get("decisions") or []:
                _validate_decision_entry(raw_dec)
                norm_dec = _normalize_decision_for_compare(raw_dec)
                dec_id = norm_dec["id"]
                dec_key = dec_id.lower()
                if dec_key in seen_decisions:
                    prev_file, prev_norm = seen_decisions[dec_key]
                    if prev_norm != norm_dec:
                        raise ValueError(
                            f"Conflicting inline decision id '{dec_id}' between assets fragments "
                            f"'{prev_file}' and '{frag.name}'."
                        )
                    continue
                seen_decisions[dec_key] = (frag.name, norm_dec)
                merged_decisions.append(raw_dec)

        merged_cfg: Dict[str, Any] = {}
        if merged_version is not None:
            merged_cfg["version"] = merged_version
        if merged_default_tags:
            merged_defaults["tags"] = merged_default_tags
        if merged_defaults:
            merged_cfg["defaults"] = merged_defaults
        if merged_rules:
            merged_cfg["rules"] = merged_rules
        if merged_decisions:
            merged_cfg["decisions"] = merged_decisions
        matcher = cls(merged_cfg)
        canonical = json.dumps(manifest_entries, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        digest_hex = hashlib.sha256(canonical).hexdigest()
        sha_out = f"sha256:{digest_hex}" if prefixed else digest_hex
        return matcher, sha_out

    @classmethod
    def from_file(cls, path: Union[Path, str], *, pfh: Optional[Any] = None) -> "AssetContextMatcher":
        matcher, _ = cls.from_file_with_sha256(path, pfh=pfh, prefixed=True)
        return matcher

    def inline_decisions_registry(self) -> "DecisionsRegistry":
        return DecisionsRegistry(self.inline_decisions)

    def _build_matched_context(
        self,
        rule: AssetRule,
        match_tier: str,
        canonical_key: str,
    ) -> AssetContext:
        if rule.asset_id:
            resolved_asset_id = rule.asset_id
        elif rule.aliases:
            resolved_asset_id = make_asset_id_v2(f"rule:{rule.rule_id}")
        else:
            resolved_asset_id = make_asset_id_v2(canonical_key)

        merged_tags = dict(self.default_tags)
        merged_tags.update(rule.tags)
        env_tags = rule.env_tags if rule.env_tags else self.default_env_tags
        criticality = rule.criticality if rule.criticality is not None else self.default_criticality
        internet_facing = (
            rule.internet_facing if rule.internet_facing is not None else self.default_internet_facing
        )
        owner = rule.owner if rule.owner is not None else self.default_owner

        return AssetContext(
            asset_id=resolved_asset_id,
            canonical_key=canonical_key,
            declared_criticality=criticality,
            internet_facing=internet_facing,
            owner=owner,
            env_tags=env_tags,
            tags=merged_tags,
            inventory_status="matched",
            matched_rule_id=rule.rule_id,
            match_tier=match_tier,
            aliases=rule.aliases,
        )

    def resolve(
        self,
        ip: Optional[str] = None,
        hostname: Optional[str] = None,
        target_uri: Optional[str] = None,
        image_or_repo: Optional[str] = None,
        *,
        asset_id: Optional[str] = None,
        cloud_arn: Optional[str] = None,
        cloud_resource_id: Optional[str] = None,
        cloud_account: Optional[str] = None,
        cloud_aliases: Sequence[str] = (),
    ) -> AssetContext:
        _ = cloud_account
        norm_ip = normalize_ip_value(ip)
        norm_host = normalize_hostname_value(hostname)
        if norm_host:
            host_as_ip = normalize_ip_value(norm_host)
            if host_as_ip:
                if norm_ip is None:
                    norm_ip = host_as_ip
                norm_host = None
            elif norm_ip and norm_host == norm_ip:
                norm_host = None

        cloud_ident: Optional[CloudResourceIdentity] = None
        for cloud_raw in (cloud_arn, *cloud_aliases, target_uri, hostname):
            if isinstance(cloud_raw, str) and cloud_raw.strip():
                parsed_ci = extract_cloud_resource_identity(cloud_raw.strip())
                if parsed_ci is not None:
                    cloud_ident = parsed_ci
                    break

        norm_cloud_arn = cloud_ident.canonical_id if cloud_ident is not None else normalize_cloud_resource_id(cloud_arn)
        effective_cloud_res_id = (
            str(cloud_resource_id).strip().lower()
            if cloud_resource_id and str(cloud_resource_id).strip()
            else (cloud_ident.resource_id if cloud_ident is not None else None)
        )

        try:
            norm_uri = normalize_target_uri(target_uri)
        except ValueError:
            norm_uri = None
        uri_host: Optional[str] = None
        uri_ip: Optional[str] = None
        uri_origin: Optional[str] = None
        if target_uri and "://" in str(target_uri):
            try:
                parsed = urlsplit(str(target_uri).strip())
                parsed_host = parsed.hostname
            except ValueError:
                parsed = None
                parsed_host = None
            if parsed is not None and parsed_host:
                uri_ip = normalize_ip_value(parsed_host)
                if uri_ip is None:
                    uri_host = normalize_hostname_value(parsed_host)
                scheme = parsed.scheme.lower()
                try:
                    port = parsed.port
                except ValueError:
                    port = None
                if (scheme in ("http", "ws") and port == 80) or (scheme in ("https", "wss") and port == 443):
                    port = None
                host_l = parsed_host.lower().rstrip(".")
                host_fmt = f"[{host_l}]" if ":" in host_l and not host_l.startswith("[") else host_l
                netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
                uri_origin = f"{scheme}://{netloc}"

        try:
            norm_image = normalize_image_or_repo(image_or_repo)
        except ValueError:
            norm_image = None
        canonical_key = canonicalize_target_key(
            ip=norm_ip,
            hostname=norm_host,
            target_uri=norm_uri,
            image_or_repo=norm_image,
            explicit_asset_id=asset_id,
            cloud_resource_id=norm_cloud_arn,
        )

        # Tier 1: Explicit canonical asset_id or alias match (full cloud IDs checked before shorter aliases)
        if asset_id and str(asset_id).strip():
            aid_key = str(asset_id).strip().lower()
            if aid_key in self._rule_by_explicit_id:
                return self._build_matched_context(self._rule_by_explicit_id[aid_key], "alias", canonical_key)
            if aid_key in self._alias_map:
                return self._build_matched_context(self._alias_map[aid_key], "alias", canonical_key)

        full_cloud_candidates: List[str] = []
        if norm_cloud_arn:
            full_cloud_candidates.append(norm_cloud_arn)
        if cloud_ident is not None and cloud_ident.relative_path and cloud_ident.relative_path not in full_cloud_candidates:
            full_cloud_candidates.append(cloud_ident.relative_path)
        for cand in full_cloud_candidates:
            if cand in self._alias_map:
                return self._build_matched_context(self._alias_map[cand], "alias", canonical_key)

        # Provider-scoped cloud identity matches (AWS instance ID, GCP zone+name / gcp_id, Azure RG+name / vm_id)
        if cloud_ident is not None:
            if cloud_ident.provider == "aws" and cloud_ident.resource_type == "instance" and cloud_ident.resource_id:
                aws_id = cloud_ident.resource_id.lower()
                if aws_id in self._alias_map:
                    return self._build_matched_context(self._alias_map[aws_id], "alias", canonical_key)
                if aws_id in self._cloud_aws_instance_id:
                    return self._build_matched_context(self._cloud_aws_instance_id[aws_id], "alias", canonical_key)
            elif cloud_ident.provider == "gcp" and cloud_ident.resource_type == "instances" and cloud_ident.resource_id:
                if cloud_ident.region:
                    gcp_rule = self._cloud_gcp_zone_host.get((cloud_ident.region.lower(), cloud_ident.resource_id.lower()))
                    if gcp_rule is not None:
                        return self._build_matched_context(gcp_rule, "alias", canonical_key)
            elif cloud_ident.provider == "azure" and cloud_ident.resource_type == "virtualmachines" and cloud_ident.resource_id:
                if cloud_ident.resource_group:
                    az_rule = self._cloud_azure_rg_host.get((cloud_ident.resource_group.lower(), cloud_ident.resource_id.lower()))
                    if az_rule is not None:
                        return self._build_matched_context(az_rule, "alias", canonical_key)

        alias_candidates: List[str] = []
        for raw_val in (ip, hostname, target_uri, image_or_repo, *cloud_aliases):
            if raw_val:
                alias_candidates.extend(_normalize_alias_value(str(raw_val)))
        for cand in (norm_ip, norm_host, norm_uri, uri_origin, norm_image, uri_host, uri_ip, effective_cloud_res_id):
            if cand and cand not in alias_candidates:
                alias_candidates.append(cand)
        for cand in alias_candidates:
            if cand in self._alias_map:
                matched_rule = self._alias_map[cand]
                if not _cloud_identity_conflicts_with_rule(cloud_ident, matched_rule):
                    return self._build_matched_context(matched_rule, "alias", canonical_key)
            if cand in self._cloud_aws_instance_id:
                return self._build_matched_context(self._cloud_aws_instance_id[cand], "alias", canonical_key)
            if cand in self._cloud_gcp_id:
                return self._build_matched_context(self._cloud_gcp_id[cand], "alias", canonical_key)
            if cand in self._cloud_azure_vm_id:
                return self._build_matched_context(self._cloud_azure_vm_id[cand], "alias", canonical_key)

        # Tier 2: Exact IP / FQDN / image / URI match
        for ip_cand in (norm_ip, uri_ip):
            if ip_cand and ip_cand in self._exact_ips:
                return self._build_matched_context(self._exact_ips[ip_cand], "exact", canonical_key)

        cloud_vm_host: Optional[str] = None
        if cloud_ident is not None and cloud_ident.resource_id:
            if (cloud_ident.provider == "gcp" and cloud_ident.resource_type == "instances") or (
                cloud_ident.provider == "azure" and cloud_ident.resource_type == "virtualmachines"
            ):
                cloud_vm_host = normalize_hostname_value(cloud_ident.resource_id)

        for host_cand in (norm_host, uri_host, cloud_vm_host):
            if host_cand and host_cand in self._exact_hosts:
                matched_rule = self._exact_hosts[host_cand]
                if not _cloud_identity_conflicts_with_rule(cloud_ident, matched_rule):
                    return self._build_matched_context(matched_rule, "exact", canonical_key)

        if norm_image and norm_image in self._exact_images:
            return self._build_matched_context(self._exact_images[norm_image], "exact", canonical_key)
        if image_or_repo:
            raw_img_low = str(image_or_repo).strip().lower().rstrip("/")
            if raw_img_low in self._exact_images:
                return self._build_matched_context(self._exact_images[raw_img_low], "exact", canonical_key)

        if norm_uri and norm_uri in self._exact_uris:
            return self._build_matched_context(self._exact_uris[norm_uri], "exact", canonical_key)
        if target_uri:
            raw_uri_low = str(target_uri).strip().lower().rstrip("/")
            if raw_uri_low in self._exact_uris:
                return self._build_matched_context(self._exact_uris[raw_uri_low], "exact", canonical_key)

        # Tier 3: Longest-prefix CIDR match
        ip_obj: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = None
        for ip_cand in (norm_ip, uri_ip):
            if ip_cand:
                try:
                    ip_obj = ipaddress.ip_address(ip_cand)
                    break
                except ValueError:
                    continue
        if ip_obj is not None:
            for net, rule in self._cidr_networks:
                if ip_obj.version == net.version and ip_obj in net:
                    return self._build_matched_context(rule, "cidr", canonical_key)

        # Tier 4: Glob match (fnmatchcase lowercased)
        for host_cand in (norm_host, uri_host):
            if host_cand:
                for pat, rule in self._glob_hosts:
                    if fnmatch.fnmatchcase(host_cand, pat) and not _cloud_identity_conflicts_with_rule(cloud_ident, rule):
                        return self._build_matched_context(rule, "glob", canonical_key)

        uri_candidates = [u for u in (norm_uri, str(target_uri).strip().lower().rstrip("/") if target_uri else None) if u]
        for uri_cand in uri_candidates:
            for pat, rule in self._glob_uris:
                if fnmatch.fnmatchcase(uri_cand, pat):
                    return self._build_matched_context(rule, "glob", canonical_key)

        img_candidates = [i for i in (norm_image, str(image_or_repo).strip().lower().rstrip("/") if image_or_repo else None) if i]
        for img_cand in img_candidates:
            for pat, rule in self._glob_images:
                if fnmatch.fnmatchcase(img_cand, pat):
                    return self._build_matched_context(rule, "glob", canonical_key)

        # Tier 5: Unmatched -> shadow asset (internet_facing stays None so exposure inference can run)
        clean_explicit_aid = str(asset_id).strip() if asset_id is not None else ""
        return AssetContext(
            asset_id=clean_explicit_aid or make_asset_id_v2(canonical_key),
            canonical_key=canonical_key,
            declared_criticality=self.default_criticality,
            internet_facing=None,
            owner=self.default_owner,
            env_tags=self.default_env_tags,
            tags=dict(self.default_tags),
            inventory_status="unmatched_shadow",
            matched_rule_id=None,
            match_tier="unmatched",
            aliases=(),
        )


def _parse_iso_datetime(value: Union[datetime, date, str], *, end_of_day_for_date: bool = False) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        t = time(23, 59, 59, 999999) if end_of_day_for_date else time(0, 0, 0)
        return datetime.combine(value, t, tzinfo=timezone.utc)
    raw = str(value).strip()
    if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
        d = date.fromisoformat(raw)
        t = time(23, 59, 59, 999999) if end_of_day_for_date else time(0, 0, 0)
        return datetime.combine(d, t, tzinfo=timezone.utc)
    iso = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    dt = datetime.fromisoformat(iso)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _get_field(obj: Any, *names: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        for n in names:
            if n in obj and obj[n] is not None:
                return obj[n]
        return default
    for n in names:
        val = getattr(obj, n, None)
        if val is not None:
            return val
    return default


@dataclass(frozen=True)
class DecisionEntry:
    id: str
    asset_id: Optional[str]
    asset_pattern: Optional[str]
    cve_or_rule_id: str
    status: str
    rationale: str
    owner: Optional[str]
    created_at: Optional[str]
    expires_at: Optional[str]
    assumptions: Dict[str, Any]
    forensic_evidence: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class DecisionEvaluation:
    matched: bool
    status: str  # "valid" | "invalidated" | "none"
    decision_id: Optional[str] = None
    decision_status: Optional[str] = None  # "deferred" | "accepted" | "mitigated"
    violated_predicates: Tuple[str, ...] = ()
    reasons: Tuple[str, ...] = ()
    assumed_state: Dict[str, Any] = None  # type: ignore[assignment]
    rationale: Optional[str] = None
    owner: Optional[str] = None
    expires_at: Optional[str] = None
    forensic_evidence: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.assumed_state is None:
            object.__setattr__(self, "assumed_state", {})


class DecisionsRegistry:
    """
    Registry of triage exceptions / deferrals / acceptances / mitigations (decisions.yaml)
    with assumption-drift invalidation evaluation.
    """

    def __init__(self, decisions: Optional[Sequence[Dict[str, Any]]] = None) -> None:
        self.entries: List[DecisionEntry] = []
        exact_index: Dict[str, List[Tuple[int, DecisionEntry]]] = {}
        wildcard_entries: List[Tuple[int, DecisionEntry]] = []
        exact_ids: Set[str] = set()

        for raw in decisions or []:
            clean = _to_json_compatible(raw)
            _validate_decision_entry(clean)
            raw_fe = clean.get("forensic_evidence")
            fe_norm = _normalize_forensic_evidence(raw_fe) if isinstance(raw_fe, dict) else None
            entry = DecisionEntry(
                id=str(clean["id"]).strip(),
                asset_id=str(clean["asset_id"]).strip() if clean.get("asset_id") else None,
                asset_pattern=str(clean["asset_pattern"]).strip() if clean.get("asset_pattern") else None,
                cve_or_rule_id=str(clean["cve_or_rule_id"]).strip(),
                status=str(clean["status"]).strip(),
                rationale=str(clean["rationale"]).strip(),
                owner=str(clean["owner"]).strip() if clean.get("owner") else None,
                created_at=str(clean["created_at"]).strip() if clean.get("created_at") else None,
                expires_at=str(clean["expires_at"]).strip() if clean.get("expires_at") else None,
                assumptions=dict(clean.get("assumptions") or {}),
                forensic_evidence=fe_norm,
            )
            idx = len(self.entries)
            self.entries.append(entry)
            pat = entry.cve_or_rule_id.strip().lower()
            if "*" in pat or "?" in pat or "[" in pat:
                wildcard_entries.append((idx, entry))
            else:
                exact_index.setdefault(pat, []).append((idx, entry))
                exact_ids.add(pat)

        self._exact_finding_index = exact_index
        self._wildcard_entries = wildcard_entries
        self.exact_finding_ids = frozenset(exact_ids)
        self.has_wildcard_finding_ids = bool(wildcard_entries)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DecisionsRegistry":
        clean = _to_json_compatible(data or {})
        if clean:
            _validate_against_schema(clean, "decisions.schema.json", "Decisions config")
        return cls(clean.get("decisions") or [])

    @classmethod
    def from_yaml_text(cls, text: str) -> "DecisionsRegistry":
        loaded = _SAFE_YAML.load(text) if text.strip() else {}
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError("decisions.yaml root must be a mapping/object.")
        return cls.from_dict(loaded)

    @classmethod
    def from_file_with_sha256(
        cls,
        path: Union[Path, str],
        *,
        pfh: Optional[Any] = None,
        prefixed: bool = True,
    ) -> Tuple["DecisionsRegistry", str]:
        """
        Single-pass atomic load + SHA-256 of a `decisions.yaml` file or `decisions.d/` overlay directory.

        Reads each file ONCE via `read_regular_yaml_bytes_safe` and computes the exact SHA-256
        directly from those parsed bytes so returned digest and parsed registry can never diverge.
        """
        is_dir, files = discover_yaml_overlay_files(path, label="Decisions Config", pfh=pfh)
        if not is_dir:
            raw_bytes = read_regular_yaml_bytes_safe(files[0], label="Decisions Config", pfh=pfh)
            digest_hex = hashlib.sha256(raw_bytes).hexdigest()
            reg = cls.from_yaml_text(raw_bytes.decode("utf-8"))
            sha_out = f"sha256:{digest_hex}" if prefixed else digest_hex
            return reg, sha_out
        if not files:
            empty_hex = hashlib.sha256(b"[]").hexdigest()
            sha_out = f"sha256:{empty_hex}" if prefixed else empty_hex
            return cls([]), sha_out

        dir_path = Path(str(path)).expanduser()
        aggregate_bytes = 0
        manifest_entries: List[List[str]] = []
        merged_decisions: List[Dict[str, Any]] = []
        seen_decisions: Dict[str, Tuple[str, Dict[str, Any]]] = {}

        for frag in files:
            raw_bytes = read_regular_yaml_bytes_safe(
                frag,
                label="Decisions Config",
                pfh=pfh,
                aggregate_remaining=MAX_YAML_OVERLAY_DIR_BYTES - aggregate_bytes,
                aggregate_dir_path=dir_path,
            )
            aggregate_bytes += len(raw_bytes)
            manifest_entries.append([frag.name, hashlib.sha256(raw_bytes).hexdigest()])
            text = raw_bytes.decode("utf-8")
            loaded = _SAFE_YAML.load(text) if text.strip() else {}
            if loaded is None:
                loaded = {}
            if not isinstance(loaded, dict):
                raise ValueError(f"Decisions config fragment '{frag.name}' root must be a mapping/object.")
            clean_frag = _to_json_compatible(loaded)
            if clean_frag:
                _validate_against_schema(
                    clean_frag,
                    "decisions.schema.json",
                    f"Decisions config fragment '{frag.name}'",
                )
            for raw_dec in clean_frag.get("decisions") or []:
                _validate_decision_entry(raw_dec)
                norm_dec = _normalize_decision_for_compare(raw_dec)
                dec_id = norm_dec["id"]
                dec_key = dec_id.lower()
                if dec_key in seen_decisions:
                    prev_file, prev_norm = seen_decisions[dec_key]
                    if prev_norm != norm_dec:
                        raise ValueError(
                            f"Conflicting decision id '{dec_id}' between decisions fragments "
                            f"'{prev_file}' and '{frag.name}'."
                        )
                    continue
                seen_decisions[dec_key] = (frag.name, norm_dec)
                merged_decisions.append(raw_dec)

        reg = cls(merged_decisions)
        canonical = json.dumps(manifest_entries, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        digest_hex = hashlib.sha256(canonical).hexdigest()
        sha_out = f"sha256:{digest_hex}" if prefixed else digest_hex
        return reg, sha_out

    @classmethod
    def from_file(cls, path: Union[Path, str], *, pfh: Optional[Any] = None) -> "DecisionsRegistry":
        reg, _ = cls.from_file_with_sha256(path, pfh=pfh, prefixed=True)
        return reg

    @staticmethod
    def _matches_finding_id(entry: DecisionEntry, finding_facts: Any) -> bool:
        target_pat = entry.cve_or_rule_id.strip().lower()
        candidates: List[str] = []
        for field_name in ("primary_cve", "scanner_sig", "rule_id", "vuln_id", "cve_or_rule_id"):
            val = _get_field(finding_facts, field_name)
            if val:
                candidates.append(str(val).strip().lower())
        for list_field in ("cves", "scanner_sigs", "rule_ids"):
            raw_vals = _get_field(finding_facts, list_field, default=[])
            if isinstance(raw_vals, (list, tuple, set)):
                for item in raw_vals:
                    if item:
                        candidates.append(str(item).strip().lower())
        for cand in candidates:
            if cand == target_pat or fnmatch.fnmatchcase(cand, target_pat):
                return True
        return False

    @staticmethod
    def _matches_asset(
        entry: DecisionEntry, asset_context: Any
    ) -> Tuple[bool, int, Tuple[int, int, int]]:
        aid = _get_field(asset_context, "asset_id")
        rule_id = _get_field(asset_context, "matched_rule_id")
        if entry.asset_id:
            entry_aid = entry.asset_id.strip().lower()
            aid_norm = str(aid).strip().lower() if aid is not None else ""
            rule_norm = str(rule_id).strip().lower() if rule_id is not None else ""
            if (aid_norm and aid_norm == entry_aid) or (rule_norm and rule_norm == entry_aid):
                return True, 3, (2, 0, 0)
            return False, 0, (0, 0, 0)

        if entry.asset_pattern:
            pat = entry.asset_pattern.strip().lower()
            targets = []
            for field_name in (
                "asset_id",
                "matched_rule_id",
                "canonical_key",
                "hostname",
                "ip_address",
                "ip",
                "target_uri",
                "image_or_repo",
            ):
                val = _get_field(asset_context, field_name)
                if val:
                    targets.append(str(val).strip().lower())
            aliases = _get_field(asset_context, "aliases", default=())
            if isinstance(aliases, (list, tuple)):
                for a in aliases:
                    if a:
                        targets.append(str(a).strip().lower())
            for t in targets:
                if fnmatch.fnmatchcase(t, pat):
                    pat_rank = _pattern_specificity_rank(pat)
                    if pat_rank == 2:
                        return True, 2, (2, 0, 0)
                    if pat_rank == 1:
                        lit_chars, neg_wc = _glob_specificity(pat)
                        return True, 2, (1, lit_chars, neg_wc)
                    return True, 1, (0, 0, 0)
            return False, 0, (0, 0, 0)

        return True, 1, (0, 0, 0)

    def evaluate(
        self,
        asset_context: Any,
        finding_facts: Any,
        now_utc: Optional[Union[datetime, date, str]] = None,
    ) -> DecisionEvaluation:
        if not self.entries:
            return DecisionEvaluation(matched=False, status="none")

        cand_list: List[str] = []
        seen_cands: Set[str] = set()
        for field_name in ("primary_cve", "scanner_sig", "rule_id", "vuln_id", "cve_or_rule_id"):
            val = _get_field(finding_facts, field_name)
            if val:
                c = str(val).strip().lower()
                if c and c not in seen_cands:
                    seen_cands.add(c)
                    cand_list.append(c)
        for list_field in ("cves", "scanner_sigs", "rule_ids"):
            raw_vals = _get_field(finding_facts, list_field, default=[])
            if isinstance(raw_vals, (list, tuple, set)):
                for c_raw in raw_vals:
                    if c_raw:
                        c = str(c_raw).strip().lower()
                        if c and c not in seen_cands:
                            seen_cands.add(c)
                            cand_list.append(c)

        candidate_entries: List[Tuple[int, DecisionEntry]] = []
        seen_indices: Set[int] = set()
        for cand in cand_list:
            for pair in self._exact_finding_index.get(cand, ()):
                if pair[0] not in seen_indices:
                    seen_indices.add(pair[0])
                    candidate_entries.append(pair)
        for pair in self._wildcard_entries:
            if self._matches_finding_id(pair[1], finding_facts):
                if pair[0] not in seen_indices:
                    seen_indices.add(pair[0])
                    candidate_entries.append(pair)

        if not candidate_entries:
            return DecisionEvaluation(matched=False, status="none")

        best_entry: Optional[DecisionEntry] = None
        best_score: Optional[Tuple[int, Tuple[int, int, int], int, int]] = None
        for idx, entry in candidate_entries:
            asset_ok, asset_tier, asset_specificity = self._matches_asset(entry, asset_context)
            if not asset_ok:
                continue
            vuln_specificity = _pattern_specificity_rank(entry.cve_or_rule_id)
            score = (asset_tier, asset_specificity, vuln_specificity, idx)
            if best_score is None or score > best_score:
                best_score = score
                best_entry = entry

        if best_entry is None:
            return DecisionEvaluation(matched=False, status="none")

        now_dt = (
            _parse_iso_datetime(now_utc, end_of_day_for_date=False)
            if now_utc is not None
            else datetime.now(timezone.utc)
        )

        violated: List[str] = []
        reasons: List[str] = []

        if best_entry.expires_at is not None and best_entry.expires_at != "":
            if isinstance(best_entry.expires_at, bool):
                violated.append("expired")
                reasons.append(f"expired: invalid expires_at {best_entry.expires_at!r}")
            else:
                try:
                    exp_dt = _parse_iso_datetime(best_entry.expires_at, end_of_day_for_date=True)
                    if now_dt > exp_dt:
                        violated.append("expired")
                        reasons.append(f"expired: decision expired at {best_entry.expires_at}")
                except Exception:
                    violated.append("expired")
                    reasons.append(f"expired: invalid expires_at '{best_entry.expires_at}'")

        assumptions = best_entry.assumptions
        if not isinstance(assumptions, dict):
            violated.append("assumptions_invalid")
            reasons.append(f"assumptions_invalid: expected mapping, got {type(assumptions).__name__}")
            assumptions_out: Dict[str, Any] = {}
        else:
            assumptions_out = dict(assumptions)
            if assumptions.get("in_kev") is not None:
                raw_expected_kev = assumptions["in_kev"]
                if not isinstance(raw_expected_kev, bool):
                    violated.append("in_kev_invalid")
                    reasons.append(f"in_kev_invalid: expected boolean in_kev, got {raw_expected_kev!r}")
                else:
                    actual_kev_raw = _get_field(finding_facts, "in_kev", "cisa_kev", default=False)
                    if not isinstance(actual_kev_raw, bool):
                        violated.append("in_kev_invalid")
                        reasons.append(f"in_kev_invalid: non-boolean actual in_kev={actual_kev_raw!r}")
                    elif actual_kev_raw != raw_expected_kev:
                        violated.append("kev_flipped")
                        reasons.append(
                            f"kev_flipped: expected in_kev={raw_expected_kev}, actual={actual_kev_raw}"
                        )

            if assumptions.get("max_epss") is not None:
                raw_max_epss = assumptions["max_epss"]
                max_epss = _parse_finite_float_strict(raw_max_epss)
                if max_epss is None:
                    violated.append("max_epss_invalid")
                    reasons.append(f"max_epss_invalid: non-finite or malformed max_epss={raw_max_epss!r}")
                else:
                    actual_epss_raw = _get_field(finding_facts, "epss_score", "epss")
                    if actual_epss_raw is not None:
                        actual_epss = _parse_finite_float_strict(actual_epss_raw)
                        if actual_epss is None:
                            violated.append("epss_invalid")
                            reasons.append(
                                f"epss_invalid: non-finite or malformed epss_score={actual_epss_raw!r}"
                            )
                        elif actual_epss > max_epss:
                            violated.append("epss_exceeded")
                            reasons.append(
                                f"epss_exceeded: epss={actual_epss:.4f} > max_epss={max_epss:.4f}"
                            )

            if assumptions.get("max_epss_percentile") is not None:
                raw_max_pct = assumptions["max_epss_percentile"]
                max_pct = _parse_finite_float_strict(raw_max_pct)
                if max_pct is None:
                    violated.append("max_epss_percentile_invalid")
                    reasons.append(
                        f"max_epss_percentile_invalid: non-finite or malformed max_epss_percentile={raw_max_pct!r}"
                    )
                else:
                    actual_pct_raw = _get_field(finding_facts, "epss_percentile")
                    if actual_pct_raw is not None:
                        actual_pct = _parse_finite_float_strict(actual_pct_raw)
                        if actual_pct is None:
                            violated.append("epss_percentile_invalid")
                            reasons.append(
                                f"epss_percentile_invalid: non-finite or malformed epss_percentile={actual_pct_raw!r}"
                            )
                        elif actual_pct > max_pct:
                            violated.append("epss_percentile_exceeded")
                            reasons.append(
                                f"epss_percentile_exceeded: percentile={actual_pct:.4f} > "
                                f"max_epss_percentile={max_pct:.4f}"
                            )

            if assumptions.get("internet_facing") is not None:
                raw_expected_facing = assumptions["internet_facing"]
                if not isinstance(raw_expected_facing, bool):
                    violated.append("internet_facing_invalid")
                    reasons.append(
                        f"internet_facing_invalid: expected boolean internet_facing, got {raw_expected_facing!r}"
                    )
                else:
                    actual_facing = _get_field(finding_facts, "internet_facing")
                    if actual_facing is None:
                        actual_facing = _get_field(asset_context, "internet_facing")
                    if actual_facing is None:
                        violated.append("exposure_unknown")
                        reasons.append(
                            f"exposure_unknown: expected internet_facing={raw_expected_facing}, actual=None"
                        )
                    elif not isinstance(actual_facing, bool):
                        violated.append("internet_facing_invalid")
                        reasons.append(
                            f"internet_facing_invalid: non-boolean actual internet_facing={actual_facing!r}"
                        )
                    elif actual_facing != raw_expected_facing:
                        violated.append("exposure_flipped")
                        reasons.append(
                            f"exposure_flipped: expected internet_facing={raw_expected_facing}, "
                            f"actual={actual_facing}"
                        )

            if assumptions.get("max_cvss") is not None:
                raw_max_cvss = assumptions["max_cvss"]
                max_cvss = _parse_finite_float_strict(raw_max_cvss)
                if max_cvss is None:
                    violated.append("max_cvss_invalid")
                    reasons.append(f"max_cvss_invalid: non-finite or malformed max_cvss={raw_max_cvss!r}")
                else:
                    actual_cvss_raw = _get_field(finding_facts, "cvss_score", "cvss")
                    if actual_cvss_raw is not None:
                        actual_cvss = _parse_finite_float_strict(actual_cvss_raw)
                        if actual_cvss is None:
                            violated.append("cvss_invalid")
                            reasons.append(
                                f"cvss_invalid: non-finite or malformed cvss_score={actual_cvss_raw!r}"
                            )
                        elif actual_cvss > max_cvss:
                            violated.append("cvss_exceeded")
                            reasons.append(
                                f"cvss_exceeded: cvss={actual_cvss:.1f} > max_cvss={max_cvss:.1f}"
                            )

        forensic_out: Optional[Dict[str, Any]] = None
        if best_entry.forensic_evidence is not None:
            raw_fe = best_entry.forensic_evidence
            if not isinstance(raw_fe, dict):
                violated.append("forensic_triage_not_clean")
                reasons.append(
                    f"forensic_triage_not_clean: expected mapping forensic_evidence, got {type(raw_fe).__name__}"
                )
            else:
                forensic_out = dict(raw_fe)
                fe_tid = raw_fe.get("triage_id")
                fe_sha = raw_fe.get("manifest_sha256")
                fe_verdict = raw_fe.get("verdict")
                if not isinstance(fe_tid, str) or not _FORENSIC_TRIAGE_ID_RE.fullmatch(fe_tid.strip()):
                    violated.append("forensic_triage_not_clean")
                    reasons.append(f"forensic_triage_not_clean: malformed triage_id={fe_tid!r}")
                elif not isinstance(fe_sha, str) or not _FORENSIC_MANIFEST_SHA256_RE.fullmatch(fe_sha.strip()):
                    violated.append("forensic_triage_not_clean")
                    reasons.append("forensic_triage_not_clean: malformed manifest_sha256")
                elif not isinstance(fe_verdict, str) or fe_verdict.strip() != _FORENSIC_CLEAN_VERDICT:
                    violated.append("forensic_triage_not_clean")
                    reasons.append(
                        f"forensic_triage_not_clean: expected verdict={_FORENSIC_CLEAN_VERDICT}, "
                        f"actual={fe_verdict!r}"
                    )

        status = "valid" if not violated else "invalidated"
        return DecisionEvaluation(
            matched=True,
            status=status,
            decision_id=best_entry.id,
            decision_status=best_entry.status,
            violated_predicates=tuple(violated),
            reasons=tuple(reasons),
            assumed_state=assumptions_out,
            rationale=best_entry.rationale,
            owner=best_entry.owner,
            expires_at=best_entry.expires_at,
            forensic_evidence=forensic_out,
        )


def merge_decisions_registries(
    primary: Optional[DecisionsRegistry],
    secondary: Optional[DecisionsRegistry],
) -> Optional[DecisionsRegistry]:
    """Deterministically merge two DecisionsRegistry instances (primary overrides duplicate IDs)."""
    if primary is None and secondary is None:
        return None
    if primary is None:
        return secondary
    if secondary is None:
        return primary
    merged_by_id: Dict[str, Dict[str, Any]] = {}
    ordered_ids: List[str] = []
    for reg in (secondary, primary):
        for entry in reg.entries:
            eid_key = entry.id.strip().lower()
            raw: Dict[str, Any] = {
                "id": entry.id,
                "cve_or_rule_id": entry.cve_or_rule_id,
                "status": entry.status,
                "rationale": entry.rationale,
            }
            if entry.asset_id is not None:
                raw["asset_id"] = entry.asset_id
            if entry.asset_pattern is not None:
                raw["asset_pattern"] = entry.asset_pattern
            if entry.owner is not None:
                raw["owner"] = entry.owner
            if entry.created_at is not None:
                raw["created_at"] = entry.created_at
            if entry.expires_at is not None:
                raw["expires_at"] = entry.expires_at
            if entry.assumptions:
                raw["assumptions"] = dict(entry.assumptions)
            if entry.forensic_evidence:
                raw["forensic_evidence"] = dict(entry.forensic_evidence)
            if eid_key not in merged_by_id:
                ordered_ids.append(eid_key)
            merged_by_id[eid_key] = raw
    return DecisionsRegistry([merged_by_id[eid_key] for eid_key in ordered_ids])


def _update_commented_mapping_in_place(target_map: Any, new_values: Dict[str, Any]) -> None:
    """Update a ruamel.yaml mapping in-place so existing inline/block comments survive."""
    for stale_key in [k for k in list(target_map.keys()) if k not in new_values]:
        del target_map[stale_key]
    for k, v in new_values.items():
        if isinstance(v, dict) and isinstance(target_map.get(k), dict):
            _update_commented_mapping_in_place(target_map[k], v)
        else:
            target_map[k] = v


def _normalize_asset_default_value(key: str, value: Any) -> Any:
    """Return a canonical comparable representation of a single `defaults` field in assets.yaml."""
    if key == "criticality":
        return str(value).strip().lower() if value is not None else None
    if key == "internet_facing":
        return value
    if key == "owner":
        return str(value).strip() if value is not None else None
    if key == "env":
        return _normalize_env_list(value)
    return value


def _normalize_asset_rule_for_compare(raw_rule: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deterministic normalized dictionary for duplicate asset-rule conflict detection."""
    return {
        "id": str(raw_rule["id"]).strip(),
        "asset_id": str(raw_rule["asset_id"]).strip() if raw_rule.get("asset_id") else None,
        "aliases": [str(a).strip() for a in (raw_rule.get("aliases") or []) if str(a).strip()],
        "cidrs": [str(c).strip() for c in (raw_rule.get("cidrs") or []) if str(c).strip()],
        "hostnames": [str(h).strip() for h in (raw_rule.get("hostnames") or []) if str(h).strip()],
        "uris": [str(u).strip() for u in (raw_rule.get("uris") or []) if str(u).strip()],
        "images": [str(i).strip() for i in (raw_rule.get("images") or []) if str(i).strip()],
        "repos": [str(r).strip() for r in (raw_rule.get("repos") or []) if str(r).strip()],
        "internet_facing": raw_rule.get("internet_facing"),
        "criticality": (
            str(raw_rule["criticality"]).strip().lower()
            if raw_rule.get("criticality") is not None
            else None
        ),
        "owner": str(raw_rule["owner"]).strip() if raw_rule.get("owner") else None,
        "env": list(_normalize_env_list(raw_rule.get("env"))),
        "tags": {str(k): str(v) for k, v in sorted((raw_rule.get("tags") or {}).items())},
    }


def _normalize_decision_for_compare(raw_dec: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deterministic normalized dictionary for duplicate decision conflict detection."""
    clean = _to_json_compatible(raw_dec)
    assumptions_raw = clean.get("assumptions") or {}
    norm_assumptions: Dict[str, Any] = {}
    if isinstance(assumptions_raw, dict):
        for k in sorted(assumptions_raw.keys()):
            v = assumptions_raw[k]
            if v is not None:
                norm_assumptions[str(k)] = (
                    float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else v
                )
    fe_raw = clean.get("forensic_evidence")
    norm_fe: Optional[Dict[str, Any]] = None
    if isinstance(fe_raw, dict):
        norm_fe = _normalize_forensic_evidence(fe_raw)
        if norm_fe and "manifest_sha256" in norm_fe:
            norm_fe["manifest_sha256"] = norm_fe["manifest_sha256"].lower()
    return {
        "id": str(clean["id"]).strip(),
        "asset_id": str(clean["asset_id"]).strip() if clean.get("asset_id") else None,
        "asset_pattern": str(clean["asset_pattern"]).strip() if clean.get("asset_pattern") else None,
        "cve_or_rule_id": str(clean["cve_or_rule_id"]).strip(),
        "status": str(clean["status"]).strip(),
        "rationale": str(clean["rationale"]).strip(),
        "owner": str(clean["owner"]).strip() if clean.get("owner") else None,
        "created_at": str(clean["created_at"]).strip() if clean.get("created_at") else None,
        "expires_at": str(clean["expires_at"]).strip() if clean.get("expires_at") else None,
        "assumptions": norm_assumptions,
        "forensic_evidence": norm_fe,
    }


def validate_safe_fragment_id(decision_id: str) -> str:
    """
    Validate a GitOps fragment identifier against strict safe slug rules (fail-closed).

    Rejects non-strings, empty values, NUL/control characters, path separators (``/`` or ``\\``),
    ``..``, leading ``.``, and anything outside ``[A-Za-z0-9][A-Za-z0-9._-]{0,127}``.
    """
    if not isinstance(decision_id, str) or not decision_id:
        raise ValueError("Decision fragment id must be a non-empty string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decision_id):
        raise ValueError(f"Decision fragment id contains forbidden control characters: {decision_id!r}")
    if "/" in decision_id or "\\" in decision_id or ".." in decision_id or decision_id.startswith("."):
        raise ValueError(f"Decision fragment id contains forbidden path characters: {decision_id!r}")
    if not _SAFE_FRAGMENT_ID_RE.fullmatch(decision_id):
        raise ValueError(
            f"Decision fragment id {decision_id!r} must match [A-Za-z0-9][A-Za-z0-9._-]{{0,127}}."
        )
    return decision_id


def _prepare_decision_entry(
    entry: Dict[str, Any],
    *,
    generate_id_if_omitted: bool = True,
) -> Dict[str, Any]:
    """Normalize and schema-validate a single decision entry in deterministic canonical key order."""
    if not isinstance(entry, dict):
        raise ValueError("Decision entry must be a mapping/object.")
    clean = _to_json_compatible(dict(entry))
    if generate_id_if_omitted and ("id" not in clean or clean["id"] is None):
        cve_val = str(clean.get("cve_or_rule_id") or "").strip()
        asset_sel = str(clean.get("asset_pattern") or clean.get("asset_id") or "").strip()
        if cve_val:
            clean["id"] = make_deterministic_decision_id(cve_val, asset_sel)
    _validate_decision_entry(clean)

    normalized: Dict[str, Any] = {}
    for key in _DECISION_FIELD_ORDER:
        if key not in clean or clean[key] is None:
            continue
        val = clean[key]
        if key == "assumptions":
            if isinstance(val, dict):
                sorted_assumptions = {str(ak): val[ak] for ak in sorted(val.keys()) if val[ak] is not None}
                if sorted_assumptions:
                    normalized["assumptions"] = sorted_assumptions
            continue
        if key == "forensic_evidence":
            fe_norm = _normalize_forensic_evidence(val)
            if fe_norm is not None:
                normalized["forensic_evidence"] = fe_norm
            continue
        normalized[key] = str(val).strip()
    _validate_decision_entry(normalized)
    return normalized


def render_decision_fragment_yaml(entry: Dict[str, Any]) -> Tuple[Dict[str, Any], str]:
    """
    Normalize and validate a single decision entry (generating a deterministic `id` if omitted),
    validate against `decisions.schema.json`, and render deterministic fragment YAML.
    """
    normalized = _prepare_decision_entry(entry, generate_id_if_omitted=True)
    doc: Dict[str, Any] = {
        "version": "v2",
        "decisions": [normalized],
    }
    _validate_against_schema(doc, "decisions.schema.json", "Decisions config")

    rt_yaml = YAML(typ="rt")
    rt_yaml.default_flow_style = False
    rt_yaml.indent(mapping=2, sequence=4, offset=2)
    buf = io.StringIO()
    rt_yaml.dump(doc, buf)
    return normalized, buf.getvalue()


def write_decision_fragment(
    target_path: Optional[Union[Path, str]],
    entry: Dict[str, Any],
    *,
    fragment_dir: Optional[Union[Path, str]] = None,
    pfh: Optional[Any] = None,
    overwrite: bool = True,
    hold_lock: bool = True,
    protected_paths: Sequence[Optional[Union[Path, str]]] = (),
    protected_dirs: Sequence[Optional[Union[Path, str]]] = (),
    db_path: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    assets_path: Optional[Union[Path, str]] = None,
    config_dirs: Sequence[Optional[Union[Path, str]]] = (),
) -> Tuple[Path, Dict[str, Any], str]:
    """
    Atomically write a single-decision GitOps YAML fragment to either `target_path` or
    `<fragment_dir>/<safe_decision_id>.yaml`, returning ``(dest_path, normalized_entry, sha256_hex)``.
    """
    if (target_path is None) == (fragment_dir is None):
        raise ValueError("Exactly one of target_path or fragment_dir must be provided.")

    normalized, yaml_text = render_decision_fragment_yaml(entry)
    yaml_bytes = yaml_text.encode("utf-8")
    sha256_hex = hashlib.sha256(yaml_bytes).hexdigest()

    dir_p: Optional[Path] = None
    safe_id: Optional[str] = None
    if fragment_dir is not None:
        assert_decision_target_not_protected(
            fragment_dir,
            label="Decisions Config directory",
            allow_dir_target=True,
            require_dir_target=True,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
            db_path=db_path,
            workspace_root=workspace_root,
            assets_path=assets_path,
            config_dirs=config_dirs,
        )
        dir_p = assert_fragment_target_not_protected(
            fragment_dir,
            label="Decisions Config directory",
            allow_dir_target=True,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
        )
        safe_id = validate_safe_fragment_id(normalized["id"])
        assert_decision_target_not_protected(
            dir_p / f"{safe_id}.yaml",
            label="Decisions Config",
            allow_dir_target=False,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
            db_path=db_path,
            workspace_root=workspace_root,
            assets_path=assets_path,
            config_dirs=config_dirs,
        )
        dest = assert_fragment_target_not_protected(
            dir_p / f"{safe_id}.yaml",
            label="Decisions Config",
            base_dir=dir_p,
            allow_dir_target=False,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
        )
    else:
        assert target_path is not None
        assert_decision_target_not_protected(
            target_path,
            label="Decisions Config",
            allow_dir_target=False,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
            db_path=db_path,
            workspace_root=workspace_root,
            assets_path=assets_path,
            config_dirs=config_dirs,
        )
        dest = assert_fragment_target_not_protected(
            target_path,
            label="Decisions Config",
            allow_dir_target=False,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
        )

    _check_no_symlinks_or_loops(dest, label="Decisions Config")

    from vulnparse_pin.core.handoff import (
        _atomic_restore_bytes,
        _cleanup_missing_dirs,
        _collect_missing_dirs,
        _safe_unlink_regular_file,
        _snapshot_existing_regular_bytes,
        regular_file_matches_snapshot_strict,
    )

    outer_missing_dirs: List[Path] = []
    if not (dir_p is not None and hold_lock):
        outer_missing_dirs = _collect_missing_dirs(dir_p if dir_p is not None else dest.parent)

    lock_cm = (
        locked_yaml_target(
            dir_p,
            label="Decisions Config directory",
            pfh=pfh,
            is_dir=True,
            unlink_if_created_on_error=True,
        )
        if dir_p is not None and hold_lock
        else nullcontext(dir_p)
    )
    try:
        with lock_cm as locked_dir:
            active_dest = Path(locked_dir) / f"{safe_id}.yaml" if locked_dir is not None and safe_id is not None else dest
            _check_no_symlinks_or_loops(active_dest, label="Decisions Config")

            if pfh is not None:
                checked_dest = Path(
                    pfh.ensure_writable_file(
                        active_dest,
                        label="Decisions Config",
                        create_parents=True,
                        overwrite=True,
                        log=False,
                    )
                )
                _check_no_symlinks_or_loops(checked_dest, label="Decisions Config")
            else:
                checked_dest = active_dest

            if os.path.lexists(str(checked_dest)):
                st_dest = os.lstat(checked_dest)
                if stat.S_ISLNK(st_dest.st_mode):
                    raise ValueError(f"Refusing symlink Decisions Config: {checked_dest}")
                if not stat.S_ISREG(st_dest.st_mode):
                    raise ValueError(f"Refusing non-regular file target for Decisions Config: {checked_dest}")
                if (
                    os.name == "posix"
                    and stat.S_ISREG(st_dest.st_mode)
                    and int(getattr(st_dest, "st_nlink", 1)) > 1
                ):
                    raise ValueError(
                        f"Refusing hardlinked regular file target for Decisions Config "
                        f"(st_nlink={st_dest.st_nlink}): {checked_dest}"
                    )
                if not overwrite:
                    raise FileExistsError(
                        f"Decisions Config fragment already exists and overwrite=False: {checked_dest}"
                    )

            pre_existed, pre_bytes = _snapshot_existing_regular_bytes(checked_dest)
            pre_mode = (
                stat.S_IMODE(os.lstat(str(checked_dest)).st_mode)
                if pre_existed
                else (
                    int(pfh.file_mode)
                    if (pfh is not None and getattr(pfh, "file_mode", None) is not None)
                    else 0o600
                )
            )
            try:
                written = atomic_write_yaml_bytes(
                    checked_dest,
                    yaml_bytes,
                    label="Decisions Config",
                    pfh=pfh,
                )
            except BaseException as w_exc:
                try:
                    if pre_existed:
                        if pre_bytes is not None and not regular_file_matches_snapshot_strict(
                            checked_dest, pre_bytes, label="Decisions Config"
                        ):
                            _atomic_restore_bytes(
                                checked_dest,
                                pre_bytes,
                                fmode=pre_mode,
                                label="Decisions Config",
                            )
                    elif os.path.lexists(str(checked_dest)):
                        _safe_unlink_regular_file(checked_dest, label="Decisions Config")
                except Exception as rb_exc:
                    raise RuntimeError(
                        f"Decision fragment write failed ({w_exc}); fragment rollback also failed: {rb_exc}"
                    ) from w_exc
                raise
    except BaseException as orig_exc:
        if outer_missing_dirs:
            try:
                _cleanup_missing_dirs(outer_missing_dirs)
            except Exception as dir_exc:
                raise RuntimeError(
                    f"Decision fragment write failed ({orig_exc}); directory cleanup failed: {dir_exc}"
                ) from orig_exc
        raise
    return written, normalized, sha256_hex


def _resolve_directory_decision_target(
    dir_path: Union[Path, str],
    decision_id: str,
    *,
    pfh: Optional[Any] = None,
) -> Tuple[Path, bool]:
    """
    Determine which fragment file inside `dir_path` owns `decision_id`.

    Returns ``(fragment_path, found_in_existing_fragment)``:
    - Raises `ValueError` fail-closed if `decision_id` appears in more than one fragment.
    - Returns ``(existing_fragment, True)`` if `decision_id` appears in exactly one fragment.
    - Returns ``(dir_path / f"{validate_safe_fragment_id(decision_id)}.yaml", False)`` otherwise.
    """
    is_dir, fragments = discover_yaml_overlay_files(dir_path, label="Decisions Config", pfh=pfh)
    if not is_dir:
        raise ValueError(f"Expected directory for Decisions Config overlay, found file: {dir_path}")

    resolved_dir = Path(pfh.ensure_readable_dir(dir_path, label="Decisions Config", log=False)) if pfh is not None else Path(str(dir_path)).expanduser()
    clean_id = str(decision_id).strip()
    clean_id_key = clean_id.lower()
    matching_fragments: List[Path] = []
    aggregate_bytes = 0

    for frag in fragments:
        raw_bytes = _read_regular_yaml_bytes_safe(
            frag,
            label="Decisions Config",
            pfh=pfh,
            aggregate_remaining=MAX_YAML_OVERLAY_DIR_BYTES - aggregate_bytes,
            aggregate_dir_path=resolved_dir,
        )
        aggregate_bytes += len(raw_bytes)
        text = raw_bytes.decode("utf-8")
        loaded = _SAFE_YAML.load(text) if text.strip() else {}
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Decisions config fragment '{frag.name}' root must be a mapping/object.")
        if loaded and "decisions" not in loaded:
            raise ValueError(
                f"Decisions config fragment '{frag.name}' is missing required 'decisions' key "
                "(refusing non-decisions YAML directory)."
            )
        if "decisions" not in loaded:
            continue
        decisions_list = loaded["decisions"]
        if not isinstance(decisions_list, list):
            raise ValueError(f"Decisions config fragment '{frag.name}' 'decisions' field must be a list.")
        if any(
            isinstance(item, dict) and str(item.get("id", "")).strip().lower() == clean_id_key
            for item in decisions_list
        ):
            matching_fragments.append(frag)

    if len(matching_fragments) > 1:
        names = ", ".join(p.name for p in matching_fragments)
        raise ValueError(
            f"Conflicting duplicate decision id '{clean_id}' found in multiple fragments: {names}."
        )
    if len(matching_fragments) == 1:
        return matching_fragments[0], True

    safe_id = validate_safe_fragment_id(clean_id)
    return resolved_dir / f"{safe_id}.yaml", False


_MAX_LOCK_ACQUIRE_RETRIES = 64


def _open_lock_parent_dir_fd(parent: Path, *, label: str) -> int:
    """Open lockfile parent directory segment-by-segment with O_DIRECTORY | O_NOFOLLOW."""
    from vulnparse_pin.io.pfhandler import FilePathError

    return open_dir_pinned_nofollow(parent, label=f"{label} lock parent", error_cls=FilePathError)


def _unlink_held_lockfile(lock_path: Path, lock_fd: int, *, label: str) -> None:
    """Unlink a newly created lockfile via dir_fd WHILE STILL HOLDING LOCK_EX, verifying inode/type/nlink."""
    from vulnparse_pin.io.pfhandler import FilePathError

    st_fd = os.fstat(lock_fd)
    dir_fd = _open_lock_parent_dir_fd(lock_path.parent, label=label)
    try:
        try:
            st_path = os.lstat(lock_path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st_path.st_mode) or not stat.S_ISREG(st_path.st_mode):
            raise FilePathError(
                f"Refusing symlink or non-regular lock file during cleanup for {label}: {lock_path}"
            )
        if os.name == "posix" and int(getattr(st_path, "st_nlink", 1)) > 1:
            raise FilePathError(
                f"Refusing hardlinked lock file during cleanup for {label} "
                f"(st_nlink={st_path.st_nlink}): {lock_path}"
            )
        if (st_path.st_dev, st_path.st_ino) != (st_fd.st_dev, st_fd.st_ino):
            raise FilePathError(
                f"Lock file inode changed during cleanup for {label}: {lock_path}"
            )
        os.unlink(lock_path.name, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def safe_unlink_lockfile_if_unheld(lock_path: Union[Path, str], *, label: str = "YAML Config") -> bool:
    """
    Acquire non-blocking LOCK_EX on `lock_path`, verify symlink/hardlink/inode parity via `dir_fd`,
    and unlink WHILE HOLDING LOCK_EX. Returns False if absent or held by another process; raises
    FilePathError on symlink/non-regular/hardlink tampering (never swallowed).
    """
    from vulnparse_pin.io.pfhandler import FilePathError

    lp = Path(str(lock_path)).expanduser()
    if os.name != "posix":
        try:
            _check_no_symlinks_or_loops(lp, label=f"{label} lock file")
        except ValueError as exc:
            raise FilePathError(str(exc)) from exc
        try:
            st_pre = os.lstat(str(lp))
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st_pre.st_mode) or not stat.S_ISREG(st_pre.st_mode):
            raise FilePathError(
                f"Refusing symlink or non-regular lock file during cleanup for {label}: {lp}"
            )
        try:
            os.unlink(str(lp))
            return True
        except (FileNotFoundError, PermissionError):
            return False
    try:
        dir_fd = _open_lock_parent_dir_fd(lp.parent, label=label)
    except FileNotFoundError:
        return False

    fd = -1
    locked = False
    try:
        try:
            st_pre = os.lstat(lp.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st_pre.st_mode) or not stat.S_ISREG(st_pre.st_mode):
            raise FilePathError(
                f"Refusing symlink or non-regular lock file during cleanup for {label}: {lp}"
            )
        if os.name == "posix" and int(getattr(st_pre, "st_nlink", 1)) > 1:
            raise FilePathError(
                f"Refusing hardlinked lock file during cleanup for {label} "
                f"(st_nlink={st_pre.st_nlink}): {lp}"
            )

        open_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(lp.name, open_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FilePathError(
                    f"Refusing symlink lock file during cleanup for {label}: {lp}"
                ) from exc
            raise

        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise FilePathError(
                f"Refusing non-regular lock file during cleanup for {label}: {lp}"
            )
        if os.name == "posix" and int(getattr(st_fd, "st_nlink", 1)) > 1:
            raise FilePathError(
                f"Refusing hardlinked lock file during cleanup for {label} "
                f"(st_nlink={st_fd.st_nlink}): {lp}"
            )

        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                    return False
                raise

        try:
            st_now = os.lstat(lp.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st_now.st_mode) or not stat.S_ISREG(st_now.st_mode):
            raise FilePathError(
                f"Refusing symlink or non-regular lock file during cleanup for {label}: {lp}"
            )
        if os.name == "posix" and int(getattr(st_now, "st_nlink", 1)) > 1:
            raise FilePathError(
                f"Refusing hardlinked lock file during cleanup for {label} "
                f"(st_nlink={st_now.st_nlink}): {lp}"
            )
        if (st_now.st_dev, st_now.st_ino) != (st_fd.st_dev, st_fd.st_ino):
            return False

        os.unlink(lp.name, dir_fd=dir_fd)
        return True
    finally:
        if fd >= 0:
            if locked and fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(dir_fd)


@contextmanager
def locked_yaml_target(
    path: Union[Path, str],
    *,
    label: str = "YAML Config",
    pfh: Optional[Any] = None,
    is_dir: Optional[bool] = None,
    unlink_if_created_on_error: bool = False,
) -> Iterator[Path]:
    """
    Acquire an exclusive, fail-closed POSIX file lock for either a single YAML file
    (`.<name>.lock` in its parent directory) or a YAML overlay directory (`<dir>/.vpp.lock`).

    Uses atomic O_CREAT|O_EXCL detection + post-flock dir_fd inode verification to prevent
    POSIX flock unlink split-brain; when ``unlink_if_created_on_error=True``, newly created
    lockfiles are unlinked via ``dir_fd`` while still holding ``LOCK_EX``.
    """
    from vulnparse_pin.io.pfhandler import FilePathError

    p = _validate_raw_yaml_path(path, label=label)

    existing_st: Optional[os.stat_result] = None
    try:
        existing_st = os.lstat(p)
    except FileNotFoundError:
        existing_st = None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {p}") from exc
        raise ValueError(f"Could not inspect {label}: {p} ({exc})") from exc

    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode):
            raise ValueError(f"Refusing symlink {label}: {p}")
        if is_dir is True and not stat.S_ISDIR(existing_st.st_mode):
            raise ValueError(f"Expected directory for {label}, found non-directory: {p}")
        if is_dir is False and not stat.S_ISREG(existing_st.st_mode):
            raise ValueError(f"Refusing non-regular file for {label}: {p}")
        if is_dir is None:
            if stat.S_ISDIR(existing_st.st_mode):
                target_is_dir = True
            elif stat.S_ISREG(existing_st.st_mode):
                target_is_dir = False
            else:
                raise ValueError(f"Refusing non-regular file for {label}: {p}")
        else:
            target_is_dir = is_dir
        if (
            not target_is_dir
            and os.name == "posix"
            and stat.S_ISREG(existing_st.st_mode)
            and int(getattr(existing_st, "st_nlink", 1)) > 1
        ):
            raise ValueError(
                f"Refusing hardlinked regular file for {label} "
                f"(st_nlink={existing_st.st_nlink}): {p}"
            )
    else:
        target_is_dir = bool(is_dir)

    from vulnparse_pin.core.handoff import (
        _cleanup_missing_dirs,
        safe_rmdir_pinned,
    )

    created_dirs: List[Path] = []

    def _record_truly_created_dirs(newly_created: List[Path]) -> None:
        if not newly_created:
            return
        seen_dirs = {str(d) for d in created_dirs}
        for d in newly_created:
            if str(d) not in seen_dirs:
                created_dirs.append(d)
                seen_dirs.add(str(d))
        created_dirs.sort(key=lambda d: len(d.parts), reverse=True)

    def _mkdir_parents_tracking_created(target_dir: Path, *, mode: int, track: bool = True) -> List[Path]:
        truly_created: List[Path] = []
        try:
            mkdir_parents_pinned(
                target_dir,
                mode=mode,
                label=label,
                created_out=truly_created,
                error_cls=FilePathError,
            )
        finally:
            if track and unlink_if_created_on_error and truly_created:
                _record_truly_created_dirs(truly_created)
        return list(reversed(truly_created))

    def _cleanup_setup_created_dirs_concurrent_safe(dirs: List[Path]) -> None:
        for d in sorted(dirs, key=lambda item: len(item.parts), reverse=True):
            safe_rmdir_pinned(d, allow_concurrent_nonempty=True, label="lock cleanup directory")

    def _prevalidate_pfh_target_no_mkdir(pfh_obj: PermFileHandler, target_file: Path, *, target_label: str) -> Path:
        pfh_obj._assert_not_forbidden_symlink(target_file, target_label, op="write")
        norm_t = pfh_obj.normalize(target_file)
        exact_fn = getattr(pfh_obj, "_assert_exact_write_file", None)
        if callable(exact_fn):
            exact_fn(norm_t, target_label)
        if getattr(pfh_obj, "enforce_roots_on_write", False):
            pfh_obj._assert_within_roots(norm_t, target_label)
            pfh_obj._assert_parent_within_roots(norm_t, target_label)
        pfh_obj._assert_not_forbidden_symlink(norm_t.parent, f"{target_label} parent directory", op="write")
        return norm_t

    def _pfh_dir_mode(pfh_obj: Optional[PermFileHandler]) -> int:
        raw_dm = getattr(pfh_obj, "dir_mode", None) if pfh_obj is not None else None
        if raw_dm is None:
            return 0o700
        return int(raw_dm)

    def _ensure_lock_parent_dir(parent_dir: Path) -> None:
        dmode = _pfh_dir_mode(pfh)
        if target_is_dir:
            if pfh is not None:
                norm_lock = _prevalidate_pfh_target_no_mkdir(
                    pfh, parent_dir / ".vpp.lock", target_label=f"{label} lock file"
                )
                made = _mkdir_parents_tracking_created(norm_lock.parent, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                pfh.ensure_writable_file(
                    norm_lock,
                    label=f"{label} lock file",
                    create_parents=True,
                    overwrite=True,
                    log=False,
                )
                _check_no_symlinks_or_loops(norm_lock.parent, label=label)
            else:
                made = _mkdir_parents_tracking_created(parent_dir, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                ensure_safe_dir_non_pfh(parent_dir, label=label, dir_mode=dmode)
        else:
            if pfh is not None:
                norm_file = _prevalidate_pfh_target_no_mkdir(pfh, p, target_label=label)
                made = _mkdir_parents_tracking_created(norm_file.parent, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                pfh.ensure_writable_file(norm_file, label=label, create_parents=True, overwrite=True)
            else:
                made = _mkdir_parents_tracking_created(parent_dir, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                _check_no_symlinks_or_loops(parent_dir, label=label)
                if not parent_dir.is_dir():
                    raise ValueError(f"Parent path for {label} is not a directory: {parent_dir}")

    try:
        dmode = _pfh_dir_mode(pfh)
        if target_is_dir:
            if pfh is not None:
                norm_lock = _prevalidate_pfh_target_no_mkdir(
                    pfh, p / ".vpp.lock", target_label=f"{label} lock file"
                )
                made = _mkdir_parents_tracking_created(norm_lock.parent, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                lock_path = Path(
                    pfh.ensure_writable_file(
                        norm_lock,
                        label=f"{label} lock file",
                        create_parents=True,
                        overwrite=True,
                        log=False,
                    )
                )
                p = lock_path.parent
                _check_no_symlinks_or_loops(p, label=label)
            else:
                made = _mkdir_parents_tracking_created(p, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                p = ensure_safe_dir_non_pfh(p, label=label, dir_mode=dmode)
                lock_path = p / ".vpp.lock"
        else:
            if pfh is not None:
                norm_file = _prevalidate_pfh_target_no_mkdir(pfh, p, target_label=label)
                made = _mkdir_parents_tracking_created(norm_file.parent, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                p = Path(pfh.ensure_writable_file(norm_file, label=label, create_parents=True, overwrite=True))
            else:
                made = _mkdir_parents_tracking_created(p.parent, mode=dmode)
                if unlink_if_created_on_error:
                    _record_truly_created_dirs(made)
                _check_no_symlinks_or_loops(p.parent, label=label)
                if not p.parent.is_dir():
                    raise ValueError(f"Parent path for {label} is not a directory: {p.parent}")
            lock_path = p.parent / f".{p.name}.lock"

        if fcntl is None:  # pragma: no cover - Windows fallback
            try:
                yield p
            except BaseException as w_exc:
                if created_dirs:
                    try:
                        _cleanup_missing_dirs(created_dirs)
                    except Exception as dir_exc:
                        raise RuntimeError(
                            f"Operation failed ({w_exc}); directory cleanup also failed: {dir_exc}"
                        ) from w_exc
                raise
            return

        _check_no_symlinks_or_loops(lock_path, label=f"{label} lock file")
        if os.path.islink(str(lock_path)):
            raise ValueError(f"Refusing symlink lock file for {label}: {lock_path}")

        base_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        lock_fh = None
        created_by_us = False
        for _attempt in range(_MAX_LOCK_ACQUIRE_RETRIES):
            lock_fd = -1
            locked = False
            created_this_try = False
            dir_fd = -1
            try:
                dir_fd = _open_lock_parent_dir_fd(lock_path.parent, label=label)
            except FileNotFoundError:
                _ensure_lock_parent_dir(lock_path.parent)
                continue

            try:
                try:
                    try:
                        lock_fd = os.open(
                            lock_path.name,
                            os.O_CREAT | os.O_EXCL | base_flags,
                            0o600,
                            dir_fd=dir_fd,
                        )
                        created_this_try = True
                    except FileNotFoundError:
                        _ensure_lock_parent_dir(lock_path.parent)
                        continue
                    except FileExistsError:
                        try:
                            lock_fd = os.open(lock_path.name, base_flags, dir_fd=dir_fd)
                        except FileNotFoundError:
                            continue
                        except OSError as exc:
                            if exc.errno == errno.ELOOP:
                                raise FilePathError(
                                    f"Refusing symlink lock file for {label}: {lock_path}"
                                ) from exc
                            raise
                    except OSError as exc:
                        if exc.errno == errno.ELOOP:
                            raise FilePathError(
                                f"Refusing symlink lock file for {label}: {lock_path}"
                            ) from exc
                        raise
                finally:
                    if dir_fd >= 0:
                        _close_dir_fd = dir_fd
                        dir_fd = -1
                        os.close(_close_dir_fd)

                fst = os.fstat(lock_fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise ValueError(f"Refusing non-regular lock file for {label}: {lock_path}")
                if os.name == "posix" and int(getattr(fst, "st_nlink", 1)) > 1:
                    raise ValueError(
                        f"Refusing hardlinked regular lock file for {label} "
                        f"(st_nlink={fst.st_nlink}): {lock_path}"
                    )
                if hasattr(os, "fchmod"):
                    os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                locked = True

                # Verify inode parity via fresh dir_fd AFTER acquiring LOCK_EX (prevents unlink split-brain)
                try:
                    v_dfd = _open_lock_parent_dir_fd(lock_path.parent, label=label)
                except FileNotFoundError:
                    # Previous holder unlinked lockfile and rmdir'd its parent while holding LOCK_EX; recreate & retry
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    locked = False
                    os.close(lock_fd)
                    lock_fd = -1
                    _ensure_lock_parent_dir(lock_path.parent)
                    continue
                try:
                    try:
                        st_cur = os.lstat(lock_path.name, dir_fd=v_dfd)
                    except FileNotFoundError:
                        # Previous holder unlinked lockfile while holding LOCK_EX; retry cleanly
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                        locked = False
                        os.close(lock_fd)
                        lock_fd = -1
                        continue
                finally:
                    os.close(v_dfd)

                if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISREG(st_cur.st_mode):
                    raise FilePathError(
                        f"Refusing symlink or non-regular lock file for {label}: {lock_path}"
                    )
                if os.name == "posix" and int(getattr(st_cur, "st_nlink", 1)) > 1:
                    raise FilePathError(
                        f"Refusing hardlinked regular lock file for {label} "
                        f"(st_nlink={st_cur.st_nlink}): {lock_path}"
                    )
                if (st_cur.st_dev, st_cur.st_ino) != (fst.st_dev, fst.st_ino):
                    # Lockfile was unlinked & recreated by another process; retry on current inode
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    locked = False
                    os.close(lock_fd)
                    lock_fd = -1
                    continue

                lock_fh = os.fdopen(lock_fd, "r+")
                lock_fd = -1
                created_by_us = created_this_try
                break
            except BaseException as attempt_exc:
                cleanup_err: Optional[Exception] = None
                try:
                    if lock_fd >= 0 and created_this_try and unlink_if_created_on_error:
                        if not locked:
                            try:
                                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                locked = True
                            except OSError:
                                pass
                        if locked:
                            try:
                                _unlink_held_lockfile(lock_path, lock_fd, label=label)
                            except Exception as u_exc:
                                cleanup_err = u_exc
                finally:
                    if lock_fd >= 0:
                        if locked:
                            try:
                                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                            except OSError:
                                pass
                        try:
                            os.close(lock_fd)
                        except OSError:
                            pass
                if cleanup_err is not None:
                    raise RuntimeError(
                        f"Lock acquisition failed ({attempt_exc}); lockfile cleanup also failed: {cleanup_err}"
                    ) from attempt_exc
                raise
        else:
            raise RuntimeError(
                f"Failed to acquire stable exclusive lock for {label} after "
                f"{_MAX_LOCK_ACQUIRE_RETRIES} retries: {lock_path}"
            )
    except BaseException as setup_exc:
        if created_dirs:
            try:
                _cleanup_setup_created_dirs_concurrent_safe(created_dirs)
            except Exception as dir_exc:
                raise RuntimeError(
                    f"Lock acquisition failed ({setup_exc}); directory cleanup also failed: {dir_exc}"
                ) from setup_exc
        raise

    body_exc: Optional[BaseException] = None
    cleanup_errs: List[str] = []
    try:
        yield p
    except BaseException as exc:
        body_exc = exc
        if created_by_us and unlink_if_created_on_error:
            try:
                _unlink_held_lockfile(lock_path, lock_fh.fileno(), label=label)
            except Exception as u_exc:
                cleanup_errs.append(f"lockfile cleanup also failed: {u_exc}")
            if created_dirs:
                try:
                    if target_is_dir:
                        norm_p = Path(os.path.normpath(os.path.abspath(str(p))))
                        strict_self = [
                            d
                            for d in created_dirs
                            if Path(os.path.normpath(os.path.abspath(str(d)))) == norm_p
                        ]
                        shared_anc = [
                            d
                            for d in created_dirs
                            if Path(os.path.normpath(os.path.abspath(str(d)))) != norm_p
                        ]
                        if strict_self:
                            _cleanup_missing_dirs(strict_self)
                        if shared_anc:
                            _cleanup_setup_created_dirs_concurrent_safe(shared_anc)
                    else:
                        _cleanup_setup_created_dirs_concurrent_safe(created_dirs)
                except Exception as dir_exc:
                    cleanup_errs.append(f"directory cleanup also failed: {dir_exc}")
        raise
    finally:
        unlock_err: Optional[OSError] = None
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        except OSError as exc:
            unlock_err = exc
        finally:
            try:
                lock_fh.close()
            except OSError:
                pass
        if cleanup_errs:
            if body_exc is not None:
                raise RuntimeError(
                    f"Operation failed ({body_exc}); {'; '.join(cleanup_errs)}"
                ) from body_exc
            raise RuntimeError("; ".join(cleanup_errs))
        if unlock_err is not None and body_exc is None:
            raise unlock_err


@contextmanager
def locked_yaml_file(
    path: Union[Path, str],
    *,
    label: str = "YAML Config",
    pfh: Optional[Any] = None,
    is_dir: Optional[bool] = None,
    unlink_if_created_on_error: bool = False,
) -> Iterator[Path]:
    """
    Acquire an exclusive, fail-closed POSIX file lock for a YAML config file (`<parent>/.<name>.lock`)
    or existing/overlay YAML directory (`<dir>/.vpp.lock`).
    """
    with locked_yaml_target(
        path,
        label=label,
        pfh=pfh,
        is_dir=is_dir,
        unlink_if_created_on_error=unlink_if_created_on_error,
    ) as locked_p:
        yield locked_p


def _lstat_supports_dir_fd(lstat_fn: Any) -> bool:
    if lstat_fn in os.supports_dir_fd:
        return True
    try:
        params = inspect.signature(lstat_fn).parameters
    except (TypeError, ValueError):
        return False
    return "dir_fd" in params or any(
        param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()
    )


def _replace_supports_dir_fd(replace_fn: Any) -> bool:
    if replace_fn in os.supports_dir_fd:
        return True
    try:
        params = inspect.signature(replace_fn).parameters
    except (TypeError, ValueError):
        return False
    if any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()):
        return True
    return "src_dir_fd" in params and "dst_dir_fd" in params


def atomic_write_yaml_bytes(
    path: Union[Path, str],
    data: bytes,
    *,
    label: str = "YAML Config",
    pfh: Optional[Any] = None,
) -> Path:
    """
    Atomically write `data` to `path` via a unique sibling temp file (`O_EXCL | O_NOFOLLOW`),
    `os.fsync`, `fchmod`, and `dir_fd`-pinned `os.replace`, honoring `PermFileHandler` policies when supplied.
    """
    if path is None:
        raise ValueError(f"{label} path must not be None.")
    raw_str = str(path)
    if "\x00" in raw_str or not raw_str.strip():
        raise ValueError(f"{label} path must be a non-empty string without NUL bytes.")
    p = Path(raw_str).expanduser()
    _check_no_symlinks_or_loops(p, label=label)

    if pfh is not None:
        try:
            p = Path(pfh.ensure_writable_file(p, label=label, create_parents=True, overwrite=True))
        except FilePathError as exc:
            if "hardlink" in str(exc).lower():
                raise ValueError(str(exc)) from exc
            raise
        raw_fm = getattr(pfh, "file_mode", None)
        if raw_fm is None:
            file_mode = 0o600
        else:
            if isinstance(raw_fm, bool) or not isinstance(raw_fm, int) or raw_fm < 0 or raw_fm > 0o777:
                raise ValueError(f"Invalid POSIX file_mode {raw_fm!r}; expected 0o000..0o777.")
            file_mode = int(raw_fm)
    else:
        _check_no_symlinks_or_loops(p.parent, label=label)
        if not p.parent.exists():
            mkdir_parents_pinned(p.parent, mode=0o700, label=f"{label} parent directory")
        _check_no_symlinks_or_loops(p.parent, label=label)
        file_mode = 0o600

    if os.path.lexists(str(p)):
        st_existing = os.lstat(p)
        if stat.S_ISLNK(st_existing.st_mode):
            raise ValueError(f"Refusing symlink target for {label}: {p}")
        if not stat.S_ISREG(st_existing.st_mode):
            raise ValueError(f"Refusing non-regular file target for {label}: {p}")
        if (
            os.name == "posix"
            and stat.S_ISREG(st_existing.st_mode)
            and int(getattr(st_existing, "st_nlink", 1)) > 1
        ):
            raise ValueError(
                f"Refusing hardlinked regular file target for {label} "
                f"(st_nlink={st_existing.st_nlink}): {p}"
            )

    open_parent = p.parent
    if os.name == "posix":
        st_parent = os.lstat(str(p.parent))
        if stat.S_ISLNK(st_parent.st_mode):
            darwin_parent = _is_trusted_darwin_root_symlink(p.parent, st_parent)
            if darwin_parent is None:
                raise FilePathError(f"Refusing symlink parent directory for {label}: {p.parent}")
            open_parent = darwin_parent
        elif not stat.S_ISDIR(st_parent.st_mode):
            raise FilePathError(f"Refusing non-directory parent for {label}: {p.parent}")

    tmp_name = f".{p.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
    tmp_path = open_parent / tmp_name
    replace_target = open_parent / p.name
    parent_dir_fd = -1
    if os.name == "posix":
        parent_dir_fd = open_dir_pinned_nofollow(p.parent, label=label, error_cls=FilePathError)
    fd = -1
    tmp_created = False
    tmp_unlink = True
    try:
        parent_st_orig = os.fstat(parent_dir_fd) if parent_dir_fd >= 0 else None
        open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        if os.name == "posix":
            with _UMASK_LOCK:
                prev_umask = os.umask(0o077)
                try:
                    if parent_dir_fd >= 0 and _dir_fd_supported(os.open):
                        fd = os.open(tmp_name, open_flags, 0o600, dir_fd=parent_dir_fd)
                    else:
                        fd = os.open(str(tmp_path), open_flags, 0o600)
                finally:
                    os.umask(prev_umask)
        else:
            fd = os.open(str(tmp_path), open_flags, file_mode)
        tmp_created = True
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular temp file for {label}: {tmp_path}")
        if os.name == "posix" and stat.S_ISREG(fst.st_mode) and int(getattr(fst, "st_nlink", 1)) > 1:
            raise ValueError(
                f"Refusing hardlinked regular temp file for {label} "
                f"(st_nlink={fst.st_nlink}): {tmp_path}"
            )
        if hasattr(os, "fchmod"):
            os.fchmod(fd, file_mode)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())

        _check_no_symlinks_or_loops(p, label=label)
        if pfh is not None:
            pfh._assert_not_forbidden_symlink(p, label, op="write")
        if parent_st_orig is not None:
            chk_fd = open_dir_pinned_nofollow(p.parent, label=label, error_cls=FilePathError)
            try:
                st_cur_parent = os.fstat(chk_fd)
            finally:
                os.close(chk_fd)
            if not stat.S_ISDIR(st_cur_parent.st_mode):
                raise FilePathError(f"Refusing symlink or non-directory parent for {label}: {open_parent}")
            if (st_cur_parent.st_dev, st_cur_parent.st_ino) != (parent_st_orig.st_dev, parent_st_orig.st_ino):
                raise FilePathError(
                    f"Refusing atomic replace because parent directory changed mid-write for {label}: {open_parent}"
                )
        st_final: Optional[os.stat_result] = None
        if parent_dir_fd >= 0 and _lstat_supports_dir_fd(os.lstat):
            try:
                st_final = os.lstat(p.name, dir_fd=parent_dir_fd)
            except FileNotFoundError:
                st_final = None
        elif os.path.lexists(str(replace_target)):
            st_final = os.lstat(replace_target)
        if st_final is not None:
            if stat.S_ISLNK(st_final.st_mode):
                raise ValueError(f"Refusing symlink target for {label}: {p}")
            if not stat.S_ISREG(st_final.st_mode):
                raise ValueError(f"Refusing non-regular file target for {label}: {p}")
            if (
                os.name == "posix"
                and stat.S_ISREG(st_final.st_mode)
                and int(getattr(st_final, "st_nlink", 1)) > 1
            ):
                raise ValueError(
                    f"Refusing hardlinked regular file target for {label} "
                    f"(st_nlink={st_final.st_nlink}): {p}"
                )
        if parent_dir_fd >= 0 and _replace_supports_dir_fd(os.replace):
            os.replace(tmp_name, p.name, src_dir_fd=parent_dir_fd, dst_dir_fd=parent_dir_fd)
        else:
            os.replace(tmp_path, replace_target)
        tmp_unlink = False
        if parent_dir_fd >= 0:
            try:
                os.fsync(parent_dir_fd)
            except OSError:
                pass
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_created and tmp_unlink:
            if parent_dir_fd >= 0 and _dir_fd_supported(os.unlink):
                try:
                    os.unlink(tmp_name, dir_fd=parent_dir_fd)
                except OSError:
                    pass
            elif os.path.lexists(str(tmp_path)):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        raise
    finally:
        if parent_dir_fd >= 0:
            try:
                os.close(parent_dir_fd)
            except OSError:
                pass
    return p


def upsert_decision(
    path: Union[Path, str],
    entry: Dict[str, Any],
    *,
    pfh: Optional[Any] = None,
    hold_lock: bool = True,
    protected_paths: Sequence[Optional[Union[Path, str]]] = (),
    protected_dirs: Sequence[Optional[Union[Path, str]]] = (),
    db_path: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    assets_path: Optional[Union[Path, str]] = None,
    config_dirs: Sequence[Optional[Union[Path, str]]] = (),
) -> Dict[str, Any]:
    """
    Safely insert or update a decision entry in decisions.yaml using ruamel.yaml,
    validating against decisions.schema.json before writing atomically under a lock.
    """
    clean_entry = _to_json_compatible(entry)
    _validate_decision_entry(clean_entry)

    p = _validate_raw_yaml_path(path, label="Decisions Config")
    assert_decision_target_not_protected(
        p,
        label="Decisions Config",
        allow_dir_target=False,
        protected_paths=protected_paths,
        protected_dirs=protected_dirs,
        db_path=db_path,
        workspace_root=workspace_root,
        assets_path=assets_path,
        config_dirs=config_dirs,
    )
    rt_yaml = YAML(typ="rt")
    rt_yaml.preserve_quotes = True
    rt_yaml.indent(mapping=2, sequence=4, offset=2)

    lock_cm = (
        locked_yaml_target(
            p,
            label="Decisions Config",
            pfh=pfh,
            is_dir=False,
            unlink_if_created_on_error=True,
        )
        if hold_lock
        else nullcontext(p)
    )
    with lock_cm as target_p:
        data: Any = None
        if os.path.lexists(str(target_p)):
            raw_text = _read_regular_yaml_bytes_safe(
                target_p,
                label="Decisions Config",
                pfh=pfh,
            ).decode("utf-8")
            if raw_text.strip():
                safe_obj = _SAFE_YAML.load(raw_text)
                if safe_obj is not None and not isinstance(safe_obj, dict):
                    raise ValueError("decisions.yaml root must be a mapping/object.")
                if isinstance(safe_obj, dict) and safe_obj:
                    if "assets" in safe_obj or "decisions" not in safe_obj:
                        raise ValueError(
                            f"Refusing to overwrite non-decisions YAML file '{target_p.name}' "
                            "(missing required 'decisions' key)."
                        )
                    if not isinstance(safe_obj["decisions"], list):
                        raise ValueError("decisions.yaml 'decisions' field must be a list.")
                data = rt_yaml.load(raw_text)

        if data is None:
            data = {"version": "v2", "decisions": []}
        if not isinstance(data, dict):
            raise ValueError("decisions.yaml root must be a mapping/object.")
        if "version" not in data:
            data["version"] = "v2"
        if "decisions" not in data or data["decisions"] is None:
            data["decisions"] = []
        if not isinstance(data["decisions"], list):
            raise ValueError("decisions.yaml 'decisions' field must be a list.")

        decisions_list = data["decisions"]
        entry_id = str(clean_entry["id"]).strip()
        entry_id_key = entry_id.lower()
        replaced = False
        for idx, existing in enumerate(decisions_list):
            if isinstance(existing, dict) and str(existing.get("id", "")).strip().lower() == entry_id_key:
                _update_commented_mapping_in_place(existing, clean_entry)
                replaced = True
                break
        if not replaced:
            decisions_list.append(clean_entry)

        _validate_against_schema(dict(data), "decisions.schema.json", "Decisions config")

        buf = io.StringIO()
        rt_yaml.dump(data, buf)
        atomic_write_yaml_bytes(
            target_p,
            buf.getvalue().encode("utf-8"),
            label="Decisions Config",
            pfh=pfh,
        )

    return clean_entry


def upsert_decision_in_directory(
    dir_path: Union[Path, str],
    entry: Dict[str, Any],
    *,
    pfh: Optional[Any] = None,
    hold_lock: bool = True,
    protected_paths: Sequence[Optional[Union[Path, str]]] = (),
    protected_dirs: Sequence[Optional[Union[Path, str]]] = (),
    db_path: Optional[Union[Path, str]] = None,
    workspace_root: Optional[Union[Path, str]] = None,
    assets_path: Optional[Union[Path, str]] = None,
    config_dirs: Sequence[Optional[Union[Path, str]]] = (),
) -> Tuple[Path, Dict[str, Any]]:
    """
    Upsert a single decision entry inside a `decisions.d/` GitOps overlay directory.

    - Acquires `<dir_path>/.vpp.lock` when ``hold_lock=True``.
    - Scans existing fragments fail-closed:
      * If `decision_id` appears in >1 fragments, raises `ValueError`.
      * If `decision_id` appears in 1 existing fragment, updates it in-place via
        ``upsert_decision(..., hold_lock=False)``.
      * Otherwise writes ``<safe_decision_id>.yaml`` via ``write_decision_fragment``
        (or updates in-place if a regular file with that exact filename already exists with
        sibling entries, avoiding data loss).
    """
    raw_dir = _validate_raw_yaml_path(dir_path, label="Decisions Config directory")
    assert_decision_target_not_protected(
        raw_dir,
        label="Decisions Config directory",
        allow_dir_target=True,
        require_dir_target=True,
        protected_paths=protected_paths,
        protected_dirs=protected_dirs,
        db_path=db_path,
        workspace_root=workspace_root,
        assets_path=assets_path,
        config_dirs=config_dirs,
    )
    prepared = _prepare_decision_entry(entry, generate_id_if_omitted=True)
    entry_id = prepared["id"]
    if not os.path.lexists(str(raw_dir)):
        validate_safe_fragment_id(entry_id)

    lock_cm = (
        locked_yaml_target(
            raw_dir,
            label="Decisions Config directory",
            pfh=pfh,
            is_dir=True,
            unlink_if_created_on_error=True,
        )
        if hold_lock
        else nullcontext(raw_dir)
    )
    with lock_cm as target_dir:
        target_dir = Path(target_dir)
        _check_no_symlinks_or_loops(target_dir, label="Decisions Config directory")
        if not os.path.lexists(str(target_dir)):
            if pfh is not None:
                checked_lock = Path(
                    pfh.ensure_writable_file(
                        target_dir / ".vpp.lock",
                        label="Decisions Config directory",
                        create_parents=True,
                        overwrite=True,
                        log=False,
                    )
                )
                target_dir = checked_lock.parent
            else:
                target_dir = ensure_safe_dir_non_pfh(
                    target_dir,
                    label="Decisions Config directory",
                    dir_mode=0o700,
                )
        else:
            st_dir = os.lstat(target_dir)
            if stat.S_ISLNK(st_dir.st_mode):
                raise ValueError(f"Refusing symlink Decisions Config directory: {target_dir}")
            if not stat.S_ISDIR(st_dir.st_mode):
                raise ValueError(f"Expected directory for Decisions Config directory: {target_dir}")

        frag_target, found_existing = _resolve_directory_decision_target(
            target_dir,
            entry_id,
            pfh=pfh,
        )
        if found_existing or os.path.lexists(str(frag_target)):
            saved = upsert_decision(
                frag_target,
                prepared,
                pfh=pfh,
                hold_lock=False,
                protected_paths=protected_paths,
                protected_dirs=protected_dirs,
                db_path=db_path,
                workspace_root=workspace_root,
                assets_path=assets_path,
                config_dirs=config_dirs,
            )
            return frag_target, saved

        written_path, saved_entry, _ = write_decision_fragment(
            None,
            prepared,
            fragment_dir=target_dir,
            pfh=pfh,
            overwrite=False,
            hold_lock=False,
            protected_paths=protected_paths,
            protected_dirs=protected_dirs,
            db_path=db_path,
            workspace_root=workspace_root,
            assets_path=assets_path,
            config_dirs=config_dirs,
        )
        return written_path, saved_entry


__all__ = [
    "AssetContext",
    "AssetContextMatcher",
    "AssetRule",
    "DecisionEntry",
    "DecisionEvaluation",
    "DecisionsRegistry",
    "MAX_YAML_OVERLAY_DIR_BYTES",
    "assert_decision_target_not_protected",
    "assert_fragment_target_not_protected",
    "atomic_write_yaml_bytes",
    "collect_cfg_yaml_protected_targets",
    "compute_yaml_target_sha256",
    "discover_yaml_overlay_files",
    "load_cfg_yaml_assets_targets_from_dir",
    "load_cfg_yaml_protected_targets_from_dir",
    "locked_yaml_file",
    "locked_yaml_target",
    "safe_unlink_lockfile_if_unheld",
    "make_deterministic_decision_id",
    "merge_decisions_registries",
    "read_regular_yaml_bytes_safe",
    "render_decision_fragment_yaml",
    "upsert_decision",
    "upsert_decision_in_directory",
    "validate_safe_fragment_id",
    "write_decision_fragment",
]
