# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Shared constants, config types, PFH helpers, and parsers for MCP tool handlers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timezone
import logging
import math
import os
from pathlib import Path
import re
import stat
import threading
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple, Union

from vulnparse_pin.core.diff_engine import evaluate_fail_gate
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.mcp.handlers import _tools_attr
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import list_runs
from vulnparse_pin.utils.http_hardening import safe_finite_nonneg

VALID_MCP_SCOPES: FrozenSet[str] = frozenset({"read", "export", "handoff", "defer", "scan", "triage"})
WRITE_MCP_SCOPES: FrozenSet[str] = frozenset({"export", "handoff", "defer", "scan", "triage"})

_ALLOWED_STATUSES = frozenset({"deferred", "accepted", "mitigated"})
_ALLOWED_PROFILES = frozenset({"default", "bod-26-04"})
_ALLOWED_FAIL_ON = frozenset(
    {"none", "p1", "p2", "kev", "pre-kev", "stale-assumption", "handoff-unverified", "triage-unverified"}
)
_ALLOWED_EXPORT_FORMATS = frozenset({
    "dossier-md",
    "dossier-html",
    "roadmap-md",
    "roadmap-html",
    "remediation-json",
    "remediation-md",
    "handoff-json",
    "csv",
    "json",
})
_ASSUMPTION_KEYS = frozenset({
    "in_kev",
    "max_epss",
    "max_epss_percentile",
    "internet_facing",
    "max_cvss",
})
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PRED_KV_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:==|=|:|<=)\s*(.+?)\s*$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HANDOFF_ID_RE = re.compile(r"^hof_v1_[0-9a-f]{16}$")
_OCC_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_STDOUT_REDIRECT_LOCK = threading.RLock()


def parse_mcp_scopes(
    raw: Optional[Union[str, Iterable[str]]],
    *,
    allow_write: bool,
) -> FrozenSet[str]:
    """
    Parse and validate MCP scope configuration fail-closed.

    When ``raw is None``, defaults to ``{"read"}`` if ``allow_write=False`` or
    ``VALID_MCP_SCOPES`` if ``allow_write=True`` (preserving backward compatibility
    for bare ``--allow-write``). Explicit write scopes require ``allow_write=True``.
    """
    if raw is None:
        return VALID_MCP_SCOPES if allow_write else frozenset({"read"})

    if isinstance(raw, (bytes, bytearray)):
        raise ValueError("mcp_scopes must be a comma-separated string or iterable of scope names.")

    raw_tokens: List[str] = []
    if isinstance(raw, str):
        if not raw.strip():
            raise ValueError("mcp_scopes must not be empty.")
        raw_tokens.extend(raw.split(","))
    elif isinstance(raw, Iterable):
        items = list(raw)
        if not items:
            raise ValueError("mcp_scopes must contain at least one valid scope.")
        for item in items:
            if not isinstance(item, str):
                raise ValueError(f"MCP scope entries must be strings, got {type(item).__name__}.")
            if not item.strip():
                raise ValueError("MCP scope entries must not be empty.")
            raw_tokens.extend(item.split(","))
    else:
        raise ValueError(
            f"mcp_scopes must be a comma-separated string or iterable of scope names, got {type(raw).__name__}."
        )

    parsed: set[str] = set()
    for part in raw_tokens:
        tok = part.strip().lower()
        if not tok:
            raise ValueError("mcp_scopes contains an empty scope token.")
        if tok not in VALID_MCP_SCOPES:
            allowed = ", ".join(sorted(VALID_MCP_SCOPES))
            raise ValueError(f"Unknown MCP scope '{tok}'. Allowed scopes: {allowed}.")
        parsed.add(tok)

    if not parsed:
        raise ValueError("mcp_scopes must contain at least one valid scope.")

    requested_writes = parsed & WRITE_MCP_SCOPES
    if requested_writes and not allow_write:
        blocked = ", ".join(sorted(requested_writes))
        raise ValueError(f"Write MCP scope(s) '{blocked}' require --allow-write.")

    return frozenset(parsed)


def _resolve_hmac_env_value(raw_env: Any, *, field_name: str = "hmac_env") -> Optional[str]:
    """Resolve an optional signing credential from a validated environment variable name."""
    if raw_env is None:
        return None
    if not isinstance(raw_env, str) or not raw_env.strip():
        raise ValueError(f"'{field_name}' must be a non-empty environment variable name.")
    env_name = raw_env.strip()
    if not _ENV_VAR_NAME_RE.fullmatch(env_name):
        raise ValueError(
            f"Invalid '{field_name}': expected an environment variable name matching [A-Za-z_][A-Za-z0-9_]*."
        )
    resolved_val = os.environ.get(env_name, "")
    if not resolved_val:
        raise ValueError(f"Environment variable '{env_name}' referenced by '{field_name}' is not set or empty.")
    return resolved_val


@dataclass(frozen=True)
class McpServerConfig:
    """Configuration for the VulnParse-Pin MCP server."""

    db_path: Path
    allow_write: bool = False
    assets_path: Optional[Path] = None
    decisions_path: Optional[Path] = None
    workspace_root: Optional[Path] = None
    pfh: Optional[PermFileHandler] = None
    portable: bool = False
    forbid_symlinks_read: bool = True
    forbid_symlinks_write: bool = True
    enforce_root_read: Optional[bool] = None
    enforce_root_write: bool = True
    mcp_scopes: Optional[FrozenSet[str]] = None


@dataclass(frozen=True)
class McpToolSpec:
    """Metadata, JSON schema, and handler for an MCP tool."""

    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    write_required: bool = False
    required_scope: str = "read"
    title: Optional[str] = None
    output_schema: Optional[Dict[str, Any]] = None
    annotations: Optional[Dict[str, Any]] = None
    meta: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.required_scope not in VALID_MCP_SCOPES:
            raise ValueError(f"Invalid required_scope '{self.required_scope}' for tool '{self.name}'.")
        if self.required_scope in WRITE_MCP_SCOPES and not self.write_required:
            raise ValueError(
                f"Tool '{self.name}' with write scope '{self.required_scope}' must set write_required=True."
            )
        if self.annotations is not None:
            for hint_key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                if hint_key in self.annotations and not isinstance(self.annotations[hint_key], bool):
                    raise ValueError(
                        f"Tool '{self.name}' annotations.{hint_key} must be a boolean, "
                        f"got {type(self.annotations[hint_key]).__name__}."
                    )
            if "readOnlyHint" in self.annotations and self.annotations["readOnlyHint"] is not (not self.write_required):
                raise ValueError(
                    f"Tool '{self.name}' annotations.readOnlyHint ({self.annotations['readOnlyHint']}) "
                    f"contradicts write_required={self.write_required}."
                )

    def to_mcp_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.title is not None:
            payload["title"] = self.title
        if self.output_schema is not None:
            payload["outputSchema"] = self.output_schema
        if self.annotations is not None:
            payload["annotations"] = self.annotations
        if self.meta is not None:
            payload["_meta"] = self.meta
        return payload


class ToolDisabledError(Exception):
    """Raised when a write-capable tool is invoked without --allow-write."""


def _build_silent_mcp_logger() -> logging.Logger:
    logger = logging.getLogger("vulnparse_pin.mcp")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return logger


class _SilentFeedLogger:
    """Silent LoggerWrapper-compatible logger for read-only MCP feed/enrichment operations."""

    def __init__(self) -> None:
        self._logger = _build_silent_mcp_logger()

    def debug(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self._logger.debug(msg, *args)

    def info(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self._logger.info(msg, *args)

    def warning(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self._logger.warning(msg, *args)

    def error(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self._logger.error(msg, *args)

    def exception(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self._logger.debug(msg, *args)

    def success(self, msg: str, *args: Any, **kwargs: Any) -> None:
        self._logger.info(msg, *args)

    def phase(self, phase: str) -> None:
        self._logger.debug("PHASE %s", phase)

    def print_info(self, msg: str, label: Optional[str] = None) -> None:
        self._logger.info("%s", msg)

    def print_success(self, msg: str, label: Optional[str] = None) -> None:
        self._logger.info("%s", msg)

    def print_warning(self, msg: str, label: Optional[str] = None) -> None:
        self._logger.warning("%s", msg)

    def print_error(self, msg: str, label: Optional[str] = None) -> None:
        self._logger.error("%s", msg)

    def print_debug(self, msg: str, label: Optional[str] = None) -> None:
        self._logger.debug("%s", msg)


def _validate_mcp_config_path(
    path: Path,
    *,
    label: str,
    forbid_symlinks: bool,
    must_not_be_dir: bool = False,
) -> Path:
    expanded = path.expanduser()
    if forbid_symlinks:
        _check_no_symlinks_or_loops(expanded, label=label)
    if must_not_be_dir and os.path.lexists(str(expanded)) and expanded.is_dir():
        raise ValueError(f"{label} must be a file, not a directory: {expanded}")
    return expanded.resolve()


class _ExactTargetPermFileHandler(PermFileHandler):
    """PermFileHandler restricted strictly to startup-configured files and/or overlay directories."""

    def __init__(
        self,
        targets: Sequence[Path],
        *,
        base_pfh: PermFileHandler,
        dir_targets: Sequence[Path] = (),
    ) -> None:
        exact = frozenset(base_pfh.normalize(t) for t in targets)
        exact_dirs = frozenset(base_pfh.normalize(d) for d in dir_targets)
        roots = list(dict.fromkeys([*(p.parent for p in exact), *exact_dirs]))
        super().__init__(
            logger=base_pfh.logger,
            root_dir=roots[0] if roots else None,
            allowed_roots=roots,
            max_log_path_chars=base_pfh.max_log_path_chars,
            hide_home=base_pfh.hide_home,
            forbid_symlinks_read=base_pfh.forbid_symlinks_read,
            forbid_symlinks_write=base_pfh.forbid_symlinks_write,
            enforce_roots_on_read=True,
            enforce_roots_on_write=True,
            file_mode=base_pfh.file_mode,
            dir_mode=base_pfh.dir_mode,
        )
        self._exact_targets = exact
        self._exact_dirs = exact_dirs

    def is_authorized_path(self, path: Any) -> bool:
        norm = self.normalize(path)
        return (
            norm in self._exact_targets
            or norm in self._exact_dirs
            or norm.parent in self._exact_dirs
        )

    def _assert_exact_read_file(self, path: Any, label: str) -> None:
        norm = self.normalize(path)
        if norm in self._exact_targets or norm.parent in self._exact_dirs:
            return
        raise FilePathError(
            f"{label.capitalize()} is not an authorized startup target: "
            f"{self.format_for_log(norm, relativize=False)}"
        )

    def _assert_exact_write_file(self, path: Any, label: str) -> None:
        norm = self.normalize(path)
        if norm in self._exact_targets:
            return
        if norm.parent in self._exact_dirs and (
            norm.name == ".vpp.lock" or norm.suffix.lower() in (".yaml", ".yml")
        ):
            return
        raise FilePathError(
            f"{label.capitalize()} is not an authorized startup target: "
            f"{self.format_for_log(norm, relativize=False)}"
        )

    def _assert_exact_dir(self, path: Any, label: str) -> None:
        norm = self.normalize(path)
        if norm in self._exact_dirs:
            return
        raise FilePathError(
            f"{label.capitalize()} is not an authorized startup directory: "
            f"{self.format_for_log(norm, relativize=False)}"
        )

    def ensure_readable_dir(self, path: Any, *, label: str = "directory", log: bool = True) -> Path:
        self._assert_not_forbidden_symlink(path, label, op="read")
        self._assert_exact_dir(path, label)
        return super().ensure_readable_dir(path, label=label, log=log)

    def ensure_readable_file(self, path: Any, *, label: str = "file", log: bool = True) -> Path:
        self._assert_not_forbidden_symlink(path, label, op="read")
        self._assert_exact_read_file(path, label)
        return super().ensure_readable_file(path, label=label, log=log)

    def ensure_writable_file(
        self,
        path: Any,
        *,
        label: str = "output file",
        create_parents: bool = True,
        overwrite: bool = True,
        log: bool = True,
    ) -> Path:
        self._assert_not_forbidden_symlink(path, label, op="write")
        self._assert_exact_write_file(path, label)
        return super().ensure_writable_file(
            path,
            label=label,
            create_parents=create_parents,
            overwrite=overwrite,
            log=log,
        )


def _make_yaml_target_pfh(path: Path, *, base_pfh: PermFileHandler) -> _ExactTargetPermFileHandler:
    expanded = path.expanduser()
    is_dir_target = False
    if os.path.lexists(str(expanded)):
        st = os.lstat(expanded)
        is_dir_target = stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode)
    elif expanded.name.endswith(".d"):
        is_dir_target = True
    resolved = base_pfh.normalize(expanded)
    if is_dir_target:
        return _ExactTargetPermFileHandler((), dir_targets=(resolved,), base_pfh=base_pfh)
    return _ExactTargetPermFileHandler((resolved,), base_pfh=base_pfh)


def _build_mcp_pfh(config: McpServerConfig) -> PermFileHandler:
    if config.pfh is not None:
        return config.pfh

    forbid_sym = bool(config.forbid_symlinks_read or config.forbid_symlinks_write)
    db_resolved = _validate_mcp_config_path(
        config.db_path, label="DuckDB Workspace", forbid_symlinks=forbid_sym, must_not_be_dir=True
    )
    db_parent = db_resolved.parent
    ws_resolved: Optional[Path] = None
    if config.workspace_root is not None:
        ws_resolved = _validate_mcp_config_path(
            config.workspace_root, label="Workspace Root", forbid_symlinks=forbid_sym
        )
    assets_resolved: Optional[Path] = None
    if config.assets_path is not None:
        assets_resolved = _validate_mcp_config_path(
            config.assets_path, label="Assets Config", forbid_symlinks=forbid_sym, must_not_be_dir=False
        )
    decisions_resolved: Optional[Path] = None
    if config.decisions_path is not None:
        decisions_resolved = _validate_mcp_config_path(
            config.decisions_path, label="Decisions Config", forbid_symlinks=forbid_sym, must_not_be_dir=False
        )

    effective_enforce_read = (
        config.workspace_root is not None
        if config.enforce_root_read is None
        else bool(config.enforce_root_read)
    )

    if ws_resolved is not None:
        dedup_roots: List[Path] = [ws_resolved]
    else:
        roots: List[Path] = [db_parent]
        if assets_resolved is not None:
            roots.append(assets_resolved if assets_resolved.is_dir() else assets_resolved.parent)
        if decisions_resolved is not None:
            roots.append(decisions_resolved if decisions_resolved.is_dir() else decisions_resolved.parent)
        if config.portable:
            roots.append(Path.cwd().resolve())
        dedup_roots = list(dict.fromkeys(roots))

    root_dir = dedup_roots[0]
    return PermFileHandler(
        logger=_build_silent_mcp_logger(),
        root_dir=root_dir,
        allowed_roots=dedup_roots,
        max_log_path_chars=80,
        hide_home=True,
        forbid_symlinks_read=config.forbid_symlinks_read,
        forbid_symlinks_write=config.forbid_symlinks_write,
        enforce_roots_on_read=effective_enforce_read,
        enforce_roots_on_write=config.enforce_root_write,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _resolve_run_id(db: VppDatabase, requested_run_id: Optional[str]) -> Tuple[str, Dict[str, Any], List[Dict[str, Any]]]:
    list_runs_fn = _tools_attr("list_runs", list_runs)
    runs = list_runs_fn(db)
    if not runs:
        raise ValueError("No runs recorded in DuckDB workspace.")
    if requested_run_id is not None and str(requested_run_id).strip():
        target = str(requested_run_id).strip()
        for run in runs:
            if run["run_id"] == target:
                return target, run, runs
        raise ValueError(f"Run '{target}' does not exist in workspace.")
    selected = next((r for r in runs if int(r.get("finding_count") or 0) > 0), runs[0])
    return str(selected["run_id"]), selected, runs


def _parse_bool_strict(value: Any, *, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"true", "1", "yes"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    raise ValueError(f"'{field_name}' must be a boolean.")


def _parse_bounded_float(value: Any, *, field_name: str, low: float, high: float) -> float:
    if isinstance(value, bool):
        raise ValueError(f"'{field_name}' must be a finite number.")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"'{field_name}' must be a finite number.") from exc
    if not math.isfinite(num) or num < low or num > high:
        raise ValueError(f"'{field_name}' must be between {low} and {high}.")
    return num


def _parse_bounded_int(value: Any, *, field_name: str, default: int, low: int, high: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"'{field_name}' must be an integer.")
    if value < low or value > high:
        raise ValueError(f"'{field_name}' must be between {low} and {high}.")
    return value


def _parse_future_iso_expiry(raw_expires: Any) -> Tuple[str, datetime]:
    if not isinstance(raw_expires, str) or not raw_expires.strip():
        raise ValueError("'expires_at' is required and must be a future ISO-8601 date or timestamp.")
    raw = raw_expires.strip()
    now_utc = datetime.now(timezone.utc)
    if _DATE_ONLY_RE.match(raw):
        parsed_date = date.fromisoformat(raw)
        exp_dt = datetime.combine(parsed_date, time(23, 59, 59, 999999), tzinfo=timezone.utc)
        if parsed_date <= now_utc.date():
            raise ValueError(f"'expires_at' ({raw}) must be strictly in the future.")
        return raw, exp_dt
    iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    parsed_dt = datetime.fromisoformat(iso)
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
    if parsed_dt <= now_utc:
        raise ValueError(f"'expires_at' ({raw}) must be strictly in the future.")
    return raw, parsed_dt


def _normalize_assumptions(raw_assumptions: Any) -> Dict[str, Any]:
    """Validate and normalize non-empty falsifiable assumptions into decisions schema shape."""
    if raw_assumptions is None:
        raise ValueError("'assumptions' is required and must be a non-empty object or list of falsifiable assumptions.")

    collected: Dict[str, Any] = {}
    if isinstance(raw_assumptions, dict):
        if not raw_assumptions:
            raise ValueError("'assumptions' object must not be empty.")
        items = list(raw_assumptions.items())
    elif isinstance(raw_assumptions, list):
        if not raw_assumptions:
            raise ValueError("'assumptions' list must not be empty.")
        items = []
        for entry in raw_assumptions:
            if isinstance(entry, dict):
                if "predicate" in entry and "value" in entry:
                    items.append((entry["predicate"], entry["value"]))
                elif "key" in entry and "value" in entry:
                    items.append((entry["key"], entry["value"]))
                elif len(entry) == 1:
                    k, v = next(iter(entry.items()))
                    items.append((k, v))
                else:
                    for k, v in entry.items():
                        items.append((k, v))
            elif isinstance(entry, str):
                match = _PRED_KV_RE.match(entry)
                if not match:
                    raise ValueError(
                        f"Assumption '{entry}' must specify a falsifiable predicate "
                        f"({', '.join(sorted(_ASSUMPTION_KEYS))})."
                    )
                items.append((match.group(1), match.group(2)))
            else:
                raise ValueError("Each item in 'assumptions' must be a predicate object or 'key=value' string.")
    else:
        raise ValueError("'assumptions' must be an object or non-empty list of falsifiable predicates.")

    for raw_key, raw_val in items:
        key = str(raw_key).strip()
        if key not in _ASSUMPTION_KEYS:
            raise ValueError(
                f"Unsupported assumption predicate '{key}'. Allowed: {', '.join(sorted(_ASSUMPTION_KEYS))}."
            )
        if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()):
            raise ValueError(f"Assumption predicate '{key}' must have a non-empty value.")
        if key in ("in_kev", "internet_facing"):
            collected[key] = _parse_bool_strict(raw_val, field_name=key)
        elif key in ("max_epss", "max_epss_percentile"):
            collected[key] = _parse_bounded_float(raw_val, field_name=key, low=0.0, high=1.0)
        elif key == "max_cvss":
            collected[key] = _parse_bounded_float(raw_val, field_name=key, low=0.0, high=10.0)

    if not collected:
        raise ValueError("'assumptions' must contain at least one non-null falsifiable predicate.")
    return collected


_safe_finite_nonneg = safe_finite_nonneg


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return max(0, val)
    try:
        num = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return max(0, int(num))


def _evaluate_fail_gate_compat(report: Any, fail_on: Optional[str]) -> int:
    if fail_on is None:
        return 0
    mode = str(fail_on).strip().lower()
    if mode not in _ALLOWED_FAIL_ON:
        raise ValueError(f"Unknown fail_on '{fail_on}'. Expected one of: {', '.join(sorted(_ALLOWED_FAIL_ON))}")
    eval_gate_fn = _tools_attr("evaluate_fail_gate", evaluate_fail_gate)
    try:
        return int(eval_gate_fn(report, mode))
    except ValueError:
        if mode == "pre-kev":
            esc = getattr(report, "threat_intel_escalated", []) or []
            new_hi = getattr(report, "newly_introduced_high_risk", []) or []
            if any(bool(getattr(i, "pre_kev_flag", False) or getattr(i, "target_pre_kev_flag", False)) for i in esc):
                return 2
            if any(bool(getattr(i, "pre_kev_flag", False)) for i in new_hi):
                return 2
            return 0
        raise


def _read_bounded_bytes(
    fh: Any,
    *,
    max_bytes: int,
    label: str,
    chunk_size: int = 1024 * 1024,
) -> bytes:
    """Read binary stream in bounded chunks, failing closed if max_bytes is exceeded."""
    if max_bytes < 0:
        raise ValueError(f"{label} size limit must be non-negative, got {max_bytes!r}.")
    chunks: List[bytes] = []
    total = 0
    while True:
        remaining = max_bytes - total
        to_read = min(chunk_size, remaining + 1)
        chunk = fh.read(to_read)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise RuntimeError(
                f"{label} exceeds configured size limit ({total} > {max_bytes} bytes)."
            )
        chunks.append(chunk)
    return b"".join(chunks)


_TRIAGE_ID_RE = re.compile(r"^trg_v1_[0-9a-f]{16}$")
_VALID_FORENSIC_VERDICTS = frozenset(
    {"CLEAN_NO_IOC_DETECTED", "SUSPICIOUS_ESCALATE_IR", "INCONCLUSIVE_MISSING_ARTIFACTS"}
)


def _normalize_forensic_evidence_input(raw: Any) -> Optional[Dict[str, Any]]:
    """Validate optional `forensic_evidence` attestation payload fail-closed."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("'forensic_evidence' must be an object when provided.")
    allowed_keys = {"triage_id", "manifest_sha256", "verdict", "verified_at_utc", "bundle_ref"}
    extra = set(raw.keys()) - allowed_keys
    if extra:
        raise ValueError(
            f"'forensic_evidence' contains unsupported field(s): {', '.join(sorted(extra))}."
        )

    raw_tid = raw.get("triage_id")
    if not isinstance(raw_tid, str) or not _TRIAGE_ID_RE.fullmatch(raw_tid.strip()):
        raise ValueError("'forensic_evidence.triage_id' must match '^trg_v1_[0-9a-f]{16}$'.")
    clean_tid = raw_tid.strip()

    raw_sha = raw.get("manifest_sha256")
    if not isinstance(raw_sha, str) or not raw_sha.strip():
        raise ValueError("'forensic_evidence.manifest_sha256' must be a 64-character hex SHA-256 string.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_sha):
        raise ValueError("'forensic_evidence.manifest_sha256' contains forbidden control characters.")
    cleaned_sha = raw_sha.strip()
    if cleaned_sha.lower().startswith("sha256:"):
        cleaned_sha = cleaned_sha[7:]
    cleaned_sha_low = cleaned_sha.lower()
    if not _OCC_SHA256_HEX_RE.fullmatch(cleaned_sha_low):
        raise ValueError("'forensic_evidence.manifest_sha256' must be a 64-character hex SHA-256 string.")

    raw_verdict = raw.get("verdict")
    if not isinstance(raw_verdict, str) or raw_verdict.strip() not in _VALID_FORENSIC_VERDICTS:
        raise ValueError(
            "'forensic_evidence.verdict' must be one of: "
            + ", ".join(sorted(_VALID_FORENSIC_VERDICTS))
            + "."
        )

    out: Dict[str, Any] = {
        "triage_id": clean_tid,
        "manifest_sha256": f"sha256:{cleaned_sha_low}",
        "verdict": raw_verdict.strip(),
    }

    raw_verified = raw.get("verified_at_utc")
    if raw_verified is not None:
        if not isinstance(raw_verified, str) or not raw_verified.strip():
            raise ValueError("'forensic_evidence.verified_at_utc' must be a non-empty string when provided.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_verified):
            raise ValueError("'forensic_evidence.verified_at_utc' contains forbidden control characters.")
        out["verified_at_utc"] = raw_verified.strip()

    raw_ref = raw.get("bundle_ref")
    if raw_ref is not None:
        if not isinstance(raw_ref, str) or not raw_ref.strip():
            raise ValueError("'forensic_evidence.bundle_ref' must be a non-empty string when provided.")
        if len(raw_ref.strip()) > 512:
            raise ValueError("'forensic_evidence.bundle_ref' exceeds 512 characters.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_ref):
            raise ValueError("'forensic_evidence.bundle_ref' contains forbidden control characters.")
        out["bundle_ref"] = raw_ref.strip()

    return out


def _tool_result(text: str, structured: Dict[str, Any], *, is_error: bool = False) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": is_error,
    }
