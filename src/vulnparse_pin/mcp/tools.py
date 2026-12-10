# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Read-only and opt-in write MCP tool definitions and handlers for VulnParse-Pin."""

from __future__ import annotations

from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from hashlib import sha256
import json
import logging
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

import duckdb
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError
from ruamel.yaml import YAMLError

from vulnparse_pin import __version__
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    make_deterministic_decision_id,
    merge_decisions_registries,
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import ConfigProjector, RuntimeConfigBundle
from vulnparse_pin.core.config_source import ConfigFileSet, ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.deferral_tx import DeferralTxRequest, execute_transactional_deferral
from vulnparse_pin.core.diff_engine import DiffEngine, evaluate_fail_gate
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.mcp.ui_app import WORKBENCH_RESOURCE_URI
from vulnparse_pin.storage.db import VppDatabase, _check_no_symlinks_or_loops, _validate_duckdb_paths
from vulnparse_pin.storage.repositories import (
    _table_columns,
    _table_exists,
    delete_run,
    ensure_run,
    get_finding_detail,
    get_run_summary_counts,
    get_shadow_assets,
    list_runs,
    query_findings_page,
    query_remediation_actions,
)
from vulnparse_pin.utils.http_hardening import safe_finite_nonneg
from vulnparse_pin.utils.runmanifest import verify_runmanifest_file

_ALLOWED_STATUSES = frozenset({"deferred", "accepted", "mitigated"})
_ALLOWED_PROFILES = frozenset({"default", "bod-26-04"})
_ALLOWED_FAIL_ON = frozenset({"none", "p1", "p2", "kev", "pre-kev", "stale-assumption"})
_ALLOWED_EXPORT_FORMATS = frozenset({
    "dossier-md",
    "dossier-html",
    "roadmap-md",
    "roadmap-html",
    "remediation-json",
    "remediation-md",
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


@dataclass(frozen=True)
class McpToolSpec:
    """Metadata, JSON schema, and handler for an MCP tool."""

    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    write_required: bool = False
    meta: Optional[Dict[str, Any]] = None

    def to_mcp_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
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


def _validate_mcp_config_path(path: Path, *, label: str, forbid_symlinks: bool, must_not_be_dir: bool = False) -> Path:
    expanded = path.expanduser()
    if forbid_symlinks:
        _check_no_symlinks_or_loops(expanded, label=label)
    if must_not_be_dir and os.path.lexists(str(expanded)) and expanded.is_dir():
        raise ValueError(f"{label} must be a file, not a directory: {expanded}")
    return expanded.resolve()


class _ExactTargetPermFileHandler(PermFileHandler):
    """PermFileHandler restricted strictly to an exact set of startup-configured file paths."""

    def __init__(self, targets: Sequence[Path], *, base_pfh: PermFileHandler) -> None:
        exact = frozenset(Path(t).expanduser().resolve() for t in targets)
        parents = list(dict.fromkeys(p.parent for p in exact))
        super().__init__(
            logger=base_pfh.logger,
            root_dir=parents[0] if parents else None,
            allowed_roots=parents,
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

    def _assert_exact_target(self, path: Any, label: str) -> None:
        norm = self.normalize(path)
        if norm not in self._exact_targets:
            raise FilePathError(
                f"{label.capitalize()} is not an authorized startup target: "
                f"{self.format_for_log(norm, relativize=False)}"
            )

    def ensure_readable_file(self, path: Any, *, label: str = "file", log: bool = True) -> Path:
        self._assert_not_forbidden_symlink(path, label, op="read")
        self._assert_exact_target(path, label)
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
        self._assert_exact_target(path, label)
        return super().ensure_writable_file(
            path,
            label=label,
            create_parents=create_parents,
            overwrite=overwrite,
            log=log,
        )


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
            config.assets_path, label="Assets Config", forbid_symlinks=forbid_sym, must_not_be_dir=True
        )
    decisions_resolved: Optional[Path] = None
    if config.decisions_path is not None:
        decisions_resolved = _validate_mcp_config_path(
            config.decisions_path, label="Decisions Config", forbid_symlinks=forbid_sym, must_not_be_dir=True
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
            roots.append(assets_resolved.parent)
        if decisions_resolved is not None:
            roots.append(decisions_resolved.parent)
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
    runs = list_runs(db)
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


def _normalize_simulation_payload(raw: Dict[str, Any], action_ids: Sequence[str]) -> Dict[str, Any]:
    """Ensure simulation result exposes both RemediationPass nested metrics and flat convenience keys."""
    before = raw.get("before") if isinstance(raw.get("before"), dict) else {}
    after = raw.get("after") if isinstance(raw.get("after"), dict) else {}
    delta = raw.get("delta") if isinstance(raw.get("delta"), dict) else {}

    before_risk = _safe_finite_nonneg(
        raw["total_risk_before"]
        if "total_risk_before" in raw
        else before.get("total_operational_risk", 0.0)
    )
    after_risk = _safe_finite_nonneg(
        raw["simulated_risk_after"]
        if "simulated_risk_after" in raw
        else after.get("total_operational_risk", 0.0)
    )
    if "risk_reduced" in raw:
        risk_reduced = _safe_finite_nonneg(raw.get("risk_reduced"))
    elif "total_operational_risk" in delta:
        risk_reduced = _safe_finite_nonneg(delta.get("total_operational_risk"))
    else:
        risk_reduced = max(0.0, before_risk - after_risk)

    findings_resolved = _safe_int(
        raw["findings_resolved"]
        if "findings_resolved" in raw
        else delta.get("finding_count", 0)
    )
    kev_resolved = _safe_int(
        raw["kev_resolved"]
        if "kev_resolved" in raw
        else delta.get("kev_count", 0)
    )
    pre_kev_resolved = _safe_int(
        raw["pre_kev_resolved"]
        if "pre_kev_resolved" in raw
        else delta.get("pre_kev_count", 0)
    )
    p1_resolved = _safe_int(
        raw["p1_resolved"]
        if "p1_resolved" in raw
        else delta.get("p1_count", 0)
    )
    fallback_pct = (risk_reduced / before_risk * 100.0) if before_risk > 0.0 else 0.0
    raw_pct = raw.get("risk_reduction_pct")
    if raw_pct is not None and not isinstance(raw_pct, bool):
        try:
            pct_val = float(raw_pct)
            pct = max(0.0, pct_val) if math.isfinite(pct_val) else fallback_pct
        except (TypeError, ValueError):
            pct = fallback_pct
    else:
        pct = fallback_pct

    normalized = dict(raw)
    normalized.setdefault("before", before or {"total_operational_risk": round(before_risk, 4)})
    normalized.setdefault("after", after or {"total_operational_risk": round(after_risk, 4)})
    normalized.setdefault(
        "delta",
        delta
        or {
            "finding_count": findings_resolved,
            "kev_count": kev_resolved,
            "p1_count": p1_resolved,
            "pre_kev_count": pre_kev_resolved,
            "total_operational_risk": round(risk_reduced, 4),
        },
    )
    if "matched_action_ids" in raw and isinstance(raw["matched_action_ids"], list):
        normalized["action_ids"] = list(raw["matched_action_ids"])
    elif "action_ids" in raw and isinstance(raw["action_ids"], list):
        normalized["action_ids"] = list(raw["action_ids"])
    else:
        normalized["action_ids"] = list(action_ids)
    normalized["total_risk_before"] = round(before_risk, 4)
    normalized["simulated_risk_after"] = round(after_risk, 4)
    normalized["risk_reduced"] = round(risk_reduced, 4)
    normalized["risk_reduction_pct"] = round(pct, 2)
    normalized["findings_resolved"] = findings_resolved
    normalized["kev_resolved"] = kev_resolved
    normalized["pre_kev_resolved"] = pre_kev_resolved
    normalized["p1_resolved"] = p1_resolved
    return normalized


def _simulate_remediation_fallback(
    db: VppDatabase,
    run_id: str,
    action_ids: Sequence[str],
) -> Dict[str, Any]:
    """Read-only DuckDB counterfactual fallback when RemediationPass is not yet loaded."""
    conn = db.conn
    rid = str(run_id)
    run_exists = conn.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [rid]).fetchone()
    if run_exists is None:
        f_exists = conn.execute("SELECT 1 FROM findings WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if f_exists is None:
            raise ValueError(f"Run '{rid}' does not exist in workspace.")

    clean_ids: List[str] = []
    seen_ids: set[str] = set()
    for aid in action_ids or ():
        s = str(aid).strip()
        if s and s not in seen_ids:
            seen_ids.add(s)
            clean_ids.append(s)

    snap_cols = _table_columns(conn, "enrichment_snapshots")
    has_pre_kev = "pre_kev_flag" in snap_cols
    fc_pre_kev_sql = "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE)) AS any_pre_kev" if has_pre_kev else "FALSE AS any_pre_kev"
    e_pre_kev_sql = (
        "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.any_pre_kev, FALSE)) AS pre_kev_flag"
        if has_pre_kev
        else "FALSE AS pre_kev_flag"
    )

    score_rows = conn.execute(
        f"""
        WITH fc_agg AS (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS any_in_kev,
                {fc_pre_kev_sql}
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.finding_id
        )
        SELECT
            f.finding_id,
            COALESCE(s.operational_score, 0.0) AS op_score,
            (
                COALESCE(e.in_kev, FALSE)
                OR COALESCE(fc_agg.any_in_kev, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
            ) AS in_kev,
            {e_pre_kev_sql},
            COALESCE(td.priority_tier, '') AS priority_tier
        FROM findings f
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e
            ON e.run_id = f.run_id
           AND UPPER(e.cve_id) = COALESCE(
               UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
               UPPER(f.primary_cve)
           )
        LEFT JOIN fc_agg ON fc_agg.finding_id = f.finding_id
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        WHERE f.run_id = ?
          AND LOWER(TRIM(COALESCE(td.decision_status, 'active'))) NOT IN (
              'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted'
          )
        """,
        [rid, rid],
    ).fetchall()

    active_fids = {str(r[0]) for r in score_rows}
    total_risk_before = sum(_safe_finite_nonneg(r[1]) for r in score_rows)
    has_actions_table = _table_exists(conn, "remediation_actions")
    has_links_table = _table_exists(conn, "remediation_action_findings")
    matched_ids: List[str] = []
    unknown_ids: List[str] = list(clean_ids)
    resolved_fids: set[str] = set()
    chunk_size = 500
    if clean_ids and has_actions_table:
        known_set: set[str] = set()
        for idx in range(0, len(clean_ids), chunk_size):
            batch = clean_ids[idx : idx + chunk_size]
            placeholders = ", ".join(["?"] * len(batch))
            found_rows = conn.execute(
                f"SELECT action_id FROM remediation_actions WHERE run_id = ? AND action_id IN ({placeholders})",
                [rid, *batch],
            ).fetchall()
            known_set.update(str(r[0]) for r in found_rows if r and r[0])
        matched_ids = [aid for aid in clean_ids if aid in known_set]
        unknown_ids = [aid for aid in clean_ids if aid not in known_set]
        if matched_ids and has_links_table:
            for idx in range(0, len(matched_ids), chunk_size):
                batch = matched_ids[idx : idx + chunk_size]
                placeholders = ", ".join(["?"] * len(batch))
                link_rows = conn.execute(
                    f"""
                    SELECT DISTINCT finding_id
                    FROM remediation_action_findings
                    WHERE run_id = ? AND action_id IN ({placeholders})
                    """,
                    [rid, *batch],
                ).fetchall()
                resolved_fids.update(str(r[0]) for r in link_rows if r and r[0])
            resolved_fids &= active_fids

    risk_reduced = 0.0
    kev_resolved = 0
    pre_kev_resolved = 0
    p1_resolved = 0
    kev_before = 0
    pre_kev_before = 0
    p1_before = 0
    for fid, op_score, in_kev, pre_kev_flag, tier in score_rows:
        score_val = _safe_finite_nonneg(op_score)
        if in_kev:
            kev_before += 1
        if pre_kev_flag:
            pre_kev_before += 1
        if str(tier).upper() in ("P1", "P1B"):
            p1_before += 1
        if str(fid) in resolved_fids:
            risk_reduced += score_val
            if in_kev:
                kev_resolved += 1
            if pre_kev_flag:
                pre_kev_resolved += 1
            if str(tier).upper() in ("P1", "P1B"):
                p1_resolved += 1

    risk_after = max(0.0, total_risk_before - risk_reduced)
    pct = (risk_reduced / total_risk_before * 100.0) if total_risk_before > 0.0 else 0.0
    before_dict = {
        "finding_count": len(score_rows),
        "kev_count": kev_before,
        "p1_count": p1_before,
        "pre_kev_count": pre_kev_before,
        "total_operational_risk": round(total_risk_before, 4),
    }
    after_dict = {
        "finding_count": max(0, len(score_rows) - len(resolved_fids)),
        "kev_count": max(0, kev_before - kev_resolved),
        "p1_count": max(0, p1_before - p1_resolved),
        "pre_kev_count": max(0, pre_kev_before - pre_kev_resolved),
        "total_operational_risk": round(risk_after, 4),
    }
    delta_dict = {
        "finding_count": len(resolved_fids),
        "kev_count": kev_resolved,
        "p1_count": p1_resolved,
        "pre_kev_count": pre_kev_resolved,
        "total_operational_risk": round(risk_reduced, 4),
    }
    return _normalize_simulation_payload(
        {
            "run_id": rid,
            "before": before_dict,
            "after": after_dict,
            "delta": delta_dict,
            "risk_reduction_pct": round(pct, 2),
            "matched_action_ids": matched_ids,
            "unknown_action_ids": unknown_ids,
            "resolved_finding_ids": sorted(resolved_fids),
        },
        matched_ids,
    )


def _invoke_simulate_remediation(
    db: VppDatabase,
    run_id: str,
    action_ids: Optional[Sequence[str]] = None,
    *,
    top_n: Optional[int] = None,
    action_types: Optional[Sequence[str]] = None,
    target_filter: Optional[str] = None,
    goal: Optional[str] = None,
    target_risk_pct: Optional[float] = None,
) -> Dict[str, Any]:
    has_extra_selectors = any(
        v is not None for v in (top_n, action_types, target_filter, goal, target_risk_pct)
    )
    try:
        from vulnparse_pin.core.passes.Remediation.remediation_pass import simulate_remediation
    except ImportError:
        if has_extra_selectors:
            raise RuntimeError("Remediation@1.0 selector simulation unavailable in fallback mode.")
        return _simulate_remediation_fallback(db, run_id, list(action_ids or ()))
    if not has_extra_selectors:
        raw = dict(simulate_remediation(db, run_id, list(action_ids or ())))
    else:
        raw = dict(
            simulate_remediation(
                db,
                run_id,
                list(action_ids) if action_ids is not None else None,
                top_n=top_n,
                action_types=list(action_types) if action_types is not None else None,
                target_filter=target_filter,
                goal=goal,
                target_risk_pct=target_risk_pct,
            )
        )
    return _normalize_simulation_payload(raw, list(action_ids or ()))


def _evaluate_fail_gate_compat(report: Any, fail_on: Optional[str]) -> int:
    if fail_on is None:
        return 0
    mode = str(fail_on).strip().lower()
    if mode not in _ALLOWED_FAIL_ON:
        raise ValueError(f"Unknown fail_on '{fail_on}'. Expected one of: {', '.join(sorted(_ALLOWED_FAIL_ON))}")
    try:
        return int(evaluate_fail_gate(report, mode))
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


def _tool_result(text: str, structured: Dict[str, Any], *, is_error: bool = False) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": is_error,
    }


class McpToolDispatcher:
    """Executes VulnParse-Pin MCP tools with read-only defaults and PFH confinement."""

    def __init__(self, config: McpServerConfig) -> None:
        self.config = config
        self.pfh = _build_mcp_pfh(config)
        db_resolved = config.db_path.expanduser().resolve()
        self._db_pfh: PermFileHandler = _ExactTargetPermFileHandler(
            [db_resolved, Path(f"{db_resolved}.wal")],
            base_pfh=self.pfh,
        )
        self._assets_pfh: Optional[_ExactTargetPermFileHandler] = (
            _ExactTargetPermFileHandler([config.assets_path.expanduser().resolve()], base_pfh=self.pfh)
            if config.assets_path is not None
            else None
        )
        self._decisions_pfh: Optional[_ExactTargetPermFileHandler] = (
            _ExactTargetPermFileHandler([config.decisions_path.expanduser().resolve()], base_pfh=self.pfh)
            if config.decisions_path is not None
            else None
        )
        self._exec_lock = threading.RLock()
        self._tools: Dict[str, McpToolSpec] = {}
        self._validators: Dict[str, Draft202012Validator] = {}
        self._register_tools()
        for tname, tspec in self._tools.items():
            self._validators[tname] = Draft202012Validator(tspec.input_schema)

    def _pfh_for_assets(self, path: Path) -> PermFileHandler:
        if self._assets_pfh is not None and self._assets_pfh.normalize(path) in self._assets_pfh._exact_targets:
            return self._assets_pfh
        return self.pfh

    def _pfh_for_decisions(self, path: Path) -> PermFileHandler:
        if self._decisions_pfh is not None and self._decisions_pfh.normalize(path) in self._decisions_pfh._exact_targets:
            return self._decisions_pfh
        return self.pfh

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            spec.to_mcp_dict()
            for spec in self._tools.values()
            if self.config.allow_write or not spec.write_required
        ]

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        spec = self._tools.get(name)
        if spec is None or (spec.write_required and not self.config.allow_write):
            raise ToolDisabledError(
                f"Tool '{name}' is unavailable"
                + (" (--allow-write is disabled)." if spec is not None else ".")
            )
        if arguments is None:
            args: Dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            return _tool_result("Error: 'arguments' must be a JSON object.", {"error": "'arguments' must be a JSON object."}, is_error=True)

        with self._exec_lock:
            with redirect_stdout(sys.stderr):
                try:
                    validator = self._validators.get(name)
                    if validator is not None:
                        try:
                            validator.validate(args)
                        except JsonSchemaValidationError as exc:
                            loc = "/".join(str(p) for p in exc.path) if exc.path else "<root>"
                            raise ValueError(f"Invalid arguments at {loc}: {exc.message}") from exc
                    return spec.handler(args)
                except (
                    ValueError,
                    FilePathError,
                    FilePermissionError,
                    FileNotFoundError,
                    OSError,
                    duckdb.Error,
                    RuntimeError,
                    VppError,
                    YAMLError,
                ) as exc:
                    return _tool_result(f"Error: {exc}", {"error": str(exc)}, is_error=True)

    def _resolve_active_config_bundle_and_paths(self) -> Tuple[RuntimeConfigBundle, AppPaths]:
        """Resolve active workspace/user config bundle (matching Phase 1 F-05)."""
        base = (
            self.config.workspace_root.expanduser().resolve()
            if self.config.workspace_root is not None
            else self.config.db_path.expanduser().resolve().parent
        )
        workspace_triplet = (
            base / "config.yaml",
            base / "scoring.json",
            base / "tn_triage.json",
        )
        if any(os.path.lexists(str(p)) for p in workspace_triplet):
            paths = AppPaths(
                portable=True,
                base_dir=base,
                config_dir=base,
                data_dir=base,
                cache_dir=base,
                log_dir=base,
                output_dir=base,
                nvd_dir=base,
                nvd_feeds_dir=base,
                kev_dir=base,
                epss_dir=base,
                exploitdb_dir=base,
            )
        else:
            paths = AppPaths.resolve(portable=self.config.portable)

        files = ConfigFileSet(
            global_yaml=paths.config_path_yaml(),
            scoring_json=paths.config_path_scoring(),
            topn_json=paths.config_path_topn(),
        )
        triplet = (files.global_yaml, files.scoring_json, files.topn_json)
        present = [p for p in triplet if os.path.lexists(str(p))]
        if not present:
            return ConfigProjector.load_packaged_default_bundle(), paths

        missing = [p.name for p in triplet if not os.path.lexists(str(p))]
        if missing:
            raise RuntimeError(
                f"Incomplete workspace config in {paths.config_dir}: missing {', '.join(missing)}."
            )

        cfg_pfh = PermFileHandler(
            logger=_build_silent_mcp_logger(),
            root_dir=paths.config_dir.resolve(),
            allowed_roots=[paths.config_dir.resolve()],
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_roots_on_read=True,
            enforce_roots_on_write=True,
            file_mode=self.pfh.file_mode,
            dir_mode=self.pfh.dir_mode,
        )
        tmp_ctx = RunContext(paths=paths, pfh=cfg_pfh, logger=_build_silent_mcp_logger())
        raw_payloads = ConfigSource.read_payloads(tmp_ctx, files)
        validation = ConfigValidator.validate(tmp_ctx, raw_payloads)
        return ConfigProjector.project(validation), paths

    def _open_db_ro(self) -> VppDatabase:
        db_path = self.config.db_path.expanduser()
        _validate_duckdb_paths(db_path)
        checked = self._db_pfh.ensure_readable_file(db_path, label="DuckDB Workspace", log=False)
        return VppDatabase(checked, read_only=True)

    def _open_db_rw(self) -> VppDatabase:
        db_path = self.config.db_path.expanduser()
        _validate_duckdb_paths(db_path)
        checked = self._db_pfh.ensure_writable_file(
            db_path, label="DuckDB Workspace", create_parents=True, overwrite=True, log=False
        )
        return VppDatabase(checked, read_only=False)

    def _default_config_dir(self) -> Path:
        if self.config.workspace_root is not None:
            return Path(self.config.workspace_root).expanduser()
        return Path(self.config.db_path).expanduser().parent

    def _resolve_default_decisions_path(self) -> Path:
        if self.config.decisions_path is not None:
            return Path(self.config.decisions_path).expanduser()
        return self._default_config_dir() / "decisions.yaml"

    def _resolve_existing_decisions_path(self) -> Optional[Path]:
        if self.config.decisions_path is not None:
            candidate = Path(self.config.decisions_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        if self.config.workspace_root is not None:
            candidate = Path(self.config.workspace_root).expanduser() / "decisions.yaml"
            return candidate if os.path.lexists(str(candidate)) else None
        return None

    def _resolve_existing_assets_path(self) -> Optional[Path]:
        if self.config.assets_path is not None:
            candidate = Path(self.config.assets_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        if self.config.workspace_root is not None:
            candidate = Path(self.config.workspace_root).expanduser() / "assets.yaml"
            return candidate if os.path.lexists(str(candidate)) else None
        return None

    def _load_effective_decisions_registry(
        self,
        *,
        decisions_file: Optional[Path] = None,
        asset_matcher: Optional[AssetContextMatcher] = None,
    ) -> Optional[DecisionsRegistry]:
        """Load decisions.yaml (when present) merged with inline assets.yaml waivers."""
        file_reg: Optional[DecisionsRegistry] = None
        raw_dec = decisions_file if decisions_file is not None else self._resolve_existing_decisions_path()
        if raw_dec is not None and os.path.lexists(str(raw_dec)):
            dec_pfh = self._pfh_for_decisions(raw_dec)
            checked_dec = dec_pfh.ensure_readable_file(raw_dec, label="Decisions Config")
            file_reg = DecisionsRegistry.from_file(checked_dec, pfh=dec_pfh)

        inline_reg: Optional[DecisionsRegistry] = None
        if asset_matcher is not None:
            if asset_matcher.inline_decisions:
                inline_reg = asset_matcher.inline_decisions_registry()
        else:
            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None and os.path.lexists(str(raw_assets)):
                assets_pfh = self._pfh_for_assets(raw_assets)
                assets_file = assets_pfh.ensure_readable_file(raw_assets, label="Assets Config")
                matcher = AssetContextMatcher.from_file(assets_file, pfh=assets_pfh)
                if matcher.inline_decisions:
                    inline_reg = matcher.inline_decisions_registry()

        return merge_decisions_registries(file_reg, inline_reg)

    def _copy_file_to_temp_secure(
        self,
        src_path: Path,
        dst_path: Path,
        *,
        label: str,
        pfh: Optional[PermFileHandler] = None,
    ) -> None:
        active_pfh = pfh if pfh is not None else self.pfh
        with active_pfh.open_for_read(src_path, mode="rb", label=label, log=False) as src:
            dst_fd = os.open(
                str(dst_path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            fd_owned = True
            try:
                dst_fh = os.fdopen(dst_fd, "wb")
                fd_owned = False
                with dst_fh:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        dst_fh.write(chunk)
            except Exception:
                if fd_owned:
                    try:
                        os.close(dst_fd)
                    except OSError:
                        pass
                raise

    # ------------------------------------------------------------------
    # Read-only tool handlers
    # ------------------------------------------------------------------

    def _handle_run_overview(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        with self._open_db_ro() as db:
            run_id, run_meta, runs = _resolve_run_id(db, req_run)
            summary = get_run_summary_counts(db, run_id)
            actions = query_remediation_actions(db, run_id, limit=10)
            pre_kev_rows, pre_kev_total = query_findings_page(db, run_id, pre_kev=True, limit=20, offset=0)
            shadow_assets = get_shadow_assets(db, run_id)

        structured = {
            "run_id": run_id,
            "run_meta": run_meta,
            "summary": summary,
            "top_remediation_actions": actions,
            "pre_kev_findings": pre_kev_rows,
            "pre_kev_total": pre_kev_total,
            "shadow_assets": shadow_assets[:20],
            "available_runs": [
                {
                    "run_id": r["run_id"],
                    "created_at_utc": r.get("created_at_utc"),
                    "profile": r.get("profile"),
                    "finding_count": r.get("finding_count", 0),
                }
                for r in runs
            ],
        }
        tiers = summary.get("by_priority_tier", {})
        text = (
            f"Run '{run_id}' (profile={run_meta.get('profile') or 'default'}): "
            f"{summary['total_findings']} findings across {summary['total_assets']} assets "
            f"(P1={tiers.get('P1', 0)}, P1B={tiers.get('P1B', 0)}, P2={tiers.get('P2', 0)}, "
            f"KEV={summary['kev_findings']}, Pre-KEV={summary['pre_kev_findings']}, "
            f"Shadow={summary['shadow_assets']}, RemediationActions={summary['remediation_action_count']})."
        )
        return _tool_result(text, structured)

    def _handle_query_findings(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        priority = args.get("priority")
        track = args.get("track")
        in_kev = args.get("in_kev")
        pre_kev = args.get("pre_kev")
        unmatched_shadow = args.get("unmatched_shadow")
        decision_status = args.get("decision_status")
        if in_kev is not None and not isinstance(in_kev, bool):
            raise ValueError("'in_kev' must be a boolean.")
        if pre_kev is not None and not isinstance(pre_kev, bool):
            raise ValueError("'pre_kev' must be a boolean.")
        if unmatched_shadow is not None and not isinstance(unmatched_shadow, bool):
            raise ValueError("'unmatched_shadow' must be a boolean.")
        if decision_status is not None:
            if not isinstance(decision_status, str) or not decision_status.strip():
                raise ValueError("'decision_status' must be a non-empty string.")
            decision_status = decision_status.strip().lower()
        search = args.get("search")
        limit = _parse_bounded_int(args.get("limit"), field_name="limit", default=50, low=1, high=500)
        offset = _parse_bounded_int(args.get("offset"), field_name="offset", default=0, low=0, high=1_000_000)

        inv_status: Optional[str] = None
        if unmatched_shadow is True:
            inv_status = "unmatched_shadow"
        elif unmatched_shadow is False:
            inv_status = "matched"

        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            rows, total = query_findings_page(
                db,
                run_id,
                priority_tier=str(priority) if priority is not None else None,
                scoring_track=str(track) if track is not None else None,
                in_kev=in_kev,
                pre_kev=pre_kev,
                inventory_status=inv_status,
                decision_status=decision_status,
                search=str(search) if search is not None else None,
                limit=limit,
                offset=offset,
            )
        structured = {
            "run_id": run_id,
            "total": total,
            "limit": limit,
            "offset": offset,
            "findings": rows,
        }
        return _tool_result(
            f"Returned {len(rows)} of {total} finding(s) for run '{run_id}'.",
            structured,
        )

    def _handle_explain_finding(self, args: Dict[str, Any]) -> Dict[str, Any]:
        finding_id = args.get("finding_id")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise ValueError("'finding_id' is required and must be a non-empty string.")
        req_run = args.get("run_id")
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            detail = get_finding_detail(db, run_id, finding_id.strip())
            if detail is None:
                raise ValueError(f"Finding '{finding_id}' was not found in run '{run_id}'.")

        score_trace = dict(detail.get("score_trace") or {})
        ml_aci_block = score_trace.get("ml_aci")
        if not isinstance(ml_aci_block, dict):
            ml_aci_block = {
                "model_id": detail.get("ml_model_id"),
                "confidence": detail.get("ml_confidence"),
                "capabilities": detail.get("ml_capabilities") or {},
                "attributions": detail.get("ml_attributions") or [],
            }
            score_trace["ml_aci"] = ml_aci_block

        pre_kev_block = score_trace.get("pre_kev")
        if not isinstance(pre_kev_block, dict):
            pre_kev_block = {
                "flag": bool(detail.get("pre_kev_flag")),
                "score": detail.get("pre_kev_score"),
                "reasons": detail.get("pre_kev_reasons") or [],
                "epss_delta_7d": detail.get("epss_delta_7d"),
                "epss_delta_30d": detail.get("epss_delta_30d"),
                "epss_slope": detail.get("epss_slope"),
            }
            score_trace["pre_kev"] = pre_kev_block

        assumed = detail.get("assumed_state") if isinstance(detail.get("assumed_state"), dict) else {}
        structured = {
            "run_id": run_id,
            "finding": {
                "finding_id": detail.get("finding_id"),
                "asset_id": detail.get("asset_id"),
                "title": detail.get("title"),
                "primary_cve": detail.get("primary_cve"),
                "cves": detail.get("cves") or [],
                "cwes": detail.get("cwes") or [],
                "scoring_track": detail.get("scoring_track"),
                "operational_score": detail.get("operational_score"),
                "raw_risk_score": detail.get("raw_risk_score"),
                "risk_band": detail.get("risk_band"),
                "in_kev": bool(detail.get("in_kev")),
                "hostname": detail.get("hostname"),
                "ip_address": detail.get("ip_address"),
                "inventory_status": detail.get("inventory_status"),
            },
            "score_trace": score_trace,
            "ssvc": {
                "priority_tier": detail.get("priority_tier"),
                "oal_compat": detail.get("oal_compat"),
                "ssvc_action": detail.get("ssvc_action"),
                "sla_bucket": detail.get("sla_bucket"),
                "sla_days": detail.get("sla_days"),
                "decision_status": detail.get("decision_status"),
                "decision_id": detail.get("decision_id"),
                "ssvc_path": assumed.get("ssvc_path"),
                "rationale_summary": detail.get("rationale_summary"),
                "assumed_state": assumed,
            },
            "ml_aci": {
                "model_id": detail.get("ml_model_id") or ml_aci_block.get("model_id"),
                "confidence": detail.get("ml_confidence") if detail.get("ml_confidence") is not None else ml_aci_block.get("confidence"),
                "capabilities": detail.get("ml_capabilities") or ml_aci_block.get("capabilities") or {},
                "attributions": detail.get("ml_attributions") or ml_aci_block.get("attributions") or [],
            },
            "pre_kev": pre_kev_block,
            "evidence": detail.get("evidence") or [],
            "remediation_actions": detail.get("remediation_actions") or [],
        }
        return _tool_result(
            f"Finding '{finding_id}' ({detail.get('priority_tier') or 'n/a'}, "
            f"score={detail.get('operational_score')}, SSVC={detail.get('ssvc_action') or 'n/a'}).",
            structured,
        )

    def _handle_remediation_plan(self, args: Dict[str, Any]) -> Dict[str, Any]:
        req_run = args.get("run_id")
        limit = _parse_bounded_int(args.get("limit"), field_name="limit", default=25, low=1, high=500)
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            actions = query_remediation_actions(db, run_id, limit=limit)
        structured = {
            "run_id": run_id,
            "action_count": len(actions),
            "actions": actions,
        }
        return _tool_result(
            f"Retrieved {len(actions)} Remediation@1.0 action(s) for run '{run_id}'.",
            structured,
        )

    def _handle_simulate_remediation(self, args: Dict[str, Any]) -> Dict[str, Any]:
        action_ids = args.get("action_ids")
        top_n = args.get("top_n")
        action_types = args.get("action_types")
        target_filter = args.get("target_filter")
        goal = args.get("goal")
        target_risk_pct = args.get("target_risk_pct")

        if all(v is None for v in (action_ids, top_n, action_types, target_filter, goal)):
            raise ValueError(
                "At least one selector ('action_ids', 'top_n', 'action_types', 'target_filter', or 'goal') is required."
            )

        if action_ids is not None:
            if not isinstance(action_ids, list) or not all(isinstance(x, str) and x.strip() for x in action_ids):
                raise ValueError("'action_ids' must be a list of non-empty action ID strings.")
            if len(action_ids) > 500:
                raise ValueError("'action_ids' must contain at most 500 items.")

        parsed_top_n: Optional[int] = None
        if top_n is not None:
            parsed_top_n = _parse_bounded_int(top_n, field_name="top_n", default=1, low=1, high=500)

        parsed_types: Optional[List[str]] = None
        allowed_action_types = frozenset(
            {"upgrade_package", "rebuild_image", "remediate_service", "fix_code_location"}
        )
        if action_types is not None:
            if not isinstance(action_types, list) or len(action_types) > 4:
                raise ValueError("'action_types' must be a list of up to 4 valid action types.")
            parsed_types = []
            for item in action_types:
                if not isinstance(item, str) or item.strip().lower() not in allowed_action_types:
                    raise ValueError(
                        f"Unsupported action_type '{item}'. Allowed: {', '.join(sorted(allowed_action_types))}."
                    )
                parsed_types.append(item.strip().lower())

        parsed_filter: Optional[str] = None
        if target_filter is not None:
            if not isinstance(target_filter, str) or not target_filter.strip() or len(target_filter) > 256:
                raise ValueError("'target_filter' must be a non-empty string up to 256 characters.")
            parsed_filter = target_filter.strip()

        parsed_goal: Optional[str] = None
        allowed_goals = frozenset({"clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"})
        if goal is not None:
            if not isinstance(goal, str) or goal.strip().lower() not in allowed_goals:
                raise ValueError(
                    f"Unsupported goal '{goal}'. Allowed: {', '.join(sorted(allowed_goals))}."
                )
            parsed_goal = goal.strip().lower()

        parsed_target_pct: Optional[float] = None
        if target_risk_pct is not None:
            if parsed_goal != "risk-pct":
                raise ValueError("'target_risk_pct' requires goal='risk-pct'.")
            parsed_target_pct = _parse_bounded_float(
                target_risk_pct, field_name="target_risk_pct", low=0.1, high=100.0
            )

        explicit_action_ids: Optional[List[str]] = list(action_ids) if "action_ids" in args and action_ids is not None else None
        req_run = args.get("run_id")
        with self._open_db_ro() as db:
            run_id, _, _ = _resolve_run_id(db, req_run)
            sim = _invoke_simulate_remediation(
                db,
                run_id,
                explicit_action_ids,
                top_n=parsed_top_n,
                action_types=parsed_types,
                target_filter=parsed_filter,
                goal=parsed_goal,
                target_risk_pct=parsed_target_pct,
            )
        sim_count = len(sim.get("action_ids") or [])
        return _tool_result(
            f"Simulated {sim_count} action(s) on '{run_id}': "
            f"risk {sim.get('total_risk_before', 0.0):.2f} -> {sim.get('simulated_risk_after', 0.0):.2f} "
            f"(-{sim.get('risk_reduced', 0.0):.2f}, {sim.get('findings_resolved', 0)} findings).",
            sim,
        )

    def _handle_diff_and_drift(self, args: Dict[str, Any]) -> Dict[str, Any]:
        base_run_id = args.get("base_run_id")
        target_run_id = args.get("target_run_id")
        raw_re_enrich = args.get("re_enrich", False)
        if not isinstance(raw_re_enrich, bool):
            raise ValueError("'re_enrich' must be a boolean.")
        re_enrich = raw_re_enrich
        fail_on = args.get("fail_on")
        if fail_on is not None and str(fail_on).strip().lower() not in _ALLOWED_FAIL_ON:
            raise ValueError(f"Unsupported fail_on '{fail_on}'.")

        eff_reg = self._load_effective_decisions_registry()
        decisions_sha: Optional[str] = None
        raw_dec_for_sha = self._resolve_existing_decisions_path()
        if raw_dec_for_sha is not None and os.path.lexists(str(raw_dec_for_sha)):
            dec_pfh = self._pfh_for_decisions(raw_dec_for_sha)
            dec_file = dec_pfh.ensure_readable_file(raw_dec_for_sha, label="Decisions Config")
            digest_h = sha256()
            with dec_pfh.open_for_read(dec_file, mode="rb", label="Decisions Config", log=False) as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    digest_h.update(chunk)
            decisions_sha = f"sha256:{digest_h.hexdigest()}"

        if re_enrich:
            from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
            from vulnparse_pin.app.runtime_helpers import build_feed_cache_policy
            from vulnparse_pin.cli.commands import (
                _collect_run_cves_and_purls,
                _re_evaluate_stored_triage_assumptions,
                _verify_sqlite_caches_fail_closed,
            )
            from vulnparse_pin.core.classes.dataclass import FeedSpec
            from vulnparse_pin.core.diff_engine import clone_run_for_re_enrichment, resolve_re_enrich_run_ids
            from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
            from vulnparse_pin.utils.enricher import (
                _normalize_ransomware_flag,
                _parse_epss_csv_stream,
                _parse_kev_payload,
            )
            from vulnparse_pin.utils.exploit_enrichment_service import _parse_exploit_csv
            from vulnparse_pin.utils.feed_cache import FeedCacheManager

            bundle, paths = self._resolve_active_config_bundle_and_paths()
            _verify_sqlite_caches_fail_closed(paths)

            raw_db = self.config.db_path.expanduser()
            _validate_duckdb_paths(raw_db)
            db_checked = self._db_pfh.ensure_readable_file(raw_db, label="DuckDB Workspace", log=False)
            with tempfile.TemporaryDirectory(prefix="vpp-mcp-diff-") as tmp_str:
                tmp_dir = Path(tmp_str)
                tmp_db = tmp_dir / db_checked.name
                self._copy_file_to_temp_secure(db_checked, tmp_db, label="DuckDB Workspace", pfh=self._db_pfh)
                wal_path = Path(f"{db_checked}.wal")
                if os.path.lexists(str(wal_path)):
                    _check_no_symlinks_or_loops(wal_path, label="DuckDB WAL sidecar")
                    self._copy_file_to_temp_secure(
                        wal_path, tmp_dir / wal_path.name, label="DuckDB WAL sidecar", pfh=self._db_pfh
                    )

                with VppDatabase(tmp_db, read_only=False) as db:
                    base_id, target_src_id = resolve_re_enrich_run_ids(db, base_run_id, target_run_id)
                    stored_row = db.execute(
                        "SELECT profile, intel_metadata_json FROM runs WHERE run_id = ?",
                        [target_src_id],
                    ).fetchone()
                    stored_profile = str(stored_row[0]) if (stored_row and stored_row[0]) else None
                    try:
                        stored_intel_meta = json.loads(stored_row[1]) if (stored_row and stored_row[1]) else {}
                    except Exception:
                        stored_intel_meta = {}
                    if not isinstance(stored_intel_meta, dict):
                        stored_intel_meta = {}
                    effective_profile = stored_profile or "default"

                    snap_cols = _table_columns(db.conn, "enrichment_snapshots")
                    select_snap_cols = [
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
                    ]
                    for opt_col in (
                        "epss_date",
                        "epss_model_version",
                        "pre_kev_flag",
                        "pre_kev_score",
                        "pre_kev_reasons_json",
                        "epss_delta_7d",
                        "epss_delta_30d",
                        "epss_slope",
                    ):
                        if opt_col in snap_cols:
                            select_snap_cols.append(opt_col)

                    stored_snaps: List[Dict[str, Any]] = []
                    if _table_exists(db.conn, "enrichment_snapshots"):
                        cur_snaps = db.execute(
                            f"SELECT {', '.join(select_snap_cols)} FROM enrichment_snapshots WHERE run_id = ?",
                            [target_src_id],
                        )
                        snap_col_names = [d[0] for d in cur_snaps.description]
                        stored_snaps = [dict(zip(snap_col_names, r)) for r in cur_snaps.fetchall()]

                    re_id = f"{target_src_id}__mcp_re_enriched_{uuid4().hex[:8]}"
                    clone_run_for_re_enrichment(
                        db,
                        target_src_id,
                        re_id,
                        baseline_run_id=base_id,
                        decisions_sha256=decisions_sha,
                        profile=effective_profile,
                    )

                    cves, purls = _collect_run_cves_and_purls(db, re_id)
                    for (pcve,) in db.execute(
                        "SELECT DISTINCT primary_cve FROM findings WHERE run_id = ? AND primary_cve IS NOT NULL",
                        [re_id],
                    ).fetchall():
                        if isinstance(pcve, str) and pcve.strip():
                            cves.add(pcve.strip().upper())
                    for snap in stored_snaps:
                        scve = snap.get("cve_id")
                        if isinstance(scve, str) and scve.strip():
                            cves.add(scve.strip().upper())

                    feed_logger = _SilentFeedLogger()
                    feed_specs = {
                        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
                        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
                        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
                    }
                    feed_policy = build_feed_cache_policy(bundle.global_config)
                    cache_roots = list(
                        dict.fromkeys([paths.cache_dir.expanduser().resolve(), paths.nvd_feeds_dir.expanduser().resolve()])
                    )
                    cache_pfh = PermFileHandler(
                        logger=_build_silent_mcp_logger(),
                        root_dir=cache_roots[0],
                        allowed_roots=cache_roots,
                        max_log_path_chars=80,
                        hide_home=True,
                        forbid_symlinks_read=self.config.forbid_symlinks_read,
                        forbid_symlinks_write=True,
                        enforce_roots_on_read=True,
                        enforce_roots_on_write=True,
                        file_mode=self.pfh.file_mode,
                        dir_mode=self.pfh.dir_mode,
                    )
                    feed_cache = FeedCacheManager(
                        cache_dir=paths.cache_dir,
                        pfh=cache_pfh,
                        logger=feed_logger,
                        specs=feed_specs,
                        policy=feed_policy,
                        nvd_feeds_dir=paths.nvd_feeds_dir,
                    )
                    services = Services(
                        db=db,
                        run_id=re_id,
                        decisions_registry=eff_reg,
                        ledger=LedgerService(),
                        feed_cache=feed_cache,
                        global_config=bundle.global_config,
                    )
                    v2_ctx = RunContext(
                        paths=paths,
                        pfh=cache_pfh,
                        logger=feed_logger,
                        services=services,
                        db=db,
                        run_id=re_id,
                        decisions_registry=eff_reg,
                    )

                    # Strictly offline read-only local threat-intel feed loading (zero network egress)
                    kev_cache_path, _, _ = feed_cache.resolve("kev")
                    kev_data: Any = {}
                    kev_local_present = False
                    if os.path.lexists(str(kev_cache_path)):
                        feed_cache.verify_feed_checksum_ro("kev")
                        with cache_pfh.open_for_read(kev_cache_path, mode="rb", label="Local KEV Cache", log=False) as fh:
                            raw_kev = fh.read()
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
                            epss_cache_path, mode="r", encoding="utf-8", label="EPSS Cache (.csv)", log=False
                        ) as fh:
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
                        },
                    }

                    # Preserve stored target-run intel whenever local feed caches are absent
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
                            for snap in stored_snaps:
                                if snap.get("epss_score") is not None:
                                    cve_u = str(snap["cve_id"]).strip().upper()
                                    epss_rec: Dict[str, Any] = {
                                        "epss_score": snap["epss_score"],
                                        "epss_percentile": snap.get("epss_percentile"),
                                    }
                                    if snap.get("epss_date"):
                                        epss_rec["epss_date"] = snap["epss_date"]
                                    preserved_epss[cve_u] = epss_rec
                            if preserved_epss:
                                sources["epss_data"] = preserved_epss
                                sources["sources"]["epss"] = True
                                for mk in ("epss_model_version", "epss_score_date", "epss_sha256"):
                                    if not sources["sources"].get(mk) and stored_intel_meta.get(mk):
                                        sources["sources"][mk] = stored_intel_meta.get(mk)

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

                    populate_enrichment_snapshots(
                        db,
                        re_id,
                        v2_ctx,
                        sources,
                        target_cves=cves,
                        target_purls=purls,
                    )

                    if stored_snaps:
                        for snap in stored_snaps:
                            cve_u = str(snap["cve_id"]).strip().upper()
                            cur_snap = db.execute(
                                """
                                SELECT cvss_provenance, ghsa_ids_json, osv_ids_json, in_kev,
                                       epss_delta_7d, epss_delta_30d, epss_slope,
                                       pre_kev_score, pre_kev_flag, pre_kev_reasons_json
                                FROM enrichment_snapshots
                                WHERE run_id = ? AND UPPER(cve_id) = ?
                                """,
                                [re_id, cve_u],
                            ).fetchone()
                            if cur_snap is None:
                                continue
                            (
                                cur_prov,
                                cur_ghsa,
                                cur_osv,
                                cur_in_kev,
                                cur_d7,
                                cur_d30,
                                cur_slope,
                                cur_pk_score,
                                cur_pk_flag,
                                cur_pk_reasons,
                            ) = cur_snap

                            set_clauses: List[str] = []
                            set_params: List[Any] = []

                            stored_cvss = snap.get("cvss_score")
                            stored_prov = snap.get("cvss_provenance")
                            if (
                                stored_prov in ("NVD", "CNA", "GHSA", "OSV")
                                and stored_cvss is not None
                                and str(cur_prov or "").strip().lower() in ("", "missing")
                            ):
                                set_clauses.extend(
                                    [
                                        "cvss_score = ?",
                                        "cvss_vector = ?",
                                        "cvss_version = ?",
                                        "cvss_provenance = ?",
                                    ]
                                )
                                set_params.extend(
                                    [
                                        stored_cvss,
                                        snap.get("cvss_vector"),
                                        snap.get("cvss_version"),
                                        stored_prov,
                                    ]
                                )

                            stored_ghsa = snap.get("ghsa_ids_json")
                            if stored_ghsa and str(stored_ghsa).strip() not in ("", "[]") and str(cur_ghsa or "").strip() in ("", "[]"):
                                set_clauses.append("ghsa_ids_json = ?")
                                set_params.append(stored_ghsa)

                            stored_osv = snap.get("osv_ids_json")
                            if stored_osv and str(stored_osv).strip() not in ("", "[]") and str(cur_osv or "").strip() in ("", "[]"):
                                set_clauses.append("osv_ids_json = ?")
                                set_params.append(stored_osv)

                            if (
                                snap.get("epss_delta_7d") is not None
                                and (
                                    cur_d7 is None
                                    or (not epss_local_present and float(cur_d7) == 0.0 and float(snap["epss_delta_7d"]) != 0.0)
                                )
                            ):
                                set_clauses.append("epss_delta_7d = ?")
                                set_params.append(snap["epss_delta_7d"])
                            if (
                                snap.get("epss_delta_30d") is not None
                                and (
                                    cur_d30 is None
                                    or (not epss_local_present and float(cur_d30) == 0.0 and float(snap["epss_delta_30d"]) != 0.0)
                                )
                            ):
                                set_clauses.append("epss_delta_30d = ?")
                                set_params.append(snap["epss_delta_30d"])
                            if (
                                snap.get("epss_slope") is not None
                                and (
                                    cur_slope is None
                                    or (not epss_local_present and float(cur_slope) == 0.0 and float(snap["epss_slope"]) != 0.0)
                                )
                            ):
                                set_clauses.append("epss_slope = ?")
                                set_params.append(snap["epss_slope"])

                            stored_pk_score = snap.get("pre_kev_score")
                            stored_pk_flag = bool(snap.get("pre_kev_flag"))
                            stored_pk_reasons = snap.get("pre_kev_reasons_json")
                            if not bool(cur_in_kev):
                                restored_pk = False
                                if not epss_local_present and stored_pk_flag and not bool(cur_pk_flag):
                                    set_clauses.append("pre_kev_flag = ?")
                                    set_params.append(True)
                                    restored_pk = True
                                    if stored_pk_score is not None:
                                        set_clauses.append("pre_kev_score = ?")
                                        set_params.append(stored_pk_score)
                                        cur_pk_score = stored_pk_score
                                    if stored_pk_reasons and str(stored_pk_reasons).strip() not in ("", "[]"):
                                        set_clauses.append("pre_kev_reasons_json = ?")
                                        set_params.append(stored_pk_reasons)
                                        cur_pk_reasons = stored_pk_reasons
                                if not restored_pk:
                                    if cur_pk_score is None and stored_pk_score is not None:
                                        set_clauses.append("pre_kev_score = ?")
                                        set_params.append(stored_pk_score)
                                        if stored_pk_flag and not bool(cur_pk_flag):
                                            set_clauses.append("pre_kev_flag = ?")
                                            set_params.append(True)
                                    if stored_pk_reasons and str(stored_pk_reasons).strip() not in ("", "[]") and str(cur_pk_reasons or "").strip() in ("", "[]"):
                                        set_clauses.append("pre_kev_reasons_json = ?")
                                        set_params.append(stored_pk_reasons)

                            if set_clauses:
                                set_params.extend([re_id, cve_u])
                                db.execute(
                                    f"UPDATE enrichment_snapshots SET {', '.join(set_clauses)} WHERE run_id = ? AND UPPER(cve_id) = ?",
                                    set_params,
                                )

                    run_v2_duckdb_pipeline(
                        v2_ctx,
                        bundle=bundle,
                        profile=effective_profile,
                        decisions_registry=eff_reg,
                    )
                    if eff_reg is None:
                        _re_evaluate_stored_triage_assumptions(db, target_src_id, re_id)
                    report = DiffEngine(db, decisions_registry=eff_reg).compare(base_id, re_id, persist=False)
        else:
            with self._open_db_ro() as db:
                report = DiffEngine(db, decisions_registry=eff_reg).compare(
                    base_run_id, target_run_id, persist=False
                )

        gate_rc = _evaluate_fail_gate_compat(report, fail_on)
        payload = report.to_dict()
        payload["fail_on"] = fail_on or "none"
        payload["gate_exit_code"] = gate_rc
        payload["gate_triggered"] = gate_rc != 0
        sm = report.summary
        return _tool_result(
            f"Diff {report.base_run_id} -> {report.target_run_id}: "
            f"+{sm.newly_introduced_high_risk} high-risk, {sm.threat_intel_escalated} escalated, "
            f"{sm.verified_remediated} remediated, {sm.invalidated_assumptions} invalidated "
            f"(gate_triggered={gate_rc != 0}).",
            payload,
        )

    def _handle_verify_manifest(self, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_path = args.get("manifest_path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("'manifest_path' is required and must be a non-empty path string.")
        raw_verify_outputs = args.get("verify_outputs", False)
        if not isinstance(raw_verify_outputs, bool):
            raise ValueError("'verify_outputs' must be a boolean.")
        verify_outputs = raw_verify_outputs
        checked_path = self.pfh.ensure_readable_file(raw_path.strip(), label="RunManifest file")
        manifest = verify_runmanifest_file(
            checked_path,
            verify_outputs=verify_outputs,
            pfh=self.pfh,
        )
        ledger = manifest.get("decision_ledger") or {}
        verification = manifest.get("verification") or {}
        structured = {
            "verified": True,
            "manifest_path": str(checked_path),
            "run_id": manifest.get("run_id"),
            "manifest_digest": verification.get("manifest_digest"),
            "ledger_entry_count": ledger.get("entry_count", 0),
            "ledger_chain_root": ledger.get("chain_root"),
            "outputs_verified": verify_outputs,
        }
        return _tool_result(
            f"RunManifest verified for run '{manifest.get('run_id')}' (entries={ledger.get('entry_count', 0)}).",
            structured,
        )

    # ------------------------------------------------------------------
    # Write-gated opt-in tool handlers
    # ------------------------------------------------------------------

    def _handle_scan_and_diff(self, args: Dict[str, Any]) -> Dict[str, Any]:
        from vulnparse_pin.app.bootstrap import initialize_runtime
        from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
        from vulnparse_pin.cli.commands import (
            _build_v2_ctx,
            _collect_run_cves_and_purls,
            _flush_ledger_to_db,
            _load_duckdb_sources,
            _stream_file_sha256,
            _stream_files_to_db,
            _verify_sqlite_caches_fail_closed,
        )
        from vulnparse_pin.core.passes import run_v2_duckdb_pipeline

        raw_inputs = args.get("inputs")
        if not isinstance(raw_inputs, list) or not raw_inputs or not all(isinstance(x, str) and x.strip() for x in raw_inputs):
            raise ValueError("'inputs' must be a non-empty list of scan file paths.")
        profile = str(args.get("profile") or "default").strip().lower()
        if profile not in _ALLOWED_PROFILES:
            raise ValueError(f"Unsupported profile '{profile}'. Allowed: default, bod-26-04.")

        pre_paths = AppPaths.resolve(portable=self.config.portable)
        _verify_sqlite_caches_fail_closed(pre_paths)

        input_paths = [
            self.pfh.ensure_readable_file(item.strip(), label="Scan Input File")
            for item in raw_inputs
        ]
        nmap_arg = args.get("nmap_path")
        nmap_checked: Optional[Path] = None
        if nmap_arg is not None and str(nmap_arg).strip():
            nmap_checked = self.pfh.ensure_readable_file(str(nmap_arg).strip(), label="Nmap XML")
            if nmap_checked.suffix.lower() != ".xml":
                raise ValueError("Nmap adapter source must be an .xml file.")

        baseline_id = args.get("baseline_run_id")
        if baseline_id is not None:
            baseline_id = str(baseline_id).strip() or None

        runtime_args = SimpleNamespace(
            portable=self.config.portable,
            log_level="WARNING",
            log_file="vulnparse_pin.log",
            forbid_symlinks_read=self.config.forbid_symlinks_read,
            forbid_symlinks_write=self.config.forbid_symlinks_write,
            enforce_root_read=self.pfh.enforce_roots_on_read,
            enforce_root_write=self.config.enforce_root_write,
            file_mode=0o600,
            dir_mode=0o700,
            debug_path_policy=False,
            no_nvd=False,
            no_kev=False,
            no_epss=False,
            no_exploit=False,
            offline=True,
            kev_source="offline",
            epss_source="offline",
            exploit_source="offline",
            kev_feed=None,
            epss_feed=None,
            nvd_source=None,
            exploit_db=None,
            ghsa=None,
            ghsa_budget=None,
            osv=None,
            nmap_ctx=nmap_checked,
            refresh_cache=False,
            allow_regen=False,
            runmanifest_mode="compact",
            webhook_endpoint=None,
            webhook_oal_filter=None,
            _quiet_banner=True,
        )
        runtime = initialize_runtime(runtime_args, quiet_banner=True)
        for root in self.pfh.allowed_roots:
            runtime.pfh.allow_workspace_root(root)
        active_bundle, _ = self._resolve_active_config_bundle_and_paths()

        asset_matcher: Optional[AssetContextMatcher] = None
        assets_sha: Optional[str] = None
        raw_assets_scan = (
            Path(self.config.assets_path).expanduser()
            if self.config.assets_path is not None
            else self._resolve_existing_assets_path()
        )
        if raw_assets_scan is not None:
            assets_pfh = self._pfh_for_assets(raw_assets_scan)
            asset_file = assets_pfh.ensure_readable_file(raw_assets_scan, label="Assets Config")
            asset_matcher = AssetContextMatcher.from_file(asset_file, pfh=assets_pfh)
            assets_sha = _stream_file_sha256(asset_file)

        decisions_sha: Optional[str] = None
        raw_dec_scan = self._resolve_existing_decisions_path()
        if raw_dec_scan is not None and os.path.lexists(str(raw_dec_scan)):
            dec_pfh = self._pfh_for_decisions(raw_dec_scan)
            dec_file = dec_pfh.ensure_readable_file(raw_dec_scan, label="Decisions Config")
            decisions_sha = _stream_file_sha256(dec_file)
        decisions_reg = self._load_effective_decisions_registry(asset_matcher=asset_matcher)

        run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid4().hex[:8]}"
        diff_dict: Optional[Dict[str, Any]] = None
        with self._open_db_rw() as db:
            if baseline_id and db.execute("SELECT 1 FROM runs WHERE run_id = ?", [baseline_id]).fetchone() is None:
                raise ValueError(f"Baseline run '{baseline_id}' does not exist in workspace.")
            ensure_run(
                db,
                run_id,
                vpp_version=__version__,
                profile=profile,
                config_sha256=_stream_file_sha256(runtime.cfg_yaml_path),
                assets_sha256=assets_sha,
                decisions_sha256=decisions_sha,
                input_files=[str(p) for p in input_paths],
                baseline_run_id=baseline_id,
                overwrite=False,
            )
            try:
                _stream_files_to_db(
                    runtime.ctx,
                    runtime.detector,
                    db,
                    run_id,
                    input_paths,
                    asset_matcher=asset_matcher,
                )
                sources = _load_duckdb_sources(runtime.ctx, db, run_id, runtime_args, runtime)
                cves, purls = _collect_run_cves_and_purls(db, run_id)
                populate_enrichment_snapshots(
                    db,
                    run_id,
                    runtime.ctx,
                    sources,
                    target_cves=cves,
                    target_purls=purls,
                )
                v2_ctx = _build_v2_ctx(
                    runtime.ctx,
                    db=db,
                    run_id=run_id,
                    asset_matcher=asset_matcher,
                    decisions_registry=decisions_reg,
                )
                run_v2_duckdb_pipeline(
                    v2_ctx,
                    bundle=active_bundle,
                    profile=profile,
                    nmap_path=str(nmap_checked) if nmap_checked else None,
                    decisions_registry=decisions_reg,
                )
                _flush_ledger_to_db(db, run_id, v2_ctx)
                if baseline_id:
                    diff_report = DiffEngine(db, decisions_registry=decisions_reg).compare(
                        baseline_id, run_id, persist=True
                    )
                    diff_dict = diff_report.to_dict()
                summary = get_run_summary_counts(db, run_id)
            except Exception:
                try:
                    delete_run(db, run_id)
                except Exception:
                    pass
                raise

        structured = {
            "run_id": run_id,
            "profile": profile,
            "summary": summary,
            "diff": diff_dict,
        }
        return _tool_result(
            f"Completed scan run '{run_id}' ({summary['total_findings']} findings).",
            structured,
        )

    def _handle_propose_deferral(self, args: Dict[str, Any]) -> Dict[str, Any]:
        asset_pattern = args.get("asset_pattern")
        cve_or_rule_id = args.get("cve_or_rule_id")
        status = args.get("status")
        rationale = args.get("rationale")
        owner = args.get("owner")
        expires_at = args.get("expires_at")
        raw_assumptions = args.get("assumptions")

        for field_name, val in (
            ("asset_pattern", asset_pattern),
            ("cve_or_rule_id", cve_or_rule_id),
            ("rationale", rationale),
            ("owner", owner),
        ):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"'{field_name}' is required and must be a non-empty string.")

        status_norm = str(status or "").strip().lower()
        if status_norm not in _ALLOWED_STATUSES:
            raise ValueError(f"'status' must be one of: {', '.join(sorted(_ALLOWED_STATUSES))}.")

        expires_str, _ = _parse_future_iso_expiry(expires_at)
        assumptions = _normalize_assumptions(raw_assumptions)

        decisions_raw = self._resolve_default_decisions_path()
        dec_pfh = self._pfh_for_decisions(decisions_raw)
        decisions_target = dec_pfh.ensure_writable_file(
            decisions_raw,
            label="Decisions Config",
            create_parents=True,
            overwrite=True,
        )

        # Pre-resolve active config + writable DuckDB workspace BEFORE mutating decisions.yaml
        bundle, paths = self._resolve_active_config_bundle_and_paths()
        requested_run = args.get("run_id")

        entry: Dict[str, Any] = {
            "id": make_deterministic_decision_id(cve_or_rule_id, asset_pattern),
            "asset_pattern": asset_pattern.strip(),
            "cve_or_rule_id": cve_or_rule_id.strip(),
            "status": status_norm,
            "rationale": rationale.strip(),
            "owner": owner.strip(),
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "expires_at": expires_str,
            "assumptions": assumptions,
        }

        def _load_inline_decisions() -> Optional[DecisionsRegistry]:
            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None and os.path.lexists(str(raw_assets)):
                assets_pfh = self._pfh_for_assets(raw_assets)
                assets_file = assets_pfh.ensure_readable_file(raw_assets, label="Assets Config")
                matcher = AssetContextMatcher.from_file(assets_file, pfh=assets_pfh)
                if matcher.inline_decisions:
                    return matcher.inline_decisions_registry()
            return None

        tx_result = execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_target,
                entry=entry,
                decisions_pfh=dec_pfh,
                ctx_pfh=self.pfh,
                db_opener=self._open_db_rw,
                requested_run_id=requested_run,
                bundle=bundle,
                paths=paths,
                inline_decisions_loader=_load_inline_decisions,
                logger=_build_silent_mcp_logger(),
                label="Decisions Config",
                ledger_component="MCP",
                ledger_event_type="MCP_DEFERRAL_PROPOSED",
                ledger_reason_text=lambda saved_dec: (
                    f"MCP proposed {saved_dec['status']} decision '{saved_dec['id']}' for "
                    f"{saved_dec['cve_or_rule_id']} on '{saved_dec['asset_pattern']}' "
                    f"(owner={saved_dec['owner']})."
                ),
                ledger_append_fn=_append_rechained_ledger_events_to_db,
                triage_pass_cls=TriageDecisionPass,
                remediation_pass_cls=RemediationPass,
            )
        )

        saved = tx_result.decision
        structured = {
            "decision": saved,
            "decisions_path": str(decisions_target),
            "decisions_sha256": tx_result.decisions_sha256,
            "run_id": tx_result.run_id,
            "ledger_event_type": "MCP_DEFERRAL_PROPOSED",
            "ledger_events_appended": tx_result.ledger_events_appended,
        }
        return _tool_result(
            f"Recorded {saved['status']} '{saved['id']}' for {saved['cve_or_rule_id']} "
            f"with {len(assumptions)} assumption(s) -> {decisions_target}.",
            structured,
        )

    def _handle_export_dossier(self, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_out = args.get("output_path")
        raw_fmt = args.get("format")
        if not isinstance(raw_out, str) or not raw_out.strip():
            raise ValueError("'output_path' is required and must be a non-empty path string.")
        fmt = str(raw_fmt or "").strip().lower()
        if fmt not in _ALLOWED_EXPORT_FORMATS:
            raise ValueError(f"Unsupported format '{raw_fmt}'. Allowed: {', '.join(sorted(_ALLOWED_EXPORT_FORMATS))}.")
        finding_id = args.get("finding_id")
        if finding_id is not None:
            finding_id = str(finding_id).strip() or None
        if finding_id and fmt not in ("dossier-md", "dossier-html"):
            raise ValueError("'finding_id' only applies to dossier-md and dossier-html formats.")

        # Strict PFH confinement without widening allowed_roots on untrusted client path
        target = self.pfh.ensure_writable_file(
            raw_out.strip(),
            label=f"MCP Export ({fmt})",
            create_parents=True,
            overwrite=True,
        )
        self._assert_export_target_not_protected(target)

        with self._open_db_ro() as db:
            run_id, _, runs = _resolve_run_id(db, args.get("run_id"))
            diff_report = None
            if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html") and len(runs) >= 2:
                eff_reg = self._load_effective_decisions_registry()
                try:
                    diff_report = DiffEngine(db, decisions_registry=eff_reg).compare(
                        target_run_id=run_id, persist=False
                    )
                except Exception:
                    diff_report = None

            if fmt in ("dossier-md", "dossier-html", "roadmap-md", "roadmap-html"):
                from vulnparse_pin.reporting import renderer as _renderer

                if fmt == "dossier-md":
                    content = _renderer.render_dossier_markdown(db, run_id, finding_id=finding_id, diff_report=diff_report)
                elif fmt == "dossier-html":
                    content = _renderer.render_dossier_html(db, run_id, finding_id=finding_id, diff_report=diff_report)
                elif fmt == "roadmap-md":
                    content = _renderer.render_executive_roadmap_markdown(db, run_id, diff_report=diff_report)
                else:
                    content = _renderer.render_executive_roadmap_html(db, run_id, diff_report=diff_report)
                with self.pfh.open_for_write(target, mode="w", encoding="utf-8", label=f"MCP Export ({fmt})") as fh:
                    fh.write(content)
            elif fmt in ("remediation-json", "remediation-md"):
                from vulnparse_pin.reporting.renderer import render_remediation_json, render_remediation_markdown

                content = (
                    render_remediation_json(db, run_id)
                    if fmt == "remediation-json"
                    else render_remediation_markdown(db, run_id)
                )
                with self.pfh.open_for_write(target, mode="w", encoding="utf-8", label=f"MCP Export ({fmt})") as fh:
                    fh.write(content)
            elif fmt == "csv":
                from vulnparse_pin.utils import csv_exporter as _csv_exp

                _csv_exp.export_duckdb_csv(db, run_id, target, profile="full", pfh=self.pfh, csv_sanitization=True)
            else:
                from vulnparse_pin.utils import reportgen as _reportgen

                _reportgen.export_duckdb_json(db, run_id, target, presentation="namespace", pfh=self.pfh, pretty_print=True)

        size_bytes = target.stat().st_size if target.exists() else 0
        structured = {
            "run_id": run_id,
            "format": fmt,
            "output_path": str(target),
            "bytes_written": size_bytes,
        }
        return _tool_result(
            f"Exported {fmt} for run '{run_id}' to {target} ({size_bytes} bytes).",
            structured,
        )

    def _assert_export_target_not_protected(self, target: Path) -> None:
        resolved = target.resolve()
        db_res = self.config.db_path.expanduser().resolve()
        protected_paths: set[Path] = {
            db_res,
            Path(f"{db_res}.wal"),
            Path(f"{db_res}.tmp"),
            db_res.parent / "decisions.yaml",
            db_res.parent / "assets.yaml",
            db_res.parent / "config.yaml",
            db_res.parent / "scoring.json",
            db_res.parent / "tn_triage.json",
        }
        if self.config.workspace_root is not None:
            ws_res = self.config.workspace_root.expanduser().resolve()
            for fname in ("decisions.yaml", "assets.yaml", "config.yaml", "scoring.json", "tn_triage.json"):
                protected_paths.add(ws_res / fname)
        if self.config.assets_path is not None:
            protected_paths.add(self.config.assets_path.expanduser().resolve())
        if self.config.decisions_path is not None:
            protected_paths.add(self.config.decisions_path.expanduser().resolve())

        if resolved in protected_paths:
            raise FilePathError(f"Refusing to overwrite protected workspace file: {resolved.name}")
        low_suffix = resolved.suffix.lower()
        if low_suffix in {".db", ".duckdb", ".wal", ".sqlite", ".sqlite3", ".yaml", ".yml"}:
            raise FilePathError(f"Refusing to export over protected extension '{low_suffix}': {resolved.name}")

    # ------------------------------------------------------------------
    # Tool registry
    # ------------------------------------------------------------------

    def _register_tools(self) -> None:
        workbench_entrypoint_meta = {
            "ui": {"resourceUri": WORKBENCH_RESOURCE_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "VulnParse-Pin"},
                    {"type": "global", "title": "VulnParse-Pin"},
                ]
            },
        }
        workbench_inline_meta = {"ui": {"resourceUri": WORKBENCH_RESOURCE_URI}}
        app_and_model_meta = {"ui": {"visibility": ["model", "app"]}}

        specs = [
            McpToolSpec(
                name="vpp_run_overview",
                description="Summarize a VulnParse-Pin DuckDB scan run with KPIs, Pre-KEV signals, shadow assets, and top Remediation@1.0 actions.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "run_id": {"type": "string", "description": "Optional run_id (defaults to latest populated run)."},
                    },
                },
                handler=self._handle_run_overview,
                meta=workbench_entrypoint_meta,
            ),
            McpToolSpec(
                name="vpp_query_findings",
                description="Query paged findings from DuckDB with optional priority, track, KEV, Pre-KEV, shadow asset, decision_status, and text search filters.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "run_id": {"type": "string"},
                        "priority": {"type": "string"},
                        "track": {"type": "string", "enum": ["cve_threat", "exposure_weakness"]},
                        "in_kev": {"type": "boolean"},
                        "pre_kev": {"type": "boolean"},
                        "unmatched_shadow": {"type": "boolean"},
                        "decision_status": {
                            "type": "string",
                            "enum": [
                                "active",
                                "waived",
                                "invalidated",
                                "non_active",
                                "deferred_valid",
                                "accepted_valid",
                                "mitigated",
                                "deferred_invalidated",
                                "accepted_invalidated",
                                "mitigated_invalidated",
                            ],
                        },
                        "search": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
                        "offset": {"type": "integer", "minimum": 0, "default": 0},
                    },
                },
                handler=self._handle_query_findings,
            ),
            McpToolSpec(
                name="vpp_explain_finding",
                description="Explain a single finding's score_trace (including ML ACI and Pre-KEV), SSVC decision path, evidence, and linked remediation actions.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["finding_id"],
                    "properties": {
                        "finding_id": {"type": "string"},
                        "run_id": {"type": "string"},
                    },
                },
                handler=self._handle_explain_finding,
                meta=workbench_inline_meta,
            ),
            McpToolSpec(
                name="vpp_remediation_plan",
                description="Return ranked Remediation@1.0 minimum-patch actions for a run.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "run_id": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 25},
                    },
                },
                handler=self._handle_remediation_plan,
                meta=workbench_inline_meta,
            ),
            McpToolSpec(
                name="vpp_simulate_remediation",
                description="Simulate counterfactual risk reduction for Remediation@1.0 actions by action_ids, top_n, action_types, target_filter, or goal (read-only).",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "action_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 500},
                        "run_id": {"type": "string"},
                        "top_n": {"type": "integer", "minimum": 1, "maximum": 500},
                        "action_types": {
                            "type": "array",
                            "items": {
                                "type": "string",
                                "enum": [
                                    "upgrade_package",
                                    "rebuild_image",
                                    "remediate_service",
                                    "fix_code_location",
                                ],
                            },
                            "maxItems": 4,
                        },
                        "target_filter": {"type": "string", "maxLength": 256},
                        "goal": {
                            "type": "string",
                            "enum": ["clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct"],
                        },
                        "target_risk_pct": {"type": "number", "minimum": 0.1, "maximum": 100.0},
                    },
                },
                handler=self._handle_simulate_remediation,
                meta=app_and_model_meta,
            ),
            McpToolSpec(
                name="vpp_diff_and_drift",
                description="Compare two runs in DuckDB for new high-risk findings, threat-intel escalations, remediations, and invalidated assumptions.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "base_run_id": {"type": "string"},
                        "target_run_id": {"type": "string"},
                        "re_enrich": {"type": "boolean", "default": False},
                        "fail_on": {"type": "string", "enum": ["none", "p1", "p2", "kev", "pre-kev", "stale-assumption"]},
                    },
                },
                handler=self._handle_diff_and_drift,
            ),
            McpToolSpec(
                name="vpp_verify_manifest",
                description="Verify a RunManifest JSON file's schema, manifest digest, and optional output artifact hashes.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["manifest_path"],
                    "properties": {
                        "manifest_path": {"type": "string"},
                        "verify_outputs": {"type": "boolean", "default": False},
                    },
                },
                handler=self._handle_verify_manifest,
            ),
            McpToolSpec(
                name="vpp_scan_and_diff",
                description="Execute an offline scan pipeline over input files and optional Nmap XML, persisting results and optional diff into DuckDB.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["inputs"],
                    "properties": {
                        "inputs": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                        "nmap_path": {"type": "string"},
                        "profile": {"type": "string", "enum": ["default", "bod-26-04"], "default": "default"},
                        "baseline_run_id": {"type": "string"},
                    },
                },
                handler=self._handle_scan_and_diff,
                write_required=True,
            ),
            McpToolSpec(
                name="vpp_propose_deferral",
                description="Propose and record a deferral, acceptance, or mitigation with required falsifiable assumptions, future expiry, and hash-chained ledger event.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "asset_pattern",
                        "cve_or_rule_id",
                        "status",
                        "rationale",
                        "owner",
                        "expires_at",
                        "assumptions",
                    ],
                    "properties": {
                        "asset_pattern": {"type": "string"},
                        "cve_or_rule_id": {"type": "string"},
                        "status": {"type": "string", "enum": ["deferred", "accepted", "mitigated"]},
                        "rationale": {"type": "string"},
                        "owner": {"type": "string"},
                        "expires_at": {"type": "string"},
                        "assumptions": {
                            "oneOf": [
                                {"type": "object", "minProperties": 1},
                                {"type": "array", "minItems": 1},
                            ]
                        },
                        "run_id": {"type": "string"},
                    },
                },
                handler=self._handle_propose_deferral,
                write_required=True,
            ),
            McpToolSpec(
                name="vpp_export_dossier",
                description="Export a Decision Defense Dossier, Executive Roadmap, Remediation Plan, CSV, or JSON report inside the confined workspace root.",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["output_path", "format"],
                    "properties": {
                        "output_path": {"type": "string"},
                        "format": {
                            "type": "string",
                            "enum": [
                                "dossier-md",
                                "dossier-html",
                                "roadmap-md",
                                "roadmap-html",
                                "remediation-json",
                                "remediation-md",
                                "csv",
                                "json",
                            ],
                        },
                        "run_id": {"type": "string"},
                        "finding_id": {"type": "string"},
                    },
                },
                handler=self._handle_export_dossier,
                write_required=True,
            ),
        ]
        for spec in specs:
            self._tools[spec.name] = spec
