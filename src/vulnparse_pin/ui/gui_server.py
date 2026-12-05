# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Localhost fail-closed HTTP GUI server for the VulnParse-Pin v2.1 Workbench."""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import io
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import socket
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple
import webbrowser

from ruamel.yaml import YAML, YAMLError

from vulnparse_pin import __version__
from vulnparse_pin.app.output import _append_rechained_ledger_events_to_db
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    _to_json_compatible,
    _validate_against_schema,
    atomic_write_yaml_bytes,
    locked_yaml_file,
    make_deterministic_decision_id,
    merge_decisions_registries,
    upsert_decision,
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.mcp.server import (
    HTTP_SOCKET_TIMEOUT,
    LOOPBACK_HOSTS,
    MAX_HTTP_CONCURRENCY,
    MAX_MESSAGE_BYTES,
    HttpSecurityPolicy,
    VppMcpServer,
    _normalize_host_literal,
    _parse_ascii_uint,
    is_loopback_host,
    validate_http_security,
)
from vulnparse_pin.mcp.tools import (
    _ALLOWED_STATUSES,
    McpServerConfig,
    McpToolDispatcher,
    ToolDisabledError,
    _build_silent_mcp_logger,
    _normalize_assumptions,
    _parse_future_iso_expiry,
    _resolve_run_id,
)
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops
from vulnparse_pin.storage.repositories import (
    _table_columns,
    _table_exists,
    get_run_summary_counts,
    get_shadow_assets,
    list_runs,
    query_findings_page,
    query_remediation_actions,
)

_GUI_LOGGER = logging.getLogger("vulnparse_pin.ui.gui_server")
_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ALLOWED_CRITICALITIES = frozenset({"critical", "high", "medium", "low"})

_READONLY_MCP_METHODS = frozenset({
    "vpp_run_overview",
    "vpp_query_findings",
    "vpp_explain_finding",
    "vpp_remediation_plan",
    "vpp_simulate_remediation",
    "vpp_diff_and_drift",
    "vpp_verify_manifest",
})

_RUN_DEFAULTED_MCP_METHODS = frozenset({
    "vpp_run_overview",
    "vpp_query_findings",
    "vpp_explain_finding",
    "vpp_remediation_plan",
    "vpp_simulate_remediation",
})

_GUI_EXPORT_FORMATS: Dict[str, Tuple[str, str]] = {
    "dossier-html": ("dossier.html", "text/html; charset=utf-8"),
    "dossier-md": ("dossier.md", "text/markdown; charset=utf-8"),
    "roadmap-html": ("roadmap.html", "text/html; charset=utf-8"),
    "roadmap-md": ("roadmap.md", "text/markdown; charset=utf-8"),
    "remediation-md": ("remediation.md", "text/markdown; charset=utf-8"),
    "remediation-json": ("remediation.json", "application/json; charset=utf-8"),
    "simulator-html": ("simulator.html", "text/html; charset=utf-8"),
}

_GUI_CSP_HEADER = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'; object-src 'none'"
)


@dataclass(frozen=True)
class GuiServerConfig:
    """Configuration for the local VulnParse-Pin HTTP GUI workbench server."""

    db_path: Path
    run_id: Optional[str] = None
    allow_write: bool = False
    assets_path: Optional[Path] = None
    decisions_path: Optional[Path] = None
    workspace_root: Optional[Path] = None
    template_dir: Optional[Path] = None
    pfh: Optional[PermFileHandler] = None
    portable: bool = False
    forbid_symlinks_read: bool = True
    forbid_symlinks_write: bool = True
    enforce_root_read: bool = False
    enforce_root_write: bool = True


def _safe_filename_stem(raw: str) -> str:
    cleaned = _SAFE_STEM_RE.sub("_", str(raw or "").strip()).lstrip(".")
    return cleaned or "run"


def _json_loads_safe(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if parsed is not None else default
    except Exception:
        return default


def _safe_finite_nonneg(val: Any) -> float:
    if val is None or isinstance(val, bool):
        return 0.0
    try:
        num = float(val)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(num):
        return 0.0
    return max(0.0, num)


def _coerce_result_dict(obj: Any) -> Dict[str, Any]:
    if obj is None:
        return {}
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        return dict(res) if isinstance(res, dict) else {"value": res}
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "__dict__"):
        return dict(vars(obj))
    return {"value": obj}


def _invoke_with_matching_kwargs(fn: Any, candidate_pool: Dict[str, Any]) -> Tuple[bool, Any]:
    """Call `fn` by matching its declared signature parameters against `candidate_pool`."""
    sig = inspect.signature(fn)
    pos_args: List[Any] = []
    call_kwargs: Dict[str, Any] = {}
    for pname, param in sig.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if pname in candidate_pool:
            val = candidate_pool[pname]
            if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                pos_args.append(val)
            else:
                if val is None and param.default is not inspect.Parameter.empty:
                    continue
                call_kwargs[pname] = val
        elif param.default is inspect.Parameter.empty:
            return False, None
    return True, fn(*pos_args, **call_kwargs)


def _compute_file_sha256(pfh: PermFileHandler, path: Path, *, label: str) -> str:
    digest = sha256()
    with pfh.open_for_read(path, mode="rb", label=label, log=False) as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _normalize_str_list(raw: Any, *, field_name: str) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        return [s] if s else []
    if isinstance(raw, list):
        out: List[str] = []
        for item in raw:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"'{field_name}' entries must be non-empty strings.")
            out.append(item.strip())
        return out
    raise ValueError(f"'{field_name}' must be a string or list of non-empty strings.")


def _normalize_cidr_entry(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        raise ValueError("CIDR/IP entry must not be empty.")
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            return str(net)
        addr = ipaddress.ip_address(s)
        prefix = 32 if addr.version == 4 else 128
        return f"{addr}/{prefix}"
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR selector '{s}': {exc}") from exc


def _upsert_asset_rule_fallback(
    assets_path: Path,
    rule_entry: Dict[str, Any],
    *,
    pfh: PermFileHandler,
    hold_lock: bool = True,
) -> Dict[str, Any]:
    """Schema-validated, ruamel.yaml round-trip, PFH-confined atomic fallback for promoting a shadow asset rule."""
    clean_rule = _to_json_compatible(rule_entry)
    rt_yaml = YAML(typ="rt")
    rt_yaml.preserve_quotes = True
    rt_yaml.indent(mapping=2, sequence=4, offset=2)
    safe_yaml = YAML(typ="safe", pure=True)

    lock_cm = locked_yaml_file(assets_path, label="Assets Config", pfh=pfh) if hold_lock else nullcontext(assets_path)
    with lock_cm as target_path:
        data: Any = None
        if os.path.lexists(str(target_path)):
            with pfh.open_for_read(target_path, mode="r", encoding="utf-8", label="Assets Config") as fh:
                raw_text = fh.read()
            if raw_text.strip():
                safe_obj = safe_yaml.load(raw_text)
                if safe_obj is not None and not isinstance(safe_obj, dict):
                    raise ValueError("assets.yaml root must be a mapping/object.")
                data = rt_yaml.load(raw_text)

        if data is None:
            data = {"version": "v2", "rules": []}
        if not isinstance(data, dict):
            raise ValueError("assets.yaml root must be a mapping/object.")
        if "version" not in data or not data["version"]:
            data["version"] = "v2"
        if "rules" not in data or data["rules"] is None:
            data["rules"] = []
        if not isinstance(data["rules"], list):
            raise ValueError("assets.yaml 'rules' field must be a list.")

        rule_id = str(clean_rule["id"]).strip()
        replaced = False
        for idx, existing in enumerate(data["rules"]):
            if isinstance(existing, dict) and str(existing.get("id", "")).strip() == rule_id:
                data["rules"][idx] = clean_rule
                replaced = True
                break
        if not replaced:
            data["rules"].append(clean_rule)

        plain_doc = _to_json_compatible(dict(data))
        _validate_against_schema(plain_doc, "assets.schema.json", "Assets config")
        AssetContextMatcher(plain_doc)

        buf = io.StringIO()
        rt_yaml.dump(data, buf)
        atomic_write_yaml_bytes(
            target_path,
            buf.getvalue().encode("utf-8"),
            label="Assets Config",
            pfh=pfh,
        )

    return clean_rule


def _restore_db_run_snapshot(
    db: Any,
    target_run_id: str,
    run_col_updates: Optional[Tuple[Sequence[str], Sequence[Any]]],
    snapshots: Sequence[Tuple[str, List[str], List[Any]]],
) -> None:
    """Atomically restore snapshotted DuckDB run metadata and per-run tables inside one transaction."""
    with db.transaction():
        if run_col_updates is not None:
            upd_cols, upd_vals = run_col_updates
            if upd_cols:
                set_clause = ", ".join(f"{col} = ?" for col in upd_cols)
                db.execute(
                    f"UPDATE runs SET {set_clause} WHERE run_id = ?",
                    [*upd_vals, target_run_id],
                )
        for tbl, cols_in, rows_in in snapshots:
            if cols_in and _table_exists(db.conn, tbl):
                db.execute(f"DELETE FROM {tbl} WHERE run_id = ?", [target_run_id])
                if rows_in:
                    qmarks = ", ".join(["?"] * len(cols_in))
                    col_list = ", ".join(cols_in)
                    db.conn.executemany(
                        f"INSERT INTO {tbl} ({col_list}) VALUES ({qmarks})",
                        rows_in,
                    )


def _query_all_run_assets(db: Any, run_id: str) -> List[Dict[str, Any]]:
    """Query all assets (matched + unmatched_shadow) for `run_id` with finding/KEV aggregates."""
    conn = getattr(db, "conn", db)
    rid = str(run_id)
    cur = conn.execute(
        """
        WITH fc_kev AS (
            SELECT DISTINCT fc.finding_id
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ? AND COALESCE(es.in_kev, FALSE)
        )
        SELECT
            a.asset_id,
            a.canonical_key,
            a.hostname,
            a.ip_address,
            a.target_uri,
            a.image_or_repo,
            a.os,
            a.declared_criticality,
            a.derived_criticality,
            a.internet_facing,
            a.owner,
            a.env_tags_json,
            a.inventory_status,
            a.matched_rule_id,
            a.open_ports_json,
            COUNT(f.finding_id) AS finding_count,
            MAX(s.operational_score) AS max_operational_score,
            SUM(
                CASE
                    WHEN COALESCE(e.in_kev, FALSE)
                      OR fc_kev.finding_id IS NOT NULL
                      OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
                    THEN 1 ELSE 0
                END
            ) AS kev_count
        FROM assets a
        LEFT JOIN findings f ON f.run_id = a.run_id AND f.asset_id = a.asset_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e
          ON e.run_id = f.run_id
         AND UPPER(e.cve_id) = COALESCE(
             UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
             UPPER(f.primary_cve)
         )
        LEFT JOIN fc_kev ON fc_kev.finding_id = f.finding_id
        WHERE a.run_id = ?
        GROUP BY
            a.asset_id, a.canonical_key, a.hostname, a.ip_address, a.target_uri,
            a.image_or_repo, a.os, a.declared_criticality, a.derived_criticality,
            a.internet_facing, a.owner, a.env_tags_json, a.inventory_status,
            a.matched_rule_id, a.open_ports_json
        ORDER BY
            CASE WHEN a.inventory_status = 'unmatched_shadow' THEN 0 ELSE 1 END ASC,
            max_operational_score DESC NULLS LAST,
            finding_count DESC,
            a.asset_id ASC
        """,
        [rid, rid],
    )
    cols = [d[0] for d in cur.description]
    out: List[Dict[str, Any]] = []
    for raw in cur.fetchall():
        item = dict(zip(cols, raw))
        item["env_tags"] = _json_loads_safe(item.pop("env_tags_json", None), {})
        item["open_ports"] = _json_loads_safe(item.pop("open_ports_json", None), [])
        item["finding_count"] = int(item.get("finding_count") or 0)
        item["kev_count"] = int(item.get("kev_count") or 0)
        out.append(item)
    return out


def _render_simulator_html_fallback(db: Any, run_id: str) -> str:
    """In-memory static-simulator HTML builder using compact finding-index set-cover snapshot."""
    conn = getattr(db, "conn", db)
    rid = str(run_id)
    summary = get_run_summary_counts(db, rid)
    run_row = conn.execute(
        "SELECT run_id, created_at_utc, vpp_version, profile, manifest_digest FROM runs WHERE run_id = ?",
        [rid],
    ).fetchone()
    run_meta = {
        "run_id": rid,
        "created_at_utc": run_row[1] if run_row else None,
        "vpp_version": (run_row[2] if run_row and run_row[2] else __version__),
        "profile": (run_row[3] if run_row and run_row[3] else "default"),
        "manifest_digest": run_row[4] if run_row else None,
    }

    snap_cols = _table_columns(conn, "enrichment_snapshots")
    has_pre_kev = "pre_kev_flag" in snap_cols
    fc_pk_sql = "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE))" if has_pre_kev else "FALSE"
    e_pk_sql = "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.any_pre_kev, FALSE))" if has_pre_kev else "FALSE"

    finding_rows = conn.execute(
        f"""
        WITH fc_agg AS (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS any_in_kev,
                {fc_pk_sql} AS any_pre_kev
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.finding_id
        )
        SELECT
            f.finding_id,
            COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), f.primary_cve) AS primary_cve,
            f.title,
            f.scoring_track,
            COALESCE(a.hostname, a.ip_address, a.target_uri, a.image_or_repo, f.asset_id) AS asset_label,
            COALESCE(a.inventory_status, 'matched') AS inventory_status,
            COALESCE(s.operational_score, 0.0) AS op_score,
            (
                COALESCE(e.in_kev, FALSE)
                OR COALESCE(fc_agg.any_in_kev, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
            ) AS in_kev,
            {e_pk_sql} AS pre_kev_flag,
            COALESCE(td.priority_tier, '') AS priority_tier,
            COALESCE(td.sla_bucket, 'Unclassified') AS sla_bucket,
            COALESCE(td.decision_status, 'active') AS decision_status,
            td.decision_id
        FROM findings f
        LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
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
        ORDER BY s.operational_score DESC NULLS LAST, f.finding_id ASC
        """,
        [rid, rid],
    ).fetchall()

    compact_findings: List[Dict[str, Any]] = []
    fid_to_idx: Dict[str, int] = {}
    for idx, row in enumerate(finding_rows):
        fid = str(row[0])
        fid_to_idx[fid] = idx
        compact_findings.append(
            {
                "finding_id": fid,
                "primary_cve": row[1],
                "title": str(row[2] or ""),
                "scoring_track": str(row[3] or "cve_threat"),
                "hostname": str(row[4] or ""),
                "inventory_status": str(row[5] or "matched"),
                "operational_score": round(_safe_finite_nonneg(row[6]), 4),
                "in_kev": bool(row[7]),
                "pre_kev_flag": bool(row[8]),
                "priority_tier": str(row[9] or ""),
                "sla_bucket": str(row[10] or "Unclassified"),
                "decision_status": str(row[11] or "active"),
                "decision_id": str(row[12]) if row[12] else None,
            }
        )

    non_active_rows, _ = query_findings_page(db, rid, decision_status="non_active", limit=500, offset=0)
    deferred_findings = [
        {
            "finding_id": str(item.get("finding_id") or ""),
            "primary_cve": item.get("primary_cve"),
            "title": str(item.get("title") or ""),
            "hostname": str(
                item.get("hostname")
                or item.get("ip_address")
                or item.get("target_uri")
                or item.get("image_or_repo")
                or item.get("asset_id")
                or ""
            ),
            "priority_tier": str(item.get("priority_tier") or ""),
            "sla_bucket": str(item.get("sla_bucket") or "Unclassified"),
            "operational_score": round(_safe_finite_nonneg(item.get("operational_score")), 4),
            "in_kev": bool(item.get("in_kev")),
            "decision_status": str(item.get("decision_status") or "active"),
            "decision_id": item.get("decision_id"),
            "rationale_summary": str(item.get("rationale_summary") or ""),
        }
        for item in non_active_rows
    ]

    actions = query_remediation_actions(db, rid, limit=500)
    action_idx_map: Dict[str, List[int]] = {}
    if _table_exists(conn, "remediation_action_findings"):
        link_rows = conn.execute(
            """
            SELECT action_id, finding_id
            FROM remediation_action_findings
            WHERE run_id = ?
            ORDER BY action_id ASC, finding_id ASC
            """,
            [rid],
        ).fetchall()
        for aid, fid in link_rows:
            fidx = fid_to_idx.get(str(fid))
            if fidx is not None:
                action_idx_map.setdefault(str(aid), []).append(fidx)

    enriched_actions: List[Dict[str, Any]] = []
    for act in actions:
        item = dict(act)
        item["finding_indices"] = sorted(set(action_idx_map.get(str(act["action_id"]), [])))
        enriched_actions.append(item)

    snapshot = {
        "schema_version": "simulator.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "run_id": rid,
        "profile": run_meta["profile"],
        "run_meta": run_meta,
        "summary": summary,
        "findings": compact_findings,
        "deferred_findings": deferred_findings,
        "actions": enriched_actions,
        "shadow_assets": get_shadow_assets(db, rid)[:50],
    }
    snap_json = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return render_workbench_html(
        mode="static-simulator",
        embedded_snapshot_json=snap_json,
        initial_run_id=rid,
    )


class VppGuiApp:
    """Backend dispatcher for the local VulnParse-Pin GUI workbench."""

    def __init__(self, config: GuiServerConfig) -> None:
        self.config = config
        if config.template_dir is not None and config.forbid_symlinks_read:
            _check_no_symlinks_or_loops(Path(config.template_dir).expanduser(), label="Template Directory")

        mcp_cfg = McpServerConfig(
            db_path=Path(config.db_path),
            allow_write=bool(config.allow_write),
            assets_path=Path(config.assets_path) if config.assets_path is not None else None,
            decisions_path=Path(config.decisions_path) if config.decisions_path is not None else None,
            workspace_root=Path(config.workspace_root) if config.workspace_root is not None else None,
            pfh=config.pfh,
            portable=bool(config.portable),
            forbid_symlinks_read=bool(config.forbid_symlinks_read),
            forbid_symlinks_write=bool(config.forbid_symlinks_write),
            enforce_root_read=bool(config.enforce_root_read),
            enforce_root_write=bool(config.enforce_root_write),
        )
        self.dispatcher = McpToolDispatcher(mcp_cfg)
        self.pfh = self.dispatcher.pfh
        self._exec_lock = self.dispatcher._exec_lock

    def dispatch(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute an allowlisted GUI or read-only MCP RPC method."""
        if not isinstance(method, str) or not method.strip():
            raise ValueError("'method' must be a non-empty string.")
        if params is not None and not isinstance(params, dict):
            raise ValueError("'params' must be a JSON object.")
        name = method.strip()
        args: Dict[str, Any] = dict(params or {})

        if name in _READONLY_MCP_METHODS:
            if name in _RUN_DEFAULTED_MCP_METHODS and "run_id" not in args and self.config.run_id:
                args["run_id"] = self.config.run_id
            tool_res = self.dispatcher.call_tool(name, args)
            if tool_res.get("isError") is True:
                sc = tool_res.get("structuredContent") or {}
                err_text = sc.get("error") or "Tool returned an error."
                raise ValueError(str(err_text))
            sc = tool_res.get("structuredContent")
            return dict(sc) if isinstance(sc, dict) else {}

        if name == "gui_list_runs":
            return self._handle_list_runs(args)
        if name == "gui_assets_overview":
            return self._handle_assets_overview(args)
        if name == "gui_deferrals_overview":
            return self._handle_deferrals_overview(args)
        if name == "gui_render_export":
            return self._handle_render_export(args)
        if name == "gui_propose_deferral":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_propose_deferral' requires --allow-write.")
            return self._handle_propose_deferral(args)
        if name == "gui_promote_shadow_asset":
            if not self.config.allow_write:
                raise PermissionError("Write operation 'gui_promote_shadow_asset' requires --allow-write.")
            return self._handle_promote_shadow_asset(args)

        raise ValueError(f"Unknown GUI RPC method: '{name}'.")

    # ------------------------------------------------------------------
    # GUI-specific read-only handlers
    # ------------------------------------------------------------------

    def _resolve_existing_assets_path(self) -> Optional[Path]:
        """Resolve configured assets.yaml or sibling `<db_dir>/assets.yaml` if present."""
        if self.config.assets_path is not None:
            candidate = Path(self.config.assets_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        fallback = Path(self.config.db_path).expanduser().parent / "assets.yaml"
        if os.path.lexists(str(fallback)):
            return fallback
        return None

    def _resolve_existing_decisions_path(self) -> Optional[Path]:
        """Resolve configured decisions.yaml or sibling `<db_dir>/decisions.yaml` if present."""
        if self.config.decisions_path is not None:
            candidate = Path(self.config.decisions_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        fallback = Path(self.config.db_path).expanduser().parent / "decisions.yaml"
        if os.path.lexists(str(fallback)):
            return fallback
        return None

    def _handle_list_runs(self, args: Dict[str, Any]) -> Dict[str, Any]:
        if args:
            raise ValueError(f"Unexpected parameter(s) for gui_list_runs: {', '.join(sorted(args))}.")
        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                runs = list_runs(db)
            resolved_assets = self._resolve_existing_assets_path()
            resolved_decisions = self._resolve_existing_decisions_path()
        default_run_id: Optional[str] = None
        if self.config.run_id and any(r.get("run_id") == self.config.run_id for r in runs):
            default_run_id = self.config.run_id
        elif runs:
            selected = next((r for r in runs if int(r.get("finding_count") or 0) > 0), runs[0])
            default_run_id = str(selected["run_id"])
        return {
            "runs": runs,
            "default_run_id": default_run_id,
            "allow_write": bool(self.config.allow_write),
            "has_assets_path": bool(self.config.assets_path is not None or resolved_assets is not None),
            "has_decisions_path": bool(self.config.decisions_path is not None or resolved_decisions is not None),
        }

    def _handle_assets_overview(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {"run_id"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_assets_overview: {', '.join(sorted(extra))}.")
        req_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_id, _, _ = _resolve_run_id(db, req_run)
                checked_assets: Optional[Path] = None
                matcher: Optional[AssetContextMatcher] = None
                raw_assets_candidate = self._resolve_existing_assets_path()
                if raw_assets_candidate is not None:
                    checked_assets = self.pfh.ensure_readable_file(raw_assets_candidate, label="Assets Config")
                    matcher = AssetContextMatcher.from_file(checked_assets, pfh=self.pfh)

                audit_fn = None
                try:
                    from vulnparse_pin.core.inventory_compiler import audit_assets_against_db as audit_fn
                except ImportError:
                    audit_fn = None

                if callable(audit_fn):
                    audit_dict = _coerce_result_dict(audit_fn(db, run_id, asset_matcher=matcher))
                    stale_rules = list(audit_dict.get("stale_rules") or [])
                    return {
                        **audit_dict,
                        "run_id": run_id,
                        "assets_path": str(checked_assets) if checked_assets is not None else None,
                        "stale_rule_count": len(stale_rules),
                        "stale_rules_count": len(stale_rules),
                    }

                all_assets = _query_all_run_assets(db, run_id)
                shadow_rows = [a for a in all_assets if a.get("inventory_status") == "unmatched_shadow"]
                matched_rows = [a for a in all_assets if a.get("inventory_status") == "matched"]
                stale_rules_fb: List[Dict[str, Any]] = []
                if matcher is not None:
                    matched_rule_ids = {
                        str(a["matched_rule_id"])
                        for a in all_assets
                        if a.get("matched_rule_id")
                    }
                    for rule in matcher.rules:
                        if rule.rule_id not in matched_rule_ids:
                            stale_rules_fb.append(
                                {
                                    "id": rule.rule_id,
                                    "rule_id": rule.rule_id,
                                    "owner": rule.owner,
                                    "criticality": rule.criticality,
                                    "internet_facing": rule.internet_facing,
                                }
                            )

        total_assets = len(all_assets)
        matched_count = len(matched_rows)
        shadow_count = len(shadow_rows)
        coverage_pct = round((matched_count / total_assets) * 100.0, 2) if total_assets > 0 else 100.0
        return {
            "run_id": run_id,
            "assets_path": str(checked_assets) if checked_assets is not None else None,
            "total_assets": total_assets,
            "matched_assets": matched_count,
            "shadow_assets_count": shadow_count,
            "coverage_pct": coverage_pct,
            "assets": all_assets,
            "shadow_assets": shadow_rows,
            "stale_rules": stale_rules_fb,
            "stale_rule_count": len(stale_rules_fb),
            "stale_rules_count": len(stale_rules_fb),
        }

    def _handle_deferrals_overview(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {"run_id"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_deferrals_overview: {', '.join(sorted(extra))}.")
        req_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")

        with self._exec_lock:
            checked_decisions: Optional[Path] = None
            raw_decisions = self._resolve_existing_decisions_path()
            file_entries: List[Tuple[str, Any]] = []
            if raw_decisions is not None:
                checked_decisions = self.pfh.ensure_readable_file(raw_decisions, label="Decisions Config")
                dec_reg = DecisionsRegistry.from_file(checked_decisions, pfh=self.pfh)
                for ent in dec_reg.entries:
                    file_entries.append(("decisions.yaml", ent))

            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None:
                checked_assets = self.pfh.ensure_readable_file(raw_assets, label="Assets Config")
                inline_reg = AssetContextMatcher.from_file(checked_assets, pfh=self.pfh).inline_decisions_registry()
                if inline_reg is not None:
                    for ent in inline_reg.entries:
                        file_entries.append(("assets.yaml (inline)", ent))

            rule_meta_by_id: Dict[str, Dict[str, Any]] = {}
            rules_out: List[Dict[str, Any]] = []
            for source_label, ent in file_entries:
                r_obj = {
                    "id": ent.id,
                    "source": source_label,
                    "status": ent.status,
                    "cve_or_rule_id": ent.cve_or_rule_id,
                    "asset_pattern": ent.asset_pattern,
                    "asset_id": ent.asset_id,
                    "owner": ent.owner,
                    "created_at": ent.created_at,
                    "expires_at": ent.expires_at,
                    "rationale": ent.rationale,
                    "assumptions": dict(ent.assumptions or {}),
                    "matched_findings_count": 0,
                    "effective_statuses": {},
                }
                if ent.id not in rule_meta_by_id:
                    rule_meta_by_id[ent.id] = r_obj
                rules_out.append(r_obj)

            resolved_run_id: Optional[str] = None
            tagged_findings: List[Dict[str, Any]] = []
            matched_counts_by_id: Dict[str, Dict[str, int]] = {}
            with self.dispatcher._open_db_ro() as db:
                runs = list_runs(db)
                if runs:
                    resolved_run_id, _, _ = _resolve_run_id(db, req_run)
                    raw_rows, _ = query_findings_page(
                        db,
                        resolved_run_id,
                        decision_status="non_active",
                        limit=500,
                        offset=0,
                    )
                    assumed_by_fid: Dict[str, Dict[str, Any]] = {}
                    if _table_exists(db.conn, "triage_decisions"):
                        td_rows = db.execute(
                            """
                            SELECT finding_id, assumed_state_json
                            FROM triage_decisions
                            WHERE run_id = ? AND LOWER(TRIM(COALESCE(decision_status, 'active'))) != 'active'
                            """,
                            [resolved_run_id],
                        ).fetchall()
                        for td_fid, td_assumed in td_rows:
                            if td_assumed:
                                try:
                                    parsed = json.loads(str(td_assumed))
                                    if isinstance(parsed, dict):
                                        assumed_by_fid[str(td_fid)] = parsed
                                except Exception:
                                    pass
                        cnt_rows = db.execute(
                            """
                            SELECT decision_id, LOWER(TRIM(COALESCE(decision_status, 'active'))), COUNT(*)
                            FROM triage_decisions
                            WHERE run_id = ? AND decision_id IS NOT NULL AND TRIM(decision_id) != ''
                            GROUP BY 1, 2
                            """,
                            [resolved_run_id],
                        ).fetchall()
                        for did, dstat, cnt in cnt_rows:
                            did_s = str(did)
                            dstat_s = str(dstat or "active")
                            matched_counts_by_id.setdefault(did_s, {})[dstat_s] = int(cnt or 0)

                    for row in raw_rows:
                        fid = str(row.get("finding_id") or "")
                        did = str(row.get("decision_id") or "") or None
                        assumed_obj = assumed_by_fid.get(fid, {})
                        rule_meta = rule_meta_by_id.get(did) if did else None
                        violated = assumed_obj.get("violated_predicates")
                        if not isinstance(violated, list):
                            violated = []
                        reasons = assumed_obj.get("reasons")
                        if not isinstance(reasons, list):
                            reasons = []
                        tagged_findings.append(
                            {
                                "finding_id": fid,
                                "primary_cve": row.get("primary_cve"),
                                "title": str(row.get("title") or ""),
                                "asset_id": str(row.get("asset_id") or ""),
                                "hostname": str(
                                    row.get("hostname")
                                    or row.get("ip_address")
                                    or row.get("target_uri")
                                    or row.get("image_or_repo")
                                    or row.get("asset_id")
                                    or ""
                                ),
                                "ip_address": row.get("ip_address"),
                                "priority_tier": str(row.get("priority_tier") or ""),
                                "sla_bucket": str(row.get("sla_bucket") or "Unclassified"),
                                "operational_score": round(_safe_finite_nonneg(row.get("operational_score")), 4),
                                "in_kev": bool(row.get("in_kev")),
                                "pre_kev_flag": bool(row.get("pre_kev_flag")),
                                "decision_status": str(row.get("decision_status") or "active").lower(),
                                "decision_id": did,
                                "rationale_summary": str(row.get("rationale_summary") or ""),
                                "owner": (rule_meta.get("owner") if rule_meta else None) or assumed_obj.get("owner"),
                                "expires_at": (rule_meta.get("expires_at") if rule_meta else None) or assumed_obj.get("expires_at"),
                                "rationale": (rule_meta.get("rationale") if rule_meta else None) or assumed_obj.get("rationale"),
                                "source": rule_meta.get("source") if rule_meta else None,
                                "assumptions": (rule_meta.get("assumptions") if rule_meta else {}) or {},
                                "violated_predicates": [str(v) for v in violated],
                                "violation_reasons": [str(r) for r in reasons],
                            }
                        )
                elif req_run is not None and str(req_run).strip():
                    raise ValueError(f"Run '{req_run}' does not exist in workspace.")

        for r_obj in rules_out:
            eff_map = dict(matched_counts_by_id.get(r_obj["id"], {}))
            r_obj["effective_statuses"] = eff_map
            r_obj["matched_findings_count"] = sum(eff_map.values())

        deferred_valid_count = sum(
            1 for f in tagged_findings if f["decision_status"] in ("deferred_valid", "deferred")
        )
        accepted_valid_count = sum(
            1 for f in tagged_findings if f["decision_status"] in ("accepted_valid", "accepted")
        )
        mitigated_count = sum(1 for f in tagged_findings if f["decision_status"] == "mitigated")
        invalidated_count = sum(
            1
            for f in tagged_findings
            if f["decision_status"] in ("deferred_invalidated", "accepted_invalidated", "mitigated_invalidated")
        )
        waived_total = deferred_valid_count + accepted_valid_count + mitigated_count
        unmatched_rule_count = sum(1 for r in rules_out if int(r["matched_findings_count"]) == 0)

        return {
            "run_id": resolved_run_id,
            "decisions_path": str(checked_decisions) if checked_decisions is not None else None,
            "summary": {
                "deferred_valid_count": deferred_valid_count,
                "accepted_valid_count": accepted_valid_count,
                "mitigated_count": mitigated_count,
                "waived_total": waived_total,
                "invalidated_count": invalidated_count,
                "total_tagged_findings": len(tagged_findings),
                "registry_rule_count": len(rules_out),
                "unmatched_rule_count": unmatched_rule_count,
            },
            "findings": tagged_findings,
            "rules": rules_out,
        }

    def _handle_render_export(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {"format", "run_id", "finding_id"}
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_render_export: {', '.join(sorted(extra))}.")
        raw_fmt = args.get("format")
        if not isinstance(raw_fmt, str) or not raw_fmt.strip():
            raise ValueError("'format' is required and must be a non-empty string.")
        fmt = raw_fmt.strip().lower()
        if fmt not in _GUI_EXPORT_FORMATS:
            raise ValueError(
                f"Unsupported export format '{raw_fmt}'. Allowed: {', '.join(sorted(_GUI_EXPORT_FORMATS))}."
            )
        req_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if req_run is not None and not isinstance(req_run, str):
            raise ValueError("'run_id' must be a string.")
        finding_id = args.get("finding_id")
        if finding_id is not None:
            if not isinstance(finding_id, str) or not finding_id.strip():
                raise ValueError("'finding_id' must be a non-empty string.")
            finding_id = finding_id.strip()
            if fmt not in ("dossier-html", "dossier-md"):
                raise ValueError("'finding_id' only applies to dossier-html and dossier-md formats.")

        from vulnparse_pin.reporting import renderer as _renderer

        with self._exec_lock:
            with self.dispatcher._open_db_ro() as db:
                run_id, _, runs = _resolve_run_id(db, req_run)
                diff_report = None
                if fmt in ("dossier-html", "dossier-md", "roadmap-html", "roadmap-md") and len(runs) >= 2:
                    try:
                        diff_report = DiffEngine(db).compare(target_run_id=run_id, persist=False)
                    except Exception:
                        diff_report = None

                if fmt == "dossier-html":
                    content = _renderer.render_dossier_html(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "dossier-md":
                    content = _renderer.render_dossier_markdown(
                        db, run_id, finding_id=finding_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "roadmap-html":
                    content = _renderer.render_executive_roadmap_html(
                        db, run_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "roadmap-md":
                    content = _renderer.render_executive_roadmap_markdown(
                        db, run_id, diff_report=diff_report, template_dir=self.config.template_dir
                    )
                elif fmt == "remediation-md":
                    content = _renderer.render_remediation_markdown(db, run_id)
                elif fmt == "remediation-json":
                    content = _renderer.render_remediation_json(db, run_id)
                else:  # simulator-html
                    render_sim = getattr(_renderer, "render_simulator_html", None)
                    rendered = None
                    if callable(render_sim):
                        ok_call, sim_html = _invoke_with_matching_kwargs(
                            render_sim,
                            {
                                "db": db,
                                "run_id": run_id,
                                "template_dir": self.config.template_dir,
                            },
                        )
                        if ok_call and isinstance(sim_html, str):
                            rendered = sim_html
                    content = rendered if rendered is not None else _render_simulator_html_fallback(db, run_id)

        suffix_name, mime_type = _GUI_EXPORT_FORMATS[fmt]
        stem = _safe_filename_stem(run_id)
        if finding_id:
            filename = f"vpp_{stem}_{_safe_filename_stem(finding_id)}_{suffix_name}"
        else:
            filename = f"vpp_{stem}_{suffix_name}"
        return {
            "run_id": run_id,
            "format": fmt,
            "filename": filename,
            "mime_type": mime_type,
            "content": content,
        }

    # ------------------------------------------------------------------
    # GUI write-gated handlers (require allow_write=True)
    # ------------------------------------------------------------------

    def _handle_propose_deferral(self, args: Dict[str, Any]) -> Dict[str, Any]:
        extra = set(args.keys()) - {
            "asset_pattern",
            "cve_or_rule_id",
            "status",
            "rationale",
            "owner",
            "expires_at",
            "assumptions",
            "run_id",
        }
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_propose_deferral: {', '.join(sorted(extra))}.")

        asset_pattern = args.get("asset_pattern")
        cve_or_rule_id = args.get("cve_or_rule_id")
        status = args.get("status")
        rationale = args.get("rationale")
        owner = args.get("owner")
        expires_at = args.get("expires_at")
        raw_assumptions = args.get("assumptions")
        requested_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if requested_run is not None and not isinstance(requested_run, str):
            raise ValueError("'run_id' must be a string.")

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

        with self._exec_lock:
            decisions_raw = self.config.decisions_path or (Path(self.config.db_path).expanduser().parent / "decisions.yaml")
            decisions_target = self.pfh.ensure_writable_file(
                decisions_raw,
                label="Decisions Config",
                create_parents=True,
                overwrite=True,
            )
            bundle, paths = self.dispatcher._resolve_active_config_bundle_and_paths()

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

            with locked_yaml_file(decisions_target, label="Decisions Config", pfh=self.pfh) as locked_dec:
                existed_before = os.path.lexists(str(locked_dec))
                orig_bytes: Optional[bytes] = None
                if existed_before:
                    with self.pfh.open_for_read(locked_dec, mode="rb", label="Decisions Config", log=False) as fh:
                        orig_bytes = fh.read()

                inline_decisions: Optional[DecisionsRegistry] = None
                raw_assets = self._resolve_existing_assets_path()
                if raw_assets is not None:
                    checked_assets = self.pfh.ensure_readable_file(raw_assets, label="Assets Config")
                    inline_decisions = AssetContextMatcher.from_file(checked_assets, pfh=self.pfh).inline_decisions_registry()

                target_run_id: Optional[str] = None
                ledger_appended = 0
                matched_findings_count = 0
                effective_statuses: Dict[str, int] = {}
                with self.dispatcher._open_db_rw() as db:
                    runs = list_runs(db)
                    run_meta: Dict[str, Any] = {}
                    if runs:
                        target_run_id, run_meta, _ = _resolve_run_id(db, requested_run)
                    elif requested_run is not None and str(requested_run).strip():
                        raise ValueError(f"Run '{requested_run}' does not exist in workspace.")

                    snap_run_row = None
                    snapshots: List[Tuple[str, List[str], List[Any]]] = []
                    if runs and target_run_id is not None:
                        snap_run_row = db.execute(
                            "SELECT decisions_sha256, manifest_digest FROM runs WHERE run_id = ?",
                            [target_run_id],
                        ).fetchone()
                        for tbl in (
                            "triage_decisions",
                            "remediation_actions",
                            "remediation_action_findings",
                            "ledger_events",
                        ):
                            if _table_exists(db.conn, tbl):
                                cur = db.execute(f"SELECT * FROM {tbl} WHERE run_id = ?", [target_run_id])
                                snapshots.append((tbl, [d[0] for d in cur.description], cur.fetchall()))
                    try:
                        saved = upsert_decision(locked_dec, entry, pfh=self.pfh, hold_lock=False)
                        reg = DecisionsRegistry.from_file(locked_dec, pfh=self.pfh)
                        eff_reg = merge_decisions_registries(reg, inline_decisions) or reg
                        decisions_sha256 = _compute_file_sha256(self.pfh, locked_dec, label="Decisions Config")

                        if runs and target_run_id is not None:
                            with db.transaction():
                                db.execute(
                                    "UPDATE runs SET decisions_sha256 = ?, manifest_digest = NULL WHERE run_id = ?",
                                    [decisions_sha256, target_run_id],
                                )
                            ledger = LedgerService()
                            services = Services(
                                db=db,
                                run_id=target_run_id,
                                decisions_registry=eff_reg,
                                ledger=ledger,
                            )
                            ctx = RunContext(
                                paths=paths,
                                pfh=self.pfh,
                                logger=_build_silent_mcp_logger(),
                                services=services,
                                db=db,
                                run_id=target_run_id,
                                decisions_registry=eff_reg,
                            )
                            f_count = db.execute(
                                "SELECT COUNT(*) FROM findings WHERE run_id = ?", [target_run_id]
                            ).fetchone()[0]
                            if int(f_count or 0) > 0:
                                TriageDecisionPass(
                                    bundle.triage_policy,
                                    profile=run_meta.get("profile") or "default",
                                    decisions_registry=eff_reg,
                                ).run(ctx)
                                RemediationPass().run(ctx)
                            ledger.append_event(
                                component="GUI",
                                event_type="GUI_DEFERRAL_RECORDED",
                                subject_ref=f"decision:{saved['id']}",
                                reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                reason_text=(
                                    f"GUI recorded {saved['status']} decision '{saved['id']}' for "
                                    f"{saved['cve_or_rule_id']} on '{saved['asset_pattern']}' (owner={saved['owner']})."
                                ),
                                evidence={
                                    "decision_id": saved["id"],
                                    "status": saved["status"],
                                    "cve_or_rule_id": saved["cve_or_rule_id"],
                                    "asset_pattern": saved["asset_pattern"],
                                    "owner": saved["owner"],
                                    "expires_at": saved.get("expires_at"),
                                    "assumptions": saved.get("assumptions"),
                                    "decisions_sha256": decisions_sha256,
                                },
                            )
                            ledger_appended = _append_rechained_ledger_events_to_db(db, target_run_id, ctx)
                            if _table_exists(db.conn, "triage_decisions"):
                                stat_rows = db.execute(
                                    """
                                    SELECT LOWER(TRIM(COALESCE(decision_status, 'active'))), COUNT(*)
                                    FROM triage_decisions
                                    WHERE run_id = ? AND decision_id = ?
                                    GROUP BY 1
                                    """,
                                    [target_run_id, saved["id"]],
                                ).fetchall()
                                for st_name, st_cnt in stat_rows:
                                    c_val = int(st_cnt or 0)
                                    effective_statuses[str(st_name)] = c_val
                                    matched_findings_count += c_val
                    except Exception as orig_exc:
                        rb_errors: List[str] = []
                        if runs and target_run_id is not None:
                            try:
                                run_upd = (
                                    (("decisions_sha256", "manifest_digest"), (snap_run_row[0], snap_run_row[1]))
                                    if snap_run_row is not None
                                    else None
                                )
                                _restore_db_run_snapshot(db, target_run_id, run_upd, snapshots)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        try:
                            if existed_before and orig_bytes is not None:
                                atomic_write_yaml_bytes(
                                    locked_dec,
                                    orig_bytes,
                                    label="Decisions Config",
                                    pfh=self.pfh,
                                )
                            elif not existed_before and os.path.lexists(str(locked_dec)):
                                locked_dec.unlink()
                        except Exception as yaml_rb_exc:
                            rb_errors.append(f"decisions.yaml rollback failed: {yaml_rb_exc}")
                        if rb_errors:
                            raise RuntimeError(
                                f"Rollback error after {type(orig_exc).__name__} ({orig_exc}): {'; '.join(rb_errors)}"
                            ) from orig_exc
                        raise

        return {
            "decision": saved,
            "decisions_path": str(decisions_target),
            "decisions_sha256": decisions_sha256,
            "run_id": target_run_id,
            "matched_findings_count": matched_findings_count,
            "effective_statuses": effective_statuses,
            "ledger_event_type": "GUI_DEFERRAL_RECORDED",
            "ledger_events_appended": ledger_appended,
        }

    def _handle_promote_shadow_asset(self, args: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = {
            "rule_id",
            "id",
            "asset_id",
            "ip_address",
            "ip",
            "cidrs",
            "hostname",
            "hostnames",
            "target_uri",
            "uris",
            "image_or_repo",
            "images",
            "repos",
            "aliases",
            "criticality",
            "internet_facing",
            "owner",
            "env",
            "tags",
            "run_id",
        }
        extra = set(args.keys()) - allowed_keys
        if extra:
            raise ValueError(f"Unexpected parameter(s) for gui_promote_shadow_asset: {', '.join(sorted(extra))}.")

        requested_run = args.get("run_id") if "run_id" in args else self.config.run_id
        if requested_run is not None and not isinstance(requested_run, str):
            raise ValueError("'run_id' must be a string.")

        raw_rule_id = args.get("rule_id") if args.get("rule_id") is not None else args.get("id")
        if raw_rule_id is not None and (not isinstance(raw_rule_id, str) or not raw_rule_id.strip()):
            raise ValueError("'rule_id' must be a non-empty string.")

        asset_id = args.get("asset_id")
        if asset_id is not None:
            if not isinstance(asset_id, str) or not asset_id.strip():
                raise ValueError("'asset_id' must be a non-empty string.")
            asset_id = asset_id.strip()

        raw_crit = args.get("criticality")
        criticality: Optional[str] = None
        if raw_crit is not None:
            if not isinstance(raw_crit, str) or raw_crit.strip().lower() not in _ALLOWED_CRITICALITIES:
                raise ValueError(
                    f"'criticality' must be one of: {', '.join(sorted(_ALLOWED_CRITICALITIES))}."
                )
            criticality = raw_crit.strip().lower()

        internet_facing = args.get("internet_facing")
        if internet_facing is not None and not isinstance(internet_facing, bool):
            raise ValueError("'internet_facing' must be a boolean.")

        owner = args.get("owner")
        if owner is not None:
            if not isinstance(owner, str) or not owner.strip():
                raise ValueError("'owner' must be a non-empty string.")
            owner = owner.strip()

        env_list = _normalize_str_list(args.get("env"), field_name="env")
        raw_tags = args.get("tags")
        tags: Dict[str, str] = {}
        if raw_tags is not None:
            if not isinstance(raw_tags, dict):
                raise ValueError("'tags' must be an object mapping strings to strings.")
            for k, v in raw_tags.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ValueError("'tags' keys and values must be strings.")
                tags[k] = v

        raw_cidrs = _normalize_str_list(args.get("cidrs"), field_name="cidrs")
        for ip_key in ("ip_address", "ip"):
            ip_val = args.get(ip_key)
            if ip_val is not None:
                if not isinstance(ip_val, str) or not ip_val.strip():
                    raise ValueError(f"'{ip_key}' must be a non-empty string.")
                raw_cidrs.append(ip_val.strip())
        cidrs = [_normalize_cidr_entry(c) for c in dict.fromkeys(raw_cidrs)]

        hostnames = _normalize_str_list(args.get("hostnames"), field_name="hostnames")
        if args.get("hostname") is not None:
            if not isinstance(args["hostname"], str) or not args["hostname"].strip():
                raise ValueError("'hostname' must be a non-empty string.")
            hostnames.append(args["hostname"].strip())
        hostnames = list(dict.fromkeys(hostnames))

        uris = _normalize_str_list(args.get("uris"), field_name="uris")
        if args.get("target_uri") is not None:
            if not isinstance(args["target_uri"], str) or not args["target_uri"].strip():
                raise ValueError("'target_uri' must be a non-empty string.")
            uris.append(args["target_uri"].strip())
        uris = list(dict.fromkeys(uris))

        images = _normalize_str_list(args.get("images"), field_name="images")
        if args.get("image_or_repo") is not None:
            if not isinstance(args["image_or_repo"], str) or not args["image_or_repo"].strip():
                raise ValueError("'image_or_repo' must be a non-empty string.")
            images.append(args["image_or_repo"].strip())
        images = list(dict.fromkeys(images))

        repos = list(dict.fromkeys(_normalize_str_list(args.get("repos"), field_name="repos")))
        aliases = list(dict.fromkeys(_normalize_str_list(args.get("aliases"), field_name="aliases")))

        with self._exec_lock:
            assets_raw = self.config.assets_path or (Path(self.config.db_path).expanduser().parent / "assets.yaml")
            assets_target = self.pfh.ensure_writable_file(
                assets_raw,
                label="Assets Config",
                create_parents=True,
                overwrite=True,
            )
            bundle, paths = self.dispatcher._resolve_active_config_bundle_and_paths()

            with locked_yaml_file(assets_target, label="Assets Config", pfh=self.pfh) as locked_assets:
                existed_before = os.path.lexists(str(locked_assets))
                orig_bytes: Optional[bytes] = None
                if existed_before:
                    with self.pfh.open_for_read(locked_assets, mode="rb", label="Assets Config", log=False) as fh:
                        orig_bytes = fh.read()

                existing_decisions_reg: Optional[DecisionsRegistry] = None
                raw_dec_path = self._resolve_existing_decisions_path()
                if raw_dec_path is not None:
                    checked_dec = self.pfh.ensure_readable_file(raw_dec_path, label="Decisions Config")
                    existing_decisions_reg = DecisionsRegistry.from_file(checked_dec, pfh=self.pfh)

                target_run_id: Optional[str] = None
                ledger_appended = 0
                assets_matched_count = 0
                with self.dispatcher._open_db_rw() as db:
                    runs = list_runs(db)
                    run_meta: Dict[str, Any] = {}
                    if runs:
                        target_run_id, run_meta, _ = _resolve_run_id(db, requested_run)
                    elif requested_run is not None and str(requested_run).strip():
                        raise ValueError(f"Run '{requested_run}' does not exist in workspace.")

                    # Hydrate selectors from DuckDB asset row when asset_id is supplied without explicit selectors
                    if asset_id and target_run_id and not (cidrs or hostnames or uris or images or repos or aliases):
                        a_row = db.execute(
                            """
                            SELECT ip_address, hostname, target_uri, image_or_repo
                            FROM assets WHERE run_id = ? AND asset_id = ?
                            """,
                            [target_run_id, asset_id],
                        ).fetchone()
                        if a_row is None:
                            raise ValueError(f"Asset '{asset_id}' was not found in run '{target_run_id}'.")
                        if a_row[0]:
                            cidrs.append(_normalize_cidr_entry(str(a_row[0])))
                        if a_row[1]:
                            hostnames.append(str(a_row[1]).strip())
                        if a_row[2]:
                            uris.append(str(a_row[2]).strip())
                        if a_row[3]:
                            images.append(str(a_row[3]).strip())

                    if not (cidrs or hostnames or uris or images or repos or aliases):
                        raise ValueError(
                            "At least one asset selector (ip_address/cidrs, hostname/hostnames, "
                            "target_uri/uris, image_or_repo/images, repos, aliases, or asset_id) is required."
                        )

                    if raw_rule_id is not None:
                        rule_id = raw_rule_id.strip()[:128]
                    else:
                        seed = (hostnames[0] if hostnames else None) or (cidrs[0] if cidrs else None) or asset_id or "shadow"
                        slug = re.sub(r"[^a-z0-9]+", "-", str(seed).lower()).strip("-")[:48] or "asset"
                        rule_id = f"promoted-{slug}"

                    rule_entry: Dict[str, Any] = {"id": rule_id}
                    if cidrs:
                        rule_entry["cidrs"] = cidrs
                    if hostnames:
                        rule_entry["hostnames"] = hostnames
                    if uris:
                        rule_entry["uris"] = uris
                    if images:
                        rule_entry["images"] = images
                    if repos:
                        rule_entry["repos"] = repos
                    if aliases:
                        rule_entry["aliases"] = aliases
                    if criticality is not None:
                        rule_entry["criticality"] = criticality
                    if internet_facing is not None:
                        rule_entry["internet_facing"] = internet_facing
                    if owner is not None:
                        rule_entry["owner"] = owner
                    if env_list:
                        rule_entry["env"] = env_list
                    if tags:
                        rule_entry["tags"] = tags

                    snap_run_row = None
                    snapshots: List[Tuple[str, List[str], List[Any]]] = []
                    if runs and target_run_id is not None:
                        snap_run_row = db.execute(
                            "SELECT assets_sha256, manifest_digest FROM runs WHERE run_id = ?",
                            [target_run_id],
                        ).fetchone()
                        for tbl in (
                            "assets",
                            "scores",
                            "triage_decisions",
                            "remediation_actions",
                            "remediation_action_findings",
                            "ledger_events",
                        ):
                            if _table_exists(db.conn, tbl):
                                cur_tbl = db.execute(f"SELECT * FROM {tbl} WHERE run_id = ?", [target_run_id])
                                snapshots.append((tbl, [d[0] for d in cur_tbl.description], cur_tbl.fetchall()))

                    try:
                        promote_fn = None
                        try:
                            from vulnparse_pin.core.inventory_compiler import promote_shadow_asset_rule as promote_fn
                        except ImportError:
                            promote_fn = None

                        promoted_ok = False
                        saved_rule: Dict[str, Any] = dict(rule_entry)
                        if callable(promote_fn):
                            primary_ip = cidrs[0].split("/", 1)[0] if cidrs else None
                            ok_call, res = _invoke_with_matching_kwargs(
                                promote_fn,
                                {
                                    "assets_path": locked_assets,
                                    "path": locked_assets,
                                    "output_path": locked_assets,
                                    "rule": rule_entry,
                                    "entry": rule_entry,
                                    "rule_id": rule_id,
                                    "id": rule_id,
                                    "db": db,
                                    "run_id": target_run_id,
                                    "asset_id": asset_id,
                                    "ip_address": primary_ip,
                                    "ip": primary_ip,
                                    "cidr": cidrs[0] if cidrs else None,
                                    "cidrs": cidrs or None,
                                    "hostnames": hostnames or None,
                                    "hostname": hostnames[0] if hostnames else None,
                                    "uris": uris or None,
                                    "target_uri": uris[0] if uris else None,
                                    "images": images or None,
                                    "image_or_repo": images[0] if images else None,
                                    "repos": repos or None,
                                    "aliases": aliases or None,
                                    "criticality": criticality,
                                    "internet_facing": internet_facing,
                                    "owner": owner,
                                    "env": env_list or None,
                                    "tags": tags or None,
                                    "pfh": self.pfh,
                                    "hold_lock": False,
                                },
                            )
                            if ok_call:
                                promoted_ok = True
                                if res is not None and not isinstance(res, (Path, str)):
                                    res_dict = _coerce_result_dict(res)
                                    cand = res_dict.get("rule") if isinstance(res_dict.get("rule"), dict) else res_dict
                                    if isinstance(cand, dict) and cand:
                                        saved_rule = dict(cand)
                                        if isinstance(saved_rule.get("id"), str) and saved_rule["id"].strip():
                                            rule_id = saved_rule["id"].strip()

                        if not promoted_ok:
                            saved_rule = _upsert_asset_rule_fallback(
                                locked_assets, rule_entry, pfh=self.pfh, hold_lock=False
                            )

                        # Fail-closed validation that updated assets.yaml is schema-valid
                        matcher = AssetContextMatcher.from_file(locked_assets, pfh=self.pfh)
                        assets_sha256 = _compute_file_sha256(self.pfh, locked_assets, label="Assets Config")

                        if runs and target_run_id is not None:
                            aliases_by_asset: Dict[str, List[str]] = {}
                            if _table_exists(db.conn, "asset_aliases"):
                                for aid_al, aval in db.execute(
                                    "SELECT asset_id, alias_value FROM asset_aliases WHERE run_id = ?",
                                    [target_run_id],
                                ).fetchall():
                                    if aid_al and aval:
                                        aliases_by_asset.setdefault(str(aid_al), []).append(str(aval))

                            asset_rows = db.execute(
                                """
                                SELECT asset_id, hostname, ip_address, target_uri, image_or_repo,
                                       internet_facing, declared_criticality, owner, env_tags_json,
                                       inventory_status, matched_rule_id
                                FROM assets
                                WHERE run_id = ?
                                """,
                                [target_run_id],
                            ).fetchall()
                            defined_rule_ids_lower = {r.rule_id.lower() for r in matcher.rules}

                            with db.transaction():
                                db.execute(
                                    "UPDATE runs SET assets_sha256 = ?, manifest_digest = NULL WHERE run_id = ?",
                                    [assets_sha256, target_run_id],
                                )
                                for (
                                    aid_val,
                                    h_val,
                                    ip_val,
                                    uri_val,
                                    img_val,
                                    prev_facing,
                                    prev_crit,
                                    prev_owner,
                                    prev_env_json,
                                    prev_inv_status,
                                    prev_matched_rule_id,
                                ) in asset_rows:
                                    live_ctx = matcher.resolve(
                                        ip=ip_val,
                                        hostname=h_val,
                                        target_uri=uri_val,
                                        image_or_repo=img_val,
                                        asset_id=aid_val,
                                    )
                                    if live_ctx.inventory_status != "matched":
                                        for alias_val in aliases_by_asset.get(str(aid_val), ()):
                                            probe = matcher.resolve(asset_id=alias_val)
                                            if probe.inventory_status == "matched":
                                                live_ctx = probe
                                                break

                                    if live_ctx.inventory_status == "matched" and live_ctx.matched_rule_id:
                                        assets_matched_count += 1
                                        new_facing = (
                                            live_ctx.internet_facing
                                            if live_ctx.internet_facing is not None
                                            else prev_facing
                                        )
                                        new_crit = (
                                            live_ctx.declared_criticality
                                            if live_ctx.declared_criticality is not None
                                            else prev_crit
                                        )
                                        new_owner = live_ctx.owner if live_ctx.owner is not None else prev_owner
                                        if live_ctx.env_tags or live_ctx.tags:
                                            new_env_json = json.dumps(
                                                {"env": list(live_ctx.env_tags), "tags": dict(live_ctx.tags)},
                                                sort_keys=True,
                                                allow_nan=False,
                                            )
                                        else:
                                            new_env_json = prev_env_json
                                        db.execute(
                                            """
                                            UPDATE assets
                                            SET inventory_status = 'matched',
                                                matched_rule_id = ?,
                                                internet_facing = ?,
                                                declared_criticality = ?,
                                                owner = ?,
                                                env_tags_json = ?
                                            WHERE run_id = ? AND asset_id = ?
                                            """,
                                            [
                                                live_ctx.matched_rule_id,
                                                new_facing,
                                                new_crit,
                                                new_owner,
                                                new_env_json,
                                                target_run_id,
                                                aid_val,
                                            ],
                                        )
                                    elif (
                                        prev_matched_rule_id
                                        and str(prev_matched_rule_id).strip().lower() in defined_rule_ids_lower
                                    ):
                                        db.execute(
                                            """
                                            UPDATE assets
                                            SET inventory_status = 'unmatched_shadow',
                                                matched_rule_id = NULL
                                            WHERE run_id = ? AND asset_id = ?
                                            """,
                                            [target_run_id, aid_val],
                                        )
                                    elif prev_inv_status == "matched":
                                        assets_matched_count += 1

                            eff_decisions = merge_decisions_registries(existing_decisions_reg, matcher.inline_decisions_registry())
                            ledger = LedgerService()
                            services = Services(
                                db=db,
                                run_id=target_run_id,
                                decisions_registry=eff_decisions,
                                ledger=ledger,
                            )
                            ctx = RunContext(
                                paths=paths,
                                pfh=self.pfh,
                                logger=_build_silent_mcp_logger(),
                                services=services,
                                db=db,
                                run_id=target_run_id,
                                decisions_registry=eff_decisions,
                            )
                            f_count = db.execute(
                                "SELECT COUNT(*) FROM findings WHERE run_id = ?", [target_run_id]
                            ).fetchone()[0]
                            if int(f_count or 0) > 0:
                                ScoringV3Pass(
                                    bundle.scoring_policy,
                                    ml_policy=getattr(bundle, "ml_policy", None),
                                ).run(ctx)
                                TriageDecisionPass(
                                    bundle.triage_policy,
                                    profile=run_meta.get("profile") or "default",
                                    decisions_registry=eff_decisions,
                                ).run(ctx)
                                RemediationPass().run(ctx)

                            ledger.append_event(
                                component="GUI",
                                event_type="GUI_ASSET_RULE_PROMOTED",
                                subject_ref=f"asset_rule:{rule_id}",
                                reason_code=DecisionReasonCodes.PASS_EXECUTION_COMPLETED,
                                reason_text=(
                                    f"GUI promoted shadow asset rule '{rule_id}' into {locked_assets.name}."
                                ),
                                evidence={
                                    "rule_id": rule_id,
                                    "asset_id": asset_id,
                                    "rule": saved_rule,
                                    "assets_sha256": assets_sha256,
                                    "matched_assets_after": assets_matched_count,
                                },
                            )
                            ledger_appended = _append_rechained_ledger_events_to_db(db, target_run_id, ctx)
                    except Exception as orig_exc:
                        rb_errors: List[str] = []
                        if runs and target_run_id is not None:
                            try:
                                run_upd = (
                                    (("assets_sha256", "manifest_digest"), (snap_run_row[0], snap_run_row[1]))
                                    if snap_run_row is not None
                                    else None
                                )
                                _restore_db_run_snapshot(db, target_run_id, run_upd, snapshots)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        try:
                            if existed_before and orig_bytes is not None:
                                atomic_write_yaml_bytes(
                                    locked_assets,
                                    orig_bytes,
                                    label="Assets Config",
                                    pfh=self.pfh,
                                )
                            elif not existed_before and os.path.lexists(str(locked_assets)):
                                locked_assets.unlink()
                        except Exception as yaml_rb_exc:
                            rb_errors.append(f"assets.yaml rollback failed: {yaml_rb_exc}")
                        if rb_errors:
                            raise RuntimeError(
                                f"Rollback error after {type(orig_exc).__name__} ({orig_exc}): {'; '.join(rb_errors)}"
                            ) from orig_exc
                        raise

        return {
            "rule_id": rule_id,
            "rule": saved_rule,
            "assets_path": str(assets_target),
            "assets_sha256": assets_sha256,
            "run_id": target_run_id,
            "matched_assets_after": assets_matched_count,
            "ledger_event_type": "GUI_ASSET_RULE_PROMOTED",
            "ledger_events_appended": ledger_appended,
        }


class VppGuiHttpServer(ThreadingHTTPServer):
    """Fail-closed ThreadingHTTPServer for the local VulnParse-Pin GUI workbench."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        gui_app: VppGuiApp,
        policy: HttpSecurityPolicy,
        *,
        max_concurrency: int = MAX_HTTP_CONCURRENCY,
        request_timeout: float = HTTP_SOCKET_TIMEOUT,
    ) -> None:
        self.gui_app = gui_app
        self.security_policy = policy
        self.csrf_token = secrets.token_urlsafe(32)
        self._conn_sem = threading.BoundedSemaphore(max(1, int(max_concurrency)))
        self.request_timeout = float(request_timeout)
        if ":" in str(server_address[0]):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, _VppGuiHttpHandler)
        # Update policy listen_port with resolved ephemeral port when port=0
        self.security_policy = HttpSecurityPolicy(
            bind_host=policy.bind_host,
            listen_port=int(self.server_port),
            allowed_hosts=policy.allowed_hosts,
            expected_token=policy.expected_token,
            max_body_bytes=policy.max_body_bytes,
        )

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            try:
                body = b'{"ok":false,"error":"Server busy: concurrency limit reached."}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                request.sendall(resp)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


class _VppGuiHttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = HTTP_SOCKET_TIMEOUT

    def setup(self) -> None:
        srv_timeout = getattr(self.server, "request_timeout", None)
        if isinstance(srv_timeout, (int, float)) and srv_timeout > 0:
            self.timeout = float(srv_timeout)
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        return

    def version_string(self) -> str:
        return "VulnParse-Pin"

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json_obj(
        self,
        status: int,
        obj: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        try:
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError) as exc:
            _GUI_LOGGER.error("Failed to serialize GUI JSON response: %s", exc)
            status = int(HTTPStatus.INTERNAL_SERVER_ERROR)
            body = b'{"ok":false,"error":"Internal serialization error."}'
        self._send_bytes(status, "application/json; charset=utf-8", body, extra_headers=extra_headers)

    def _send_http_error(
        self,
        status: HTTPStatus,
        message: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.close_connection = True
        headers = dict(extra_headers or {})
        headers.setdefault("Connection", "close")
        self._send_json_obj(int(status), {"ok": False, "error": str(message)}, extra_headers=headers)

    def _check_single_header(self, name: str) -> Tuple[bool, Optional[str]]:
        vals = self.headers.get_all(name) or []
        if len(vals) > 1:
            return False, None
        return True, (vals[0] if vals else None)

    def _enforce_security(self) -> bool:
        srv = self.server
        policy = srv.security_policy

        if self.headers.get_all("Transfer-Encoding"):
            self._send_http_error(HTTPStatus.NOT_IMPLEMENTED, "Transfer-Encoding is not supported.")
            return False

        ok_host, host_val = self._check_single_header("Host")
        if not ok_host:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Host header.")
            return False
        if not policy.check_host(host_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: invalid or mismatched Host header.")
            return False

        ok_origin, origin_val = self._check_single_header("Origin")
        if not ok_origin:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Origin header.")
            return False
        if not policy.check_origin(origin_val):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: untrusted Origin header.")
            return False

        ok_auth, auth_val = self._check_single_header("Authorization")
        if not ok_auth:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate Authorization header.")
            return False
        if not policy.check_bearer(auth_val):
            self._send_http_error(
                HTTPStatus.UNAUTHORIZED,
                "Unauthorized: missing or invalid Bearer token.",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return False

        ok_csrf_dup, _ = self._check_single_header("X-VPP-CSRF")
        if not ok_csrf_dup:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Bad Request: duplicate X-VPP-CSRF header.")
            return False

        return True

    def _reject_body_headers_on_bodyless(self) -> bool:
        cl_vals = self.headers.get_all("Content-Length") or []
        if cl_vals:
            if len(cl_vals) > 1:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
                return False
            parsed_cl = _parse_ascii_uint(cl_vals[0])
            if parsed_cl is None or parsed_cl > 0:
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Request body not permitted on this method.")
                return False
        return True

    def do_GET(self) -> None:
        if not self._enforce_security():
            return
        if not self._reject_body_headers_on_bodyless():
            return

        req_path = self.path.split("?", 1)[0]
        srv = self.server
        cfg = srv.gui_app.config

        if req_path in ("/", "/index.html"):
            doc = render_workbench_html(
                mode="loopback",
                csrf_token=srv.csrf_token,
                allow_write=bool(cfg.allow_write),
                initial_run_id=cfg.run_id,
            )
            self._send_bytes(
                int(HTTPStatus.OK),
                "text/html; charset=utf-8",
                doc.encode("utf-8"),
                extra_headers={"Content-Security-Policy": _GUI_CSP_HEADER},
            )
            return

        if req_path == "/healthz":
            self._send_json_obj(
                int(HTTPStatus.OK),
                {
                    "status": "ok",
                    "mode": "gui",
                    "version": __version__,
                    "allow_write": bool(cfg.allow_write),
                },
            )
            return

        self._send_http_error(HTTPStatus.NOT_FOUND, f"Not Found: {req_path}")

    def do_POST(self) -> None:
        if not self._enforce_security():
            return

        req_path = self.path.split("?", 1)[0]
        if req_path != "/api/rpc":
            self._send_http_error(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {req_path}")
            return

        ok_ct, raw_ct = self._check_single_header("Content-Type")
        if not ok_ct:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Type header.")
            return
        media_type = str(raw_ct or "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._send_http_error(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                "Unsupported Media Type: Content-Type must be application/json.",
            )
            return

        _, csrf_val = self._check_single_header("X-VPP-CSRF")
        srv = self.server
        if not csrf_val or not hmac.compare_digest(
            str(csrf_val).strip().encode("utf-8"),
            srv.csrf_token.encode("utf-8"),
        ):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: missing or invalid X-VPP-CSRF token.")
            return

        cl_vals = self.headers.get_all("Content-Length") or []
        if not cl_vals:
            self._send_http_error(HTTPStatus.LENGTH_REQUIRED, "Content-Length header is required.")
            return
        if len(cl_vals) > 1:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Duplicate Content-Length header.")
            return
        content_length = _parse_ascii_uint(cl_vals[0])
        if content_length is None:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")
            return

        if content_length > srv.security_policy.max_body_bytes:
            self._send_http_error(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {srv.security_policy.max_body_bytes} byte limit.",
            )
            return

        try:
            body = self.rfile.read(content_length)
        except (socket.timeout, TimeoutError, OSError):
            self._send_http_error(HTTPStatus.REQUEST_TIMEOUT, "Timed out reading request body.")
            return
        if len(body) != content_length:
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Incomplete request body.")
            return

        try:
            raw_text = body.decode("utf-8")
            if VppMcpServer._exceeds_json_depth(raw_text):
                self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid JSON: nesting depth exceeded.")
                return
            payload = json.loads(raw_text)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Invalid UTF-8 JSON body.")
            return

        if not isinstance(payload, dict):
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Expected JSON object with 'method' and optional 'params'.")
            return
        method = payload.get("method")
        params = payload.get("params")
        if not isinstance(method, str) or not method.strip():
            self._send_http_error(HTTPStatus.BAD_REQUEST, "Missing or invalid 'method' field.")
            return
        if params is not None and not isinstance(params, dict):
            self._send_http_error(HTTPStatus.BAD_REQUEST, "'params' must be a JSON object.")
            return

        try:
            result = srv.gui_app.dispatch(method.strip(), params or {})
        except (PermissionError, ToolDisabledError) as exc:
            self._send_json_obj(int(HTTPStatus.FORBIDDEN), {"ok": False, "error": str(exc)})
            return
        except (
            ValueError,
            FilePathError,
            FilePermissionError,
            FileNotFoundError,
            VppError,
            YAMLError,
        ) as exc:
            self._send_json_obj(int(HTTPStatus.BAD_REQUEST), {"ok": False, "error": str(exc)})
            return
        except Exception as exc:
            _GUI_LOGGER.exception("Unexpected internal error executing GUI RPC '%s': %s", method, exc)
            self._send_json_obj(
                int(HTTPStatus.INTERNAL_SERVER_ERROR),
                {"ok": False, "error": "Internal server error executing RPC."},
            )
            return

        self._send_json_obj(int(HTTPStatus.OK), {"ok": True, "result": result})

    def do_PUT(self) -> None:
        if not self._enforce_security():
            return
        self._send_http_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "Method Not Allowed.",
            extra_headers={"Allow": "GET, POST"},
        )

    def do_DELETE(self) -> None:
        if not self._enforce_security():
            return
        if not self._reject_body_headers_on_bodyless():
            return
        self._send_http_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "Method Not Allowed.",
            extra_headers={"Allow": "GET, POST"},
        )

    def do_PATCH(self) -> None:
        if not self._enforce_security():
            return
        self._send_http_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "Method Not Allowed.",
            extra_headers={"Allow": "GET, POST"},
        )

    def do_HEAD(self) -> None:
        if not self._enforce_security():
            return
        if not self._reject_body_headers_on_bodyless():
            return
        self._send_http_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "Method Not Allowed.",
            extra_headers={"Allow": "GET, POST"},
        )

    def do_OPTIONS(self) -> None:
        if not self._enforce_security():
            return
        if not self._reject_body_headers_on_bodyless():
            return
        self._send_http_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "Method Not Allowed.",
            extra_headers={"Allow": "GET, POST"},
        )


def create_gui_http_server(
    config: GuiServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    auth_token_env: Optional[str] = None,
) -> VppGuiHttpServer:
    """Validate HTTP security invariants fail-closed and return a bound VppGuiHttpServer."""
    expected_token = validate_http_security(host=host, port=port, auth_token_env=auth_token_env)
    norm_host = _normalize_host_literal(host)
    if is_loopback_host(norm_host):
        allowed_hosts = set(LOOPBACK_HOSTS) | {norm_host}
    else:
        allowed_hosts = {norm_host}
    policy = HttpSecurityPolicy(
        bind_host=norm_host,
        listen_port=int(port),
        allowed_hosts=allowed_hosts,
        expected_token=expected_token,
        max_body_bytes=MAX_MESSAGE_BYTES,
    )
    gui_app = VppGuiApp(config)
    return VppGuiHttpServer((norm_host, int(port)), gui_app, policy)


def serve_gui(
    config: GuiServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    auth_token_env: Optional[str] = None,
    open_browser: bool = True,
) -> int:
    """Start the local VulnParse-Pin GUI HTTP server and serve until interrupted."""
    server = create_gui_http_server(config, host=host, port=port, auth_token_env=auth_token_env)
    bound_host = _normalize_host_literal(host)
    if ":" in bound_host:
        url = f"http://[{bound_host}]:{server.server_port}/"
    else:
        url = f"http://{bound_host}:{server.server_port}/"
    write_label = "enabled" if config.allow_write else "read-only"
    print(f"VulnParse-Pin v{__version__} GUI Workbench running at {url} ({write_label})", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


__all__ = [
    "GuiServerConfig",
    "VppGuiApp",
    "VppGuiHttpServer",
    "create_gui_http_server",
    "serve_gui",
]
