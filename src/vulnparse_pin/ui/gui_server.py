# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Localhost fail-closed HTTP GUI server for the VulnParse-Pin v2.1 Workbench."""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
import hmac
from http import HTTPStatus
import inspect
import io
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple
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
)
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.deferral_tx import (
    DeferralTxRequest,
    compute_file_sha256_pfh,
    execute_transactional_deferral,
    restore_db_run_snapshot,
    rollback_yaml_file_safely,
    snapshot_db_run_state,
)
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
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
from vulnparse_pin.utils.http_hardening import (
    HTTP_SOCKET_TIMEOUT,
    MAX_HTTP_CONCURRENCY,
    MAX_MESSAGE_BYTES,
    BoundedThreadingHTTPServer,
    HardenedLocalHttpHandlerBase,
    HttpSecurityPolicy,
    build_http_security_policy,
    exceeds_json_depth,
    normalize_host_literal as _normalize_host_literal,
    safe_finite_nonneg,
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
    enforce_root_read: Optional[bool] = None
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


_safe_finite_nonneg = safe_finite_nonneg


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


_compute_file_sha256 = compute_file_sha256_pfh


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


def _strip_ansi_fallback(value: Any) -> str:
    """Strip ANSI/OSC escape sequences and control characters via renderer helper."""
    from vulnparse_pin.reporting.renderer import _strip_ansi_and_control

    return _strip_ansi_and_control(value, preserve_newlines=False)


def _parse_sanitized_ports_fallback(raw_ports: Any) -> List[Any]:
    parsed = _json_loads_safe(raw_ports, [])
    if not isinstance(parsed, list):
        return []
    out: List[Any] = []
    for item in parsed:
        if isinstance(item, int) and not isinstance(item, bool):
            out.append(item)
        elif item is not None:
            clean = _strip_ansi_fallback(item).strip()
            if clean:
                out.append(clean)
    return out


def _extract_sanitized_env_fallback(raw_env: Any) -> Optional[str]:
    parsed = _json_loads_safe(raw_env, None)
    items: List[str] = []
    if isinstance(parsed, list):
        for elem in parsed:
            c = _strip_ansi_fallback(elem).strip()
            if c and c not in items:
                items.append(c)
    elif isinstance(parsed, dict):
        val = parsed.get("environment") or parsed.get("env") or parsed.get("env_tags")
        if val is None and isinstance(parsed.get("tags"), dict):
            val = parsed["tags"].get("environment") or parsed["tags"].get("env")
        if isinstance(val, list):
            for elem in val:
                c = _strip_ansi_fallback(elem).strip()
                if c and c not in items:
                    items.append(c)
        elif isinstance(val, str):
            c = _strip_ansi_fallback(val).strip()
            if c:
                items.append(c)
    elif isinstance(raw_env, str):
        raw_s = raw_env.strip()
        if raw_s and raw_s not in ("{}", "[]", "null"):
            c = _strip_ansi_fallback(raw_s).strip()
            if c:
                items.append(c)
    return ", ".join(items) if items else None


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

    asset_agg: Dict[str, Dict[str, Any]] = {}
    if _table_exists(conn, "assets"):
        a_cols = _table_columns(conn, "assets")
        sel_host = "hostname" if "hostname" in a_cols else "NULL"
        sel_ip = "ip_address" if "ip_address" in a_cols else "NULL"
        sel_uri = "target_uri" if "target_uri" in a_cols else "NULL"
        sel_img = "image_or_repo" if "image_or_repo" in a_cols else "NULL"
        sel_inv = "inventory_status" if "inventory_status" in a_cols else "'unknown'"
        sel_decl = "declared_criticality" if "declared_criticality" in a_cols else "NULL"
        sel_der = "derived_criticality" if "derived_criticality" in a_cols else "NULL"
        sel_rule = "matched_rule_id" if "matched_rule_id" in a_cols else "NULL"
        sel_facing = "internet_facing" if "internet_facing" in a_cols else "NULL"
        sel_ports = "open_ports_json" if "open_ports_json" in a_cols else "NULL"
        sel_owner = "owner" if "owner" in a_cols else "NULL"
        sel_env = "env_tags_json" if "env_tags_json" in a_cols else "NULL"
        a_rows = conn.execute(
            f"""
            SELECT
                asset_id, {sel_host}, {sel_ip}, {sel_uri}, {sel_img}, {sel_inv},
                {sel_decl}, {sel_der}, {sel_rule}, {sel_facing}, {sel_ports},
                {sel_owner}, {sel_env}
            FROM assets
            WHERE run_id = ?
            ORDER BY asset_id ASC
            """,
            [rid],
        ).fetchall()
        for (
            raw_aid, raw_host, raw_ip, raw_uri, raw_img, raw_inv,
            raw_decl, raw_der, raw_rule, raw_facing, raw_ports,
            raw_owner, raw_env,
        ) in a_rows:
            clean_aid = _strip_ansi_fallback(raw_aid or "")
            clean_host = _strip_ansi_fallback(raw_host) if raw_host else None
            clean_ip = _strip_ansi_fallback(raw_ip) if raw_ip else None
            clean_uri = _strip_ansi_fallback(raw_uri) if raw_uri else None
            clean_img = _strip_ansi_fallback(raw_img) if raw_img else None
            clean_label = clean_host or clean_ip or clean_uri or clean_img or clean_aid
            clean_inv = _strip_ansi_fallback(raw_inv or "") or "unknown"
            asset_agg[clean_aid] = {
                "asset_id": clean_aid,
                "label": clean_label,
                "hostname": clean_host,
                "ip_address": clean_ip,
                "inventory_status": clean_inv,
                "declared_criticality": _strip_ansi_fallback(raw_decl) if raw_decl else None,
                "derived_criticality": _strip_ansi_fallback(raw_der) if raw_der else None,
                "matched_rule_id": _strip_ansi_fallback(raw_rule) if raw_rule else None,
                "internet_facing": bool(raw_facing) if raw_facing is not None else None,
                "open_ports": _parse_sanitized_ports_fallback(raw_ports),
                "owner": _strip_ansi_fallback(raw_owner) if raw_owner else None,
                "environment": _extract_sanitized_env_fallback(raw_env),
                "finding_count": 0,
                "kev_count": 0,
                "p1_count": 0,
                "pre_kev_count": 0,
                "total_risk_raw": 0.0,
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
            td.decision_id,
            f.asset_id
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
        fid = _strip_ansi_fallback(row[0])
        fid_to_idx[str(row[0])] = idx
        clean_aid = _strip_ansi_fallback(row[13] or "")
        clean_label = _strip_ansi_fallback(row[4] or "")
        clean_inv = _strip_ansi_fallback(row[5] or "matched") or "matched"
        op_score = round(_safe_finite_nonneg(row[6]), 4)
        in_kev_flag = bool(row[7])
        pre_kev_val = bool(row[8])
        tier_str = _strip_ansi_fallback(row[9] or "")
        compact_findings.append(
            {
                "finding_id": fid,
                "primary_cve": _strip_ansi_fallback(row[1]).upper() if row[1] else None,
                "title": _strip_ansi_fallback(row[2] or ""),
                "scoring_track": _strip_ansi_fallback(row[3] or "cve_threat"),
                "asset_id": clean_aid,
                "hostname": clean_label,
                "inventory_status": clean_inv,
                "operational_score": op_score,
                "in_kev": in_kev_flag,
                "pre_kev_flag": pre_kev_val,
                "priority_tier": tier_str,
                "sla_bucket": _strip_ansi_fallback(row[10] or "Unclassified"),
                "decision_status": _strip_ansi_fallback(row[11] or "active"),
                "decision_id": _strip_ansi_fallback(row[12]) if row[12] else None,
            }
        )
        a_entry = asset_agg.get(clean_aid)
        if a_entry is None:
            a_entry = {
                "asset_id": clean_aid,
                "label": clean_label or clean_aid,
                "hostname": clean_label or None,
                "ip_address": None,
                "inventory_status": clean_inv,
                "declared_criticality": None,
                "derived_criticality": None,
                "matched_rule_id": None,
                "internet_facing": None,
                "open_ports": [],
                "owner": None,
                "environment": None,
                "finding_count": 0,
                "kev_count": 0,
                "p1_count": 0,
                "pre_kev_count": 0,
                "total_risk_raw": 0.0,
            }
            asset_agg[clean_aid] = a_entry
        a_entry["finding_count"] += 1
        if in_kev_flag:
            a_entry["kev_count"] += 1
        if tier_str.upper() in ("P1", "P1B"):
            a_entry["p1_count"] += 1
        if pre_kev_val:
            a_entry["pre_kev_count"] += 1
        a_entry["total_risk_raw"] += float(op_score)

    assets_list: List[Dict[str, Any]] = []
    for entry in asset_agg.values():
        assets_list.append(
            {
                "asset_id": entry["asset_id"],
                "label": entry["label"],
                "hostname": entry["hostname"],
                "ip_address": entry["ip_address"],
                "inventory_status": entry["inventory_status"],
                "declared_criticality": entry["declared_criticality"],
                "derived_criticality": entry["derived_criticality"],
                "matched_rule_id": entry["matched_rule_id"],
                "internet_facing": entry["internet_facing"],
                "open_ports": entry["open_ports"],
                "owner": entry["owner"],
                "environment": entry["environment"],
                "finding_count": int(entry["finding_count"]),
                "kev_count": int(entry["kev_count"]),
                "p1_count": int(entry["p1_count"]),
                "pre_kev_count": int(entry["pre_kev_count"]),
                "total_risk": round(float(entry["total_risk_raw"]), 4),
            }
        )
    assets_list.sort(key=lambda item: (-item["total_risk"], -item["finding_count"], item["asset_id"]))

    non_active_rows, _ = query_findings_page(db, rid, decision_status="non_active", limit=500, offset=0)
    deferred_findings = [
        {
            "finding_id": _strip_ansi_fallback(item.get("finding_id") or ""),
            "primary_cve": _strip_ansi_fallback(item.get("primary_cve")).upper() if item.get("primary_cve") else None,
            "title": _strip_ansi_fallback(item.get("title") or ""),
            "hostname": _strip_ansi_fallback(
                item.get("hostname")
                or item.get("ip_address")
                or item.get("target_uri")
                or item.get("image_or_repo")
                or item.get("asset_id")
                or ""
            ),
            "priority_tier": _strip_ansi_fallback(item.get("priority_tier") or ""),
            "sla_bucket": _strip_ansi_fallback(item.get("sla_bucket") or "Unclassified"),
            "operational_score": round(_safe_finite_nonneg(item.get("operational_score")), 4),
            "in_kev": bool(item.get("in_kev")),
            "decision_status": _strip_ansi_fallback(item.get("decision_status") or "active"),
            "decision_id": _strip_ansi_fallback(item.get("decision_id")) if item.get("decision_id") else None,
            "rationale_summary": _strip_ansi_fallback(item.get("rationale_summary") or ""),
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

    shadow_assets = [a for a in assets_list if a["inventory_status"] == "unmatched_shadow"][:50]
    snapshot = {
        "schema_version": "simulator.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "run_id": _strip_ansi_fallback(rid),
        "profile": _strip_ansi_fallback(run_meta["profile"]),
        "run_meta": run_meta,
        "summary": summary,
        "findings": compact_findings,
        "deferred_findings": deferred_findings,
        "actions": enriched_actions,
        "assets": assets_list,
        "shadow_assets": shadow_assets,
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
            enforce_root_read=config.enforce_root_read,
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

    def _is_within_pfh_roots(self, candidate: Path) -> bool:
        if not self.pfh.enforce_roots_on_read or not self.pfh.allowed_roots:
            return True
        try:
            resolved = candidate.expanduser().resolve()
        except OSError:
            return False
        for root in self.pfh.allowed_roots:
            try:
                resolved.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _default_config_dir(self) -> Path:
        if self.config.workspace_root is not None:
            return Path(self.config.workspace_root).expanduser()
        return Path(self.config.db_path).expanduser().parent

    def _resolve_existing_assets_path(self) -> Optional[Path]:
        """Resolve configured assets.yaml or default workspace_root / sibling assets.yaml if present."""
        if self.config.assets_path is not None:
            candidate = Path(self.config.assets_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        fallback = self._default_config_dir() / "assets.yaml"
        if os.path.lexists(str(fallback)):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback):
                return fallback
        return None

    def _resolve_existing_decisions_path(self) -> Optional[Path]:
        """Resolve configured decisions.yaml or default workspace_root / sibling decisions.yaml if present."""
        if self.config.decisions_path is not None:
            candidate = Path(self.config.decisions_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        fallback = self._default_config_dir() / "decisions.yaml"
        if os.path.lexists(str(fallback)):
            if self.config.workspace_root is not None or self._is_within_pfh_roots(fallback):
                return fallback
        return None

    def _load_effective_decisions_registry(self) -> Optional[DecisionsRegistry]:
        """Load decisions.yaml merged with inline assets.yaml waivers via PFH."""
        file_reg: Optional[DecisionsRegistry] = None
        raw_dec = self._resolve_existing_decisions_path()
        if raw_dec is not None:
            dec_pfh = self.dispatcher._pfh_for_decisions(raw_dec)
            checked_dec = dec_pfh.ensure_readable_file(raw_dec, label="Decisions Config")
            file_reg = DecisionsRegistry.from_file(checked_dec, pfh=dec_pfh)

        inline_reg: Optional[DecisionsRegistry] = None
        raw_assets = self._resolve_existing_assets_path()
        if raw_assets is not None:
            assets_pfh = self.dispatcher._pfh_for_assets(raw_assets)
            checked_assets = assets_pfh.ensure_readable_file(raw_assets, label="Assets Config")
            matcher = AssetContextMatcher.from_file(checked_assets, pfh=assets_pfh)
            if matcher.inline_decisions:
                inline_reg = matcher.inline_decisions_registry()

        return merge_decisions_registries(file_reg, inline_reg)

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
                    assets_pfh = self.dispatcher._pfh_for_assets(raw_assets_candidate)
                    checked_assets = assets_pfh.ensure_readable_file(raw_assets_candidate, label="Assets Config")
                    matcher = AssetContextMatcher.from_file(checked_assets, pfh=assets_pfh)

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
                dec_pfh = self.dispatcher._pfh_for_decisions(raw_decisions)
                checked_decisions = dec_pfh.ensure_readable_file(raw_decisions, label="Decisions Config")
                dec_reg = DecisionsRegistry.from_file(checked_decisions, pfh=dec_pfh)
                for ent in dec_reg.entries:
                    file_entries.append(("decisions.yaml", ent))

            raw_assets = self._resolve_existing_assets_path()
            if raw_assets is not None:
                assets_pfh = self.dispatcher._pfh_for_assets(raw_assets)
                checked_assets = assets_pfh.ensure_readable_file(raw_assets, label="Assets Config")
                inline_reg = AssetContextMatcher.from_file(checked_assets, pfh=assets_pfh).inline_decisions_registry()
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
                    eff_reg = self._load_effective_decisions_registry()
                    try:
                        diff_report = DiffEngine(db, decisions_registry=eff_reg).compare(
                            target_run_id=run_id, persist=False
                        )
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
            decisions_raw = (
                Path(self.config.decisions_path).expanduser()
                if self.config.decisions_path is not None
                else (self._default_config_dir() / "decisions.yaml")
            )
            dec_pfh = self.dispatcher._pfh_for_decisions(decisions_raw)
            decisions_target = dec_pfh.ensure_writable_file(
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

            def _load_inline_decisions() -> Optional[DecisionsRegistry]:
                raw_assets = self._resolve_existing_assets_path()
                if raw_assets is not None:
                    assets_pfh = self.dispatcher._pfh_for_assets(raw_assets)
                    checked_assets = assets_pfh.ensure_readable_file(raw_assets, label="Assets Config")
                    return AssetContextMatcher.from_file(checked_assets, pfh=assets_pfh).inline_decisions_registry()
                return None

            tx_result = execute_transactional_deferral(
                DeferralTxRequest(
                    decisions_path=decisions_target,
                    entry=entry,
                    decisions_pfh=dec_pfh,
                    ctx_pfh=self.pfh,
                    db_opener=self.dispatcher._open_db_rw,
                    requested_run_id=requested_run,
                    bundle=bundle,
                    paths=paths,
                    inline_decisions_loader=_load_inline_decisions,
                    logger=_build_silent_mcp_logger(),
                    label="Decisions Config",
                    ledger_component="GUI",
                    ledger_event_type="GUI_DEFERRAL_RECORDED",
                    ledger_reason_text=lambda saved_dec: (
                        f"GUI recorded {saved_dec['status']} decision '{saved_dec['id']}' for "
                        f"{saved_dec['cve_or_rule_id']} on '{saved_dec['asset_pattern']}' "
                        f"(owner={saved_dec['owner']})."
                    ),
                    ledger_append_fn=_append_rechained_ledger_events_to_db,
                    triage_pass_cls=TriageDecisionPass,
                    remediation_pass_cls=RemediationPass,
                )
            )

        return {
            "decision": tx_result.decision,
            "decisions_path": str(decisions_target),
            "decisions_sha256": tx_result.decisions_sha256,
            "run_id": tx_result.run_id,
            "matched_findings_count": tx_result.matched_findings_count,
            "effective_statuses": tx_result.effective_statuses,
            "ledger_event_type": "GUI_DEFERRAL_RECORDED",
            "ledger_events_appended": tx_result.ledger_events_appended,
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
            assets_raw = (
                Path(self.config.assets_path).expanduser()
                if self.config.assets_path is not None
                else (self._default_config_dir() / "assets.yaml")
            )
            assets_pfh = self.dispatcher._pfh_for_assets(assets_raw)
            assets_target = assets_pfh.ensure_writable_file(
                assets_raw,
                label="Assets Config",
                create_parents=True,
                overwrite=True,
            )
            bundle, paths = self.dispatcher._resolve_active_config_bundle_and_paths()

            with locked_yaml_file(assets_target, label="Assets Config", pfh=assets_pfh) as locked_assets:
                existed_before = os.path.lexists(str(locked_assets))
                orig_bytes: Optional[bytes] = None
                if existed_before:
                    with assets_pfh.open_for_read(locked_assets, mode="rb", label="Assets Config", log=False) as fh:
                        orig_bytes = fh.read()

                existing_decisions_reg: Optional[DecisionsRegistry] = None
                raw_dec_path = self._resolve_existing_decisions_path()
                if raw_dec_path is not None:
                    dec_pfh = self.dispatcher._pfh_for_decisions(raw_dec_path)
                    checked_dec = dec_pfh.ensure_readable_file(raw_dec_path, label="Decisions Config")
                    existing_decisions_reg = DecisionsRegistry.from_file(checked_dec, pfh=dec_pfh)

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

                    db_snapshot = (
                        snapshot_db_run_state(
                            db,
                            target_run_id,
                            run_columns=("assets_sha256", "manifest_digest"),
                            tables=(
                                "assets",
                                "scores",
                                "triage_decisions",
                                "remediation_actions",
                                "remediation_action_findings",
                                "ledger_events",
                            ),
                        )
                        if runs and target_run_id is not None
                        else None
                    )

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
                                    "pfh": assets_pfh,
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
                                locked_assets, rule_entry, pfh=assets_pfh, hold_lock=False
                            )

                        # Fail-closed validation that updated assets.yaml is schema-valid
                        matcher = AssetContextMatcher.from_file(locked_assets, pfh=assets_pfh)
                        assets_sha256 = _compute_file_sha256(assets_pfh, locked_assets, label="Assets Config")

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
                        if db_snapshot is not None:
                            try:
                                restore_db_run_snapshot(db, db_snapshot)
                            except Exception as db_rb_exc:
                                rb_errors.append(f"DuckDB rollback failed: {db_rb_exc}")
                        try:
                            rollback_yaml_file_safely(
                                locked_assets,
                                existed_before=existed_before,
                                orig_bytes=orig_bytes,
                                pfh=assets_pfh,
                                label="Assets Config",
                            )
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


class VppGuiHttpServer(BoundedThreadingHTTPServer):
    """Fail-closed ThreadingHTTPServer for the local VulnParse-Pin GUI workbench."""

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
        self.csrf_token = secrets.token_urlsafe(32)
        super().__init__(
            server_address,
            _VppGuiHttpHandler,
            policy,
            max_concurrency=max_concurrency,
            request_timeout=request_timeout,
        )

    def _format_busy_payload(self) -> Dict[str, Any]:
        return {"ok": False, "error": self.busy_error_message}

    def _busy_extra_headers(self) -> Tuple[Tuple[str, str], ...]:
        return (("Referrer-Policy", "no-referrer"),)


class _VppGuiHttpHandler(HardenedLocalHttpHandlerBase):
    """Hardened HTTP/1.1 handler for the VulnParse-Pin local GUI workbench."""

    extra_security_headers = (("Referrer-Policy", "no-referrer"),)
    extra_single_headers = ("X-VPP-CSRF",)

    def _format_error_payload(self, status: int, message: str) -> Dict[str, Any]:
        return {"ok": False, "error": str(message)}

    def do_GET(self) -> None:
        if not getattr(self, "_security_checked", False) and not self._enforce_security():
            return
        if not self._reject_body_headers_on_bodyless():
            return

        req_path = self.path.split("?", 1)[0]
        srv: VppGuiHttpServer = self.server  # type: ignore[assignment]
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
        if not getattr(self, "_security_checked", False) and not self._enforce_security():
            return

        req_path = self.path.split("?", 1)[0]
        if req_path != "/api/rpc":
            self._send_http_error(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {req_path}")
            return

        if not self._require_json_content_type():
            return

        _, csrf_val = self._check_single_header("X-VPP-CSRF")
        srv: VppGuiHttpServer = self.server  # type: ignore[assignment]
        if not csrf_val or not hmac.compare_digest(
            str(csrf_val).strip().encode("utf-8"),
            srv.csrf_token.encode("utf-8"),
        ):
            self._send_http_error(HTTPStatus.FORBIDDEN, "Forbidden: missing or invalid X-VPP-CSRF token.")
            return

        body = self._read_bounded_body()
        if body is None:
            return

        try:
            raw_text = body.decode("utf-8")
            if exceeds_json_depth(raw_text):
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


def create_gui_http_server(
    config: GuiServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    auth_token_env: Optional[str] = None,
) -> VppGuiHttpServer:
    """Validate HTTP security invariants fail-closed and return a bound VppGuiHttpServer."""
    norm_host, policy = build_http_security_policy(
        host=host,
        port=port,
        auth_token_env=auth_token_env,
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
