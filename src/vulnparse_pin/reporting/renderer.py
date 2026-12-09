# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

import duckdb
from jinja2 import (
    ChoiceLoader,
    Environment,
    FileSystemLoader,
    PackageLoader,
    TemplateError,
    TemplateNotFound,
    TemplateSyntaxError,
    select_autoescape,
)
from markupsafe import Markup

from vulnparse_pin import __version__
from vulnparse_pin.storage.db import (
    _check_no_symlinks_or_loops,
    ensure_safe_dir_non_pfh,
    open_for_write_non_pfh,
)
from vulnparse_pin.storage.repositories import (
    _table_columns,
    _table_exists,
    get_remediation_for_finding,
    get_run_summary_counts,
    get_shadow_assets,
    query_remediation_actions,
)
from vulnparse_pin.utils.cvss_utils import resolve_effective_cvss_fields


_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_INVALIDATED_STATUSES = frozenset({"deferred_invalidated", "accepted_invalidated", "mitigated_invalidated"})
_VALID_SUPPRESSED_STATUSES = frozenset({"deferred_valid", "accepted_valid", "mitigated", "deferred", "accepted"})
_KNOWN_TIERS = frozenset(
    {
        "P1",
        "P1B",
        "P2",
        "P3",
        "P4",
        "OAL-1",
        "OAL-2",
        "OAL-3",
        "OAL-4",
        "ACT",
        "ATTEND",
        "TRACK",
        "TRACK*",
        "DEPRIORITIZED",
        "LOW",
    }
)
_PRIORITIZED_TIERS = frozenset({"P1", "P1B", "P2", "OAL-1", "OAL-2", "ACT", "ATTEND"})
_KNOWN_OALS = frozenset({"OAL-1", "OAL-2", "OAL-3", "OAL-4"})
_PRIORITIZED_OALS = frozenset({"OAL-1", "OAL-2"})
_KNOWN_SSVC = frozenset({"act", "attend", "track", "track*"})
_PRIORITIZED_SSVC = frozenset({"act", "attend"})
_PRIORITIZED_SLAS = frozenset({"3-day + forensic triage", "3-day", "14-day", "60-day"})

_ACTIVE_PRIORITIZED_SQL = """
    CASE
        WHEN LOWER(TRIM(COALESCE(td.sla_bucket, ''))) LIKE '3-day%' THEN TRUE
        WHEN UPPER(TRIM(COALESCE(td.priority_tier, ''))) IN ('P1', 'P1B', 'P2', 'OAL-1', 'OAL-2', 'ACT', 'ATTEND') THEN TRUE
        WHEN UPPER(TRIM(COALESCE(td.priority_tier, ''))) IN ('P3', 'P4', 'OAL-3', 'OAL-4', 'TRACK', 'TRACK*', 'DEPRIORITIZED', 'LOW') THEN FALSE
        WHEN UPPER(TRIM(COALESCE(td.oal_compat, ''))) IN ('OAL-1', 'OAL-2') THEN TRUE
        WHEN UPPER(TRIM(COALESCE(td.oal_compat, ''))) IN ('OAL-3', 'OAL-4') THEN FALSE
        WHEN LOWER(TRIM(COALESCE(td.ssvc_action, ''))) IN ('act', 'attend') THEN TRUE
        WHEN LOWER(TRIM(COALESCE(td.ssvc_action, ''))) IN ('track', 'track*') THEN FALSE
        WHEN LOWER(TRIM(COALESCE(td.sla_bucket, ''))) IN ('3-day + forensic triage', '3-day', '14-day', '60-day')
             OR LOWER(TRIM(COALESCE(td.sla_bucket, ''))) LIKE '14-day%'
             OR LOWER(TRIM(COALESCE(td.sla_bucket, ''))) LIKE '60-day%' THEN TRUE
        WHEN LOWER(TRIM(COALESCE(td.sla_bucket, ''))) LIKE '%fix on upgrade%'
             OR LOWER(TRIM(COALESCE(td.sla_bucket, ''))) LIKE '90-day%'
             OR LOWER(TRIM(COALESCE(td.sla_bucket, ''))) LIKE '180-day%' THEN FALSE
        ELSE (
            NULLIF(TRIM(COALESCE(td.priority_tier, '')), '') IS NULL
            AND (LOWER(COALESCE(s.risk_band, '')) IN ('critical', 'high') OR COALESCE(s.operational_score, 0.0) >= 6.5)
        )
    END
"""

_DEFAULT_DOSSIER_PRIORITIZED_LIMIT = 500
_DEFAULT_DOSSIER_DEPRIORITIZED_LIMIT = 200
_DEFAULT_ROADMAP_BUCKET_FINDINGS_LIMIT = 15


def _get_conn(db: Any) -> duckdb.DuckDBPyConnection:
    if isinstance(db, duckdb.DuckDBPyConnection):
        return db
    conn = getattr(db, "conn", None)
    if conn is not None:
        return conn
    raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}")


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_loads_safe(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        loaded = json.loads(raw)
        return loaded if loaded is not None else default
    except Exception:
        return default


def _safe_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    return f


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _ordinal(n: int) -> str:
    val = int(n)
    if 10 <= (val % 100) <= 20:
        suffix = "th"
    else:
        suffix = {1: "st", 2: "nd", 3: "rd"}.get(val % 10, "th")
    return f"{val}{suffix}"


def _format_epss_display(epss_score: Optional[float], epss_percentile: Optional[float]) -> Optional[str]:
    score = _safe_float(epss_score)
    pct = _safe_float(epss_percentile)
    if score is None and pct is None:
        return None
    pct_str: Optional[str] = None
    if pct is not None:
        pct_num = int(round(pct * 100.0 if pct <= 1.0 else pct))
        pct_num = max(0, min(100, pct_num))
        pct_str = _ordinal(pct_num)
    if score is not None:
        p = max(0.0, min(1.0, score))
        base = f"{p * 100.0:.1f}%"
        return f"{base} / {pct_str}" if pct_str is not None else base
    return f"N/A / {pct_str}"


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|\x07)"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_CTRL_NON_NEWLINE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _strip_ansi_and_control(value: Any, *, preserve_newlines: bool = False) -> str:
    """Strip ANSI/OSC terminal escape sequences and control characters from text."""
    if value is None:
        return ""
    s = str(value)
    s = _ANSI_ESCAPE_RE.sub("", s)
    if preserve_newlines:
        s = s.replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
        s = _CTRL_NON_NEWLINE_RE.sub("", s)
        return s
    s = (
        s.replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("\t", " ")
        .replace("\v", " ")
        .replace("\f", " ")
        .replace("\x85", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
    )
    return _CTRL_ALL_RE.sub("", s)


def _jinja_finalize(value: Any) -> Any:
    """Ensure no ANSI/control sequences leak into rendered HTML/Markdown templates."""
    if isinstance(value, Markup):
        return Markup(_strip_ansi_and_control(str(value), preserve_newlines=True))
    if isinstance(value, str):
        return _strip_ansi_and_control(value, preserve_newlines=True)
    return value


def _inline_code_escape(value: Any) -> str:
    """Sanitize inline Markdown code spans without altering pipe-delimited tokens."""
    s = _strip_ansi_and_control(value, preserve_newlines=False)
    s = s.replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
    return s


def md_escape(value: Any) -> str:
    """
    Escape untrusted text for safe inclusion inside Markdown table cells and prose.

    Neutralizes ANSI/control characters, line breaks (CRLF/LF/CR/tabs/Unicode
    line separators), backslashes (first, so escapes cannot un-escape subsequent
    tokens), HTML angle brackets, pipe table delimiters, backticks, link/image
    brackets, and exclamation marks.
    """
    if value is None:
        return ""
    s = _strip_ansi_and_control(value, preserve_newlines=False)
    s = s.replace("\\", "\\\\")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace("|", "\\|")
    s = s.replace("`", "\\`")
    s = s.replace("[", "\\[").replace("]", "\\]")
    s = s.replace("!", "\\!")
    return s


def _fmt_score(value: Any, decimals: int = 2) -> str:
    num = _safe_float(value)
    if num is None:
        return "N/A"
    return f"{num:.{int(decimals)}f}"


def _fmt_epss(value: Any, percentile: Any = None) -> str:
    formatted = _format_epss_display(_safe_float(value), _safe_float(percentile))
    return formatted if formatted is not None else "N/A"


def _fmt_pct(value: Any) -> str:
    """Format an already-scaled percentage (e.g. 0.5 -> '0.5%', 54.9 -> '54.9%')."""
    num = _safe_float(value)
    if num is None:
        return "N/A"
    return f"{num:.1f}%"


def _fmt_ratio_pct(value: Any) -> str:
    """Format a unitless ratio (e.g. 0.005 -> '0.5%', 1.5 -> '150.0%') as a percentage."""
    num = _safe_float(value)
    if num is None:
        return "N/A"
    return f"{num * 100.0:.1f}%"


def _json_pretty(value: Any) -> str:
    try:
        return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, default=str)
    except Exception:
        return str(value)


def _validate_template_dir(template_dir: Union[str, Path]) -> Path:
    raw = Path(template_dir)
    _check_no_symlinks_or_loops(raw, label="template directory")
    resolved = raw.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Template directory does not exist: {resolved}")
    if not resolved.is_dir():
        raise ValueError(f"Template directory is not a directory: {resolved}")
    for child in resolved.iterdir():
        if child.is_symlink():
            raise ValueError(f"Refusing symlink template file: {child}")
    for root, dirnames, filenames in os.walk(resolved, followlinks=False):
        root_p = Path(root)
        for dname in dirnames:
            dpath = root_p / dname
            if dpath.is_symlink():
                raise ValueError(f"Refusing symlink template directory: {dpath}")
        for fname in filenames:
            fpath = root_p / fname
            if fpath.is_symlink():
                raise ValueError(f"Refusing symlink template file: {fpath}")
    return resolved


def _build_jinja_env(template_dir: Optional[Union[str, Path]] = None) -> Environment:
    pkg_loader = PackageLoader("vulnparse_pin.reporting", "templates")
    if template_dir is not None:
        resolved_dir = _validate_template_dir(template_dir)
        loader: Any = ChoiceLoader([FileSystemLoader(str(resolved_dir), followlinks=False), pkg_loader])
    else:
        loader = pkg_loader

    env = Environment(
        loader=loader,
        autoescape=select_autoescape(["html", "xml", "html.j2", "xml.j2", "htm", "htm.j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
        finalize=_jinja_finalize,
    )
    env.filters["md_escape"] = md_escape
    env.filters["inline_code_escape"] = _inline_code_escape
    env.filters["strip_control"] = lambda v: _strip_ansi_and_control(v, preserve_newlines=False)
    env.filters["fmt_score"] = _fmt_score
    env.filters["fmt_epss"] = _fmt_epss
    env.filters["fmt_pct"] = _fmt_pct
    env.filters["fmt_ratio_pct"] = _fmt_ratio_pct
    env.filters["json_pretty"] = _json_pretty
    return env


def _render_jinja_template(
    env: Environment,
    template_name: str,
    ctx: Dict[str, Any],
    *,
    template_dir: Optional[Union[str, Path]] = None,
) -> str:
    loc = str(template_dir) if template_dir is not None else "<builtin>"
    try:
        tmpl = env.get_template(template_name)
        return tmpl.render(**ctx)
    except TemplateNotFound as exc:
        missing = exc.name or template_name
        raise FileNotFoundError(
            f"Missing Jinja2 template '{missing}' while rendering '{template_name}' (template_dir={loc})."
        ) from exc
    except TemplateSyntaxError as exc:
        fname = exc.filename or template_name
        raise ValueError(
            f"Invalid Jinja2 template syntax in '{fname}' at line {exc.lineno}: {exc.message}"
        ) from exc
    except TemplateError as exc:
        raise ValueError(
            f"Failed to render Jinja2 template '{template_name}' (template_dir={loc}): {exc}"
        ) from exc


def _safe_filename_stem(raw_id: str) -> str:
    cleaned = _SAFE_STEM_RE.sub("_", str(raw_id).strip()).lstrip(".")
    return cleaned or "finding"


def _write_text_safe(
    target_path: Path,
    content: str,
    *,
    pfh: Optional[Any] = None,
    label: str = "Report Output",
) -> Path:
    if pfh is not None:
        with pfh.open_for_write(target_path, mode="w", encoding="utf-8", label=label) as fh:
            fh.write(content)
        return Path(target_path)

    with open_for_write_non_pfh(target_path, label=label, encoding="utf-8") as fh:
        fh.write(content)
    return Path(target_path)


def _coerce_mapping(obj: Any) -> Any:
    if obj is None:
        return None
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return obj.to_dict()
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, dict):
        return dict(obj)
    if hasattr(obj, "__dict__"):
        return dict(vars(obj))
    return obj


def _coerce_diff_report(diff_report: Any) -> Optional[Dict[str, Any]]:
    if diff_report is None:
        return None
    raw = _coerce_mapping(diff_report)
    if not isinstance(raw, dict):
        raise TypeError(f"Expected DiffReport or dict, got {type(diff_report).__name__}")

    def _norm_list(items: Any) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for item in items or []:
            mapped = _coerce_mapping(item)
            if isinstance(mapped, dict):
                out.append(mapped)
        return out

    shadow_raw = _coerce_mapping(raw.get("shadow_assets_delta")) or {}
    if not isinstance(shadow_raw, dict):
        shadow_raw = {}
    summary_raw = _coerce_mapping(raw.get("summary")) or {}
    if not isinstance(summary_raw, dict):
        summary_raw = {}
    meta_raw = _coerce_mapping(raw.get("metadata_delta")) or {}
    if not isinstance(meta_raw, dict):
        meta_raw = {}

    newly_high = _norm_list(raw.get("newly_introduced_high_risk"))
    escalated = _norm_list(raw.get("threat_intel_escalated"))
    remediated = _norm_list(raw.get("verified_remediated"))
    invalidated = _norm_list(raw.get("invalidated_assumptions"))

    shadow_delta = {
        "newly_observed": _norm_list(shadow_raw.get("newly_observed")),
        "resolved": _norm_list(shadow_raw.get("resolved")),
        "became_shadow": _norm_list(shadow_raw.get("became_shadow")),
    }

    if not summary_raw:
        summary_raw = {
            "base_run_id": raw.get("base_run_id"),
            "target_run_id": raw.get("target_run_id"),
            "base_total_findings": 0,
            "target_total_findings": 0,
            "persisting_findings": 0,
            "newly_introduced_all": int(raw.get("newly_introduced_all") or len(newly_high)),
            "newly_introduced_high_risk": len(newly_high),
            "threat_intel_escalated": len(escalated),
            "verified_remediated": len(remediated),
            "verified_remediated_confirmed": sum(1 for x in remediated if x.get("asset_still_present")),
            "verified_remediated_asset_missing": sum(1 for x in remediated if not x.get("asset_still_present")),
            "invalidated_assumptions": len(invalidated),
            "shadow_assets_new": len(shadow_delta["newly_observed"]) + len(shadow_delta["became_shadow"]),
            "shadow_assets_resolved": len(shadow_delta["resolved"]),
        }

    return {
        "diff_id": raw.get("diff_id") or "diff_v2",
        "base_run_id": raw.get("base_run_id") or summary_raw.get("base_run_id") or "base",
        "target_run_id": raw.get("target_run_id") or summary_raw.get("target_run_id") or "target",
        "generated_at_utc": raw.get("generated_at_utc") or _utc_now_z(),
        "summary": summary_raw,
        "metadata_delta": meta_raw,
        "newly_introduced_all": int(raw.get("newly_introduced_all") if raw.get("newly_introduced_all") is not None else summary_raw.get("newly_introduced_all", len(newly_high))),
        "newly_introduced_active_kev_count": int(raw.get("newly_introduced_active_kev_count") or 0),
        "newly_introduced_high_risk": newly_high,
        "threat_intel_escalated": escalated,
        "verified_remediated": remediated,
        "invalidated_assumptions": invalidated,
        "shadow_assets_delta": shadow_delta,
    }


def _load_run_context(conn: duckdb.DuckDBPyConnection, run_id: str) -> Dict[str, Any]:
    rid = str(run_id)
    cur = conn.execute(
        """
        SELECT
            run_id, created_at_utc, vpp_version, profile,
            config_sha256, assets_sha256, decisions_sha256,
            intel_metadata_json, manifest_digest, input_files_json,
            baseline_run_id
        FROM runs
        WHERE run_id = ?
        """,
        [rid],
    )
    row = cur.fetchone()
    if row is None:
        has_assets = conn.execute("SELECT 1 FROM assets WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        has_findings = conn.execute("SELECT 1 FROM findings WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if has_assets is None and has_findings is None:
            raise ValueError(f"Run '{rid}' does not exist in database.")
        run_ctx: Dict[str, Any] = {
            "run_id": rid,
            "created_at_utc": _utc_now_z(),
            "vpp_version": __version__,
            "profile": "default",
            "config_sha256": None,
            "assets_sha256": None,
            "decisions_sha256": None,
            "intel_metadata": {},
            "manifest_digest": None,
            "input_files": [],
            "baseline_run_id": None,
        }
    else:
        cols = [d[0] for d in cur.description]
        run_ctx = dict(zip(cols, row))
        run_ctx["intel_metadata"] = _json_loads_safe(run_ctx.pop("intel_metadata_json", None), {})
        if not isinstance(run_ctx["intel_metadata"], dict):
            run_ctx["intel_metadata"] = {}
        run_ctx["input_files"] = _json_loads_safe(run_ctx.pop("input_files_json", None), [])
        if not isinstance(run_ctx["input_files"], list):
            run_ctx["input_files"] = []
        run_ctx["vpp_version"] = run_ctx.get("vpp_version") or __version__
        run_ctx["profile"] = run_ctx.get("profile") or "default"

    # Enrich intel_metadata fallback from enrichment_snapshots if epss fields absent
    intel = run_ctx["intel_metadata"]
    if "epss_model_version" not in intel or "epss_score_date" not in intel:
        snap_row = conn.execute(
            "SELECT MAX(epss_model_version), MAX(epss_date) FROM enrichment_snapshots WHERE run_id = ?",
            [rid],
        ).fetchone()
        if snap_row:
            if snap_row[0] and not intel.get("epss_model_version"):
                intel["epss_model_version"] = snap_row[0]
            if snap_row[1] and not intel.get("epss_score_date"):
                intel["epss_score_date"] = snap_row[1]

    if not run_ctx.get("manifest_digest"):
        run_ctx["manifest_digest"] = None

    return run_ctx


_EFFECTIVE_PRIMARY_CVE_SQL = (
    "COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve))"
)

_ENRICHMENT_JOIN_SQL = f"""
    LEFT JOIN enrichment_snapshots e
        ON e.run_id = f.run_id AND UPPER(e.cve_id) = {_EFFECTIVE_PRIMARY_CVE_SQL}
"""

_FINDING_CVE_AGG_JOIN_SQL = """
    LEFT JOIN (
        SELECT
            fc.run_id,
            fc.finding_id,
            BOOL_OR(COALESCE(ec.in_kev, FALSE)) AS any_in_kev,
            BOOL_OR(COALESCE(ec.verified_exploit, FALSE)) AS any_verified_exploit,
            ARG_MIN(
                NULLIF(CAST(ec.kev_date_added AS VARCHAR), ''),
                CASE
                    WHEN COALESCE(ec.in_kev, FALSE) AND NULLIF(CAST(ec.kev_date_added AS VARCHAR), '') IS NOT NULL
                    THEN UPPER(ec.cve_id)
                END
            ) AS fc_kev_date_added,
            ARG_MIN(
                NULLIF(CAST(ec.kev_due_date AS VARCHAR), ''),
                CASE
                    WHEN COALESCE(ec.in_kev, FALSE) AND NULLIF(CAST(ec.kev_due_date AS VARCHAR), '') IS NOT NULL
                    THEN UPPER(ec.cve_id)
                END
            ) AS fc_kev_due_date,
            ARG_MIN(
                NULLIF(CAST(ec.kev_ransomware AS VARCHAR), ''),
                CASE
                    WHEN COALESCE(ec.in_kev, FALSE) AND NULLIF(CAST(ec.kev_ransomware AS VARCHAR), '') IS NOT NULL
                    THEN UPPER(ec.cve_id)
                END
            ) AS fc_kev_ransomware
        FROM finding_cves fc
        LEFT JOIN enrichment_snapshots ec
            ON ec.run_id = fc.run_id AND UPPER(ec.cve_id) = UPPER(fc.cve_id)
        GROUP BY fc.run_id, fc.finding_id
    ) fc_agg
        ON fc_agg.run_id = f.run_id AND fc_agg.finding_id = f.finding_id
"""

_EFFECTIVE_IN_KEV_SQL = (
    "(COALESCE(e.in_kev, FALSE) OR COALESCE(fc_agg.any_in_kev, FALSE) "
    "OR COALESCE(TRY_CAST(json_extract_string(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE))"
)

_EFFECTIVE_VERIFIED_EXPLOIT_SQL = (
    "(COALESCE(e.verified_exploit, FALSE) OR COALESCE(fc_agg.any_verified_exploit, FALSE) "
    "OR COALESCE(TRY_CAST(json_extract_string(s.score_trace_json, '$.verified_exploit') AS BOOLEAN), FALSE))"
)

_EFFECTIVE_KEV_DATE_ADDED_SQL = (
    f"CASE WHEN {_EFFECTIVE_IN_KEV_SQL} THEN COALESCE("
    "CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_date_added AS VARCHAR), '') END, "
    "NULLIF(json_extract_string(s.score_trace_json, '$.kev_date_added'), ''), "
    "fc_agg.fc_kev_date_added"
    ") ELSE e.kev_date_added END"
)

_EFFECTIVE_KEV_DUE_DATE_SQL = (
    f"CASE WHEN {_EFFECTIVE_IN_KEV_SQL} THEN COALESCE("
    "CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_due_date AS VARCHAR), '') END, "
    "NULLIF(json_extract_string(s.score_trace_json, '$.kev_due_date'), ''), "
    "fc_agg.fc_kev_due_date"
    ") ELSE e.kev_due_date END"
)

_EFFECTIVE_KEV_RANSOMWARE_SQL = (
    f"CASE WHEN {_EFFECTIVE_IN_KEV_SQL} THEN COALESCE("
    "CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_ransomware AS VARCHAR), '') END, "
    "NULLIF(json_extract_string(s.score_trace_json, '$.kev_ransomware'), ''), "
    "fc_agg.fc_kev_ransomware"
    ") ELSE e.kev_ransomware END"
)

_FINDING_JOIN_SELECT = f"""
    SELECT
        f.run_id, f.finding_id, f.asset_id, f.scoring_track,
        COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), f.primary_cve) AS primary_cve,
        f.cves_json, f.cwes_json, f.ghsa_ids_json, f.title, f.description, f.solution,
        f.plugin_output, f.affected_port, f.protocol, f.service_name, f.location_uri,
        f.line_number, f.package_purl, f.scanner_severity, f.scanner_cvss_score,
        f.scanner_cvss_vector, f.detection_mode, f.signal_reliability,
        f.ingestion_confidence, f.fidelity_tier, f.source_format, f.references_json,
        f.tags_json, f.exploit_evidence, f.is_deduplicated, f.source_count,
        a.canonical_key, a.hostname, a.ip_address, a.target_uri, a.image_or_repo,
        a.os, a.declared_criticality, a.derived_criticality, a.internet_facing,
        a.owner, a.env_tags_json, a.inventory_status, a.matched_rule_id, a.open_ports_json,
        e.cvss_score, e.cvss_vector, e.cvss_version, e.cvss_provenance,
        e.epss_score, e.epss_percentile, e.epss_model_version, e.epss_date,
        {_EFFECTIVE_IN_KEV_SQL} AS in_kev,
        {_EFFECTIVE_KEV_DATE_ADDED_SQL} AS kev_date_added,
        {_EFFECTIVE_KEV_DUE_DATE_SQL} AS kev_due_date,
        {_EFFECTIVE_KEV_RANSOMWARE_SQL} AS kev_ransomware,
        e.kev_required_action, {_EFFECTIVE_VERIFIED_EXPLOIT_SQL} AS verified_exploit, e.heuristic_exploit_mention,
        e.exploit_refs_json, e.ghsa_ids_json AS enriched_ghsa_ids_json,
        e.osv_ids_json, e.enrichment_confidence, e.sources_json,
        s.raw_risk_score, s.operational_score, s.risk_band, s.score_trace_json,
        td.profile AS triage_profile, td.priority_tier, td.oal_compat, td.ssvc_action,
        td.sla_bucket, td.sla_days, td.decision_status, td.decision_id,
        td.assumed_state_json, td.rationale_summary,
        aci.capabilities_json, aci.chains_json, aci.matched_tokens_json,
        aci.confidence AS aci_confidence, aci.uplift_score AS aci_uplift_score
    FROM findings f
    LEFT JOIN assets a
        ON a.run_id = f.run_id AND a.asset_id = f.asset_id
    LEFT JOIN scores s
        ON s.run_id = f.run_id AND s.finding_id = f.finding_id
    {_ENRICHMENT_JOIN_SQL}
    {_FINDING_CVE_AGG_JOIN_SQL}
    LEFT JOIN triage_decisions td
        ON td.run_id = f.run_id AND td.finding_id = f.finding_id
    LEFT JOIN aci_signals aci
        ON aci.run_id = f.run_id AND aci.finding_id = f.finding_id
"""


def _build_finding_cve_agg_join_sql(has_pre_kev: bool) -> str:
    pre_kev_agg = (
        "BOOL_OR(COALESCE(ec.pre_kev_flag, FALSE)) AS any_pre_kev,\n"
        "            MAX(ec.pre_kev_score) AS fc_pre_kev_score,"
        if has_pre_kev
        else "FALSE AS any_pre_kev,\n            NULL AS fc_pre_kev_score,"
    )
    return f"""
    LEFT JOIN (
        SELECT
            fc.run_id,
            fc.finding_id,
            BOOL_OR(COALESCE(ec.in_kev, FALSE)) AS any_in_kev,
            BOOL_OR(COALESCE(ec.verified_exploit, FALSE)) AS any_verified_exploit,
            {pre_kev_agg}
            ARG_MIN(
                NULLIF(CAST(ec.kev_date_added AS VARCHAR), ''),
                CASE
                    WHEN COALESCE(ec.in_kev, FALSE) AND NULLIF(CAST(ec.kev_date_added AS VARCHAR), '') IS NOT NULL
                    THEN UPPER(ec.cve_id)
                END
            ) AS fc_kev_date_added,
            ARG_MIN(
                NULLIF(CAST(ec.kev_due_date AS VARCHAR), ''),
                CASE
                    WHEN COALESCE(ec.in_kev, FALSE) AND NULLIF(CAST(ec.kev_due_date AS VARCHAR), '') IS NOT NULL
                    THEN UPPER(ec.cve_id)
                END
            ) AS fc_kev_due_date,
            ARG_MIN(
                NULLIF(CAST(ec.kev_ransomware AS VARCHAR), ''),
                CASE
                    WHEN COALESCE(ec.in_kev, FALSE) AND NULLIF(CAST(ec.kev_ransomware AS VARCHAR), '') IS NOT NULL
                    THEN UPPER(ec.cve_id)
                END
            ) AS fc_kev_ransomware
        FROM finding_cves fc
        LEFT JOIN enrichment_snapshots ec
            ON ec.run_id = fc.run_id AND UPPER(ec.cve_id) = UPPER(fc.cve_id)
        GROUP BY fc.run_id, fc.finding_id
    ) fc_agg
        ON fc_agg.run_id = f.run_id AND fc_agg.finding_id = f.finding_id
"""


def _build_finding_join_select(conn: duckdb.DuckDBPyConnection) -> str:
    """Build finding join SELECT safely introspecting v2.1 columns for v2.0.x RO compatibility."""
    snap_cols = _table_columns(conn, "enrichment_snapshots")
    aci_cols = _table_columns(conn, "aci_signals")
    has_pre_kev = "pre_kev_flag" in snap_cols
    has_ml_aci = "ml_attributions_json" in aci_cols

    pre_kev_sql = (
        "e.epss_delta_7d, e.epss_delta_30d, e.epss_slope, "
        "COALESCE(e.pre_kev_score, fc_agg.fc_pre_kev_score) AS pre_kev_score, "
        "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.any_pre_kev, FALSE)) AS pre_kev_flag, "
        "e.pre_kev_reasons_json,"
        if has_pre_kev
        else "NULL AS epss_delta_7d, NULL AS epss_delta_30d, NULL AS epss_slope, NULL AS pre_kev_score, FALSE AS pre_kev_flag, '[]' AS pre_kev_reasons_json,"
    )
    ml_aci_sql = (
        ", aci.ml_capabilities_json, aci.ml_attributions_json, aci.ml_confidence, aci.ml_model_id"
        if has_ml_aci
        else ", '{}' AS ml_capabilities_json, '[]' AS ml_attributions_json, NULL AS ml_confidence, NULL AS ml_model_id"
    )
    fc_join_sql = _build_finding_cve_agg_join_sql(has_pre_kev)
    return f"""
    SELECT
        f.run_id, f.finding_id, f.asset_id, f.scoring_track,
        COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), f.primary_cve) AS primary_cve,
        f.cves_json, f.cwes_json, f.ghsa_ids_json, f.title, f.description, f.solution,
        f.plugin_output, f.affected_port, f.protocol, f.service_name, f.location_uri,
        f.line_number, f.package_purl, f.scanner_severity, f.scanner_cvss_score,
        f.scanner_cvss_vector, f.detection_mode, f.signal_reliability,
        f.ingestion_confidence, f.fidelity_tier, f.source_format, f.references_json,
        f.tags_json, f.exploit_evidence, f.is_deduplicated, f.source_count,
        a.canonical_key, a.hostname, a.ip_address, a.target_uri, a.image_or_repo,
        a.os, a.declared_criticality, a.derived_criticality, a.internet_facing,
        a.owner, a.env_tags_json, a.inventory_status, a.matched_rule_id, a.open_ports_json,
        e.cvss_score, e.cvss_vector, e.cvss_version, e.cvss_provenance,
        e.epss_score, e.epss_percentile, e.epss_model_version, e.epss_date,
        {pre_kev_sql}
        {_EFFECTIVE_IN_KEV_SQL} AS in_kev,
        {_EFFECTIVE_KEV_DATE_ADDED_SQL} AS kev_date_added,
        {_EFFECTIVE_KEV_DUE_DATE_SQL} AS kev_due_date,
        {_EFFECTIVE_KEV_RANSOMWARE_SQL} AS kev_ransomware,
        e.kev_required_action, {_EFFECTIVE_VERIFIED_EXPLOIT_SQL} AS verified_exploit, e.heuristic_exploit_mention,
        e.exploit_refs_json, e.ghsa_ids_json AS enriched_ghsa_ids_json,
        e.osv_ids_json, e.enrichment_confidence, e.sources_json,
        s.raw_risk_score, s.operational_score, s.risk_band, s.score_trace_json,
        td.profile AS triage_profile, td.priority_tier, td.oal_compat, td.ssvc_action,
        td.sla_bucket, td.sla_days, td.decision_status, td.decision_id,
        td.assumed_state_json, td.rationale_summary,
        aci.capabilities_json, aci.chains_json, aci.matched_tokens_json,
        aci.confidence AS aci_confidence, aci.uplift_score AS aci_uplift_score
        {ml_aci_sql}
    FROM findings f
    LEFT JOIN assets a
        ON a.run_id = f.run_id AND a.asset_id = f.asset_id
    LEFT JOIN scores s
        ON s.run_id = f.run_id AND s.finding_id = f.finding_id
    {_ENRICHMENT_JOIN_SQL}
    {fc_join_sql}
    LEFT JOIN triage_decisions td
        ON td.run_id = f.run_id AND td.finding_id = f.finding_id
    LEFT JOIN aci_signals aci
        ON aci.run_id = f.run_id AND aci.finding_id = f.finding_id
    """


def _format_ml_capabilities(ml_caps: Any) -> List[str]:
    if not isinstance(ml_caps, dict) or not ml_caps:
        return []
    items: List[Tuple[float, str, str]] = []
    for k, v in ml_caps.items():
        name = str(k).strip()
        if not name:
            continue
        score = _safe_float(v)
        if score is not None:
            items.append((-score, name, f"{name} ({score:.2f})"))
        else:
            items.append((0.0, name, f"{name}={v}"))
    items.sort(key=lambda t: (t[0], t[1]))
    return [t[2] for t in items]


def _format_ml_attributions(raw_attrs: Any) -> List[str]:
    if not isinstance(raw_attrs, list) or not raw_attrs:
        return []
    out: List[str] = []
    for entry in raw_attrs:
        if isinstance(entry, dict):
            feat = (
                entry.get("feature")
                or entry.get("name")
                or entry.get("token")
                or entry.get("signal")
                or "feature"
            )
            cap = entry.get("capability")
            weight = None
            for w_key in ("contribution", "weight", "shap_value", "importance", "score", "value"):
                if w_key in entry:
                    weight = _safe_float(entry.get(w_key))
                    if weight is not None:
                        break
            prefix = f"[{cap}] " if cap else ""
            if weight is not None:
                out.append(f"{prefix}{feat} ({weight:+.3f})")
            else:
                out.append(f"{prefix}{feat}")
        elif entry is not None and str(entry).strip():
            out.append(str(entry).strip())
    return out


def _enrich_finding_row(raw_row: Dict[str, Any], run_intel_meta: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(raw_row)
    item["cves"] = _json_loads_safe(item.pop("cves_json", None), [])
    item["cwes"] = _json_loads_safe(item.pop("cwes_json", None), [])
    item["ghsa_ids"] = _json_loads_safe(item.pop("ghsa_ids_json", None), [])
    item["references"] = _json_loads_safe(item.pop("references_json", None), [])
    item["tags"] = _json_loads_safe(item.pop("tags_json", None), [])
    item["env_tags"] = _json_loads_safe(item.pop("env_tags_json", None), {})
    item["open_ports"] = _json_loads_safe(item.pop("open_ports_json", None), [])
    item["exploit_refs"] = _json_loads_safe(item.pop("exploit_refs_json", None), [])
    item["enriched_ghsa_ids"] = _json_loads_safe(item.pop("enriched_ghsa_ids_json", None), [])
    item["osv_ids"] = _json_loads_safe(item.pop("osv_ids_json", None), [])
    item["enrichment_sources"] = _json_loads_safe(item.pop("sources_json", None), [])

    pre_kev_reasons = _json_loads_safe(item.pop("pre_kev_reasons_json", None), [])
    item["pre_kev_reasons"] = pre_kev_reasons if isinstance(pre_kev_reasons, list) else []
    item["pre_kev_flag"] = bool(item.get("pre_kev_flag"))
    item["pre_kev_score"] = _safe_float(item.get("pre_kev_score"))
    item["epss_delta_7d"] = _safe_float(item.get("epss_delta_7d"))
    item["epss_delta_30d"] = _safe_float(item.get("epss_delta_30d"))
    item["epss_slope"] = _safe_float(item.get("epss_slope"))

    ml_caps = _json_loads_safe(item.pop("ml_capabilities_json", None), {})
    ml_attrs = _json_loads_safe(item.pop("ml_attributions_json", None), [])
    item["ml_capabilities"] = ml_caps if isinstance(ml_caps, dict) else {}
    item["ml_attributions"] = ml_attrs if isinstance(ml_attrs, list) else []
    item["ml_confidence"] = _safe_float(item.get("ml_confidence"))
    item["ml_model_id"] = str(item["ml_model_id"]) if item.get("ml_model_id") else None
    item["ml_capability_displays"] = _format_ml_capabilities(item["ml_capabilities"])
    item["ml_attribution_displays"] = _format_ml_attributions(item["ml_attributions"])

    score_trace = _json_loads_safe(item.pop("score_trace_json", None), {})
    if not isinstance(score_trace, dict):
        score_trace = {}
    item["score_trace"] = score_trace

    assumed_state = _json_loads_safe(item.pop("assumed_state_json", None), {})
    if not isinstance(assumed_state, dict):
        assumed_state = {}
    item["assumed_state"] = assumed_state

    caps = _json_loads_safe(item.pop("capabilities_json", None), [])
    chains = _json_loads_safe(item.pop("chains_json", None), [])
    toks = _json_loads_safe(item.pop("matched_tokens_json", None), [])
    if not caps and isinstance(score_trace.get("aci_capabilities"), list):
        caps = list(score_trace["aci_capabilities"])
    if not chains and isinstance(score_trace.get("aci_chains"), list):
        chains = list(score_trace["aci_chains"])
    item["capabilities"] = caps if isinstance(caps, list) else []
    item["chains"] = chains if isinstance(chains, list) else []
    item["matched_tokens"] = toks if isinstance(toks, list) else []

    asset_display = (
        item.get("hostname")
        or item.get("ip_address")
        or item.get("target_uri")
        or item.get("image_or_repo")
        or item.get("canonical_key")
        or item.get("asset_id")
        or "unknown-asset"
    )
    item["asset_display"] = str(asset_display)

    # Resolve effective CVSS + version + provenance
    eff_cvss, eff_prov, eff_ver, eff_vec = resolve_effective_cvss_fields(
        snap_cvss=item.get("cvss_score"),
        snap_prov=item.get("cvss_provenance"),
        snap_ver=item.get("cvss_version"),
        snap_vec=item.get("cvss_vector"),
        scanner_cvss=item.get("scanner_cvss_score"),
        scanner_vec=item.get("scanner_cvss_vector"),
        score_trace=score_trace,
    )

    item["effective_cvss"] = eff_cvss
    item["effective_cvss_version"] = eff_ver
    item["effective_cvss_provenance"] = str(eff_prov)
    item["effective_cvss_vector"] = eff_vec

    # Resolve effective EPSS raw + percentile + display + model date
    eff_epss = _safe_float(item.get("epss_score"))
    if eff_epss is None:
        eff_epss = _safe_float(score_trace.get("epss_score"))
    eff_pct = _safe_float(item.get("epss_percentile"))
    if eff_pct is None:
        eff_pct = _safe_float(score_trace.get("epss_percentile"))
    epss_display = score_trace.get("epss_display") or _format_epss_display(eff_epss, eff_pct)
    item["epss_score"] = eff_epss
    item["epss_percentile"] = eff_pct
    item["epss_display"] = epss_display or "N/A"
    item["epss_model_version"] = (
        item.get("epss_model_version")
        or score_trace.get("epss_model_version")
        or run_intel_meta.get("epss_model_version")
    )
    item["epss_date"] = (
        item.get("epss_date")
        or score_trace.get("epss_date")
        or run_intel_meta.get("epss_score_date")
    )

    in_kev = bool(item.get("in_kev") or score_trace.get("in_kev"))
    item["in_kev"] = in_kev
    if in_kev:
        item["kev_date_added"] = item.get("kev_date_added") or score_trace.get("kev_date_added")
        item["kev_due_date"] = item.get("kev_due_date") or score_trace.get("kev_due_date")
        if item.get("kev_ransomware") is None or item.get("kev_ransomware") == "":
            item["kev_ransomware"] = score_trace.get("kev_ransomware")

    item["verified_exploit"] = bool(item.get("verified_exploit") or score_trace.get("verified_exploit"))
    item["heuristic_exploit_mention"] = bool(
        item.get("heuristic_exploit_mention") or score_trace.get("heuristic_exploit_mention") or item.get("exploit_evidence")
    )
    item["internet_facing"] = bool(item.get("internet_facing"))
    item["signal_reliability"] = _safe_float(item.get("signal_reliability"))
    if item["signal_reliability"] is None:
        item["signal_reliability"] = _safe_float(score_trace.get("signal_reliability"))

    breakdown = score_trace.get("breakdown")
    item["score_breakdown"] = breakdown if isinstance(breakdown, dict) else {}
    item["ssvc_path"] = assumed_state.get("ssvc_path")
    item["ssvc_inputs"] = assumed_state.get("ssvc_inputs") if isinstance(assumed_state.get("ssvc_inputs"), dict) else {}
    item["sast_p1_capped"] = bool(assumed_state.get("sast_p1_capped"))

    dec_status = str(item.get("decision_status") or assumed_state.get("decision_status") or "active").strip().lower()
    item["decision_status"] = dec_status
    item["is_invalidated"] = dec_status in _INVALIDATED_STATUSES
    item["is_validly_suppressed"] = dec_status in _VALID_SUPPRESSED_STATUSES
    item["violated_predicates"] = list(assumed_state.get("violated_predicates") or [])
    item["decision_reasons"] = list(assumed_state.get("reasons") or [])
    item["decision_owner"] = assumed_state.get("owner") or item.get("owner")
    item["decision_expires_at"] = assumed_state.get("expires_at")
    item["assumed_predicates"] = (
        assumed_state.get("assumed_state")
        if isinstance(assumed_state.get("assumed_state"), dict)
        else {}
    )

    tier_u = str(item.get("priority_tier") or "").strip().upper()
    oal_u = str(item.get("oal_compat") or "").strip().upper()
    sla_l = str(item.get("sla_bucket") or "").strip().lower()
    ssvc_l = str(item.get("ssvc_action") or "").strip().lower()
    band_l = str(item.get("risk_band") or "").strip().lower()
    op_score = _safe_float(item.get("operational_score")) or 0.0

    if item["is_invalidated"]:
        item["is_prioritized"] = True
    elif item["is_validly_suppressed"]:
        item["is_prioritized"] = False
    else:
        if sla_l in {"3-day + forensic triage", "3-day"} or sla_l.startswith("3-day"):
            item["is_prioritized"] = True
        elif tier_u in _KNOWN_TIERS:
            item["is_prioritized"] = tier_u in _PRIORITIZED_TIERS
        elif oal_u in _KNOWN_OALS:
            item["is_prioritized"] = oal_u in _PRIORITIZED_OALS
        elif ssvc_l in _KNOWN_SSVC:
            item["is_prioritized"] = ssvc_l in _PRIORITIZED_SSVC
        elif sla_l in _PRIORITIZED_SLAS or sla_l.startswith("14-day") or sla_l.startswith("60-day"):
            item["is_prioritized"] = True
        elif "fix on upgrade" in sla_l or sla_l.startswith("90-day") or sla_l.startswith("180-day"):
            item["is_prioritized"] = False
        else:
            item["is_prioritized"] = bool(
                not tier_u and (band_l in ("critical", "high") or op_score >= 6.5)
            )

    dep_reasons: List[str] = []
    if item["is_validly_suppressed"]:
        dec_id = item.get("decision_id") or "policy"
        dep_reasons.append(f"Explicitly {dec_status} under decision {dec_id}")
        if item.get("rationale_summary"):
            dep_reasons.append(str(item["rationale_summary"]))
    elif not item["is_prioritized"]:
        if eff_epss is not None and eff_epss < 0.04:
            dep_reasons.append(f"Low exploit probability (EPSS {item['epss_display']})")
        elif eff_epss is None and item.get("scoring_track") == "cve_threat":
            dep_reasons.append("No elevated EPSS signal")
        if not in_kev and item.get("scoring_track") == "cve_threat":
            dep_reasons.append("Not listed in CISA KEV")
        if not item["internet_facing"]:
            dep_reasons.append("Asset is internal / not internet-facing")
        if item.get("detection_mode") == "static_sast" and (item["signal_reliability"] or 1.0) < 0.85:
            dep_reasons.append(f"Static SAST reliability weighting ({item['signal_reliability']:.2f})")
        if item["sast_p1_capped"]:
            dep_reasons.append("SAST P1-cap guardrail applied")
        if item.get("rationale_summary"):
            dep_reasons.append(str(item["rationale_summary"]))
    item["deprioritization_reasons"] = dep_reasons

    # Preserve defaults populated later by batch queries
    item.setdefault("evidence", [])
    item.setdefault("finding_cves", [])
    item.setdefault("remediation_actions", [])
    return item


def _attach_remediation_actions(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    findings: List[Dict[str, Any]],
) -> None:
    if not findings:
        return
    for f in findings:
        f["remediation_actions"] = []
    if not (_table_exists(conn, "remediation_actions") and _table_exists(conn, "remediation_action_findings")):
        return
    fids = [f["finding_id"] for f in findings]
    by_fid: Dict[str, Dict[str, Any]] = {f["finding_id"]: f for f in findings}
    chunk_size = 500
    for i in range(0, len(fids), chunk_size):
        chunk = fids[i : i + chunk_size]
        placeholders = ", ".join("?" for _ in chunk)
        cur = conn.execute(
            f"""
            SELECT
                raf.finding_id, ra.action_id, ra.rank, ra.action_type,
                ra.target_key, ra.title, raf.is_primary_action
            FROM remediation_action_findings raf
            JOIN remediation_actions ra
              ON ra.run_id = raf.run_id AND ra.action_id = raf.action_id
            WHERE raf.run_id = ? AND raf.finding_id IN ({placeholders})
            ORDER BY raf.finding_id ASC, raf.is_primary_action DESC, ra.rank ASC
            """,
            [run_id, *chunk],
        )
        cols = [d[0] for d in cur.description]
        for r in cur.fetchall():
            rec = dict(zip(cols, r))
            fid = rec.pop("finding_id")
            target = by_fid.get(fid)
            if target is not None:
                target["remediation_actions"].append(rec)


def _attach_evidence_and_cves(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    findings: List[Dict[str, Any]],
) -> None:
    if not findings:
        return
    fids = [f["finding_id"] for f in findings]
    by_fid: Dict[str, Dict[str, Any]] = {f["finding_id"]: f for f in findings}
    for f in findings:
        f["evidence"] = []
        f["finding_cves"] = []

    chunk_size = 500
    for i in range(0, len(fids), chunk_size):
        chunk = fids[i : i + chunk_size]
        placeholders = ", ".join("?" for _ in chunk)
        ev_cur = conn.execute(
            f"""
            SELECT finding_id, evidence_idx, source_format, scanner_sig,
                   raw_severity, raw_cvss, raw_location, evidence_excerpt
            FROM finding_evidence
            WHERE run_id = ? AND finding_id IN ({placeholders})
            ORDER BY finding_id ASC, evidence_idx ASC
            """,
            [run_id, *chunk],
        )
        ev_cols = [d[0] for d in ev_cur.description]
        for r in ev_cur.fetchall():
            rec = dict(zip(ev_cols, r))
            target = by_fid.get(rec["finding_id"])
            if target is not None:
                target["evidence"].append(rec)

        fc_cur = conn.execute(
            f"""
            SELECT finding_id, cve_id
            FROM finding_cves
            WHERE run_id = ? AND finding_id IN ({placeholders})
            ORDER BY finding_id ASC, cve_id ASC
            """,
            [run_id, *chunk],
        )
        for fid, cve in fc_cur.fetchall():
            target = by_fid.get(fid)
            if target is not None and cve:
                target["finding_cves"].append(cve)


def _fetch_dossier_findings(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    run_intel_meta: Dict[str, Any],
    *,
    finding_id: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Fetch prioritized, invalidated, validly deferred/accepted, and deprioritized
    findings for the Decision Defense Dossier.
    """
    rid = str(run_id)
    join_select = _build_finding_join_select(conn)
    if finding_id is not None:
        cur = conn.execute(
            f"{join_select} WHERE f.run_id = ? AND f.finding_id = ?",
            [rid, str(finding_id)],
        )
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        if not rows:
            raise ValueError(f"Finding '{finding_id}' not found in run '{rid}'.")
        enriched = [_enrich_finding_row(dict(zip(cols, r)), run_intel_meta) for r in rows]
        _attach_evidence_and_cves(conn, rid, enriched)
        _attach_remediation_actions(conn, rid, enriched)
        prioritized = [f for f in enriched if f["is_prioritized"]]
        invalidated = [f for f in enriched if f["is_invalidated"]]
        deferred = [f for f in enriched if f["is_validly_suppressed"]]
        deprioritized = [f for f in enriched if not f["is_prioritized"] and not f["is_validly_suppressed"]]
        return enriched, prioritized, invalidated, deferred, deprioritized

    # Full run mode: bounded SQL queries to remain fast even on 500k+ DBs
    prio_sql = f"""
        {join_select}
        WHERE f.run_id = ?
          AND (
            LOWER(COALESCE(td.decision_status, 'active')) IN ('deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated')
            OR (
                LOWER(COALESCE(td.decision_status, 'active')) NOT IN ('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')
                AND (
                    {_ACTIVE_PRIORITIZED_SQL}
                )
            )
          )
        ORDER BY
            CASE WHEN LOWER(COALESCE(td.decision_status, 'active')) IN ('deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated') THEN 0 ELSE 1 END ASC,
            CASE UPPER(COALESCE(td.priority_tier, 'ZZZZ'))
                WHEN 'P1' THEN 1
                WHEN 'P1B' THEN 2
                WHEN 'P2' THEN 3
                ELSE 50
            END ASC,
            s.operational_score DESC NULLS LAST,
            e.epss_score DESC NULLS LAST,
            f.finding_id ASC
        LIMIT ?
    """
    prio_cur = conn.execute(prio_sql, [rid, _DEFAULT_DOSSIER_PRIORITIZED_LIMIT])
    prio_cols = [d[0] for d in prio_cur.description]
    prio_rows = [_enrich_finding_row(dict(zip(prio_cols, r)), run_intel_meta) for r in prio_cur.fetchall()]

    supp_sql = f"""
        {join_select}
        WHERE f.run_id = ?
          AND LOWER(COALESCE(td.decision_status, 'active')) IN (
            'deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated',
            'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted'
          )
        ORDER BY
            CASE WHEN LOWER(COALESCE(td.decision_status, 'active')) IN ('deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated') THEN 0 ELSE 1 END ASC,
            s.operational_score DESC NULLS LAST,
            f.finding_id ASC
        LIMIT ?
    """
    supp_cur = conn.execute(supp_sql, [rid, _DEFAULT_DOSSIER_DEPRIORITIZED_LIMIT])
    supp_cols = [d[0] for d in supp_cur.description]
    supp_rows = [_enrich_finding_row(dict(zip(supp_cols, r)), run_intel_meta) for r in supp_cur.fetchall()]

    dep_sql = f"""
        {join_select}
        WHERE f.run_id = ?
          AND LOWER(COALESCE(td.decision_status, 'active')) NOT IN (
            'deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated',
            'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted'
          )
          AND NOT (
            {_ACTIVE_PRIORITIZED_SQL}
          )
        ORDER BY
            COALESCE(
                CASE WHEN LOWER(TRIM(COALESCE(e.cvss_provenance, ''))) != 'missing' THEN e.cvss_score END,
                f.scanner_cvss_score,
                0.0
            ) DESC,
            s.operational_score DESC NULLS LAST,
            f.finding_id ASC
        LIMIT ?
    """
    dep_cur = conn.execute(dep_sql, [rid, _DEFAULT_DOSSIER_DEPRIORITIZED_LIMIT])
    dep_cols = [d[0] for d in dep_cur.description]
    dep_rows = [_enrich_finding_row(dict(zip(dep_cols, r)), run_intel_meta) for r in dep_cur.fetchall()]

    # Deduplicate by finding_id across slices when attaching evidence
    all_by_id: Dict[str, Dict[str, Any]] = {}
    for row in [*prio_rows, *supp_rows, *dep_rows]:
        all_by_id.setdefault(row["finding_id"], row)
    unique_rows = list(all_by_id.values())
    _attach_evidence_and_cves(conn, rid, unique_rows)
    _attach_remediation_actions(conn, rid, unique_rows)

    invalidated = [r for r in supp_rows if r["is_invalidated"]]
    deferred = [r for r in supp_rows if r["is_validly_suppressed"]]
    # Ensure invalidated also appears in prioritized list if not already
    prio_ids = {r["finding_id"] for r in prio_rows}
    for inv in invalidated:
        if inv["finding_id"] not in prio_ids:
            prio_rows.insert(0, inv)
            prio_ids.add(inv["finding_id"])

    return unique_rows, prio_rows, invalidated, deferred, dep_rows


def _fetch_pre_kev_findings(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    run_intel_meta: Dict[str, Any],
    *,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    snap_cols = _table_columns(conn, "enrichment_snapshots")
    if "pre_kev_flag" not in snap_cols:
        return []
    join_select = _build_finding_join_select(conn)
    cur = conn.execute(
        f"""
        {join_select}
        WHERE f.run_id = ?
          AND (COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.any_pre_kev, FALSE))
        ORDER BY COALESCE(e.pre_kev_score, fc_agg.fc_pre_kev_score) DESC NULLS LAST,
                 s.operational_score DESC NULLS LAST,
                 f.finding_id ASC
        LIMIT ?
        """,
        [str(run_id), max(1, int(limit))],
    )
    cols = [d[0] for d in cur.description]
    return [_enrich_finding_row(dict(zip(cols, r)), run_intel_meta) for r in cur.fetchall()]


def _fetch_ml_attributed_findings(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    run_intel_meta: Dict[str, Any],
    *,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    aci_cols = _table_columns(conn, "aci_signals")
    if "ml_attributions_json" not in aci_cols:
        return []
    join_select = _build_finding_join_select(conn)
    cur = conn.execute(
        f"""
        {join_select}
        WHERE f.run_id = ?
          AND (
            aci.ml_confidence IS NOT NULL
            OR (aci.ml_attributions_json IS NOT NULL AND TRIM(aci.ml_attributions_json) NOT IN ('', '[]'))
            OR (aci.ml_capabilities_json IS NOT NULL AND TRIM(aci.ml_capabilities_json) NOT IN ('', '{{}}'))
          )
        ORDER BY aci.ml_confidence DESC NULLS LAST, s.operational_score DESC NULLS LAST, f.finding_id ASC
        LIMIT ?
        """,
        [str(run_id), max(1, int(limit))],
    )
    cols = [d[0] for d in cur.description]
    return [_enrich_finding_row(dict(zip(cols, r)), run_intel_meta) for r in cur.fetchall()]


def _build_dossier_context(
    db: Any,
    run_id: str,
    *,
    finding_id: Optional[str] = None,
    diff_report: Optional[Any] = None,
) -> Dict[str, Any]:
    conn = _get_conn(db)
    rid = str(run_id)
    run_ctx = _load_run_context(conn, rid)
    summary = get_run_summary_counts(conn, rid)
    shadow_assets = get_shadow_assets(conn, rid)

    all_findings, prioritized, invalidated, deferred, deprioritized = _fetch_dossier_findings(
        conn,
        rid,
        run_ctx["intel_metadata"],
        finding_id=finding_id,
    )
    high_cvss_deprioritized = [
        f
        for f in deprioritized
        if (f.get("effective_cvss") is not None and float(f["effective_cvss"]) >= 7.0)
        or str(f.get("scanner_severity") or "").strip().lower() in ("critical", "high")
    ]

    if finding_id is not None:
        remediation_actions = get_remediation_for_finding(conn, rid, str(finding_id))
        pre_kev_findings = [f for f in all_findings if f.get("pre_kev_flag")]
    else:
        remediation_actions = query_remediation_actions(conn, rid, limit=25)
        pre_kev_findings = _fetch_pre_kev_findings(conn, rid, run_ctx["intel_metadata"], limit=50)

    ml_attributed_findings = [
        f
        for f in all_findings
        if f.get("ml_attributions") or f.get("ml_capabilities") or f.get("ml_confidence") is not None
    ]
    if finding_id is None and not ml_attributed_findings:
        ml_attributed_findings = _fetch_ml_attributed_findings(conn, rid, run_ctx["intel_metadata"], limit=50)

    return {
        "generated_at_utc": _utc_now_z(),
        "run": run_ctx,
        "summary": summary,
        "shadow_assets": shadow_assets,
        "single_finding_mode": finding_id is not None,
        "requested_finding_id": finding_id,
        "all_findings": all_findings,
        "prioritized_findings": prioritized,
        "invalidated_findings": invalidated,
        "deferred_findings": deferred,
        "deprioritized_findings": deprioritized,
        "high_cvss_deprioritized": high_cvss_deprioritized,
        "remediation_actions": remediation_actions,
        "pre_kev_findings": pre_kev_findings,
        "ml_attributed_findings": ml_attributed_findings,
        "diff": _coerce_diff_report(diff_report),
    }


def _build_roadmap_context(
    db: Any,
    run_id: str,
    *,
    diff_report: Optional[Any] = None,
) -> Dict[str, Any]:
    conn = _get_conn(db)
    rid = str(run_id)
    run_ctx = _load_run_context(conn, rid)
    summary = get_run_summary_counts(conn, rid)
    shadow_assets = get_shadow_assets(conn, rid)

    agg_row = conn.execute(
        f"""
        SELECT
            AVG(s.operational_score),
            MAX(s.operational_score),
            SUM(CASE WHEN {_EFFECTIVE_VERIFIED_EXPLOIT_SQL} THEN 1 ELSE 0 END)
        FROM findings f
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        {_ENRICHMENT_JOIN_SQL}
        {_FINDING_CVE_AGG_JOIN_SQL}
        WHERE f.run_id = ?
        """,
        [rid],
    ).fetchone()
    avg_op_score = round(float(agg_row[0]), 2) if agg_row and agg_row[0] is not None else 0.0
    max_op_score = round(float(agg_row[1]), 2) if agg_row and agg_row[1] is not None else 0.0
    verified_exploit_findings = int(agg_row[2] or 0) if agg_row else 0

    by_status = summary.get("by_decision_status", {})
    invalidated_count = int(
        by_status.get("deferred_invalidated", 0)
        + by_status.get("accepted_invalidated", 0)
        + by_status.get("mitigated_invalidated", 0)
    )
    by_tier = summary.get("by_priority_tier", {})
    by_sla = summary.get("by_sla_bucket", {})

    # SLA Bucket Roadmap
    sla_rows = conn.execute(
        f"""
        SELECT
            COALESCE(td.sla_bucket, td.priority_tier, 'Unclassified') AS bucket,
            COALESCE(td.ssvc_action, 'Review') AS ssvc_action,
            MIN(td.sla_days) AS sla_days,
            COUNT(*) AS finding_count,
            COUNT(DISTINCT f.asset_id) AS asset_count,
            SUM(CASE WHEN {_EFFECTIVE_IN_KEV_SQL} THEN 1 ELSE 0 END) AS kev_count,
            MAX(s.operational_score) AS max_score
        FROM findings f
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        {_ENRICHMENT_JOIN_SQL}
        {_FINDING_CVE_AGG_JOIN_SQL}
        WHERE f.run_id = ?
          AND LOWER(COALESCE(td.decision_status, 'active')) NOT IN ('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')
        GROUP BY 1, 2
        """,
        [rid],
    ).fetchall()

    bucket_order = {
        "3-day + forensic triage": 1,
        "3-day": 1,
        "14-day": 2,
        "60-day": 3,
        "fix on upgrade": 4,
    }
    sla_roadmap: List[Dict[str, Any]] = []
    for bucket, ssvc_action, sla_days, f_cnt, a_cnt, kev_cnt, m_score in sla_rows:
        top_cur = conn.execute(
            f"""
            SELECT
                f.finding_id, f.title, {_EFFECTIVE_PRIMARY_CVE_SQL} AS primary_cve, f.asset_id,
                COALESCE(a.hostname, a.ip_address, a.target_uri, a.image_or_repo, a.asset_id) AS asset_display,
                a.owner, s.operational_score, td.priority_tier, td.decision_status,
                {_EFFECTIVE_IN_KEV_SQL} AS in_kev
            FROM findings f
            LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            {_ENRICHMENT_JOIN_SQL}
            {_FINDING_CVE_AGG_JOIN_SQL}
            WHERE f.run_id = ?
              AND COALESCE(td.sla_bucket, td.priority_tier, 'Unclassified') = ?
              AND COALESCE(td.ssvc_action, 'Review') = ?
              AND LOWER(COALESCE(td.decision_status, 'active')) NOT IN ('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')
            ORDER BY s.operational_score DESC NULLS LAST, e.epss_score DESC NULLS LAST, f.finding_id ASC
            LIMIT ?
            """,
            [rid, bucket, ssvc_action, _DEFAULT_ROADMAP_BUCKET_FINDINGS_LIMIT],
        )
        t_cols = [d[0] for d in top_cur.description]
        top_items = [dict(zip(t_cols, r)) for r in top_cur.fetchall()]
        sla_roadmap.append(
            {
                "sla_bucket": bucket,
                "ssvc_action": ssvc_action,
                "sla_days": sla_days,
                "finding_count": int(f_cnt or 0),
                "asset_count": int(a_cnt or 0),
                "kev_count": int(kev_cnt or 0),
                "max_operational_score": round(_safe_float(m_score) or 0.0, 2),
                "top_findings": top_items,
            }
        )
    sla_roadmap.sort(
        key=lambda b: (
            bucket_order.get(str(b["sla_bucket"]).strip().lower(), 50),
            -(_safe_float(b.get("max_operational_score")) or 0.0),
            str(b["sla_bucket"]),
        )
    )

    # Owner-grouped remediation batches
    owner_rows = conn.execute(
        f"""
        SELECT
            COALESCE(NULLIF(TRIM(a.owner), ''), 'Unassigned / Shadow Assets') AS owner_name,
            COUNT(*) AS finding_count,
            COUNT(DISTINCT f.asset_id) AS asset_count,
            SUM(CASE WHEN UPPER(COALESCE(td.priority_tier, '')) IN ('P1', 'P1B') THEN 1 ELSE 0 END) AS p1_count,
            SUM(CASE WHEN UPPER(COALESCE(td.priority_tier, '')) = 'P2' THEN 1 ELSE 0 END) AS p2_count,
            SUM(CASE WHEN {_EFFECTIVE_IN_KEV_SQL} THEN 1 ELSE 0 END) AS kev_count,
            SUM(CASE WHEN LOWER(COALESCE(td.decision_status, '')) IN ('deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated') THEN 1 ELSE 0 END) AS invalidated_count,
            MAX(s.operational_score) AS max_score
        FROM findings f
        LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        {_ENRICHMENT_JOIN_SQL}
        {_FINDING_CVE_AGG_JOIN_SQL}
        WHERE f.run_id = ?
          AND LOWER(COALESCE(td.decision_status, 'active')) NOT IN ('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')
        GROUP BY 1
        ORDER BY p1_count DESC, kev_count DESC, max_score DESC NULLS LAST, owner_name ASC
        LIMIT 50
        """,
        [rid],
    ).fetchall()

    owner_batches: List[Dict[str, Any]] = []
    for owner_name, f_cnt, a_cnt, p1_cnt, p2_cnt, kev_cnt, inv_cnt, m_score in owner_rows:
        top_owner_cur = conn.execute(
            f"""
            SELECT
                f.finding_id, f.title, {_EFFECTIVE_PRIMARY_CVE_SQL} AS primary_cve, f.solution,
                COALESCE(a.hostname, a.ip_address, a.target_uri, a.image_or_repo, a.asset_id) AS asset_display,
                td.priority_tier, td.sla_bucket, s.operational_score,
                {_EFFECTIVE_IN_KEV_SQL} AS in_kev
            FROM findings f
            LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            {_ENRICHMENT_JOIN_SQL}
            {_FINDING_CVE_AGG_JOIN_SQL}
            WHERE f.run_id = ?
              AND COALESCE(NULLIF(TRIM(a.owner), ''), 'Unassigned / Shadow Assets') = ?
              AND LOWER(COALESCE(td.decision_status, 'active')) NOT IN ('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')
            ORDER BY
                CASE UPPER(COALESCE(td.priority_tier, 'P4'))
                    WHEN 'P1' THEN 1
                    WHEN 'P1B' THEN 2
                    WHEN 'P2' THEN 3
                    WHEN 'P3' THEN 4
                    ELSE 5
                END ASC,
                s.operational_score DESC NULLS LAST,
                f.finding_id ASC
            LIMIT 10
            """,
            [rid, owner_name],
        )
        o_cols = [d[0] for d in top_owner_cur.description]
        owner_batches.append(
            {
                "owner": owner_name,
                "finding_count": int(f_cnt or 0),
                "asset_count": int(a_cnt or 0),
                "p1_count": int(p1_cnt or 0),
                "p2_count": int(p2_cnt or 0),
                "kev_count": int(kev_cnt or 0),
                "invalidated_count": int(inv_cnt or 0),
                "max_operational_score": round(_safe_float(m_score) or 0.0, 2),
                "top_findings": [dict(zip(o_cols, r)) for r in top_owner_cur.fetchall()],
            }
        )

    # Top quick-win fixes (grouped root cause reducing max findings/assets)
    qw_cur = conn.execute(
        f"""
        SELECT
            COALESCE(NULLIF({_EFFECTIVE_PRIMARY_CVE_SQL}, ''), f.title) AS fix_key,
            MAX(f.title) AS title,
            MAX(NULLIF(TRIM(f.solution), '')) AS solution,
            COUNT(*) AS finding_count,
            COUNT(DISTINCT f.asset_id) AS asset_count,
            MAX(s.operational_score) AS max_operational_score,
            MAX(CASE WHEN {_EFFECTIVE_IN_KEV_SQL} THEN 1 ELSE 0 END) AS in_kev_int,
            MIN(td.priority_tier) AS priority_tier,
            MIN(td.sla_bucket) AS sla_bucket
        FROM findings f
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        {_ENRICHMENT_JOIN_SQL}
        {_FINDING_CVE_AGG_JOIN_SQL}
        WHERE f.run_id = ?
          AND LOWER(COALESCE(td.decision_status, 'active')) NOT IN ('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')
        GROUP BY 1
        ORDER BY in_kev_int DESC, asset_count DESC, max_operational_score DESC NULLS LAST, fix_key ASC
        LIMIT 10
        """,
        [rid],
    )
    qw_cols = [d[0] for d in qw_cur.description]
    quick_wins: List[Dict[str, Any]] = []
    for r in qw_cur.fetchall():
        item = dict(zip(qw_cols, r))
        item["in_kev"] = bool(item.pop("in_kev_int", 0))
        item["max_operational_score"] = round(_safe_float(item.get("max_operational_score")) or 0.0, 2)
        quick_wins.append(item)

    # Invalidated findings list
    join_select = _build_finding_join_select(conn)
    inv_cur = conn.execute(
        f"""
        {join_select}
        WHERE f.run_id = ?
          AND LOWER(COALESCE(td.decision_status, 'active')) IN ('deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated')
        ORDER BY s.operational_score DESC NULLS LAST, f.finding_id ASC
        LIMIT 50
        """,
        [rid],
    )
    inv_cols = [d[0] for d in inv_cur.description]
    invalidated_findings = [_enrich_finding_row(dict(zip(inv_cols, r)), run_ctx["intel_metadata"]) for r in inv_cur.fetchall()]

    remediation_actions = query_remediation_actions(conn, rid, limit=25)
    pre_kev_findings = _fetch_pre_kev_findings(conn, rid, run_ctx["intel_metadata"], limit=50)
    ml_attributed_findings = _fetch_ml_attributed_findings(conn, rid, run_ctx["intel_metadata"], limit=50)

    kpis = {
        "total_assets": summary.get("total_assets", 0),
        "matched_assets": summary.get("matched_assets", 0),
        "shadow_assets": summary.get("shadow_assets", 0),
        "total_findings": summary.get("total_findings", 0),
        "cve_findings": summary.get("cve_findings", 0),
        "exposure_findings": summary.get("exposure_findings", 0),
        "kev_findings": summary.get("kev_findings", 0),
        "pre_kev_findings": summary.get("pre_kev_findings", len(pre_kev_findings)),
        "remediation_action_count": summary.get("remediation_action_count", len(remediation_actions)),
        "verified_exploit_findings": verified_exploit_findings,
        "p1_count": int(by_tier.get("P1", 0) + by_tier.get("P1B", 0)),
        "p2_count": int(by_tier.get("P2", 0)),
        "p3_count": int(by_tier.get("P3", 0)),
        "p4_count": int(by_tier.get("P4", 0)),
        "invalidated_count": invalidated_count,
        "avg_operational_score": avg_op_score,
        "max_operational_score": max_op_score,
        "by_sla_bucket": by_sla,
        "by_risk_band": summary.get("by_risk_band", {}),
        "by_decision_status": by_status,
    }

    return {
        "generated_at_utc": _utc_now_z(),
        "run": run_ctx,
        "kpis": kpis,
        "summary": summary,
        "sla_roadmap": sla_roadmap,
        "owner_batches": owner_batches,
        "quick_wins": quick_wins,
        "remediation_actions": remediation_actions,
        "pre_kev_findings": pre_kev_findings,
        "ml_attributed_findings": ml_attributed_findings,
        "shadow_assets": shadow_assets,
        "invalidated_findings": invalidated_findings,
        "diff": _coerce_diff_report(diff_report),
    }


def render_dossier_markdown(
    db: Any,
    run_id: str,
    *,
    finding_id: Optional[str] = None,
    diff_report: Optional[Any] = None,
    template_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Render the Decision Defense Dossier in Markdown for a run or single finding."""
    env = _build_jinja_env(template_dir)
    ctx = _build_dossier_context(db, run_id, finding_id=finding_id, diff_report=diff_report)
    return _render_jinja_template(env, "dossier.md.j2", ctx, template_dir=template_dir)


def render_dossier_html(
    db: Any,
    run_id: str,
    *,
    finding_id: Optional[str] = None,
    diff_report: Optional[Any] = None,
    template_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Render a self-contained offline Decision Defense Dossier in HTML."""
    env = _build_jinja_env(template_dir)
    ctx = _build_dossier_context(db, run_id, finding_id=finding_id, diff_report=diff_report)
    return _render_jinja_template(env, "dossier.html.j2", ctx, template_dir=template_dir)


def render_executive_roadmap_markdown(
    db: Any,
    run_id: str,
    *,
    diff_report: Optional[Any] = None,
    template_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Render the Wedge A Executive Summary & Client Remediation Roadmap in Markdown."""
    env = _build_jinja_env(template_dir)
    ctx = _build_roadmap_context(db, run_id, diff_report=diff_report)
    return _render_jinja_template(env, "executive_roadmap.md.j2", ctx, template_dir=template_dir)


def render_executive_roadmap_html(
    db: Any,
    run_id: str,
    *,
    diff_report: Optional[Any] = None,
    template_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Render a self-contained offline Executive Summary & Client Roadmap in HTML."""
    env = _build_jinja_env(template_dir)
    ctx = _build_roadmap_context(db, run_id, diff_report=diff_report)
    return _render_jinja_template(env, "executive_roadmap.html.j2", ctx, template_dir=template_dir)


def render_diff_pr_comment(
    diff_report: Any,
    *,
    template_dir: Optional[Union[str, Path]] = None,
) -> str:
    """Render a concise CI pull-request summary Markdown comment from a DiffReport."""
    if diff_report is None:
        raise ValueError("diff_report must not be None.")
    env = _build_jinja_env(template_dir)
    diff_ctx = _coerce_diff_report(diff_report)
    return _render_jinja_template(
        env,
        "diff_pr_comment.md.j2",
        {"generated_at_utc": _utc_now_z(), "diff": diff_ctx},
        template_dir=template_dir,
    )


def _fetch_remediation_action_links(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    action_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Dict[str, List[str]]]:
    if not _table_exists(conn, "remediation_action_findings"):
        return {}
    links: Dict[str, Dict[str, List[str]]] = {}
    if action_ids is not None:
        clean_ids = [str(aid).strip() for aid in action_ids if str(aid).strip()]
        if not clean_ids:
            return {}
        rows: List[Any] = []
        for idx in range(0, len(clean_ids), 500):
            batch = clean_ids[idx : idx + 500]
            placeholders = ", ".join(["?"] * len(batch))
            rows.extend(
                conn.execute(
                    f"""
                    SELECT action_id, finding_id, is_primary_action
                    FROM remediation_action_findings
                    WHERE run_id = ? AND action_id IN ({placeholders})
                    ORDER BY action_id ASC, is_primary_action DESC, finding_id ASC
                    """,
                    [str(run_id), *batch],
                ).fetchall()
            )
    else:
        rows = conn.execute(
            """
            SELECT action_id, finding_id, is_primary_action
            FROM remediation_action_findings
            WHERE run_id = ?
            ORDER BY action_id ASC, is_primary_action DESC, finding_id ASC
            """,
            [str(run_id)],
        ).fetchall()
    for aid, fid, is_primary in rows:
        bucket = links.setdefault(str(aid), {"finding_ids": [], "primary_finding_ids": []})
        fid_s = str(fid)
        bucket["finding_ids"].append(fid_s)
        if bool(is_primary):
            bucket["primary_finding_ids"].append(fid_s)
    return links


def render_remediation_json(db: Any, run_id: str, *, limit: int = 1000) -> str:
    """Render Remediation@1.0 Minimum Patch Sets as structured JSON for `vpp export --format remediation-json`."""
    conn = _get_conn(db)
    rid = str(run_id)
    run_ctx = _load_run_context(conn, rid)
    actions = query_remediation_actions(conn, rid, limit=limit)
    links = _fetch_remediation_action_links(conn, rid, action_ids=[str(a["action_id"]) for a in actions])

    enriched_actions: List[Dict[str, Any]] = []
    for action in actions:
        aid = str(action["action_id"])
        link_info = links.get(aid, {})
        item = dict(action)
        item["finding_ids"] = list(link_info.get("finding_ids", []))
        item["primary_finding_ids"] = list(link_info.get("primary_finding_ids", []))
        enriched_actions.append(item)

    total_findings_covered = sum(int(a.get("finding_count") or 0) for a in enriched_actions)
    total_kev_covered = sum(int(a.get("kev_count") or 0) for a in enriched_actions)
    total_p1_covered = sum(int(a.get("p1_count") or 0) for a in enriched_actions)
    total_p2_covered = sum(int(a.get("p2_count") or 0) for a in enriched_actions)
    total_pre_kev_covered = sum(int(a.get("pre_kev_count") or 0) for a in enriched_actions)
    total_risk_reduced = round(
        sum(_safe_float(a.get("operational_risk_reduced")) or 0.0 for a in enriched_actions),
        4,
    )
    max_cum_share = (
        max(_safe_float(a.get("cumulative_risk_share")) or 0.0 for a in enriched_actions)
        if enriched_actions
        else 0.0
    )

    payload = {
        "schema_version": "remediation.v1",
        "generated_at_utc": _utc_now_z(),
        "run_id": rid,
        "profile": run_ctx.get("profile") or "default",
        "summary": {
            "action_count": len(enriched_actions),
            "total_findings_covered": total_findings_covered,
            "total_kev_covered": total_kev_covered,
            "total_p1_covered": total_p1_covered,
            "total_p2_covered": total_p2_covered,
            "total_pre_kev_covered": total_pre_kev_covered,
            "total_operational_risk_reduced": total_risk_reduced,
            "max_cumulative_risk_share": round(max_cum_share, 6),
        },
        "actions": enriched_actions,
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)


def render_remediation_markdown(db: Any, run_id: str, *, limit: int = 1000) -> str:
    """Render Remediation@1.0 Minimum Patch Sets as sanitized Markdown for `vpp export --format remediation-md`."""
    conn = _get_conn(db)
    rid = str(run_id)
    run_ctx = _load_run_context(conn, rid)
    actions = query_remediation_actions(conn, rid, limit=limit)

    total_findings = sum(int(a.get("finding_count") or 0) for a in actions)
    total_kev = sum(int(a.get("kev_count") or 0) for a in actions)
    total_p1 = sum(int(a.get("p1_count") or 0) for a in actions)
    total_p2 = sum(int(a.get("p2_count") or 0) for a in actions)
    total_pre_kev = sum(int(a.get("pre_kev_count") or 0) for a in actions)
    total_risk = round(sum(_safe_float(a.get("operational_risk_reduced")) or 0.0 for a in actions), 4)
    max_share = max((_safe_float(a.get("cumulative_risk_share")) or 0.0 for a in actions), default=0.0)

    lines: List[str] = [
        "# VulnParse-Pin Minimum Patch Set Remediation Plan",
        "",
        f"- **Run ID:** {md_escape(rid)}",
        f"- **Profile:** {md_escape(run_ctx.get('profile') or 'default')}",
        f"- **Generated At (UTC):** {md_escape(_utc_now_z())}",
        "",
        "## Remediation Summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Minimum Patch Actions | {len(actions)} |",
        f"| Active Findings Covered | {total_findings} |",
        f"| CISA KEV / P1 / Pre-KEV / P2 Covered | {total_kev} / {total_p1} / {total_pre_kev} / {total_p2} |",
        f"| Total Operational Risk Reduced | {_fmt_score(total_risk)} |",
        f"| Cumulative Risk Share Covered | {_fmt_ratio_pct(max_share)} |",
        "",
        "## Top Remediation Actions (Minimum Patch Sets)",
        "",
    ]

    if not actions:
        lines.append("No Remediation@1.0 minimum patch set actions recorded for this run.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Rank | Action ID | Type | Title | Target Key | Findings | Assets | KEV | P1 | Pre-KEV | P2 | Risk Reduced | Cum. Share |",
            "|------|-----------|------|-------|------------|----------|--------|-----|----|---------|----|--------------|------------|",
        ]
    )
    for a in actions:
        lines.append(
            f"| {int(a.get('rank') or 0)} "
            f"| {md_escape(a.get('action_id'))} "
            f"| {md_escape(a.get('action_type'))} "
            f"| {md_escape(a.get('title'))} "
            f"| {md_escape(a.get('target_key'))} "
            f"| {int(a.get('finding_count') or 0)} "
            f"| {int(a.get('asset_count') or 0)} "
            f"| {int(a.get('kev_count') or 0)} "
            f"| {int(a.get('p1_count') or 0)} "
            f"| {int(a.get('pre_kev_count') or 0)} "
            f"| {int(a.get('p2_count') or 0)} "
            f"| {_fmt_score(a.get('operational_risk_reduced'))} "
            f"| {_fmt_ratio_pct(a.get('cumulative_risk_share'))} |"
        )

    lines.extend(["", "## Action Details", ""])
    for a in actions:
        lines.append(
            f"### {int(a.get('rank') or 0)}. {md_escape(a.get('title'))} (`{_inline_code_escape(a.get('action_id'))}`)"
        )
        lines.append(f"- **Action Type:** `{_inline_code_escape(a.get('action_type'))}`")
        lines.append(f"- **Target Key:** `{_inline_code_escape(a.get('target_key'))}`")
        if a.get("summary"):
            lines.append(f"- **Impact:** {md_escape(a.get('summary'))}")
        lines.append("")

    return "\n".join(lines)


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    if isinstance(val, int):
        return max(0, val)
    num = _safe_float(val)
    if num is None:
        return default
    return max(0, int(num))


def render_simulation_markdown(sim_payload: Dict[str, Any]) -> str:
    """Render a concise QBR / pentest outbrief Markdown memo from a simulate_remediation payload."""
    if not isinstance(sim_payload, dict):
        raise TypeError(f"Expected dict simulation payload, got {type(sim_payload).__name__}")

    run_id = str(sim_payload.get("run_id") or "unknown")
    before = sim_payload.get("before") if isinstance(sim_payload.get("before"), dict) else {}
    after = sim_payload.get("after") if isinstance(sim_payload.get("after"), dict) else {}
    delta = sim_payload.get("delta") if isinstance(sim_payload.get("delta"), dict) else {}
    selected_actions = (
        sim_payload.get("selected_actions")
        if isinstance(sim_payload.get("selected_actions"), list)
        else []
    )
    unknown_ids = (
        sim_payload.get("unknown_action_ids")
        if isinstance(sim_payload.get("unknown_action_ids"), list)
        else []
    )
    by_sla = sim_payload.get("by_sla") if isinstance(sim_payload.get("by_sla"), dict) else {}
    by_priority = (
        sim_payload.get("by_priority") if isinstance(sim_payload.get("by_priority"), dict) else {}
    )
    by_asset = sim_payload.get("by_asset") if isinstance(sim_payload.get("by_asset"), list) else []
    unresolved_kevs = (
        sim_payload.get("unresolved_kevs")
        if isinstance(sim_payload.get("unresolved_kevs"), list)
        else []
    )
    unresolved_pre_kevs = (
        sim_payload.get("unresolved_pre_kevs")
        if isinstance(sim_payload.get("unresolved_pre_kevs"), list)
        else []
    )
    goal_summary = (
        sim_payload.get("goal_summary")
        if isinstance(sim_payload.get("goal_summary"), dict)
        else None
    )

    b_findings = _safe_nonneg_int(before.get("finding_count"))
    a_findings = _safe_nonneg_int(after.get("finding_count"))
    d_findings = (
        _safe_nonneg_int(delta.get("finding_count"), max(0, b_findings - a_findings))
        if "finding_count" in delta and delta.get("finding_count") is not None
        else max(0, b_findings - a_findings)
    )

    b_kev = _safe_nonneg_int(before.get("kev_count"))
    a_kev = _safe_nonneg_int(after.get("kev_count"))
    d_kev = (
        _safe_nonneg_int(delta.get("kev_count"), max(0, b_kev - a_kev))
        if "kev_count" in delta and delta.get("kev_count") is not None
        else max(0, b_kev - a_kev)
    )

    b_p1 = _safe_nonneg_int(before.get("p1_count"))
    a_p1 = _safe_nonneg_int(after.get("p1_count"))
    d_p1 = (
        _safe_nonneg_int(delta.get("p1_count"), max(0, b_p1 - a_p1))
        if "p1_count" in delta and delta.get("p1_count") is not None
        else max(0, b_p1 - a_p1)
    )

    b_p2 = _safe_nonneg_int(before.get("p2_count"))
    a_p2 = _safe_nonneg_int(after.get("p2_count"))
    d_p2 = (
        _safe_nonneg_int(delta.get("p2_count"), max(0, b_p2 - a_p2))
        if "p2_count" in delta and delta.get("p2_count") is not None
        else max(0, b_p2 - a_p2)
    )

    b_pre_kev = _safe_nonneg_int(before.get("pre_kev_count"))
    a_pre_kev = _safe_nonneg_int(after.get("pre_kev_count"))
    d_pre_kev = (
        _safe_nonneg_int(delta.get("pre_kev_count"), max(0, b_pre_kev - a_pre_kev))
        if "pre_kev_count" in delta and delta.get("pre_kev_count") is not None
        else max(0, b_pre_kev - a_pre_kev)
    )

    b_risk_opt = _safe_float(before.get("total_operational_risk"))
    if b_risk_opt is None:
        b_risk_opt = _safe_float(sim_payload.get("total_risk_before"))
    b_risk = max(0.0, b_risk_opt if b_risk_opt is not None else 0.0)

    a_risk_opt = _safe_float(after.get("total_operational_risk"))
    if a_risk_opt is None:
        a_risk_opt = _safe_float(sim_payload.get("simulated_risk_after"))
    a_risk = max(0.0, a_risk_opt if a_risk_opt is not None else 0.0)

    d_risk_opt = _safe_float(delta.get("total_operational_risk"))
    if d_risk_opt is None:
        d_risk_opt = _safe_float(sim_payload.get("risk_reduced"))
    d_risk = max(0.0, d_risk_opt if d_risk_opt is not None else max(0.0, b_risk - a_risk))

    raw_pct = _safe_float(sim_payload.get("risk_reduction_pct"))
    if raw_pct is None:
        raw_pct = (d_risk / b_risk * 100.0) if b_risk > 0.0 else 0.0
    pct_display = _fmt_pct(max(0.0, raw_pct))

    lines: List[str] = [
        "# VulnParse-Pin Counterfactual Remediation Simulation Memo",
        "",
        f"- **Run ID:** {md_escape(run_id)}",
        f"- **Generated At (UTC):** {md_escape(_utc_now_z())}",
        f"- **Actions Simulated:** {len(selected_actions)}",
    ]
    if goal_summary is not None:
        goal_label = md_escape(goal_summary.get("goal") or "custom")
        goal_status = "Met" if bool(goal_summary.get("goal_met")) else "Not Met"
        target_pct = _safe_float(goal_summary.get("target_risk_pct"))
        if target_pct is not None:
            target_str = f" (target {_fmt_pct(max(0.0, target_pct))})"
        else:
            target_str = ""
        goal_sel_cnt = _safe_nonneg_int(goal_summary.get("selected_count"), len(selected_actions))
        lines.append(
            f"- **Optimization Goal:** {goal_label}{target_str} — **{goal_status}** "
            f"({goal_sel_cnt} action(s))"
        )
    if unknown_ids:
        preview = ", ".join(md_escape(uid) for uid in unknown_ids[:10])
        suffix = f" (+{len(unknown_ids) - 10} more)" if len(unknown_ids) > 10 else ""
        lines.append(f"- **Unknown Action IDs Ignored:** {preview}{suffix}")

    lines.extend(
        [
            "",
            "## Executive Delta",
            "",
            "| Metric | Before | After | Delta |",
            "|--------|--------|-------|-------|",
            f"| Active Findings | {b_findings} | {a_findings} | -{d_findings} |",
            f"| CISA KEV Findings | {b_kev} | {a_kev} | -{d_kev} |",
            f"| Priority P1 Findings | {b_p1} | {a_p1} | -{d_p1} |",
            f"| Priority P2 Findings | {b_p2} | {a_p2} | -{d_p2} |",
            f"| Pre-KEV Breakout Signals | {b_pre_kev} | {a_pre_kev} | -{d_pre_kev} |",
            f"| Total Operational Risk | {_fmt_score(b_risk)} | {_fmt_score(a_risk)} | -{_fmt_score(d_risk)} ({pct_display}) |",
            "",
            "## Selected Remediation Actions",
            "",
        ]
    )

    if not selected_actions:
        lines.append("No remediation actions were selected for this simulation.")
    else:
        lines.extend(
            [
                "| Rank | Action ID | Type | Title | Target | Findings | Assets | KEV | P1 | Pre-KEV | Risk Reduced | Cum. Share |",
                "|------|-----------|------|-------|--------|----------|--------|-----|----|---------|--------------|------------|",
            ]
        )
        for act in selected_actions:
            if not isinstance(act, dict):
                continue
            lines.append(
                f"| {_safe_nonneg_int(act.get('rank'))} "
                f"| {md_escape(act.get('action_id'))} "
                f"| {md_escape(act.get('action_type'))} "
                f"| {md_escape(act.get('title'))} "
                f"| {md_escape(act.get('target_key'))} "
                f"| {_safe_nonneg_int(act.get('finding_count'))} "
                f"| {_safe_nonneg_int(act.get('asset_count'))} "
                f"| {_safe_nonneg_int(act.get('kev_count'))} "
                f"| {_safe_nonneg_int(act.get('p1_count'))} "
                f"| {_safe_nonneg_int(act.get('pre_kev_count'))} "
                f"| {_fmt_score(act.get('operational_risk_reduced'))} "
                f"| {_fmt_ratio_pct(act.get('cumulative_risk_share'))} |"
            )

    lines.extend(["", "## SLA Bucket Shift", ""])
    if not by_sla:
        lines.append("No SLA bucket breakdown recorded for this simulation.")
    else:
        canonical_order = ("3-day + Forensic Triage", "14-day", "60-day", "Fix on Upgrade")
        ordered_buckets = [b for b in canonical_order if b in by_sla] + sorted(
            b for b in by_sla if b not in canonical_order
        )
        lines.extend(
            [
                "| SLA Bucket | Before | After | Resolved |",
                "|------------|--------|-------|----------|",
            ]
        )
        for bucket in ordered_buckets:
            row = by_sla.get(bucket) if isinstance(by_sla.get(bucket), dict) else {}
            lines.append(
                f"| {md_escape(bucket)} "
                f"| {_safe_nonneg_int(row.get('before'))} "
                f"| {_safe_nonneg_int(row.get('after'))} "
                f"| {_safe_nonneg_int(row.get('resolved'))} |"
            )

    if by_priority:
        lines.extend(
            [
                "",
                "## Priority Tier Shift",
                "",
                "| Priority Tier | Before | After | Resolved |",
                "|---------------|--------|-------|----------|",
            ]
        )
        for tier in ("P1", "P2", "P3", "P4"):
            if tier in by_priority and isinstance(by_priority[tier], dict):
                row = by_priority[tier]
                lines.append(
                    f"| {md_escape(tier)} "
                    f"| {_safe_nonneg_int(row.get('before'))} "
                    f"| {_safe_nonneg_int(row.get('after'))} "
                    f"| {_safe_nonneg_int(row.get('resolved'))} |"
                )

    lines.extend(["", "## Top Asset Risk Reduction", ""])
    if not by_asset:
        lines.append("No active assets recorded in this run.")
    else:
        shown_assets = by_asset[:25]
        total_assets_cnt = _safe_nonneg_int(sim_payload.get("by_asset_total_count"), len(by_asset))
        assets_truncated = bool(sim_payload.get("by_asset_truncated")) or total_assets_cnt > len(shown_assets)
        lines.extend(
            [
                "| Asset | Inventory Status | Findings (Before -> After) | Risk Before | Risk After | Risk Reduced |",
                "|-------|------------------|----------------------------|-------------|------------|--------------|",
            ]
        )
        for asset in shown_assets:
            if not isinstance(asset, dict):
                continue
            f_bef = _safe_nonneg_int(asset.get("findings_before"))
            f_aft = _safe_nonneg_int(asset.get("findings_after"))
            lines.append(
                f"| {md_escape(asset.get('label') or asset.get('asset_id'))} "
                f"| {md_escape(asset.get('inventory_status') or 'unknown')} "
                f"| {f_bef} -> {f_aft} "
                f"| {_fmt_score(asset.get('risk_before'))} "
                f"| {_fmt_score(asset.get('risk_after'))} "
                f"| {_fmt_score(asset.get('risk_reduced'))} |"
            )
        if assets_truncated:
            lines.append("")
            lines.append(
                f"_Showing top {len(shown_assets)} of {max(total_assets_cnt, len(shown_assets))} "
                "active asset(s) by pre-simulation risk._"
            )

    lines.extend(["", "## Residual KEV & Pre-KEV Guardrail", ""])
    if unresolved_kevs:
        kev_list = ", ".join(md_escape(item) for item in unresolved_kevs)
        lines.append(f"- **Residual Active KEVs ({len(unresolved_kevs)}):** {kev_list}")
    else:
        lines.append("- **Residual Active KEVs (0):** None — all active CISA KEV findings are resolved.")

    if unresolved_pre_kevs:
        pk_list = ", ".join(md_escape(item) for item in unresolved_pre_kevs)
        lines.append(f"- **Residual Active Pre-KEV Signals ({len(unresolved_pre_kevs)}):** {pk_list}")
    else:
        lines.append("- **Residual Active Pre-KEV Signals (0):** None — all active Pre-KEV breakout signals are resolved.")

    if unresolved_kevs or unresolved_pre_kevs:
        lines.append("")
        lines.append(
            "> **Guardrail:** Remaining active KEV or Pre-KEV exposures require immediate patch prioritization "
            "or documented falsifiable compensating controls."
        )

    return "\n".join(lines) + "\n"


def _parse_sanitized_open_ports(raw_ports: Any) -> List[Any]:
    """Parse `open_ports_json` into a sanitized list of integer or control-stripped ports."""
    parsed = _json_loads_safe(raw_ports, []) if not isinstance(raw_ports, list) else raw_ports
    if not isinstance(parsed, list):
        return []
    out: List[Any] = []
    for item in parsed:
        if isinstance(item, int) and not isinstance(item, bool):
            out.append(item)
        elif item is not None:
            clean = _strip_ansi_and_control(item, preserve_newlines=False).strip()
            if clean:
                out.append(clean)
    return out


def _extract_sanitized_environment(raw_env: Any) -> Optional[str]:
    """Extract a concise ANSI/control-stripped environment label from `env_tags_json`."""
    parsed = _json_loads_safe(raw_env, None) if isinstance(raw_env, str) else raw_env
    items: List[str] = []
    if isinstance(parsed, list):
        for elem in parsed:
            c = _strip_ansi_and_control(elem, preserve_newlines=False).strip()
            if c and c not in items:
                items.append(c)
    elif isinstance(parsed, dict):
        val = parsed.get("environment") or parsed.get("env") or parsed.get("env_tags")
        if val is None and isinstance(parsed.get("tags"), dict):
            val = parsed["tags"].get("environment") or parsed["tags"].get("env")
        if isinstance(val, list):
            for elem in val:
                c = _strip_ansi_and_control(elem, preserve_newlines=False).strip()
                if c and c not in items:
                    items.append(c)
        elif isinstance(val, str):
            c = _strip_ansi_and_control(val, preserve_newlines=False).strip()
            if c:
                items.append(c)
    elif isinstance(raw_env, str):
        raw_s = raw_env.strip()
        if raw_s and raw_s not in ("{}", "[]", "null"):
            c = _strip_ansi_and_control(raw_s, preserve_newlines=False).strip()
            if c:
                items.append(c)
    return ", ".join(items) if items else None


def build_simulator_snapshot(db: Any, run_id: str) -> Dict[str, Any]:
    """
    Build a compact, ANSI/control-stripped JSON-serializable snapshot (`vpp.simulator.v1`)
    for strictly offline client-side counterfactual remediation simulation.
    """
    from vulnparse_pin.core.passes.Remediation.remediation_pass import (
        _asset_label,
        _build_priority_breakdown,
        _build_sla_breakdown,
        _fetch_active_findings_from_db,
        _metrics_from_findings,
        _normalize_priority_bucket,
        _normalize_sla_bucket,
    )

    conn = _get_conn(db)
    rid = str(run_id)
    run_ctx = _load_run_context(conn, rid)
    active_findings = _fetch_active_findings_from_db(conn, rid)

    has_td_table = _table_exists(conn, "triage_decisions")
    td_cols = _table_columns(conn, "triage_decisions") if has_td_table else set()
    td_by_fid: Dict[str, Tuple[str, Optional[str], str, Dict[str, Any]]] = {}
    if has_td_table:
        td_status_expr = "COALESCE(decision_status, 'active')" if "decision_status" in td_cols else "'active'"
        td_did_expr = "decision_id" if "decision_id" in td_cols else "NULL"
        td_rat_expr = "rationale_summary" if "rationale_summary" in td_cols else "''"
        td_assumed_expr = "assumed_state_json" if "assumed_state_json" in td_cols else "NULL"
        td_rows = conn.execute(
            f"""
            SELECT finding_id, {td_status_expr}, {td_did_expr},
                   {td_rat_expr}, {td_assumed_expr}
            FROM triage_decisions
            WHERE run_id = ?
            """,
            [rid],
        ).fetchall()
        for td_fid, td_status, td_did, td_rat, td_assumed in td_rows:
            parsed_assumed: Dict[str, Any] = {}
            if td_assumed:
                try:
                    raw_obj = json.loads(str(td_assumed))
                    if isinstance(raw_obj, dict):
                        parsed_assumed = raw_obj
                except Exception:
                    parsed_assumed = {}
            td_by_fid[str(td_fid)] = (
                _strip_ansi_and_control(str(td_status or "active"), preserve_newlines=False).lower() or "active",
                _strip_ansi_and_control(str(td_did), preserve_newlines=False) if td_did else None,
                _strip_ansi_and_control(str(td_rat or ""), preserve_newlines=False),
                parsed_assumed,
            )

    fid_to_idx: Dict[str, int] = {}
    snapshot_findings: List[Dict[str, Any]] = []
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
        asset_rows = conn.execute(
            f"""
            SELECT
                asset_id,
                {sel_host},
                {sel_ip},
                {sel_uri},
                {sel_img},
                {sel_inv},
                {sel_decl},
                {sel_der},
                {sel_rule},
                {sel_facing},
                {sel_ports},
                {sel_owner},
                {sel_env}
            FROM assets
            WHERE run_id = ?
            ORDER BY asset_id ASC
            """,
            [rid],
        ).fetchall()
        for (
            raw_aid,
            raw_host,
            raw_ip,
            raw_uri,
            raw_img,
            raw_inv,
            raw_decl,
            raw_der,
            raw_rule,
            raw_facing,
            raw_ports,
            raw_owner,
            raw_env,
        ) in asset_rows:
            clean_aid = _strip_ansi_and_control(str(raw_aid or ""), preserve_newlines=False)
            clean_host = _strip_ansi_and_control(str(raw_host), preserve_newlines=False) if raw_host else None
            clean_ip = _strip_ansi_and_control(str(raw_ip), preserve_newlines=False) if raw_ip else None
            clean_uri = _strip_ansi_and_control(str(raw_uri), preserve_newlines=False) if raw_uri else None
            clean_img = _strip_ansi_and_control(str(raw_img), preserve_newlines=False) if raw_img else None
            clean_label = clean_host or clean_ip or clean_uri or clean_img or clean_aid
            clean_inv = _strip_ansi_and_control(str(raw_inv or ""), preserve_newlines=False) or "unknown"
            asset_agg[clean_aid] = {
                "asset_id": clean_aid,
                "label": clean_label,
                "hostname": clean_host,
                "ip_address": clean_ip,
                "inventory_status": clean_inv,
                "declared_criticality": _strip_ansi_and_control(str(raw_decl), preserve_newlines=False) if raw_decl else None,
                "derived_criticality": _strip_ansi_and_control(str(raw_der), preserve_newlines=False) if raw_der else None,
                "matched_rule_id": _strip_ansi_and_control(str(raw_rule), preserve_newlines=False) if raw_rule else None,
                "internet_facing": bool(raw_facing) if raw_facing is not None else None,
                "open_ports": _parse_sanitized_open_ports(raw_ports),
                "owner": _strip_ansi_and_control(str(raw_owner), preserve_newlines=False) if raw_owner else None,
                "environment": _extract_sanitized_environment(raw_env),
                "finding_count": 0,
                "kev_count": 0,
                "p1_count": 0,
                "pre_kev_count": 0,
                "total_risk_raw": 0.0,
            }

    for idx, f in enumerate(active_findings):
        fid_to_idx[f.finding_id] = idx
        clean_fid = _strip_ansi_and_control(f.finding_id, preserve_newlines=False)
        clean_cve = (
            _strip_ansi_and_control(f.primary_cve, preserve_newlines=False).upper()
            if f.primary_cve
            else None
        )
        clean_title = _strip_ansi_and_control(f.title, preserve_newlines=False)
        clean_tier = _normalize_priority_bucket(f.priority_tier)
        clean_sla = _normalize_sla_bucket(f.sla_bucket)
        clean_aid = _strip_ansi_and_control(f.asset_id, preserve_newlines=False)
        clean_label = _strip_ansi_and_control(_asset_label(f), preserve_newlines=False)
        clean_inv = _strip_ansi_and_control(f.inventory_status, preserve_newlines=False) or "unknown"
        clean_track = (
            _strip_ansi_and_control(f.scoring_track, preserve_newlines=False).lower()
            or "cve_threat"
        )
        score_val = round(float(f.operational_score), 4)
        dec_status_val, dec_id_val, _, _ = td_by_fid.get(f.finding_id, ("active", None, "", {}))

        snapshot_findings.append(
            {
                "id": clean_fid,
                "cve": clean_cve,
                "title": clean_title,
                "score": score_val,
                "tier": clean_tier,
                "sla": clean_sla,
                "scoring_track": clean_track,
                "in_kev": bool(f.in_kev),
                "pre_kev": bool(f.pre_kev_flag),
                "asset_id": clean_aid,
                "asset": clean_label,
                "asset_label": clean_label,
                "inventory_status": clean_inv,
                "decision_status": dec_status_val,
                "decision_id": dec_id_val,
            }
        )

        a_entry = asset_agg.get(clean_aid)
        if a_entry is None:
            a_entry = {
                "asset_id": clean_aid,
                "label": clean_label,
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
        if f.in_kev:
            a_entry["kev_count"] += 1
        if clean_tier == "P1":
            a_entry["p1_count"] += 1
        if f.pre_kev_flag:
            a_entry["pre_kev_count"] += 1
        a_entry["total_risk_raw"] += float(f.operational_score)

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

    raw_actions = query_remediation_actions(conn, rid, limit=10_000)
    total_remediation_actions = len(raw_actions)
    if _table_exists(conn, "remediation_actions"):
        cnt_row = conn.execute(
            "SELECT COUNT(*) FROM remediation_actions WHERE run_id = ?",
            [rid],
        ).fetchone()
        if cnt_row and cnt_row[0] is not None:
            total_remediation_actions = _safe_nonneg_int(cnt_row[0], len(raw_actions))
    links = (
        _fetch_remediation_action_links(conn, rid, action_ids=[str(a["action_id"]) for a in raw_actions])
        if raw_actions
        else {}
    )
    snapshot_actions: List[Dict[str, Any]] = []
    for act in raw_actions:
        aid = str(act.get("action_id") or "")
        link_info = links.get(aid, {})
        finding_indices = sorted(
            {fid_to_idx[fid] for fid in link_info.get("finding_ids", []) if fid in fid_to_idx}
        )
        snapshot_actions.append(
            {
                "action_id": _strip_ansi_and_control(aid, preserve_newlines=False),
                "rank": _safe_nonneg_int(act.get("rank")),
                "action_type": _strip_ansi_and_control(act.get("action_type"), preserve_newlines=False),
                "target_key": _strip_ansi_and_control(act.get("target_key"), preserve_newlines=False),
                "title": _strip_ansi_and_control(act.get("title"), preserve_newlines=False),
                "summary": _strip_ansi_and_control(act.get("summary"), preserve_newlines=False),
                "finding_count": _safe_nonneg_int(act.get("finding_count")),
                "asset_count": _safe_nonneg_int(act.get("asset_count")),
                "kev_count": _safe_nonneg_int(act.get("kev_count")),
                "p1_count": _safe_nonneg_int(act.get("p1_count")),
                "p2_count": _safe_nonneg_int(act.get("p2_count")),
                "pre_kev_count": _safe_nonneg_int(act.get("pre_kev_count")),
                "operational_risk_reduced": round(_safe_float(act.get("operational_risk_reduced")) or 0.0, 4),
                "cumulative_risk_share": round(_safe_float(act.get("cumulative_risk_share")) or 0.0, 6),
                "finding_indices": finding_indices,
            }
        )

    exposure_findings = sum(
        1 for item in snapshot_findings if item["scoring_track"] == "exposure_weakness"
    )
    cve_findings = len(snapshot_findings) - exposure_findings

    deferred_findings: List[Dict[str, Any]] = []
    by_decision_status: Dict[str, int] = {}
    if has_td_table:
        td_tier_expr = "COALESCE(td.priority_tier, '')" if "priority_tier" in td_cols else "''"
        td_sla_expr = "COALESCE(td.sla_bucket, 'Unclassified')" if "sla_bucket" in td_cols else "'Unclassified'"
        td_status_join_expr = (
            "LOWER(TRIM(COALESCE(td.decision_status, 'active')))"
            if "decision_status" in td_cols
            else "'active'"
        )
        td_did_join_expr = "td.decision_id" if "decision_id" in td_cols else "NULL"
        td_rat_join_expr = "td.rationale_summary" if "rationale_summary" in td_cols else "''"
        td_assumed_join_expr = "td.assumed_state_json" if "assumed_state_json" in td_cols else "NULL"
        def_rows = conn.execute(
            f"""
            SELECT
                f.finding_id,
                COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), f.primary_cve) AS primary_cve,
                f.title,
                COALESCE(a.hostname, a.ip_address, a.target_uri, a.image_or_repo, f.asset_id) AS asset_label,
                {td_tier_expr} AS priority_tier,
                {td_sla_expr} AS sla_bucket,
                COALESCE(s.operational_score, 0.0) AS op_score,
                {td_status_join_expr} AS decision_status,
                {td_did_join_expr} AS decision_id,
                {td_rat_join_expr} AS rationale_summary,
                {td_assumed_join_expr} AS assumed_state_json
            FROM findings f
            LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            WHERE f.run_id = ?
            ORDER BY s.operational_score DESC NULLS LAST, f.finding_id ASC
            """,
            [rid],
        ).fetchall()
        for (
            d_fid,
            d_cve,
            d_title,
            d_asset,
            d_tier,
            d_sla,
            d_score,
            d_status,
            d_did,
            d_rat,
            d_assumed,
        ) in def_rows:
            st_clean = _strip_ansi_and_control(str(d_status or "active"), preserve_newlines=False).lower() or "active"
            by_decision_status[st_clean] = by_decision_status.get(st_clean, 0) + 1
            if st_clean == "active":
                continue
            violated: List[str] = []
            owner_val: Optional[str] = None
            expires_val: Optional[str] = None
            if d_assumed:
                try:
                    a_obj = json.loads(str(d_assumed))
                    if isinstance(a_obj, dict):
                        raw_v = a_obj.get("violated_predicates")
                        if isinstance(raw_v, list):
                            violated = [_strip_ansi_and_control(str(v), preserve_newlines=False) for v in raw_v]
                        if a_obj.get("owner"):
                            owner_val = _strip_ansi_and_control(str(a_obj["owner"]), preserve_newlines=False)
                        if a_obj.get("expires_at"):
                            expires_val = _strip_ansi_and_control(str(a_obj["expires_at"]), preserve_newlines=False)
                except Exception:
                    pass
            deferred_findings.append(
                {
                    "finding_id": _strip_ansi_and_control(str(d_fid), preserve_newlines=False),
                    "primary_cve": _strip_ansi_and_control(str(d_cve), preserve_newlines=False).upper() if d_cve else None,
                    "title": _strip_ansi_and_control(str(d_title or ""), preserve_newlines=False),
                    "hostname": _strip_ansi_and_control(str(d_asset or ""), preserve_newlines=False),
                    "priority_tier": _normalize_priority_bucket(d_tier),
                    "sla_bucket": _normalize_sla_bucket(d_sla),
                    "operational_score": round(_safe_float(d_score) or 0.0, 4),
                    "decision_status": st_clean,
                    "decision_id": _strip_ansi_and_control(str(d_did), preserve_newlines=False) if d_did else None,
                    "rationale_summary": _strip_ansi_and_control(str(d_rat or ""), preserve_newlines=False),
                    "owner": owner_val,
                    "expires_at": expires_val,
                    "violated_predicates": violated,
                }
            )

    waived_findings_count = sum(
        by_decision_status.get(k, 0)
        for k in ("deferred_valid", "accepted_valid", "mitigated", "deferred", "accepted")
    )
    invalidated_findings_count = sum(
        by_decision_status.get(k, 0)
        for k in ("deferred_invalidated", "accepted_invalidated", "mitigated_invalidated")
    )

    baseline_metrics = _metrics_from_findings(active_findings)
    baseline_sla = _build_sla_breakdown(active_findings, set())
    baseline_priority = _build_priority_breakdown(active_findings, set())
    summary = {
        "total_findings": baseline_metrics["finding_count"],
        "finding_count": baseline_metrics["finding_count"],
        "cve_findings": cve_findings,
        "exposure_findings": exposure_findings,
        "kev_findings": baseline_metrics["kev_count"],
        "kev_count": baseline_metrics["kev_count"],
        "p1_count": baseline_metrics["p1_count"],
        "p2_count": baseline_metrics["p2_count"],
        "pre_kev_findings": baseline_metrics["pre_kev_count"],
        "pre_kev_count": baseline_metrics["pre_kev_count"],
        "waived_findings": waived_findings_count,
        "invalidated_findings": invalidated_findings_count,
        "by_decision_status": by_decision_status,
        "total_operational_risk": baseline_metrics["total_operational_risk"],
        "total_assets": len(assets_list),
        "shadow_assets": sum(1 for a in assets_list if a["inventory_status"] == "unmatched_shadow"),
        "remediation_action_count": len(snapshot_actions),
        "total_remediation_actions": total_remediation_actions,
        "actions_truncated": total_remediation_actions > len(snapshot_actions),
        "by_sla": {k: int(v["before"]) for k, v in baseline_sla.items()},
        "by_priority": {k: int(v["before"]) for k, v in baseline_priority.items()},
    }

    return {
        "schema_version": "vpp.simulator.v1",
        "run_id": _strip_ansi_and_control(rid, preserve_newlines=False),
        "profile": _strip_ansi_and_control(run_ctx.get("profile") or "default", preserve_newlines=False),
        "generated_at_utc": _utc_now_z(),
        "summary": summary,
        "actions": snapshot_actions,
        "findings": snapshot_findings,
        "deferred_findings": deferred_findings,
        "assets": assets_list,
    }


def render_simulator_html(db: Any, run_id: str) -> str:
    """Render a self-contained offline interactive Counterfactual Remediation Simulator HTML."""
    snapshot = build_simulator_snapshot(db, run_id)
    raw_json = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    safe_json = (
        raw_json.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    from vulnparse_pin.mcp.ui_app import render_workbench_html

    return render_workbench_html(
        mode="static-simulator",
        embedded_snapshot_json=safe_json,
        initial_run_id=str(snapshot["run_id"]),
    )


def export_dossier_bundle(
    db: Any,
    run_id: str,
    output_dir: Union[str, Path],
    *,
    finding_id: Optional[str] = None,
    diff_report: Optional[Any] = None,
    template_dir: Optional[Union[str, Path]] = None,
    pfh: Optional[Any] = None,
) -> Dict[str, Path]:
    """
    Write Decision Defense Dossier Markdown and HTML files into `output_dir` and
    return `{"markdown": path_md, "html": path_html}`.
    """
    out_dir = Path(output_dir)
    if pfh is None:
        ensure_safe_dir_non_pfh(out_dir, label="dossier bundle output directory")

    prefix = f"{_safe_filename_stem(finding_id)}_dossier" if finding_id is not None else "dossier"
    path_md = out_dir / f"{prefix}.md"
    path_html = out_dir / f"{prefix}.html"

    # Compute context once so both artifacts carry consistent data and timestamps
    env = _build_jinja_env(template_dir)
    ctx = _build_dossier_context(db, run_id, finding_id=finding_id, diff_report=diff_report)
    md_text = _render_jinja_template(env, "dossier.md.j2", ctx, template_dir=template_dir)
    html_text = _render_jinja_template(env, "dossier.html.j2", ctx, template_dir=template_dir)

    written_md = _write_text_safe(path_md, md_text, pfh=pfh, label="Dossier Markdown")
    written_html = _write_text_safe(path_html, html_text, pfh=pfh, label="Dossier HTML")
    return {"markdown": written_md, "html": written_html}
