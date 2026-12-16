# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Interactive Textual terminal UI for VulnParse-Pin v2."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import stat
import unicodedata
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

import duckdb
from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from vulnparse_pin import __version__
from vulnparse_pin.app.output import record_deferral_db_update
from vulnparse_pin.app.runtime_helpers import authorize_output_dir, authorize_output_path
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    discover_yaml_overlay_files,
    locked_yaml_file,
    make_deterministic_decision_id,
    merge_decisions_registries,
    upsert_decision,
)
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.core.config_projector import ConfigProjector, RuntimeConfigBundle
from vulnparse_pin.core.config_source import ConfigFileSet, ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.deferral_tx import DeferralTxRequest, execute_transactional_deferral
from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.storage.db import (
    VppDatabase,
    _check_no_symlinks_or_loops,
    _validate_duckdb_paths,
)
from vulnparse_pin.utils.cvss_utils import resolve_effective_cvss_fields
from vulnparse_pin.storage.repositories import (
    _table_exists,
    get_finding_detail,
    get_run_summary_counts,
    get_shadow_assets,
    list_runs,
    query_findings_page,
    query_remediation_actions,
)

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TRIAGE_ID_RE = re.compile(r"^trg_v1_[0-9a-f]{16}$")
_MANIFEST_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)")
_DCS_RE = re.compile(r"\x1b[PX^_][^\x1b]*(?:\x1b\\|$)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_C1_CSI_RE = re.compile(r"\x9b[0-?]*[ -/]*[@-~]")
_ESC_SEQ_RE = re.compile(r"\x1b(?:[@-Z\\-_]|.)")
_SINGLE_LINE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MULTI_LINE_CTRL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def _sanitize_tui_text(value: Any, *, single_line: bool = True) -> str:
    """Strip terminal escape sequences and control characters from untrusted UI strings."""
    if value is None:
        return ""
    text = str(value)
    text = _OSC_RE.sub("", text)
    text = _DCS_RE.sub("", text)
    text = _CSI_RE.sub("", text)
    text = _C1_CSI_RE.sub("", text)
    text = _ESC_SEQ_RE.sub("", text)
    if single_line:
        text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        text = _SINGLE_LINE_CTRL_RE.sub("", text)
        return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "  ")
    text = _MULTI_LINE_CTRL_RE.sub("", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")

_DEFAULT_CSS = """
Screen {
    layout: vertical;
    overflow-y: hidden;
}
#kpi-banner {
    height: auto;
    padding: 0 1;
    background: $panel;
    color: $text;
    border-bottom: solid $primary;
}
#filter-bar {
    height: auto;
    padding: 0 1;
    background: $surface;
    color: $text-muted;
}
#status-line {
    height: auto;
    padding: 0 1;
    color: $accent;
}
#search-input {
    margin: 0 1;
}
#main-tabs {
    height: 1fr;
}
TabPane {
    height: 1fr;
    padding: 0;
}
#findings-split {
    height: 1fr;
}
#findings-table {
    width: 58%;
    height: 1fr;
    border: solid $primary-darken-2;
}
#findings-table:focus {
    border: solid $primary;
}
#inspector-scroll {
    width: 42%;
    height: 1fr;
    border: solid $secondary-darken-2;
    padding: 0 1;
}
#inspector-scroll:focus {
    border: solid $accent;
}
#diff-scroll {
    height: 1fr;
    padding: 0 1;
}
#remediation-sim-banner {
    height: auto;
    padding: 0 1;
    background: $panel;
    color: $text;
    border-bottom: solid $accent;
}
#remediation-table {
    height: 1fr;
    border: solid $primary-darken-2;
}
#remediation-table:focus {
    border: solid $primary;
}
DeferralModal, HelpModal {
    align: center middle;
}
#defer-dialog {
    width: 74;
    max-width: 96%;
    height: auto;
    max-height: 95%;
    overflow-y: auto;
    padding: 0 2;
    background: $surface;
    border: thick $primary;
}
.defer-row {
    height: auto;
    width: 100%;
}
.defer-col {
    width: 1fr;
    height: auto;
    margin-right: 1;
}
.defer-col-last {
    width: 1fr;
    height: auto;
}
#help-dialog {
    width: 72;
    max-width: 95%;
    height: auto;
    max-height: 92%;
    overflow-y: auto;
    padding: 1 2;
    background: $surface;
    border: thick $primary;
}
#help-title {
    text-style: bold;
    margin-bottom: 1;
}
#help-buttons {
    margin-top: 1;
    height: auto;
    align: right middle;
}
#defer-buttons {
    margin-top: 0;
    height: auto;
    align: right middle;
}
#defer-buttons Button {
    margin-left: 1;
}
#defer-error {
    color: $error;
    height: auto;
}
"""


def _build_silent_ui_pfh(base_dir: Path) -> PermFileHandler:
    ui_logger = logging.getLogger("vulnparse_pin.ui")
    if not ui_logger.handlers:
        ui_logger.addHandler(logging.NullHandler())
    ui_logger.propagate = False
    return PermFileHandler(
        logger=ui_logger,
        root_dir=base_dir,
        allowed_roots=[base_dir],
        max_log_path_chars=32,
        hide_home=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _is_db_path_writable(db_path: Path) -> bool:
    """Return True only when db_path and its parent directory are genuinely writable (POSIX root-safe)."""
    if not os.access(db_path, os.W_OK) or not os.access(db_path.parent, os.W_OK):
        return False
    if os.name == "posix":
        try:
            st_db = os.lstat(db_path)
            if (st_db.st_mode & 0o222) == 0:
                return False
            st_dir = os.lstat(db_path.parent)
            if (st_dir.st_mode & 0o222) == 0:
                return False
        except OSError:
            return False
    return True


def _format_score_trace_lines(detail: Dict[str, Any]) -> List[str]:
    trace = detail.get("score_trace") or {}
    lines: List[str] = ["[Score Trace]"]
    op_val = detail.get("operational_score")
    op_str = f"{float(op_val):.2f}" if isinstance(op_val, (int, float)) and not isinstance(op_val, bool) else "0.00"
    raw_val = detail.get("raw_risk_score") if detail.get("raw_risk_score") is not None else trace.get("raw_risk_score")
    raw_str = str(raw_val) if raw_val is not None else "n/a"
    sig_val = (
        detail.get("signal_reliability")
        if detail.get("signal_reliability") is not None
        else trace.get("signal_reliability")
    )
    sig_str = str(sig_val) if sig_val is not None else "n/a"
    trace_dict = trace if isinstance(trace, dict) else {}
    has_explicit_prov = bool(str(detail.get("cvss_provenance") or trace_dict.get("cvss_provenance") or "").strip())
    eff_cvss, eff_prov, eff_ver, _ = resolve_effective_cvss_fields(
        snap_cvss=detail.get("cvss_score"),
        snap_prov=detail.get("cvss_provenance"),
        snap_ver=detail.get("cvss_version"),
        snap_vec=detail.get("cvss_vector"),
        scanner_cvss=detail.get("scanner_cvss_score"),
        scanner_vec=detail.get("scanner_cvss_vector"),
        score_trace=trace_dict,
        treat_bare_zero_trace_as_score=not has_explicit_prov,
    )
    cvss_str = _sanitize_tui_text(eff_cvss) if eff_cvss is not None else "n/a"
    prov_str = _sanitize_tui_text(eff_prov) if has_explicit_prov or eff_cvss is not None or eff_prov != "Missing" else "n/a"
    lines.append(
        f"  Track: {_sanitize_tui_text(trace_dict.get('scoring_track') or detail.get('scoring_track') or 'unknown')} | "
        f"OpScore: {op_str} | "
        f"Raw: {_sanitize_tui_text(raw_str)} | "
        f"Signal Reliability: {_sanitize_tui_text(sig_str)}"
    )
    lines.append(
        f"  CVSS: {cvss_str} "
        f"({_sanitize_tui_text(eff_ver) or 'n/a'}, "
        f"prov={prov_str})"
    )
    epss_val = detail.get("epss_score") if detail.get("epss_score") is not None else trace_dict.get("epss_score")
    epss_pct = (
        detail.get("epss_percentile") if detail.get("epss_percentile") is not None else trace_dict.get("epss_percentile")
    )
    epss_str = f"{float(epss_val):.4f}" if epss_val is not None else "n/a"
    pct_str = f"{float(epss_pct) * 100:.1f}%" if epss_pct is not None else "n/a"
    model_str = _sanitize_tui_text(detail.get("epss_model_version") or trace_dict.get("epss_model_version") or "n/a")
    lines.append(
        f"  EPSS: {epss_str} (pct={pct_str}, model={model_str})"
    )
    in_kev_val = bool(detail.get("in_kev") or trace_dict.get("in_kev"))
    det_mode = _sanitize_tui_text(detail.get("detection_mode") or trace_dict.get("detection_mode") or "n/a")
    lines.append(
        f"  KEV: {in_kev_val} | "
        f"Verified Exploit: {bool(detail.get('verified_exploit') or trace_dict.get('verified_exploit', False))} | "
        f"Detection Mode: {det_mode}"
    )
    kev_added = detail.get("kev_date_added") or (trace_dict.get("kev_date_added") if in_kev_val else None)
    kev_due = detail.get("kev_due_date") or (trace_dict.get("kev_due_date") if in_kev_val else None)
    kev_ransom = detail.get("kev_ransomware")
    if in_kev_val and (kev_ransom is None or kev_ransom == ""):
        kev_ransom = trace_dict.get("kev_ransomware")
    if in_kev_val and (kev_added or kev_due or (kev_ransom is not None and kev_ransom != "")):
        lines.append(
            f"  KEV Dates: added={_sanitize_tui_text(kev_added) or 'n/a'}, "
            f"due={_sanitize_tui_text(kev_due) or 'n/a'}, "
            f"ransomware={_sanitize_tui_text(kev_ransom) if kev_ransom not in (None, '') else 'n/a'}"
        )
    caps = detail.get("capabilities") or trace.get("aci_capabilities") or []
    chains = detail.get("chains") or trace.get("aci_chains") or []
    if caps or chains:
        lines.append(f"  ACI Capabilities: {', '.join(_sanitize_tui_text(c) for c in caps) or 'none'}")
        if chains:
            lines.append(f"  ACI Chains: {', '.join(_sanitize_tui_text(c) for c in chains)}")

    ml_aci_trace = trace.get("ml_aci") if isinstance(trace.get("ml_aci"), dict) else {}
    ml_model_id = detail.get("ml_model_id") or ml_aci_trace.get("model_id")
    ml_conf = detail.get("ml_confidence") if detail.get("ml_confidence") is not None else ml_aci_trace.get("confidence")
    ml_caps = detail.get("ml_capabilities") or ml_aci_trace.get("capabilities") or {}
    ml_attrs = detail.get("ml_attributions") or ml_aci_trace.get("attributions") or []
    if ml_model_id or ml_conf is not None or ml_caps or ml_attrs:
        conf_str = f"{float(ml_conf):.3f}" if isinstance(ml_conf, (int, float)) and not isinstance(ml_conf, bool) else "n/a"
        lines.append(f"  ML ACI Model: {_sanitize_tui_text(ml_model_id or 'n/a')} | Confidence: {conf_str}")
        if isinstance(ml_caps, dict) and ml_caps:
            cap_items = [
                f"{_sanitize_tui_text(k)}={float(v):.2f}" if isinstance(v, (int, float)) else f"{_sanitize_tui_text(k)}={_sanitize_tui_text(v)}"
                for k, v in list(ml_caps.items())[:6]
            ]
            lines.append(f"  ML Capabilities: {', '.join(cap_items)}")

    breakdown = trace.get("breakdown")
    if isinstance(breakdown, dict) and breakdown:
        lines.append("  Breakdown:")
        for key, val in breakdown.items():
            lines.append(f"    - {_sanitize_tui_text(key)}: {_sanitize_tui_text(val)}")
    return lines


def _format_v21_detail_sections(detail: Dict[str, Any]) -> List[str]:
    """Format Pre-KEV Breakout, ML Feature Attributions, and Linked Remediation Actions safely."""
    lines: List[str] = []
    trace = detail.get("score_trace") if isinstance(detail.get("score_trace"), dict) else {}
    pk_trace = trace.get("pre_kev") if isinstance(trace.get("pre_kev"), dict) else {}
    pk_flag = bool(detail.get("pre_kev_flag") if detail.get("pre_kev_flag") is not None else pk_trace.get("flag", False))
    pk_score = detail.get("pre_kev_score") if detail.get("pre_kev_score") is not None else pk_trace.get("score")
    pk_slope = detail.get("epss_slope") if detail.get("epss_slope") is not None else pk_trace.get("epss_slope")
    pk_d7 = detail.get("epss_delta_7d") if detail.get("epss_delta_7d") is not None else pk_trace.get("epss_delta_7d")
    pk_d30 = detail.get("epss_delta_30d") if detail.get("epss_delta_30d") is not None else pk_trace.get("epss_delta_30d")
    pk_reasons = detail.get("pre_kev_reasons") or pk_trace.get("reasons") or []

    lines.append("")
    lines.append("[Pre-KEV Breakout]")
    pk_score_str = f"{float(pk_score):.3f}" if isinstance(pk_score, (int, float)) and not isinstance(pk_score, bool) else "n/a"
    pk_slope_str = f"{float(pk_slope):.4f}" if isinstance(pk_slope, (int, float)) and not isinstance(pk_slope, bool) else "n/a"
    pk_d7_str = f"{float(pk_d7):.4f}" if isinstance(pk_d7, (int, float)) and not isinstance(pk_d7, bool) else "n/a"
    pk_d30_str = f"{float(pk_d30):.4f}" if isinstance(pk_d30, (int, float)) and not isinstance(pk_d30, bool) else "n/a"
    lines.append(
        f"  Flag: {pk_flag} | Score: {pk_score_str} | EPSS Slope: {pk_slope_str} | d7={pk_d7_str} d30={pk_d30_str}"
    )
    if pk_reasons:
        lines.append(f"  Reasons: {', '.join(_sanitize_tui_text(r) for r in pk_reasons)}")

    ml_trace = trace.get("ml_aci") if isinstance(trace.get("ml_aci"), dict) else {}
    ml_attrs = detail.get("ml_attributions") or ml_trace.get("attributions") or []
    ml_model = detail.get("ml_model_id") or ml_trace.get("model_id")
    ml_conf = detail.get("ml_confidence") if detail.get("ml_confidence") is not None else ml_trace.get("confidence")
    lines.append("")
    lines.append("[ML Feature Attributions]")
    if ml_model or ml_conf is not None or ml_attrs:
        conf_str = f"{float(ml_conf):.3f}" if isinstance(ml_conf, (int, float)) and not isinstance(ml_conf, bool) else "n/a"
        lines.append(f"  Model: {_sanitize_tui_text(ml_model or 'heuristic')} | Confidence: {conf_str}")
        if isinstance(ml_attrs, list) and ml_attrs:
            for attr in ml_attrs[:8]:
                if isinstance(attr, dict):
                    feat = _sanitize_tui_text(attr.get("feature") or attr.get("token") or attr.get("name") or "feature")
                    val = attr.get("contribution") if attr.get("contribution") is not None else attr.get("weight")
                    val_str = f"{float(val):.4f}" if isinstance(val, (int, float)) and not isinstance(val, bool) else _sanitize_tui_text(val)
                    cap = _sanitize_tui_text(attr.get("capability") or "")
                    cap_suffix = f" -> {cap}" if cap else ""
                    lines.append(f"    - {feat}: {val_str}{cap_suffix}")
                else:
                    lines.append(f"    - {_sanitize_tui_text(attr)}")
        else:
            lines.append("  (no attributions recorded)")
    else:
        lines.append("  (ML attribution inactive)")

    rems = detail.get("remediation_actions") or []
    lines.append("")
    lines.append(f"[Linked Remediation Actions ({len(rems)})]")
    if rems:
        for rem in rems[:6]:
            if isinstance(rem, dict):
                r_rank = _sanitize_tui_text(rem.get("rank") or "?")
                r_id = _sanitize_tui_text(rem.get("action_id") or "")
                r_title = _sanitize_tui_text(rem.get("title") or rem.get("target_key") or r_id)
                r_red = rem.get("operational_risk_reduced")
                r_red_str = f"{float(r_red):.2f}" if isinstance(r_red, (int, float)) and not isinstance(r_red, bool) else "0.00"
                lines.append(f"  - #{r_rank} [{r_id}] {r_title} (risk_reduced=-{r_red_str})")
            else:
                lines.append(f"  - {_sanitize_tui_text(rem)}")
    else:
        lines.append("  (none linked)")
    return lines


def _format_finding_inspector(
    detail: Optional[Dict[str, Any]],
    *,
    has_findings: bool,
    db_path: Optional[Union[str, Path]] = None,
    run_id: Optional[str] = None,
    run_count: int = 0,
    empty_due_to_filter: bool = False,
) -> str:
    if not detail:
        if not has_findings:
            header = (
                "No findings match the current filter (press '0' to reset)."
                if empty_due_to_filter
                else "No findings match the current filter or run."
            )
            lines = [
                header,
                "",
            ]
            if db_path is not None:
                lines.append(f"Workspace DB : {_sanitize_tui_text(db_path)}")
            if run_id:
                lines.append(f"Active Run   : {_sanitize_tui_text(run_id)} ({run_count} run(s) in DB)")
            lines.extend(
                [
                    "",
                    "Tips:",
                    "  - Press '0' to clear active filters.",
                    "  - Press 'r' to cycle to another scan run in this DB.",
                    "  - Press 'd' to review Diff & Shadow Assets.",
                    "  - Pass '--db PATH' if your scan wrote elsewhere (e.g. 'vpp ui --db .vpp-demo.db').",
                ]
            )
            return "\n".join(lines)
        return "Select a finding row to inspect score_trace, SSVC path, and merged evidence."

    trace = detail.get("score_trace") or {}
    eff_primary_cve = detail.get("primary_cve") or (trace.get("primary_cve") if isinstance(trace, dict) else None)
    clean_title = _sanitize_tui_text(detail.get("title") or detail.get("finding_id"))
    clean_fid = _sanitize_tui_text(detail.get("finding_id"))
    clean_cves = ", ".join(_sanitize_tui_text(c) for c in (detail.get("cves") or [])) or "none"
    clean_cwes = ", ".join(_sanitize_tui_text(c) for c in (detail.get("cwes") or [])) or "none"
    clean_identity = _sanitize_tui_text(
        detail.get("hostname")
        or detail.get("ip_address")
        or detail.get("target_uri")
        or detail.get("image_or_repo")
        or detail.get("asset_id")
    )
    lines: List[str] = [
        f"=== {clean_title} ===",
        f"Finding ID   : {clean_fid}",
        f"Primary CVE  : {_sanitize_tui_text(eff_primary_cve) or 'Non-CVE / Exposure'}",
        f"CVEs / CWEs  : {clean_cves} | {clean_cwes}",
        f"Priority     : {_sanitize_tui_text(detail.get('priority_tier') or 'n/a')} ({_sanitize_tui_text(detail.get('oal_compat') or 'n/a')}) | "
        f"SSVC={_sanitize_tui_text(detail.get('ssvc_action') or 'n/a')} | SLA={_sanitize_tui_text(detail.get('sla_bucket') or 'n/a')} ({_sanitize_tui_text(detail.get('sla_days') or 'n/a')}d)",
        f"Decision     : {_sanitize_tui_text(detail.get('decision_status') or 'active')}"
        + (f" [{_sanitize_tui_text(detail.get('decision_id'))}]" if detail.get("decision_id") else ""),
        "",
        "[Asset Context]",
        f"  Identity   : {clean_identity}",
        f"  Inventory  : {_sanitize_tui_text(detail.get('inventory_status') or 'unknown')} | Internet-Facing: {bool(detail.get('internet_facing'))} | Owner: {_sanitize_tui_text(detail.get('owner') or 'unassigned')}",
    ]
    aliases = detail.get("asset_aliases") or []
    if aliases:
        alias_strs = [
            f"{_sanitize_tui_text(a.get('alias_type', ''))}:{_sanitize_tui_text(a.get('alias_value', ''))}"
            if isinstance(a, dict)
            else _sanitize_tui_text(a)
            for a in aliases
        ]
        lines.append(f"  Aliases    : {', '.join(alias_strs)}")
    ports = detail.get("open_ports") or []
    if ports:
        port_strs = [
            f"{_sanitize_tui_text(p.get('port'))}/{_sanitize_tui_text(p.get('proto', 'tcp'))}({_sanitize_tui_text(p.get('service') or '?')})"
            if isinstance(p, dict)
            else _sanitize_tui_text(p)
            for p in ports[:12]
        ]
        lines.append(f"  Open Ports : {', '.join(port_strs)}")

    lines.append("")
    lines.extend(_format_score_trace_lines(detail))
    lines.extend(_format_v21_detail_sections(detail))

    assumed = detail.get("assumed_state") or {}
    if assumed or detail.get("rationale_summary"):
        lines.append("")
        lines.append("[Triage & Assumed State]")
        if detail.get("rationale_summary"):
            lines.append(f"  Rationale  : {_sanitize_tui_text(detail.get('rationale_summary'))}")
        if isinstance(assumed, dict) and assumed.get("ssvc_path"):
            lines.append(f"  SSVC Path  : {_sanitize_tui_text(assumed.get('ssvc_path'))}")

    evidence = detail.get("evidence") or []
    lines.append("")
    lines.append(f"[Merged Scanner Evidence ({len(evidence)} source(s))]")
    for idx, ev in enumerate(evidence, start=1):
        lines.append(
            f"  #{idx} [{_sanitize_tui_text(ev.get('source_format') or 'unknown')}] "
            f"sig={_sanitize_tui_text(ev.get('scanner_sig') or 'n/a')} "
            f"| sev={_sanitize_tui_text(ev.get('raw_severity') or 'n/a')} "
            f"| cvss={_sanitize_tui_text(ev.get('raw_cvss') or 'n/a')}"
        )
        if ev.get("raw_location"):
            lines.append(f"      location: {_sanitize_tui_text(ev.get('raw_location'))}")
        excerpt = _sanitize_tui_text(ev.get("evidence_excerpt") or "", single_line=False).strip()
        if excerpt:
            lines.append(f"      excerpt : {excerpt[:180]}")

    return "\n".join(lines)


def _parse_optional_tri_bool(raw: Any) -> Tuple[bool, Optional[bool]]:
    """Parse an optional tri-state boolean assumption (`auto`/blank -> None, true/false -> bool)."""
    if raw is None or raw == Select.BLANK:
        return True, None
    if isinstance(raw, bool):
        return True, raw
    text = _sanitize_tui_text(raw, single_line=True).strip().lower()
    if text in ("", "auto", "unset"):
        return True, None
    if text in ("true", "yes", "1"):
        return True, True
    if text in ("false", "no", "0"):
        return True, False
    return False, None


class DeferralModal(ModalScreen[Optional[Dict[str, Any]]]):
    """Modal form to record or update a finding deferral/acceptance/mitigation."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(
        self,
        *,
        finding: Optional[Dict[str, Any]] = None,
        forensic_evidence: Optional[Mapping[str, Any]] = None,
    ) -> None:
        super().__init__()
        self._finding = finding or {}
        self._forensic_evidence: Optional[Dict[str, Any]] = (
            dict(forensic_evidence) if isinstance(forensic_evidence, Mapping) else None
        )

    def compose(self) -> ComposeResult:
        default_asset = _sanitize_tui_text(
            self._finding.get("hostname")
            or self._finding.get("ip_address")
            or self._finding.get("image_or_repo")
            or self._finding.get("target_uri")
            or self._finding.get("asset_id")
            or "",
            single_line=True,
        )
        cves = self._finding.get("cves") or []
        default_id = _sanitize_tui_text(
            self._finding.get("primary_cve")
            or (cves[0] if cves else None)
            or self._finding.get("finding_id")
            or "",
            single_line=True,
        )

        title_label = "Record / Update Triage Decision"
        if self._forensic_evidence and self._forensic_evidence.get("triage_id"):
            safe_tid = _sanitize_tui_text(self._forensic_evidence.get("triage_id"), single_line=True)
            title_label = f"Record / Update Triage Decision [Forensic Verified: {safe_tid}]"

        with Vertical(id="defer-dialog"):
            yield Label(title_label)
            with Horizontal(classes="defer-row"):
                with Vertical(classes="defer-col"):
                    yield Label("Asset Pattern:")
                    yield Input(value=default_asset, id="defer-asset")
                with Vertical(classes="defer-col-last"):
                    yield Label("CVE or Rule ID:")
                    yield Input(value=default_id, id="defer-id")
            with Horizontal(classes="defer-row"):
                with Vertical(classes="defer-col"):
                    yield Label("Status:")
                    yield Select(
                        options=[
                            ("deferred", "deferred"),
                            ("accepted", "accepted"),
                            ("mitigated", "mitigated"),
                        ],
                        value="deferred",
                        allow_blank=False,
                        id="defer-status",
                    )
                with Vertical(classes="defer-col-last"):
                    yield Label("Expires (YYYY-MM-DD):")
                    yield Input(placeholder="YYYY-MM-DD", id="defer-expires")
            with Horizontal(classes="defer-row"):
                with Vertical(classes="defer-col"):
                    yield Label("Rationale:")
                    yield Input(placeholder="Justification for decision", id="defer-rationale")
                with Vertical(classes="defer-col-last"):
                    yield Label("Owner:")
                    yield Input(placeholder="secops@acme.test", id="defer-owner")
            with Horizontal(classes="defer-row"):
                with Vertical(classes="defer-col"):
                    yield Label("Max EPSS (0..1):")
                    yield Input(placeholder="auto", id="defer-max-epss")
                with Vertical(classes="defer-col"):
                    yield Label("Assume in_kev:")
                    yield Select(
                        options=[
                            ("auto", ""),
                            ("false", "false"),
                            ("true", "true"),
                        ],
                        value="",
                        allow_blank=False,
                        id="defer-in-kev",
                    )
                with Vertical(classes="defer-col-last"):
                    yield Label("Internet Facing:")
                    yield Select(
                        options=[
                            ("auto", ""),
                            ("false", "false"),
                            ("true", "true"),
                        ],
                        value="",
                        allow_blank=False,
                        id="defer-internet-exposed",
                    )
            yield Static("", id="defer-error", markup=False)
            with Horizontal(id="defer-buttons"):
                yield Button("Save", variant="primary", id="defer-save")
                yield Button("Cancel", id="defer-cancel")

    def on_mount(self) -> None:
        self.query_one("#defer-rationale", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    def _read_optional_widget_value(self, selector: str) -> Any:
        try:
            widget = self.query_one(selector)
        except Exception:
            return None
        val = getattr(widget, "value", None)
        if val is None or val == Select.BLANK:
            return None
        return val

    def _smart_default_assumptions(self) -> Dict[str, Any]:
        finding = getattr(self, "_finding", None)
        if not isinstance(finding, dict):
            finding = {}
        trace = finding.get("score_trace")
        if not isinstance(trace, dict):
            trace = {}

        finding_in_kev = bool(finding.get("in_kev") or trace.get("in_kev"))
        raw_facing = finding.get("internet_facing")
        if raw_facing is None:
            raw_facing = trace.get("internet_facing")
        finding_facing: Optional[bool] = raw_facing if isinstance(raw_facing, bool) else None

        raw_epss = finding.get("epss_score")
        if raw_epss is None:
            raw_epss = trace.get("epss_score")
        finding_epss: Optional[float] = None
        if raw_epss is not None and not isinstance(raw_epss, bool):
            try:
                ev = float(raw_epss)
                if math.isfinite(ev) and 0.0 <= ev <= 1.0:
                    finding_epss = ev
            except (TypeError, ValueError):
                pass

        defaults: Dict[str, Any] = {}
        if not finding_in_kev:
            defaults["in_kev"] = False
        if finding_facing is not None:
            defaults["internet_facing"] = finding_facing
        if finding_epss is not None:
            defaults["max_epss"] = round(min(1.0, finding_epss + 0.05), 4)
        if not defaults:
            defaults["max_epss"] = 1.0
        return defaults

    def _submit(self) -> None:
        asset_pattern = _sanitize_tui_text(self.query_one("#defer-asset", Input).value, single_line=True).strip()
        cve_or_rule_id = _sanitize_tui_text(self.query_one("#defer-id", Input).value, single_line=True).strip()
        status_val = self.query_one("#defer-status", Select).value
        status = _sanitize_tui_text(status_val if status_val is not None else "deferred", single_line=True).strip().lower()
        rationale = _sanitize_tui_text(self.query_one("#defer-rationale", Input).value, single_line=True).strip()
        owner = _sanitize_tui_text(self.query_one("#defer-owner", Input).value, single_line=True).strip()
        expires = _sanitize_tui_text(self.query_one("#defer-expires", Input).value, single_line=True).strip()

        err_widget = self.query_one("#defer-error", Static)
        if not asset_pattern or not cve_or_rule_id or not rationale or not owner:
            err_widget.update("Asset Pattern, CVE/Rule ID, Rationale, and Owner are required.")
            return
        if expires:
            if not _DATE_RE.match(expires):
                err_widget.update("Expiry date must use YYYY-MM-DD format.")
                return
            try:
                exp_date = date.fromisoformat(expires)
            except ValueError:
                err_widget.update(f"Invalid calendar expiry date: {expires}")
                return
            today_utc = datetime.now(timezone.utc).date()
            if exp_date <= today_utc:
                err_widget.update(
                    f"Expiry date must be strictly in the future (after {today_utc.isoformat()} UTC)."
                )
                return

        assumptions: Dict[str, Any] = {}
        raw_max_epss = self._read_optional_widget_value("#defer-max-epss")
        max_epss_text = _sanitize_tui_text(raw_max_epss, single_line=True).strip() if raw_max_epss is not None else ""
        if max_epss_text:
            try:
                epss_val = float(max_epss_text)
            except ValueError:
                err_widget.update("Max EPSS must be a number between 0.0 and 1.0.")
                return
            if not math.isfinite(epss_val) or epss_val < 0.0 or epss_val > 1.0:
                err_widget.update("Max EPSS must be a finite number between 0.0 and 1.0.")
                return
            assumptions["max_epss"] = round(epss_val, 6)

        ok_kev, parsed_kev = _parse_optional_tri_bool(self._read_optional_widget_value("#defer-in-kev"))
        if not ok_kev:
            err_widget.update("Assume in_kev must be auto, true, or false.")
            return
        if parsed_kev is not None:
            assumptions["in_kev"] = parsed_kev

        ok_exp, parsed_exp = _parse_optional_tri_bool(self._read_optional_widget_value("#defer-internet-exposed"))
        if not ok_exp:
            err_widget.update("Internet Facing assumption must be auto, true, or false.")
            return
        if parsed_exp is not None:
            assumptions["internet_facing"] = parsed_exp

        if not assumptions:
            assumptions = self._smart_default_assumptions()

        payload: Dict[str, Any] = {
            "asset_pattern": asset_pattern,
            "cve_or_rule_id": cve_or_rule_id,
            "status": status,
            "rationale": rationale,
            "owner": owner,
            "assumptions": assumptions,
        }
        if expires:
            payload["expires_at"] = expires
        if self._forensic_evidence is not None:
            payload["forensic_evidence"] = dict(self._forensic_evidence)
        self.dismiss(payload)

    @on(Input.Submitted)
    def _on_input_submitted(self, event: Input.Submitted) -> None:
        rationale_inp = self.query_one("#defer-rationale", Input)
        owner_inp = self.query_one("#defer-owner", Input)
        rationale = rationale_inp.value.strip()
        owner = owner_inp.value.strip()
        if event.input.id == "defer-rationale" and not owner:
            owner_inp.focus()
            return
        if event.input.id == "defer-owner" or (rationale and owner):
            self._submit()
            return
        if not rationale:
            rationale_inp.focus()
        else:
            owner_inp.focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "defer-cancel":
            self.dismiss(None)
            return
        if event.button.id != "defer-save":
            return
        self._submit()


_HELP_SHORTCUTS_TEXT = "\n".join(
    [
        "1-4 / 0   Filter P1/P2/P3/P4 lane / Clear all filters",
        "t / k / u Cycle track / Toggle KEV / Toggle Shadow Assets",
        "b / a     Toggle Pre-KEV Breakout filter / Remediation Actions view",
        "/ / Esc   Focus search / Return focus to findings table",
        "[ / ]     Previous / Next findings page",
        "i         Toggle focus between table & Inspector (Esc=table)",
        "d / w     Toggle Diff & Drift / Deferrals & Waivers tabs",
        "r         Cycle active scan run in DuckDB",
        "f         Record deferral/acceptance/mitigation (decisions.yaml)",
        "e / E     Export selected finding / full run dossier",
        "? / q     Show this help / Quit (Esc, ?, or Enter to close)",
    ]
)


class HelpModal(ModalScreen[None]):
    """Compact keybinding reference overlay that fits 80x24 terminals."""

    BINDINGS = [
        Binding("escape", "close_help", "Close", priority=True),
        Binding("question_mark", "close_help", "Close", priority=True),
        Binding("enter", "close_help", "Close", priority=True),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog"):
            yield Label("VulnParse-Pin TUI Shortcuts", id="help-title")
            yield Static(_HELP_SHORTCUTS_TEXT, id="help-body", markup=False)
            with Horizontal(id="help-buttons"):
                yield Button("Close", variant="primary", id="help-close")

    def action_close_help(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "help-close":
            self.dismiss(None)


class VppApp(App[None]):
    """Interactive DuckDB-backed triage, diff, and dossier defense console."""

    TITLE = f"VulnParse-Pin v{__version__}"
    SUB_TITLE = "Evidence-Backed Vulnerability Triage & Defense Console"
    CSS = _DEFAULT_CSS

    BINDINGS = [
        Binding("1", "filter_priority('P1')", "P1", priority=False),
        Binding("2", "filter_priority('P2')", "P2", priority=False),
        Binding("3", "filter_priority('P3')", "P3", priority=False),
        Binding("4", "filter_priority('P4')", "P4", priority=False),
        Binding("0", "clear_filters", "All", priority=False),
        Binding("t", "cycle_track", "Track", priority=False),
        Binding("k", "toggle_kev", "KEV", priority=False),
        Binding("u", "toggle_unmatched", "Shadow", priority=False),
        Binding("b", "toggle_pre_kev", "Pre-KEV", priority=False),
        Binding("a", "toggle_remediation_view", "Actions", priority=False),
        Binding("slash", "focus_search", "Search", key_display="/", priority=False),
        Binding("escape", "unfocus_search", "Table", priority=False, show=False),
        Binding("left_square_bracket", "prev_page", "Prev", key_display="[", priority=False),
        Binding("right_square_bracket", "next_page", "Next", key_display="]", priority=False),
        Binding("i", "toggle_inspector_focus", "Inspector", priority=False),
        Binding("d", "switch_diff_tab", "Diff", priority=False),
        Binding("w", "switch_deferrals_tab", "Waivers", priority=False),
        Binding("r", "cycle_run", "Run", priority=False),
        Binding("e", "export_selected_dossier", "Export Finding", priority=False),
        Binding("E", "export_full_dossier", "Export Run", priority=False),
        Binding("f", "open_defer_modal", "Defer", priority=False),
        Binding("question_mark", "open_help_modal", "Help", key_display="?", priority=False),
        Binding("q", "quit", "Quit", priority=False),
    ]

    _MAIN_ONLY_ACTIONS = {
        "filter_priority",
        "clear_filters",
        "cycle_track",
        "toggle_kev",
        "toggle_unmatched",
        "toggle_pre_kev",
        "toggle_remediation_view",
        "focus_search",
        "unfocus_search",
        "prev_page",
        "next_page",
        "toggle_inspector_focus",
        "switch_diff_tab",
        "switch_deferrals_tab",
        "cycle_run",
        "export_selected_dossier",
        "export_full_dossier",
        "open_defer_modal",
        "open_help_modal",
    }

    def __init__(
        self,
        db_path: Union[str, Path],
        *,
        run_id: Optional[str] = None,
        assets_path: Optional[Union[str, Path]] = None,
        decisions_path: Optional[Union[str, Path]] = None,
        output_dir: Union[str, Path] = ".",
        template_dir: Optional[Union[str, Path]] = None,
        pfh: Optional[PermFileHandler] = None,
        page_size: int = 50,
        config_bundle: Optional[RuntimeConfigBundle] = None,
        app_paths: Optional[AppPaths] = None,
    ) -> None:
        super().__init__()
        self.db_path = Path(db_path)
        self.run_id = run_id
        self._explicit_run_id: bool = run_id is not None
        self.assets_path = Path(assets_path) if assets_path else None
        self.decisions_path = Path(decisions_path) if decisions_path else None
        self.output_dir = Path(output_dir)
        self.template_dir = Path(template_dir) if template_dir else None
        self.pfh = pfh
        self.page_size = max(1, int(page_size))
        self.config_bundle = config_bundle
        self.app_paths = app_paths

        self.filter_priority: Optional[str] = None
        self.filter_track: Optional[str] = None
        self.filter_kev: Optional[bool] = None
        self.filter_pre_kev: Optional[bool] = None
        self.filter_inventory: Optional[str] = None
        self.search_query: str = ""
        self.page_offset: int = 0
        self.total_filtered: int = 0
        self.current_rows: List[Dict[str, Any]] = []
        self.selected_finding_id: Optional[str] = None
        self.available_runs: List[Dict[str, Any]] = []
        self.active_run_meta: Optional[Dict[str, Any]] = None
        self.summary_counts: Dict[str, Any] = {}
        self.shadow_assets: List[Dict[str, Any]] = []
        self.remediation_actions: List[Dict[str, Any]] = []
        self.selected_remediation_ids: set[str] = set()
        self.remediation_sim_result: Optional[Dict[str, Any]] = None
        self.diff_report: Optional[Any] = None
        self.invalidated_count: int = 0
        self.last_status_message: str = ""

    def _ensure_pfh(self) -> PermFileHandler:
        if self.pfh is None:
            if self.db_path and str(self.db_path) != ":memory:":
                _check_no_symlinks_or_loops(Path(self.db_path), label="TUI workspace database path")
                base = self.db_path.resolve().parent
            else:
                base = Path.cwd()
            self.pfh = _build_silent_ui_pfh(base)
        return self.pfh

    def check_action(self, action: str, parameters: Tuple[object, ...]) -> Union[bool, None]:
        if action in self._MAIN_ONLY_ACTIONS:
            if isinstance(self.screen, ModalScreen):
                return False
            if isinstance(self.focused, Input) and action != "unfocus_search":
                return False
        if action == "quit" and isinstance(self.screen, ModalScreen):
            return False
        return True

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("Loading workspace...", id="kpi-banner", markup=False)
        yield Static("", id="filter-bar", markup=False)
        yield Static("", id="status-line", markup=False)
        with TabbedContent(id="main-tabs"):
            with TabPane("Findings", id="tab-findings"):
                yield Input(
                    placeholder="Filter CVE, title, hostname, IP... (/ to focus, Enter to apply)",
                    id="search-input",
                )
                with Horizontal(id="findings-split"):
                    yield DataTable(id="findings-table", cursor_type="row")
                    with VerticalScroll(id="inspector-scroll") as inspector_scroll:
                        inspector_scroll.can_focus = True
                        yield Static("", id="finding-inspector", markup=False)
            with TabPane("Diff & Stale Assumptions", id="tab-diff"):
                with VerticalScroll(id="diff-scroll"):
                    yield Static("Loading diff report...", id="diff-panel", markup=False)
            with TabPane("Remediation Actions", id="tab-remediation"):
                yield Static("Select action row(s) with Enter to simulate counterfactual risk reduction.", id="remediation-sim-banner", markup=False)
                yield DataTable(id="remediation-table", cursor_type="row")
            with TabPane("Deferrals & Waivers", id="tab-deferrals"):
                with VerticalScroll(id="deferrals-scroll"):
                    yield Static("Loading deferrals & waivers...", id="deferrals-panel", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.add_columns("Tier", "Score", "CVE / ID", "Track", "Asset", "SLA", "Status", "KEV", "Title")
        rem_table = self.query_one("#remediation-table", DataTable)
        rem_table.add_columns("Sim", "Rank", "Type", "Target", "Findings", "KEV", "Pre-KEV", "Risk Reduced", "Title")
        self._reload_all()
        table.focus()

    def _set_status(self, message: str) -> None:
        clean_msg = _sanitize_tui_text(message, single_line=True)
        self.last_status_message = clean_msg
        try:
            self.query_one("#status-line", Static).update(clean_msg)
        except Exception:
            pass

    def _set_unavailable_state(self, banner: str, inspector: str, diff_msg: str = "No runs available to compare.") -> None:
        self.available_runs = []
        self.active_run_meta = None
        self.summary_counts = {}
        self.shadow_assets = []
        self.remediation_actions = []
        self.selected_remediation_ids = set()
        self.remediation_sim_result = None
        self.diff_report = None
        self.current_rows = []
        self.total_filtered = 0
        self.selected_finding_id = None
        self.invalidated_count = 0
        self.query_one("#kpi-banner", Static).update(_sanitize_tui_text(banner, single_line=False))
        self.query_one("#filter-bar", Static).update("0 findings")
        self.query_one("#findings-table", DataTable).clear()
        self.query_one("#finding-inspector", Static).update(_sanitize_tui_text(inspector, single_line=False))
        self.query_one("#diff-panel", Static).update(_sanitize_tui_text(diff_msg, single_line=False))
        self.query_one("#deferrals-panel", Static).update("No workspace loaded.")
        try:
            self.query_one("#remediation-table", DataTable).clear()
        except Exception:
            pass
        try:
            self.query_one("#remediation-sim-banner", Static).update("No workspace loaded.")
        except Exception:
            pass

    def _is_within_pfh_roots(self, pfh: PermFileHandler, candidate: Path) -> bool:
        if not pfh.enforce_roots_on_read or not pfh.allowed_roots:
            return True
        try:
            resolved = candidate.expanduser().resolve()
        except (OSError, RuntimeError):
            return False
        for root in pfh.allowed_roots:
            try:
                resolved.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _resolve_existing_decisions_path(self, pfh: Optional[PermFileHandler] = None) -> Optional[Path]:
        if self.decisions_path is not None:
            candidate = Path(self.decisions_path).expanduser()
            return candidate if os.path.lexists(str(candidate)) else None
        if not self.db_path or str(self.db_path) == ":memory:":
            return None
        base = Path(self.db_path).expanduser().parent
        cand_file = base / "decisions.yaml"
        if os.path.lexists(str(cand_file)):
            _check_no_symlinks_or_loops(cand_file, label="TUI Decisions Config")
            if pfh is None or self._is_within_pfh_roots(pfh, cand_file):
                return cand_file
        cand_dir = base / "decisions.d"
        if os.path.lexists(str(cand_dir)):
            _check_no_symlinks_or_loops(cand_dir, label="TUI Decisions Config")
            if stat.S_ISDIR(os.lstat(cand_dir).st_mode):
                if pfh is None or self._is_within_pfh_roots(pfh, cand_dir):
                    return cand_dir
        return None

    def _resolve_default_decisions_path(self) -> Path:
        if self.decisions_path is not None:
            return Path(self.decisions_path).expanduser()
        base = (
            Path(self.db_path).expanduser().parent
            if (self.db_path and str(self.db_path) != ":memory:")
            else Path.cwd()
        )
        cand_file = base / "decisions.yaml"
        if os.path.lexists(str(cand_file)):
            _check_no_symlinks_or_loops(cand_file, label="TUI Decisions Config")
            return cand_file
        cand_dir = base / "decisions.d"
        if os.path.lexists(str(cand_dir)):
            _check_no_symlinks_or_loops(cand_dir, label="TUI Decisions Config")
            if stat.S_ISDIR(os.lstat(cand_dir).st_mode):
                return cand_dir
        return cand_file

    def _load_decisions_registry(self) -> Optional[DecisionsRegistry]:
        pfh = self._ensure_pfh()
        file_reg: Optional[DecisionsRegistry] = None
        raw_dec = self._resolve_existing_decisions_path(pfh=pfh)
        if raw_dec is not None and os.path.lexists(str(raw_dec)):
            _check_no_symlinks_or_loops(raw_dec, label="TUI Decisions Config")
            discover_yaml_overlay_files(raw_dec, label="TUI Decisions Config", pfh=pfh)
            file_reg = DecisionsRegistry.from_file(raw_dec, pfh=pfh)
        inline_reg: Optional[DecisionsRegistry] = None
        raw_assets = getattr(self, "assets_path", None)
        if raw_assets is not None and os.path.lexists(str(raw_assets)):
            raw_assets_p = Path(raw_assets).expanduser()
            discover_yaml_overlay_files(raw_assets_p, label="TUI Assets Config", pfh=pfh)
            matcher = AssetContextMatcher.from_file(raw_assets_p, pfh=pfh)
            if matcher.inline_decisions:
                inline_reg = matcher.inline_decisions_registry()
        return merge_decisions_registries(file_reg, inline_reg)

    def _reload_all(self) -> None:
        if not self.db_path.exists() or self.db_path.is_symlink() or self.db_path.is_dir():
            self._set_unavailable_state(
                f"Workspace unavailable: {self.db_path}",
                "No DuckDB database found. Run 'vpp scan' or 'vpp demo' first.",
            )
            return

        try:
            with VppDatabase(self.db_path, read_only=True) as db:
                runs = list_runs(db)
                self.available_runs = runs
                if not runs:
                    self._set_unavailable_state(
                        f"DB: {self.db_path.name} | 0 runs recorded",
                        "No scan runs recorded in this DuckDB workspace.",
                        diff_msg="No scan runs recorded yet.",
                    )
                    return

                requested_run = self.run_id
                if requested_run and any(r["run_id"] == requested_run for r in runs):
                    selected_run = next(r for r in runs if r["run_id"] == requested_run)
                else:
                    selected_run = next(
                        (r for r in runs if int(r.get("finding_count") or 0) > 0),
                        runs[0],
                    )
                    self.run_id = selected_run["run_id"]
                    if self._explicit_run_id and requested_run:
                        self._set_status(
                            f"[WARN] Run '{requested_run}' not found; showing '{self.run_id}'."
                        )
                self.active_run_meta = selected_run

                self.summary_counts = get_run_summary_counts(db, self.run_id)
                self.shadow_assets = get_shadow_assets(db, self.run_id)
                self.remediation_actions = query_remediation_actions(db, self.run_id, limit=100)
                valid_aids = {str(a["action_id"]) for a in self.remediation_actions if a.get("action_id")}
                self.selected_remediation_ids = {aid for aid in self.selected_remediation_ids if aid in valid_aids}
                self.remediation_sim_result = (
                    self._simulate_remediation_with_db(db, sorted(self.selected_remediation_ids))
                    if self.selected_remediation_ids
                    else None
                )

                self.diff_report = None
                if len(runs) >= 2:
                    reg = None
                    try:
                        reg = self._load_decisions_registry()
                    except Exception as exc:
                        self._set_status(f"[WARN] Could not load decisions.yaml: {exc}")
                    try:
                        self.diff_report = DiffEngine(db, decisions_registry=reg).compare(
                            target_run_id=self.run_id,
                            persist=False,
                        )
                    except NoBaselineRunError:
                        self.diff_report = None

                self._update_kpi_banner()
                self._reload_findings_with_db(db)
                self._render_diff_panel()
                self._render_remediation_panel()
                self._render_deferrals_panel(db)
        except (duckdb.Error, OSError, ValueError, RuntimeError) as exc:
            self._set_unavailable_state(
                f"Workspace unavailable: {self.db_path}",
                f"Unable to open DuckDB workspace '{self.db_path}': {exc}",
            )
            self._set_status(f"[ERR] Failed to open workspace: {exc}")

    def _update_kpi_banner(self) -> None:
        counts = self.summary_counts
        by_tier = counts.get("by_priority_tier", {})
        by_sla = counts.get("by_sla_bucket", {})
        by_status = counts.get("by_decision_status", {})

        inv_db = sum(
            int(by_status.get(k, 0) or 0)
            for k in ("deferred_invalidated", "accepted_invalidated", "mitigated_invalidated")
        )
        inv_diff = int(self.diff_report.summary.invalidated_assumptions) if self.diff_report else 0
        self.invalidated_count = max(inv_db, inv_diff)

        shadow_cnt = int(counts.get("shadow_assets", 0) or 0)
        shadow_badge = f"SHADOW ASSETS: {shadow_cnt} [ALERT]" if shadow_cnt > 0 else "SHADOW ASSETS: 0"
        inv_badge = (
            f"INVALIDATED DEFERRALS: {self.invalidated_count} [STALE]"
            if self.invalidated_count > 0
            else "INVALIDATED: 0"
        )
        profile = _sanitize_tui_text((self.active_run_meta or {}).get("profile") or "default")
        sla_text = ", ".join(f"{_sanitize_tui_text(k)}:{v}" for k, v in sorted(by_sla.items())) or "none"
        run_ids = [str(r["run_id"]) for r in self.available_runs]
        if self.run_id in run_ids:
            run_pos = f"{run_ids.index(self.run_id) + 1}/{len(run_ids)}"
        else:
            run_pos = f"1/{max(1, len(run_ids))}"

        banner = (
            f"DB: {_sanitize_tui_text(self.db_path.name)} | Run: {_sanitize_tui_text(self.run_id)} ({run_pos}) | Profile: {profile} | "
            f"Findings: {counts.get('total_findings', 0)} "
            f"(KEV={counts.get('kev_findings', 0)}, Pre-KEV={counts.get('pre_kev_findings', 0)}, "
            f"Rem={counts.get('remediation_action_count', 0)}, Dedup={counts.get('deduplicated_findings', 0)})\n"
            f"Tiers: P1={by_tier.get('P1', 0)} P1B={by_tier.get('P1B', 0)} P2={by_tier.get('P2', 0)} "
            f"P3={by_tier.get('P3', 0)} P4={by_tier.get('P4', 0)} | "
            f"{shadow_badge} | {inv_badge}\n"
            f"SLA: {sla_text}"
        )
        self.query_one("#kpi-banner", Static).update(banner)

    def _reload_findings(self) -> None:
        if not self.run_id or not self.db_path.exists():
            return
        try:
            with VppDatabase(self.db_path, read_only=True) as db:
                self._reload_findings_with_db(db)
        except (duckdb.Error, OSError, ValueError) as exc:
            self._set_status(f"[ERR] Failed to query findings: {exc}")

    def _reload_findings_with_db(self, db: VppDatabase) -> None:
        if not self.run_id:
            return
        priority_query = "P1,P1B" if self.filter_priority == "P1" else self.filter_priority
        rows, total = query_findings_page(
            db,
            self.run_id,
            priority_tier=priority_query,
            scoring_track=self.filter_track,
            in_kev=self.filter_kev,
            pre_kev=self.filter_pre_kev,
            inventory_status=self.filter_inventory,
            search=self.search_query or None,
            limit=self.page_size,
            offset=self.page_offset,
        )
        if not rows and total > 0 and self.page_offset >= total:
            self.page_offset = max(0, ((total - 1) // self.page_size) * self.page_size)
            rows, total = query_findings_page(
                db,
                self.run_id,
                priority_tier=priority_query,
                scoring_track=self.filter_track,
                in_kev=self.filter_kev,
                pre_kev=self.filter_pre_kev,
                inventory_status=self.filter_inventory,
                search=self.search_query or None,
                limit=self.page_size,
                offset=self.page_offset,
            )

        self.current_rows = rows
        self.total_filtered = int(total)

        table = self.query_one("#findings-table", DataTable)
        table.clear()

        for row in rows:
            fid = str(row["finding_id"])
            cve_or_id = _sanitize_tui_text(row.get("primary_cve") or fid)[:20]
            track_short = "CVE" if row.get("scoring_track") == "cve_threat" else "EXP"
            asset_label = _sanitize_tui_text(
                row.get("hostname")
                or row.get("ip_address")
                or row.get("image_or_repo")
                or row.get("target_uri")
                or row.get("asset_id")
            )[:22]
            if row.get("inventory_status") == "unmatched_shadow":
                asset_label = f"{asset_label} [SHD]"
            score_val = row.get("operational_score")
            score_str = f"{float(score_val):.1f}" if score_val is not None else "0.0"
            kev_str = "YES" if row.get("in_kev") else "-"
            table.add_row(
                Text(_sanitize_tui_text(row.get("priority_tier") or "-")),
                Text(score_str),
                Text(cve_or_id),
                Text(track_short),
                Text(asset_label),
                Text(_sanitize_tui_text(row.get("sla_bucket") or "-")[:14]),
                Text(_sanitize_tui_text(row.get("decision_status") or "active")[:18]),
                Text(kev_str),
                Text(_sanitize_tui_text(row.get("title") or "")[:36]),
                key=fid,
            )

        page_num = (self.page_offset // self.page_size) + 1
        total_pages = max(1, (self.total_filtered + self.page_size - 1) // self.page_size)
        filters: List[str] = []
        if self.filter_priority:
            filters.append(f"tier={_sanitize_tui_text(self.filter_priority)}")
        if self.filter_track:
            filters.append(f"track={_sanitize_tui_text(self.filter_track)}")
        if self.filter_kev is True:
            filters.append("kev=true")
        if self.filter_pre_kev is True:
            filters.append("pre_kev=true")
        if self.filter_inventory:
            filters.append(f"inventory={_sanitize_tui_text(self.filter_inventory)}")
        if self.search_query:
            filters.append(f"search='{_sanitize_tui_text(self.search_query)}'")
        filter_str = ", ".join(filters) if filters else "none"
        self.query_one("#filter-bar", Static).update(
            f"Filters: [{filter_str}] | Showing {len(rows)} of {self.total_filtered} (Page {page_num}/{total_pages})"
        )

        if rows:
            target_idx = 0
            if self.selected_finding_id:
                for idx, row in enumerate(rows):
                    if str(row["finding_id"]) == self.selected_finding_id:
                        target_idx = idx
                        break
            self.selected_finding_id = str(rows[target_idx]["finding_id"])
            table.move_cursor(row=target_idx)
            detail = get_finding_detail(db, self.run_id, self.selected_finding_id)
            self.query_one("#finding-inspector", Static).update(
                _format_finding_inspector(detail, has_findings=True)
            )
        else:
            self.selected_finding_id = None
            has_any = int(self.summary_counts.get("total_findings", 0) or 0) > 0
            self.query_one("#finding-inspector", Static).update(
                _format_finding_inspector(
                    None,
                    has_findings=False,
                    db_path=self.db_path,
                    run_id=self.run_id,
                    run_count=len(self.available_runs),
                    empty_due_to_filter=has_any,
                )
            )

    def _render_diff_panel(self) -> None:
        lines: List[str] = []
        if self.shadow_assets:
            lines.append(f"=== Unmatched Shadow Assets ({len(self.shadow_assets)}) ===")
            for s in self.shadow_assets:
                ident = _sanitize_tui_text(
                    s.get("ip_address") or s.get("hostname") or s.get("target_uri") or s.get("canonical_key")
                )
                lines.append(
                    f"  - {ident} (findings={s.get('finding_count', 0)}, kev={s.get('kev_count', 0)}, "
                    f"internet_facing={bool(s.get('internet_facing'))})"
                )
            lines.append("")

        if self.diff_report is None:
            lines.append("Diff requires at least 2 runs in DuckDB (baseline + target).")
            self.query_one("#diff-panel", Static).update("\n".join(lines))
            return

        r = self.diff_report
        sm = r.summary
        lines.extend(
            [
                f"=== Diff Report: {_sanitize_tui_text(r.base_run_id)} -> {_sanitize_tui_text(r.target_run_id)} ===",
                f"  Newly Introduced High Risk : {sm.newly_introduced_high_risk} (all new={sm.newly_introduced_all})",
                f"  Threat Intel Escalated     : {sm.threat_intel_escalated}",
                f"  Verified Remediated        : {sm.verified_remediated} (patched={sm.verified_remediated_confirmed}, asset_missing={sm.verified_remediated_asset_missing})",
                f"  Invalidated Assumptions    : {sm.invalidated_assumptions}",
                f"  Shadow Assets Delta        : +{sm.shadow_assets_new} new / -{sm.shadow_assets_resolved} resolved",
                "",
            ]
        )

        sections = [
            ("Invalidated Assumptions", r.invalidated_assumptions),
            ("Newly Introduced High Risk", r.newly_introduced_high_risk),
            ("Threat Intel Escalated", r.threat_intel_escalated),
            ("Verified Remediated", r.verified_remediated),
        ]
        for label, items in sections:
            lines.append(f"[{label} ({len(items)})]")
            if not items:
                lines.append("  (none)")
                continue
            for item in items[:25]:
                cve = _sanitize_tui_text(getattr(item, "primary_cve", None) or getattr(item, "finding_id", ""))
                asset = _sanitize_tui_text(
                    getattr(item, "hostname", None)
                    or getattr(item, "ip_address", None)
                    or getattr(item, "canonical_key", None)
                    or getattr(item, "asset_id", "")
                )
                extra = getattr(item, "invalidated_reasons", None) or getattr(item, "escalation_reasons", None)
                detail_note = f" | reasons={_sanitize_tui_text(extra)}" if extra else ""
                tier_val = _sanitize_tui_text(
                    getattr(item, "priority_tier", None) or getattr(item, "target_priority_tier", None)
                )
                lines.append(
                    f"  - {cve} @ {asset} | tier={tier_val}{detail_note}"
                )
        self.query_one("#diff-panel", Static).update("\n".join(lines))

    def _simulate_remediation_with_db(self, db: VppDatabase, action_ids: List[str]) -> Dict[str, Any]:
        if not self.run_id:
            return {}
        from vulnparse_pin.mcp.tools import _invoke_simulate_remediation

        return _invoke_simulate_remediation(db, self.run_id, action_ids)

    def _render_remediation_panel(self) -> None:
        rem_table = self.query_one("#remediation-table", DataTable)
        rem_table.clear()
        for act in self.remediation_actions:
            aid = str(act.get("action_id") or "")
            mark = "[x]" if aid in self.selected_remediation_ids else "[ ]"
            rem_table.add_row(
                Text(mark),
                Text(str(act.get("rank") or "-")),
                Text(_sanitize_tui_text(act.get("action_type") or "")[:18]),
                Text(_sanitize_tui_text(act.get("target_key") or "")[:24]),
                Text(str(act.get("finding_count") or 0)),
                Text(str(act.get("kev_count") or 0)),
                Text(str(act.get("pre_kev_count") or 0)),
                Text(f"{float(act.get('operational_risk_reduced') or 0.0):.2f}"),
                Text(_sanitize_tui_text(act.get("title") or "")[:40]),
                key=aid,
            )

        banner = self.query_one("#remediation-sim-banner", Static)
        if not self.remediation_actions:
            banner.update("No Remediation@1.0 actions recorded for this run.")
            return
        if self.remediation_sim_result and self.selected_remediation_ids:
            sr = self.remediation_sim_result
            banner.update(
                f"Simulation ({len(self.selected_remediation_ids)} selected): "
                f"Risk {float(sr.get('total_risk_before', 0.0)):.2f} -> {float(sr.get('simulated_risk_after', 0.0)):.2f} "
                f"(-{float(sr.get('risk_reduced', 0.0)):.2f}, {float(sr.get('risk_reduction_pct', 0.0)):.1f}%) | "
                f"Resolved={int(sr.get('findings_resolved', 0))} (KEV={int(sr.get('kev_resolved', 0))}, "
                f"Pre-KEV={int(sr.get('pre_kev_resolved', 0))})"
            )
        else:
            banner.update(
                f"Remediation@1.0 Actions ({len(self.remediation_actions)}): "
                "Press Enter on any row to toggle counterfactual risk simulation."
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "remediation-table":
            return
        if event.row_key is None or event.row_key.value is None or not self.run_id:
            return
        aid = str(event.row_key.value)
        if aid in self.selected_remediation_ids:
            self.selected_remediation_ids.remove(aid)
        else:
            self.selected_remediation_ids.add(aid)
        try:
            with VppDatabase(self.db_path, read_only=True) as db:
                self.remediation_sim_result = (
                    self._simulate_remediation_with_db(db, sorted(self.selected_remediation_ids))
                    if self.selected_remediation_ids
                    else None
                )
            self._render_remediation_panel()
        except (duckdb.Error, OSError, ValueError) as exc:
            self._set_status(f"[ERR] Failed to simulate remediation: {exc}")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if getattr(event.data_table, "id", None) != "findings-table":
            return
        if event.row_key is None or event.row_key.value is None or not self.run_id:
            return
        fid = str(event.row_key.value)
        if fid == self.selected_finding_id:
            return
        self.selected_finding_id = fid
        try:
            with VppDatabase(self.db_path, read_only=True) as db:
                detail = get_finding_detail(db, self.run_id, fid)
            self.query_one("#finding-inspector", Static).update(
                _format_finding_inspector(detail, has_findings=True)
            )
        except (duckdb.Error, OSError, ValueError) as exc:
            self._set_status(f"[ERR] Failed to inspect finding: {exc}")

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "search-input":
            return
        self.search_query = event.value.strip()
        self.page_offset = 0
        self._reload_findings()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "search-input":
            return
        self.search_query = event.value.strip()
        self.page_offset = 0
        self._reload_findings()
        self.query_one("#findings-table", DataTable).focus()

    def _ensure_findings_tab_focused(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        if tabs.active != "tab-findings":
            tabs.active = "tab-findings"
            self.query_one("#findings-table", DataTable).focus()

    def action_filter_priority(self, tier: str) -> None:
        self._ensure_findings_tab_focused()
        self.filter_priority = None if self.filter_priority == tier else tier
        self.page_offset = 0
        self._reload_findings()

    def action_clear_filters(self) -> None:
        self._ensure_findings_tab_focused()
        self.filter_priority = None
        self.filter_track = None
        self.filter_kev = None
        self.filter_pre_kev = None
        self.filter_inventory = None
        self.search_query = ""
        self.page_offset = 0
        search_inp = self.query_one("#search-input", Input)
        if search_inp.value:
            search_inp.value = ""
        self._reload_findings()
        self._set_status("Cleared all filters.")

    def action_cycle_track(self) -> None:
        self._ensure_findings_tab_focused()
        order = [None, "cve_threat", "exposure_weakness"]
        idx = order.index(self.filter_track) if self.filter_track in order else 0
        self.filter_track = order[(idx + 1) % len(order)]
        self.page_offset = 0
        self._reload_findings()

    def action_toggle_kev(self) -> None:
        self._ensure_findings_tab_focused()
        self.filter_kev = None if self.filter_kev is True else True
        self.page_offset = 0
        self._reload_findings()

    def action_toggle_pre_kev(self) -> None:
        self._ensure_findings_tab_focused()
        self.filter_pre_kev = None if self.filter_pre_kev is True else True
        self.page_offset = 0
        self._reload_findings()

    def action_toggle_remediation_view(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        if tabs.active == "tab-remediation":
            tabs.active = "tab-findings"
            self.query_one("#findings-table", DataTable).focus()
        else:
            tabs.active = "tab-remediation"
            self.query_one("#remediation-table", DataTable).focus()

    def action_toggle_unmatched(self) -> None:
        self._ensure_findings_tab_focused()
        self.filter_inventory = None if self.filter_inventory == "unmatched_shadow" else "unmatched_shadow"
        self.page_offset = 0
        self._reload_findings()

    def action_focus_search(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-findings"
        self.query_one("#search-input", Input).focus()

    def action_unfocus_search(self) -> None:
        inspector = self.query_one("#inspector-scroll", VerticalScroll)
        if isinstance(self.focused, Input) or self.focused is inspector:
            self.query_one("#findings-table", DataTable).focus()

    def action_toggle_inspector_focus(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        inspector = self.query_one("#inspector-scroll", VerticalScroll)
        table = self.query_one("#findings-table", DataTable)
        if tabs.active != "tab-findings":
            tabs.active = "tab-findings"
            inspector.focus()
            return
        if self.focused is inspector:
            table.focus()
        else:
            inspector.focus()

    def action_open_help_modal(self) -> None:
        self.push_screen(HelpModal())

    def action_prev_page(self) -> None:
        if self.page_offset > 0:
            self.page_offset = max(0, self.page_offset - self.page_size)
            self._reload_findings()

    def action_next_page(self) -> None:
        if (self.page_offset + self.page_size) < self.total_filtered:
            self.page_offset += self.page_size
            self._reload_findings()

    def _render_deferrals_panel(self, db: VppDatabase) -> None:
        panel = self.query_one("#deferrals-panel", Static)
        if not self.run_id:
            panel.update("No active scan run loaded.")
            return
        rows, total = query_findings_page(
            db,
            self.run_id,
            decision_status="non_active",
            limit=200,
            offset=0,
        )
        reg: Optional[DecisionsRegistry] = None
        try:
            reg = self._load_decisions_registry()
        except Exception:
            reg = None

        lines: List[str] = [
            f"Deferrals & Waivers — Run: {_sanitize_tui_text(self.run_id)}",
            "=" * 64,
            f"Tagged Findings in Run ({total}):",
        ]
        if not rows:
            lines.append("  (No deferred, accepted, mitigated, or invalidated findings in this run.)")
        else:
            for item in rows[:100]:
                st_raw = str(item.get("decision_status") or "active").lower()
                tag_map = {
                    "deferred_valid": "[DEFERRED]",
                    "deferred": "[DEFERRED]",
                    "accepted_valid": "[ACCEPTED]",
                    "accepted": "[ACCEPTED]",
                    "mitigated": "[MITIGATED]",
                    "deferred_invalidated": "[INVALIDATED]",
                    "accepted_invalidated": "[INVALIDATED]",
                    "mitigated_invalidated": "[INVALIDATED]",
                }
                tag = tag_map.get(st_raw, f"[{st_raw.upper()}]")
                cve = _sanitize_tui_text(item.get("primary_cve") or item.get("finding_id") or "")
                asset = _sanitize_tui_text(
                    item.get("hostname") or item.get("ip_address") or item.get("asset_id") or "n/a"
                )
                did = _sanitize_tui_text(item.get("decision_id") or "-")
                rat = _sanitize_tui_text(item.get("rationale_summary") or "")[:90]
                lines.append(f"  {tag:14s} {cve:18s} | {asset:24s} | id={did} | {rat}")

        lines.append("")
        if reg is not None and reg.entries:
            if self.decisions_path is not None:
                source_label = str(self.decisions_path)
            elif self.assets_path is not None:
                source_label = "inline assets.yaml"
            else:
                try:
                    resolved_dec = self._resolve_existing_decisions_path(pfh=self._ensure_pfh())
                except Exception:
                    resolved_dec = None
                source_label = str(resolved_dec) if resolved_dec is not None else "inline assets.yaml"
            lines.append(f"Decisions Registry ({len(reg.entries)} rule(s) from {_sanitize_tui_text(source_label)}):")
            for ent in reg.entries[:100]:
                pat = _sanitize_tui_text(ent.asset_pattern or ent.asset_id or "(all assets)")
                owner = _sanitize_tui_text(ent.owner or "-")
                exp = _sanitize_tui_text(ent.expires_at or "-")
                lines.append(
                    f"  - [{_sanitize_tui_text(ent.status).upper()}] {_sanitize_tui_text(ent.id)} "
                    f"cve={_sanitize_tui_text(ent.cve_or_rule_id)} asset={pat} owner={owner} expires={exp}"
                )
        else:
            lines.append("Decisions Registry: (no decisions.yaml rules loaded)")
        panel.update("\n".join(lines))

    def action_switch_diff_tab(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        if tabs.active == "tab-diff":
            tabs.active = "tab-findings"
            self.query_one("#findings-table", DataTable).focus()
        else:
            tabs.active = "tab-diff"
            self.query_one("#diff-scroll", VerticalScroll).focus()

    def action_switch_deferrals_tab(self) -> None:
        tabs = self.query_one("#main-tabs", TabbedContent)
        if tabs.active == "tab-deferrals":
            tabs.active = "tab-findings"
            self.query_one("#findings-table", DataTable).focus()
        else:
            tabs.active = "tab-deferrals"
            self.query_one("#deferrals-scroll", VerticalScroll).focus()

    def action_cycle_run(self) -> None:
        if len(self.available_runs) <= 1:
            n_runs = len(self.available_runs)
            run_word = "run" if n_runs == 1 else "runs"
            self._set_status(f"Only {n_runs} {run_word} recorded in {self.db_path.name}.")
            return
        run_ids = [str(r["run_id"]) for r in self.available_runs]
        cur_idx = run_ids.index(self.run_id) if self.run_id in run_ids else -1
        next_idx = (cur_idx + 1) % len(self.available_runs)
        next_run = self.available_runs[next_idx]
        self.run_id = str(next_run["run_id"])
        self.page_offset = 0
        self.selected_finding_id = None
        self._reload_all()
        self._set_status(
            f"Switched to run {next_idx + 1}/{len(self.available_runs)}: "
            f"{self.run_id} (findings={int(next_run.get('finding_count') or 0)})"
        )

    def _export_dossier(self, *, finding_id: Optional[str]) -> None:
        if not self.run_id or not self.db_path.exists():
            self._set_status("[WARN] No active run available to export.")
            return
        if finding_id is not None and not self.selected_finding_id:
            self._set_status("[WARN] No finding selected to export.")
            return

        try:
            from vulnparse_pin.reporting import renderer as _renderer
        except ImportError as exc:
            self._set_status(f"[ERR] Reporting renderer unavailable: {exc}")
            return

        try:
            pfh = self._ensure_pfh()
            out_dir = authorize_output_dir(pfh, self.output_dir, label="TUI Dossier Export Directory")
            with VppDatabase(self.db_path, read_only=True) as db:
                bundle = _renderer.export_dossier_bundle(
                    db,
                    self.run_id,
                    out_dir,
                    finding_id=finding_id,
                    diff_report=self.diff_report,
                    template_dir=self.template_dir,
                    pfh=pfh,
                )
            scope_label = f"finding {finding_id}" if finding_id else f"run {self.run_id}"
            self._set_status(
                f"[OK] Exported {scope_label} dossier -> {bundle.get('html') or bundle.get('markdown') or out_dir}"
            )
        except Exception as exc:
            self._set_status(f"[ERR] Export failed: {exc}")

    def action_export_selected_dossier(self) -> None:
        self._export_dossier(finding_id=self.selected_finding_id or "__none__")

    def action_export_full_dossier(self) -> None:
        self._export_dossier(finding_id=None)

    def _lookup_verified_forensic_evidence_for_finding(
        self,
        db: VppDatabase,
        detail: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Look up newest verified CLEAN_NO_IOC_DETECTED attestation covering (run_id, asset_id, finding_id)."""
        if not self.run_id or not _table_exists(db.conn, "triage_runs"):
            return None
        asset_id = str(detail.get("asset_id") or "").strip()
        finding_id = str(detail.get("finding_id") or "").strip()
        if not asset_id or not finding_id:
            return None
        try:
            rows = db.execute(
                """
                SELECT
                    triage_id,
                    manifest_sha256,
                    verdict,
                    status,
                    target_asset_ids_json,
                    target_finding_ids_json,
                    updated_at_utc,
                    bundle_path
                FROM triage_runs
                WHERE run_id = ?
                ORDER BY
                    COALESCE(updated_at_utc, '') DESC,
                    COALESCE(created_at_utc, '') DESC,
                    CASE WHEN verdict = 'CLEAN_NO_IOC_DETECTED' THEN 1 ELSE 0 END ASC,
                    triage_id ASC
                """,
                [str(self.run_id)],
            ).fetchall()
        except duckdb.Error:
            return None

        covering_rows: List[Tuple[Any, ...]] = []
        for row in rows:
            assets_json = row[4]
            fids_json = row[5]
            try:
                asset_list = json.loads(assets_json) if isinstance(assets_json, str) else []
                fid_list = json.loads(fids_json) if isinstance(fids_json, str) else []
            except (ValueError, TypeError):
                continue
            if not isinstance(asset_list, list) or not isinstance(fid_list, list):
                continue
            if asset_id not in {str(x).strip() for x in asset_list}:
                continue
            if finding_id not in {str(x).strip() for x in fid_list}:
                continue
            covering_rows.append(row)

        if not covering_rows:
            return None

        # Any active SUSPICIOUS_ESCALATE_IR row covering this finding blocks clean auto-attachment fail-closed.
        for row in covering_rows:
            if str(row[2] or "").strip() == "SUSPICIOUS_ESCALATE_IR":
                return None

        packed_covering = [
            row for row in covering_rows if str(row[3] or "").strip().upper() in ("PACKED", "VERIFIED")
        ]
        if not packed_covering:
            return None

        newest_row = packed_covering[0]
        newest_verdict = str(newest_row[2] or "").strip()
        if newest_verdict != "CLEAN_NO_IOC_DETECTED":
            return None
        newest_clean_ts = str(newest_row[6] or "").strip()

        # Non-clean packed/verified row with empty/NULL timestamp or >= newest_clean_ts overrides clean fail-closed.
        for row in packed_covering:
            if str(row[2] or "").strip() != "CLEAN_NO_IOC_DETECTED":
                nc_ts = str(row[6] or "").strip()
                if (not newest_clean_ts) or (not nc_ts) or (nc_ts >= newest_clean_ts):
                    return None

        tr_tid, tr_sha, _tr_verdict, _tr_status, _aj, _fj, updated_utc, bundle_path = newest_row
        tid_s = str(tr_tid or "").strip()
        sha_s = str(tr_sha or "").strip()
        if not _TRIAGE_ID_RE.match(tid_s) or not _MANIFEST_SHA256_RE.match(sha_s):
            return None
        ev: Dict[str, Any] = {
            "triage_id": tid_s,
            "manifest_sha256": sha_s,
            "verdict": newest_verdict,
        }
        if updated_utc:
            ev["verified_at_utc"] = str(updated_utc)
        if bundle_path:
            ev["bundle_ref"] = str(bundle_path)[:512]
        return ev

    def action_open_defer_modal(self) -> None:
        if not self.run_id or not self.selected_finding_id or not self.db_path.exists():
            self._set_status("[WARN] Select a finding first to defer.")
            return
        if not _is_db_path_writable(self.db_path):
            self._set_status(
                f"[WARN] Workspace database '{self.db_path.name}' is read-only; deferrals require a writable database."
            )
            return
        try:
            with VppDatabase(self.db_path, read_only=True) as db:
                detail = get_finding_detail(db, self.run_id, self.selected_finding_id)
                verified_fe = self._lookup_verified_forensic_evidence_for_finding(db, detail)
        except (duckdb.Error, OSError, ValueError) as exc:
            self._set_status(f"[ERR] Unable to load finding details: {exc}")
            return
        self.push_screen(
            DeferralModal(finding=detail, forensic_evidence=verified_fe),
            callback=self._on_defer_saved,
        )

    def _resolve_active_config_bundle_and_paths(
        self,
        pfh: PermFileHandler,
    ) -> Tuple[RuntimeConfigBundle, AppPaths]:
        """Resolve active workspace/user config bundle without creating missing files or falling back on tamper."""
        base = self.db_path.resolve().parent if str(self.db_path) != ":memory:" else Path.cwd()
        paths = self.app_paths
        if paths is None:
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
                    output_dir=self.output_dir.resolve(),
                    nvd_dir=base,
                    nvd_feeds_dir=base,
                    kev_dir=base,
                    epss_dir=base,
                    exploitdb_dir=base,
                )
            else:
                paths = AppPaths.resolve()

        if self.config_bundle is not None:
            return self.config_bundle, paths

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
            logger=pfh.logger,
            root_dir=paths.config_dir.resolve(),
            allowed_roots=[paths.config_dir.resolve()],
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_roots_on_read=True,
            enforce_roots_on_write=True,
            file_mode=pfh.file_mode,
            dir_mode=pfh.dir_mode,
        )
        tmp_ctx = RunContext(paths=paths, pfh=cfg_pfh, logger=pfh.logger)
        raw_payloads = ConfigSource.read_payloads(tmp_ctx, files)
        validation = ConfigValidator.validate(tmp_ctx, raw_payloads)
        return ConfigProjector.project(validation), paths

    def _on_defer_saved(self, result: Optional[Dict[str, Any]]) -> None:
        if not result:
            self._set_status("Deferral cancelled.")
            return

        try:
            pfh = self._ensure_pfh()
            has_db = bool(self.run_id and self.db_path.exists())
            writable_db_path: Optional[Path] = None
            if has_db:
                _check_no_symlinks_or_loops(self.db_path, label="TUI DuckDB Workspace")
                _validate_duckdb_paths(self.db_path)
                if not _is_db_path_writable(self.db_path):
                    raise PermissionError(
                        f"Workspace database '{self.db_path.name}' is read-only; deferrals require a writable database."
                    )
                writable_db_path = pfh.ensure_writable_file(
                    self.db_path,
                    label="TUI DuckDB Workspace",
                    create_parents=False,
                    overwrite=True,
                    log=False,
                )

            decisions_src = self._resolve_default_decisions_path()
            _check_no_symlinks_or_loops(decisions_src, label="TUI Decisions Config")
            if os.path.lexists(str(decisions_src)):
                st_dec = os.lstat(decisions_src)
                if stat.S_ISDIR(st_dec.st_mode):
                    decisions_target = authorize_output_dir(pfh, decisions_src, label="TUI Decisions Config")
                elif stat.S_ISREG(st_dec.st_mode):
                    decisions_target = authorize_output_path(pfh, decisions_src, label="TUI Decisions Config")
                else:
                    raise ValueError(f"Refusing non-regular file for TUI Decisions Config: {decisions_src}")
            elif decisions_src.name.endswith(".d"):
                decisions_target = authorize_output_dir(pfh, decisions_src, label="TUI Decisions Config")
            else:
                decisions_target = authorize_output_path(pfh, decisions_src, label="TUI Decisions Config")

            entry: Dict[str, Any] = {
                "id": make_deterministic_decision_id(result["cve_or_rule_id"], result["asset_pattern"]),
                "asset_pattern": result["asset_pattern"],
                "cve_or_rule_id": result["cve_or_rule_id"],
                "status": result["status"],
                "rationale": result["rationale"],
                "owner": result["owner"],
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            }
            if result.get("expires_at"):
                entry["expires_at"] = result["expires_at"]
            if result.get("assumptions"):
                entry["assumptions"] = result["assumptions"]
            if isinstance(result.get("forensic_evidence"), dict):
                entry["forensic_evidence"] = dict(result["forensic_evidence"])

            cfg_bundle: Optional[RuntimeConfigBundle] = None
            paths: Optional[AppPaths] = None
            profile = "default"
            if has_db:
                cfg_bundle, paths = self._resolve_active_config_bundle_and_paths(pfh)
                profile = (
                    (self.active_run_meta or {}).get("profile")
                    or getattr(cfg_bundle.triage_policy, "default_profile", None)
                    or "default"
                )

            def _load_inline_decisions() -> Optional[DecisionsRegistry]:
                raw_assets = getattr(self, "assets_path", None)
                if raw_assets is not None and os.path.lexists(str(raw_assets)):
                    raw_assets_p = Path(raw_assets).expanduser()
                    discover_yaml_overlay_files(raw_assets_p, label="TUI Assets Config", pfh=pfh)
                    matcher = AssetContextMatcher.from_file(raw_assets_p, pfh=pfh)
                    if matcher.inline_decisions:
                        return matcher.inline_decisions_registry()
                return None

            db_target_rw = writable_db_path
            tx_result = execute_transactional_deferral(
                DeferralTxRequest(
                    decisions_path=decisions_target,
                    entry=entry,
                    decisions_pfh=pfh,
                    ctx_pfh=pfh,
                    db_opener=(
                        (lambda: VppDatabase(db_target_rw, read_only=False))
                        if (has_db and db_target_rw is not None)
                        else None
                    ),
                    requested_run_id=self.run_id if has_db else None,
                    bundle=cfg_bundle,
                    paths=paths,
                    profile_override=profile if has_db else None,
                    inline_decisions_loader=_load_inline_decisions,
                    logger=pfh.logger,
                    label="TUI Decisions Config",
                    ledger_component="Triage",
                    ledger_event_type="DECISION_UPSERT",
                    lock_fn=locked_yaml_file,
                    upsert_fn=upsert_decision,
                    db_record_fn=record_deferral_db_update,
                    triage_pass_cls=TriageDecisionPass,
                    remediation_pass_cls=RemediationPass,
                )
            )
            saved = tx_result.decision

            self.decisions_path = decisions_target
            self._reload_all()
            dest_display = tx_result.written_fragment_path or decisions_target
            self._set_status(
                f"[OK] Saved {saved['status']} '{saved['id']}' -> {dest_display}"
            )
        except Exception as exc:
            err_msg = f"[ERR] Failed to save deferral: {exc}"
            self._set_status(err_msg)
            try:
                self.notify(_sanitize_tui_text(err_msg, single_line=True), severity="error")
            except Exception:
                pass


__all__ = ["DeferralModal", "HelpModal", "VppApp"]
