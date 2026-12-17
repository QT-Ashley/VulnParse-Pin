# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime, time, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import duckdb

from vulnparse_pin.core.assets_context import DecisionEvaluation, DecisionsRegistry
from vulnparse_pin.core.config_validator import normalize_triage_profile
from vulnparse_pin.core.handoff import load_handoff_file, verify_handoff_integrity
from vulnparse_pin.core.passes.Triage.triage_pass import (
    TriageDecisionPass,
    _evaluate_vex_across_asset_candidates,
)
from vulnparse_pin.core.vex import (
    VexEvaluation,
    VexRegistry,
    load_vex_registry_from_db,
)
from vulnparse_pin.storage.repositories import (
    _db_transaction,
    _table_columns,
    _table_exists,
    get_remediation_handoff,
    insert_diff_events,
    list_remediation_handoffs,
)
from vulnparse_pin.utils.cvss_utils import resolve_effective_cvss_fields


VALID_FAIL_ON_VALUES = frozenset(
    {"none", "p1", "p2", "kev", "stale-assumption", "pre-kev", "handoff-unverified", "triage-unverified"}
)
_HANDOFF_ID_RE = re.compile(r"^hof_v1_[0-9a-f]{16}$")
_FORENSIC_CLEAN_VERDICT = "CLEAN_NO_IOC_DETECTED"
_FORENSIC_SUSPICIOUS_VERDICT = "SUSPICIOUS_ESCALATE_IR"
_FORENSIC_SHA256_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")


def _is_3day_sla_bucket(sla_bucket: Optional[str]) -> bool:
    return str(sla_bucket or "").strip().lower().startswith("3-day")


def _normalize_profile_safe(raw_profile: Any) -> str:
    """Normalize profile aliases ('bod_26_04'/'ssvc' -> 'bod-26-04', 'oal'/'legacy_oal' -> 'default')."""
    if raw_profile is None or not str(raw_profile).strip():
        return "default"
    try:
        return normalize_triage_profile(raw_profile)
    except RuntimeError:
        return str(raw_profile).strip().lower()


class NoBaselineRunError(ValueError):
    """Raised when implicit diff run resolution finds no preceding baseline run."""
EPSS_SCORE_THRESHOLDS: Tuple[float, ...] = (0.04, 0.10)
EPSS_PERCENTILE_THRESHOLDS: Tuple[float, ...] = (0.90, 0.95)
CVSS_DELTA_THRESHOLD: float = 1.0

_P1_TIERS = frozenset({"P1", "P1B"})
_P1_SLA_BUCKETS = frozenset({"3-day + forensic triage", "3-day", "14-day"})
_P2_TIERS = frozenset({"P2"})
_P2_SLA_BUCKETS = frozenset({"60-day"})
_BASELINE_TIERS = frozenset({"P3", "P4"})
_BASELINE_SLA_BUCKETS = frozenset({"fix on upgrade", "60-day"})
_KNOWN_TIERS = _P1_TIERS | _P2_TIERS | _BASELINE_TIERS
_KNOWN_OALS = frozenset({"OAL-1", "OAL-2", "OAL-3"})
_KNOWN_SSVC = frozenset({"act", "attend", "track*", "track"})

_VALID_SUPPRESSED_STATUSES = frozenset(
    {"deferred_valid", "accepted_valid", "mitigated", "deferred", "accepted", "vex_not_affected"}
)
_EXPLICIT_INVALIDATED_STATUSES = frozenset(
    {"deferred_invalidated", "accepted_invalidated", "mitigated_invalidated"}
)

_CORE_INTEL_METADATA_KEYS: Tuple[str, ...] = (
    "epss_model_version",
    "epss_score_date",
    "epss_date",
    "epss_sha256",
    "kev_catalog_version",
    "kev_version",
    "kev_date_released",
    "kev_date",
    "kev_sha256",
    "nvd_status",
    "nvd_version",
    "nvd_date",
    "ghsa_enabled",
    "osv_enabled",
)

_FINDING_RUN_CTE_PRE_KEV_TEMPLATE = """
    SELECT
        f.asset_id,
        f.finding_id,
        f.scoring_track,
        COALESCE(
            UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
            f.primary_cve
        ) AS primary_cve,
        f.cves_json,
        {finding_vex_cols_sql}
        f.title,
        f.scanner_severity,
        f.scanner_cvss_score,
        f.scanner_cvss_vector,
        a.canonical_key,
        a.hostname,
        a.ip_address,
        a.target_uri,
        a.image_or_repo,
        a.internet_facing,
        a.inventory_status,
        a.matched_rule_id,
        e.cvss_score,
        e.cvss_provenance,
        e.epss_score,
        e.epss_percentile,
        {pre_kev_cols_sql}
        (
            COALESCE(e.in_kev, FALSE)
            OR COALESCE(fc_agg.fc_in_kev, FALSE)
            OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
        ) AS in_kev,
        (
            COALESCE(e.verified_exploit, FALSE)
            OR COALESCE(fc_agg.fc_verified_exploit, FALSE)
            OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.verified_exploit') AS BOOLEAN), FALSE)
        ) AS verified_exploit,
        s.raw_risk_score,
        s.operational_score,
        s.risk_band,
        s.score_trace_json,
        td.priority_tier,
        td.oal_compat,
        td.ssvc_action,
        td.sla_bucket,
        td.sla_days,
        td.decision_status,
        td.decision_id,
        td.assumed_state_json,
        td.rationale_summary,
        COALESCE(NULLIF(TRIM(rn.profile), ''), NULLIF(TRIM(td.profile), '')) AS run_profile
    FROM findings f
    LEFT JOIN runs rn
        ON rn.run_id = f.run_id
    LEFT JOIN assets a
        ON a.run_id = f.run_id AND a.asset_id = f.asset_id
    LEFT JOIN scores s
        ON s.run_id = f.run_id AND s.finding_id = f.finding_id
    LEFT JOIN enrichment_snapshots e
        ON e.run_id = f.run_id
       AND UPPER(e.cve_id) = COALESCE(
           UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')),
           UPPER(f.primary_cve)
       )
    LEFT JOIN (
        SELECT
            fc.finding_id,
            BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev,
            BOOL_OR(COALESCE(es.verified_exploit, FALSE)) AS fc_verified_exploit{fc_pre_kev_agg_sql}
        FROM finding_cves fc
        JOIN enrichment_snapshots es
            ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
        WHERE fc.run_id = ?
        GROUP BY fc.finding_id
    ) fc_agg
        ON fc_agg.finding_id = f.finding_id
    LEFT JOIN triage_decisions td
        ON td.run_id = f.run_id AND td.finding_id = f.finding_id
    WHERE f.run_id = ?
"""

_ASSET_RUN_CTE_SQL = """
    SELECT
        a.asset_id,
        a.canonical_key,
        a.hostname,
        a.ip_address,
        a.target_uri,
        a.image_or_repo,
        a.internet_facing,
        a.inventory_status,
        a.matched_rule_id,
        COUNT(f.finding_id) AS finding_count,
        MAX(s.operational_score) AS max_operational_score,
        SUM(
            CASE
                WHEN (
                    COALESCE(e.in_kev, FALSE)
                    OR COALESCE(fc_agg.fc_in_kev, FALSE)
                    OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
                ) THEN 1
                ELSE 0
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
    LEFT JOIN (
        SELECT
            fc.finding_id,
            BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev
        FROM finding_cves fc
        JOIN enrichment_snapshots es
            ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
        WHERE fc.run_id = ?
        GROUP BY fc.finding_id
    ) fc_agg
        ON fc_agg.finding_id = f.finding_id
    WHERE a.run_id = ?
    GROUP BY
        a.asset_id, a.canonical_key, a.hostname, a.ip_address,
        a.target_uri, a.image_or_repo, a.internet_facing,
        a.inventory_status, a.matched_rule_id
"""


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
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(f):
        return None
    return f


def _safe_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool) or val == "":
        return None
    if isinstance(val, float) and not math.isfinite(val):
        return None
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return None


def _parse_iso_datetime(
    value: Union[datetime, date, str],
    *,
    end_of_day_for_date: bool = False,
) -> datetime:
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


def compute_diff_id(base_run_id: str, target_run_id: str) -> str:
    """Compute a deterministic diff identifier for a (base_run_id, target_run_id) pair."""
    digest = hashlib.sha256(
        f"vpp:diff:v2|base={base_run_id}|target={target_run_id}".encode("utf-8")
    ).hexdigest()[:20]
    return f"diff_v2_{digest}"


def _is_p1(
    priority_tier: Optional[str],
    sla_bucket: Optional[str],
    oal_compat: Optional[str] = None,
    ssvc_action: Optional[str] = None,
) -> bool:
    tier = (priority_tier or "").strip().upper()
    sla = (sla_bucket or "").strip().lower()
    oal = (oal_compat or "").strip().upper()
    ssvc = (ssvc_action or "").strip().lower()
    if sla in {"3-day + forensic triage", "3-day"} or sla.startswith("3-day"):
        return True
    if tier in _KNOWN_TIERS:
        return tier in _P1_TIERS
    if oal in _KNOWN_OALS:
        return oal == "OAL-1"
    if ssvc in _KNOWN_SSVC:
        return ssvc == "act"
    return sla in _P1_SLA_BUCKETS or sla.startswith("14-day")


def _is_p2(
    priority_tier: Optional[str],
    sla_bucket: Optional[str],
    oal_compat: Optional[str] = None,
    ssvc_action: Optional[str] = None,
) -> bool:
    if _is_p1(priority_tier, sla_bucket, oal_compat, ssvc_action):
        return False
    tier = (priority_tier or "").strip().upper()
    sla = (sla_bucket or "").strip().lower()
    oal = (oal_compat or "").strip().upper()
    ssvc = (ssvc_action or "").strip().lower()
    if tier in _KNOWN_TIERS:
        return tier in _P2_TIERS
    if oal in _KNOWN_OALS:
        return oal == "OAL-2"
    if ssvc in _KNOWN_SSVC:
        return ssvc == "attend"
    return sla in _P2_SLA_BUCKETS or sla.startswith("60-day")


def _is_p1_or_p2(
    priority_tier: Optional[str],
    sla_bucket: Optional[str],
    oal_compat: Optional[str] = None,
    ssvc_action: Optional[str] = None,
) -> bool:
    return _is_p1(priority_tier, sla_bucket, oal_compat, ssvc_action) or _is_p2(
        priority_tier, sla_bucket, oal_compat, ssvc_action
    )


def _urgency_rank(
    priority_tier: Optional[str],
    sla_bucket: Optional[str],
    oal_compat: Optional[str] = None,
    ssvc_action: Optional[str] = None,
) -> int:
    if _is_p1(priority_tier, sla_bucket, oal_compat, ssvc_action):
        return 1
    if _is_p2(priority_tier, sla_bucket, oal_compat, ssvc_action):
        return 2
    tier = (priority_tier or "").strip().upper()
    sla = (sla_bucket or "").strip().lower()
    oal = (oal_compat or "").strip().upper()
    ssvc = (ssvc_action or "").strip().lower()
    if tier in _BASELINE_TIERS or "fix on upgrade" in sla or oal == "OAL-3" or ssvc in ("track", "track*"):
        return 3
    return 99


def _is_baseline_for_implicit_drift(
    priority_tier: Optional[str],
    sla_bucket: Optional[str],
    oal_compat: Optional[str] = None,
    ssvc_action: Optional[str] = None,
) -> bool:
    tier = (priority_tier or "").strip().upper()
    sla = (sla_bucket or "").strip().lower()
    oal = (oal_compat or "").strip().upper()
    ssvc = (ssvc_action or "").strip().lower()
    return (
        tier in _BASELINE_TIERS
        or sla in _BASELINE_SLA_BUCKETS
        or "fix on upgrade" in sla
        or sla.startswith("60-day")
        or oal == "OAL-3"
        or ssvc in ("track", "track*")
    )


def _is_validly_suppressed_status(decision_status: Optional[str]) -> bool:
    if not decision_status:
        return False
    return decision_status.strip().lower() in _VALID_SUPPRESSED_STATUSES


def _effective_cvss(
    snapshot_cvss: Optional[float],
    scanner_cvss: Optional[float],
    score_trace: Optional[Dict[str, Any]],
    *,
    snapshot_prov: Optional[str] = None,
    scanner_vec: Optional[str] = None,
) -> Optional[float]:
    eff_cvss, _, _, _ = resolve_effective_cvss_fields(
        snap_cvss=snapshot_cvss,
        snap_prov=snapshot_prov,
        scanner_cvss=scanner_cvss,
        scanner_vec=scanner_vec,
        score_trace=score_trace,
    )
    return eff_cvss


def _effective_cvss_provenance(
    snapshot_prov: Optional[str],
    snapshot_cvss: Optional[float],
    scanner_cvss: Optional[float],
    score_trace: Optional[Dict[str, Any]],
    *,
    scanner_vec: Optional[str] = None,
) -> str:
    _, eff_prov, _, _ = resolve_effective_cvss_fields(
        snap_cvss=snapshot_cvss,
        snap_prov=snapshot_prov,
        scanner_cvss=scanner_cvss,
        scanner_vec=scanner_vec,
        score_trace=score_trace,
    )
    return eff_prov


def _evaluate_assumed_state_predicates(
    assumed_state: Dict[str, Any],
    *,
    target_in_kev: Any,
    target_epss: Any,
    target_epss_pct: Any,
    target_facing: Any,
    target_cvss: Any,
    now_dt: datetime,
) -> Tuple[List[str], List[str]]:
    """Evaluate raw assumed_state dict predicates against target run state (fail-closed)."""
    violated: List[str] = []
    reasons: List[str] = []

    if not isinstance(assumed_state, dict):
        return ["assumed_state_invalid"], [f"assumed_state_invalid: expected mapping, got {type(assumed_state).__name__}"]

    exp_raw = assumed_state.get("expires_at")
    if exp_raw is not None and exp_raw != "":
        if isinstance(exp_raw, bool):
            violated.append("expired")
            reasons.append(f"expired: invalid expires_at {exp_raw!r}")
        else:
            try:
                exp_dt = _parse_iso_datetime(exp_raw, end_of_day_for_date=True)
                if now_dt > exp_dt:
                    violated.append("expired")
                    reasons.append(f"expired: decision expired at {exp_raw}")
            except Exception:
                violated.append("expired")
                reasons.append(f"expired: invalid expires_at '{exp_raw}'")

    if assumed_state.get("in_kev") is not None:
        raw_expected_kev = assumed_state["in_kev"]
        if not isinstance(raw_expected_kev, bool):
            violated.append("in_kev_invalid")
            reasons.append(f"in_kev_invalid: expected boolean in_kev, got {raw_expected_kev!r}")
        elif not isinstance(target_in_kev, bool):
            violated.append("in_kev_invalid")
            reasons.append(f"in_kev_invalid: non-boolean target in_kev={target_in_kev!r}")
        elif target_in_kev != raw_expected_kev:
            violated.append("kev_flipped")
            reasons.append(f"kev_flipped: expected in_kev={raw_expected_kev}, actual={target_in_kev}")

    if assumed_state.get("max_epss") is not None:
        raw_max_epss = assumed_state["max_epss"]
        max_epss = _safe_float(raw_max_epss)
        if max_epss is None:
            violated.append("max_epss_invalid")
            reasons.append(f"max_epss_invalid: non-finite or malformed max_epss={raw_max_epss!r}")
        elif target_epss is not None:
            eff_epss = _safe_float(target_epss)
            if eff_epss is None:
                violated.append("epss_invalid")
                reasons.append(f"epss_invalid: non-finite or malformed epss_score={target_epss!r}")
            elif eff_epss > max_epss:
                violated.append("epss_exceeded")
                reasons.append(f"epss_exceeded: epss={eff_epss:.4f} > max_epss={max_epss:.4f}")

    if assumed_state.get("max_epss_percentile") is not None:
        raw_max_pct = assumed_state["max_epss_percentile"]
        max_pct = _safe_float(raw_max_pct)
        if max_pct is None:
            violated.append("max_epss_percentile_invalid")
            reasons.append(
                f"max_epss_percentile_invalid: non-finite or malformed max_epss_percentile={raw_max_pct!r}"
            )
        elif target_epss_pct is not None:
            eff_pct = _safe_float(target_epss_pct)
            if eff_pct is None:
                violated.append("epss_percentile_invalid")
                reasons.append(
                    f"epss_percentile_invalid: non-finite or malformed epss_percentile={target_epss_pct!r}"
                )
            elif eff_pct > max_pct:
                violated.append("epss_percentile_exceeded")
                reasons.append(
                    f"epss_percentile_exceeded: percentile={eff_pct:.4f} > max_epss_percentile={max_pct:.4f}"
                )

    if assumed_state.get("internet_facing") is not None:
        raw_expected_facing = assumed_state["internet_facing"]
        if not isinstance(raw_expected_facing, bool):
            violated.append("internet_facing_invalid")
            reasons.append(
                f"internet_facing_invalid: expected boolean internet_facing, got {raw_expected_facing!r}"
            )
        elif target_facing is None:
            violated.append("exposure_unknown")
            reasons.append(
                f"exposure_unknown: expected internet_facing={raw_expected_facing}, actual=None"
            )
        elif not isinstance(target_facing, bool):
            violated.append("internet_facing_invalid")
            reasons.append(
                f"internet_facing_invalid: non-boolean target internet_facing={target_facing!r}"
            )
        elif target_facing != raw_expected_facing:
            violated.append("exposure_flipped")
            reasons.append(
                f"exposure_flipped: expected internet_facing={raw_expected_facing}, actual={target_facing}"
            )

    if assumed_state.get("max_cvss") is not None:
        raw_max_cvss = assumed_state["max_cvss"]
        max_cvss = _safe_float(raw_max_cvss)
        if max_cvss is None:
            violated.append("max_cvss_invalid")
            reasons.append(f"max_cvss_invalid: non-finite or malformed max_cvss={raw_max_cvss!r}")
        elif target_cvss is not None:
            eff_cvss = _safe_float(target_cvss)
            if eff_cvss is None:
                violated.append("cvss_invalid")
                reasons.append(f"cvss_invalid: non-finite or malformed cvss_score={target_cvss!r}")
            elif eff_cvss > max_cvss:
                violated.append("cvss_exceeded")
                reasons.append(f"cvss_exceeded: cvss={eff_cvss:.1f} > max_cvss={max_cvss:.1f}")

    for key in ("violated_predicates", "violations"):
        extra = assumed_state.get(key)
        if isinstance(extra, (list, tuple)):
            for item in extra:
                s = str(item).strip()
                if s and s not in violated:
                    violated.append(s)

    return violated, reasons


def _coerce_decisions_registry(
    decisions_registry: Optional[Union[DecisionsRegistry, Path, str, Dict[str, Any], Sequence[Dict[str, Any]]]],
) -> Optional[DecisionsRegistry]:
    if decisions_registry is None:
        return None
    if isinstance(decisions_registry, DecisionsRegistry):
        return decisions_registry
    if isinstance(decisions_registry, (Path, str)):
        return DecisionsRegistry.from_file(decisions_registry)
    if isinstance(decisions_registry, dict):
        return DecisionsRegistry.from_dict(decisions_registry)
    if isinstance(decisions_registry, (list, tuple)):
        return DecisionsRegistry(decisions_registry)
    raise TypeError(f"Unsupported decisions_registry type: {type(decisions_registry).__name__}")


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token}")


def _validate_bod_3day_forensic_waiver(
    *,
    fe_obj: Any,
    asset_id: str,
    finding_id: str,
    triage_runs_by_id: Optional[Dict[str, Dict[str, Any]]],
    run_id_label: str = "",
) -> Tuple[List[str], List[str]]:
    """Fail-closed BOD 26-04 3-day forensic_evidence + DuckDB triage_runs attestation validator."""
    violated: List[str] = []
    reasons: List[str] = []
    if not isinstance(fe_obj, dict):
        violated.append("forensic_triage_missing")
        reasons.append(
            "BOD-26-04: 3-day tier waiver requires verified CLEAN_NO_IOC_DETECTED forensic_evidence"
        )
        return violated, reasons

    fe_verdict = str(fe_obj.get("verdict") or "").strip()
    fe_tid = str(fe_obj.get("triage_id") or "").strip()
    raw_sha = str(fe_obj.get("manifest_sha256") or "").strip().lower()
    if raw_sha.startswith("sha256:"):
        raw_sha = raw_sha[7:].strip()
    fe_sha = (
        raw_sha
        if len(raw_sha) == 64 and all(c in "0123456789abcdef" for c in raw_sha)
        else ""
    )
    if fe_verdict != _FORENSIC_CLEAN_VERDICT:
        violated.append("forensic_triage_not_clean")
        reasons.append(
            f"BOD-26-04: forensic_evidence verdict is '{fe_verdict or 'missing'}', "
            f"expected {_FORENSIC_CLEAN_VERDICT}"
        )
    elif not fe_sha:
        violated.append("forensic_triage_digest_mismatch")
        reasons.append(
            "BOD-26-04: forensic_evidence is missing a valid 64-hex manifest_sha256 digest"
        )
    else:
        att_viols, att_reasons = TriageDecisionPass._validate_forensic_triage_db_attestation(
            fe_tid=fe_tid,
            fe_sha=fe_sha,
            asset_id=asset_id,
            finding_id=finding_id,
            triage_runs_by_id=triage_runs_by_id if triage_runs_by_id is not None else {},
            run_id_label=run_id_label,
        )
        for av in att_viols:
            if av not in violated:
                violated.append(av)
        for ar in att_reasons:
            if ar not in reasons:
                reasons.append(ar)
    return violated, reasons


def _evaluate_db_vex_fallback(
    vex_registry: Optional[VexRegistry],
    *,
    primary_cve: Optional[str],
    cves: Sequence[str],
    ghsa_ids: Sequence[str] = (),
    finding_cves: Sequence[str] = (),
    package_purl: Optional[str],
    image_or_repo: Optional[str],
    asset_candidates: Sequence[Optional[str]],
    in_kev: bool,
    profile: Optional[str],
    priority_tier: Optional[str],
    sla_bucket: Optional[str],
    detection_mode: Optional[str],
    exploit_evidence: bool,
) -> Optional[VexEvaluation]:
    """Evaluate persisted DB VEX statements using TriageDecisionPass conservative/KEV/BOD semantics."""
    if vex_registry is None or not getattr(vex_registry, "statements", ()):
        return None
    cand_vuln_ids: List[str] = []
    seen_vids: Set[str] = set()
    for raw_vid in (primary_cve, *cves, *ghsa_ids, *finding_cves):
        if isinstance(raw_vid, str) and raw_vid.strip():
            u_vid = raw_vid.strip().upper()
            if u_vid not in seen_vids:
                seen_vids.add(u_vid)
                cand_vuln_ids.append(u_vid)
    if not cand_vuln_ids:
        return None
    eff_profile = _normalize_profile_safe(profile)
    tier_up = str(priority_tier or "").strip().upper()
    would_be_bod_p1 = eff_profile == "bod-26-04" and (
        tier_up in ("P1", "P1B") or _is_3day_sla_bucket(sla_bucket)
    )
    det_mode = str(detection_mode or "").strip().lower()
    return _evaluate_vex_across_asset_candidates(
        vex_registry,
        cve_ids=cand_vuln_ids,
        package_purl=package_purl,
        image_or_repo=image_or_repo,
        asset_candidates=asset_candidates,
        in_kev=bool(in_kev),
        profile=eff_profile,
        would_be_bod_p1=would_be_bod_p1,
        detection_mode=det_mode,
        exploit_evidence=bool(exploit_evidence),
    )


def _resolve_target_decision_state(
    *,
    r: Dict[str, Any],
    asset_id: str,
    finding_id: str,
    registry: Optional[DecisionsRegistry],
    target_aliases_by_asset: Dict[str, List[str]],
    target_sigs_by_finding: Dict[str, List[str]],
    t_cves: List[str],
    t_in_kev: bool,
    t_epss: Any,
    t_epss_pct: Any,
    t_cvss: Any,
    t_facing: Optional[bool],
    now_dt: datetime,
    run_profile: Optional[str] = None,
    triage_runs_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    run_id_label: str = "",
    vex_registry: Optional[VexRegistry] = None,
    target_fc_cves_by_finding: Optional[Dict[str, List[str]]] = None,
    t_score_trace: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[str], Optional[str], bool, bool, List[str], List[str], Dict[str, Any]]:
    """
    Resolve effective decision status, active flag, and any explicit invalidation details
    from DecisionsRegistry (if supplied) or DuckDB triage_decisions.
    """
    raw_assumed_db = r.get("t_assumed_state_json")
    corrupt_db_assumed = False
    if isinstance(raw_assumed_db, str):
        raw_assumed_text = raw_assumed_db.strip()
        if raw_assumed_text:
            try:
                parsed_assumed = json.loads(
                    raw_assumed_text,
                    parse_constant=_reject_non_finite_json_constant,
                )
            except Exception:
                t_assumed_state_db: Dict[str, Any] = {}
                corrupt_db_assumed = True
            else:
                if isinstance(parsed_assumed, dict):
                    t_assumed_state_db = parsed_assumed
                else:
                    t_assumed_state_db = {}
                    corrupt_db_assumed = True
        else:
            t_assumed_state_db = {}
    elif raw_assumed_db is not None:
        t_assumed_state_db = {}
        corrupt_db_assumed = True
    else:
        t_assumed_state_db = {}

    inner_assumed = t_assumed_state_db.get("assumed_state")
    if "assumed_state" in t_assumed_state_db and inner_assumed is not None and not isinstance(inner_assumed, dict):
        corrupt_db_assumed = True
    if isinstance(inner_assumed, dict):
        eval_assumed: Dict[str, Any] = dict(inner_assumed)
        if "expires_at" not in eval_assumed and t_assumed_state_db.get("expires_at"):
            eval_assumed["expires_at"] = t_assumed_state_db.get("expires_at")
        for key in ("violated_predicates", "violations"):
            if key not in eval_assumed and t_assumed_state_db.get(key):
                eval_assumed[key] = t_assumed_state_db.get(key)
    else:
        eval_assumed = dict(t_assumed_state_db)

    reg_eval: Optional[DecisionEvaluation] = None
    if registry is not None and registry.entries:
        asset_ctx = {
            "asset_id": asset_id,
            "matched_rule_id": r["t_matched_rule_id"],
            "canonical_key": r["t_canonical_key"],
            "hostname": r["t_hostname"],
            "ip_address": r["t_ip_address"],
            "ip": r["t_ip_address"],
            "target_uri": r["t_target_uri"],
            "image_or_repo": r["t_image_or_repo"],
            "internet_facing": t_facing,
            "aliases": tuple(target_aliases_by_asset.get(asset_id, ())),
        }
        sigs = target_sigs_by_finding.get(finding_id) or []
        finding_facts = {
            "primary_cve": r["t_primary_cve"],
            "cves": t_cves,
            "scanner_sig": sigs[0] if sigs else None,
            "scanner_sigs": sigs,
            "rule_id": sigs[0] if sigs else None,
            "rule_ids": sigs,
            "vuln_id": finding_id,
            "in_kev": t_in_kev,
            "epss_score": t_epss,
            "epss_percentile": t_epss_pct,
            "cvss_score": t_cvss,
            "internet_facing": t_facing,
        }
        cand_eval = registry.evaluate(asset_ctx, finding_facts, now_utc=now_dt)
        if cand_eval.matched:
            reg_eval = cand_eval

    db_decision_status = (r["t_decision_status"] or "").strip() or None
    effective_status: Optional[str] = db_decision_status
    effective_id: Optional[str] = r["t_decision_id"] or (
        str(t_assumed_state_db["decision_id"]).strip()
        if t_assumed_state_db.get("decision_id")
        else None
    )
    explicit_violated: List[str] = []
    explicit_reasons: List[str] = []
    explicit_assumed: Dict[str, Any] = dict(eval_assumed)
    is_explicit_invalidated = False

    eff_profile = _normalize_profile_safe(run_profile or r.get("t_run_profile"))
    sla_bucket = r.get("t_sla_bucket")
    require_bod_3day = eff_profile == "bod-26-04" and _is_3day_sla_bucket(sla_bucket)

    def _has_valid_db_vex_suppression() -> bool:
        if vex_registry is None or not getattr(vex_registry, "statements", ()):
            return False
        t_ghsa_raw = _json_loads_safe(r.get("t_ghsa_ids_json"), [])
        t_ghsa = [str(x) for x in t_ghsa_raw if isinstance(x, str)] if isinstance(t_ghsa_raw, list) else []
        fc_cves = (target_fc_cves_by_finding or {}).get(finding_id, ())
        det_mode = str(
            r.get("t_detection_mode") or (t_score_trace or {}).get("detection_mode") or ""
        ).strip().lower()
        asset_cands: Tuple[Optional[str], ...] = (
            r.get("t_hostname"),
            r.get("t_ip_address"),
            r.get("t_target_uri"),
            r.get("t_canonical_key"),
            asset_id,
        ) + tuple(target_aliases_by_asset.get(asset_id, ()))
        vex_eval = _evaluate_db_vex_fallback(
            vex_registry,
            primary_cve=r.get("t_primary_cve"),
            cves=t_cves,
            ghsa_ids=t_ghsa,
            finding_cves=fc_cves,
            package_purl=r.get("t_package_purl"),
            image_or_repo=r.get("t_image_or_repo"),
            asset_candidates=asset_cands,
            in_kev=t_in_kev,
            profile=eff_profile or "default",
            priority_tier=r.get("t_priority_tier"),
            sla_bucket=sla_bucket,
            detection_mode=det_mode,
            exploit_evidence=bool(r.get("t_exploit_evidence")),
        )
        return bool(vex_eval is not None and vex_eval.matched and vex_eval.suppress and not vex_eval.conflict_override)

    if reg_eval is not None and reg_eval.matched:
        effective_id = reg_eval.decision_id
        explicit_assumed = dict(reg_eval.assumed_state)
        if reg_eval.expires_at is not None:
            explicit_assumed.setdefault("expires_at", reg_eval.expires_at)
        base_stat = (reg_eval.decision_status or "deferred").strip().lower()
        violated: List[str] = list(reg_eval.violated_predicates)
        reasons: List[str] = list(reg_eval.reasons)
        if require_bod_3day and base_stat in ("deferred", "accepted", "mitigated"):
            fe_viols, fe_reasons = _validate_bod_3day_forensic_waiver(
                fe_obj=reg_eval.forensic_evidence,
                asset_id=asset_id,
                finding_id=finding_id,
                triage_runs_by_id=triage_runs_by_id,
                run_id_label=run_id_label,
            )
            for fv in fe_viols:
                if fv not in violated:
                    violated.append(fv)
            for fr in fe_reasons:
                if fr not in reasons:
                    reasons.append(fr)
        if reg_eval.status == "invalidated" or violated:
            vex_fallback_applies = _has_valid_db_vex_suppression()
            if vex_fallback_applies:
                effective_status = "vex_not_affected"
                effective_id = r["t_decision_id"] or (
                    str(t_assumed_state_db["decision_id"]).strip()
                    if t_assumed_state_db.get("decision_id")
                    else None
                )
                is_explicit_invalidated = False
            else:
                effective_status = f"{base_stat}_invalidated"
                explicit_violated = violated or ["decision_invalidated"]
                explicit_reasons = reasons or [f"Decision status is {effective_status}"]
                is_explicit_invalidated = True
        else:
            effective_status = "mitigated" if base_stat == "mitigated" else f"{base_stat}_valid"
    else:
        db_stat_low = (db_decision_status or "").lower()
        if db_stat_low in _EXPLICIT_INVALIDATED_STATUSES:
            if _has_valid_db_vex_suppression():
                effective_status = "vex_not_affected"
                is_explicit_invalidated = False
                explicit_violated = []
                explicit_reasons = []
            else:
                is_explicit_invalidated = True
                v_preds, v_reasons = _evaluate_assumed_state_predicates(
                    eval_assumed,
                    target_in_kev=t_in_kev,
                    target_epss=t_epss,
                    target_epss_pct=t_epss_pct,
                    target_facing=t_facing,
                    target_cvss=t_cvss,
                    now_dt=now_dt,
                )
                if corrupt_db_assumed:
                    if "corrupt_assumed_state_json" not in v_preds:
                        v_preds.append("corrupt_assumed_state_json")
                    v_reasons.append("Stored assumed_state_json in triage_decisions is malformed JSON")
                explicit_violated = v_preds or ["decision_invalidated"]
                explicit_reasons = v_reasons or (
                    [str(r["t_rationale_summary"])]
                    if r["t_rationale_summary"]
                    else [f"Decision status is {db_decision_status}"]
                )
        elif db_stat_low in _VALID_SUPPRESSED_STATUSES and db_stat_low != "vex_not_affected":
            v_preds, v_reasons = (
                _evaluate_assumed_state_predicates(
                    eval_assumed,
                    target_in_kev=t_in_kev,
                    target_epss=t_epss,
                    target_epss_pct=t_epss_pct,
                    target_facing=t_facing,
                    target_cvss=t_cvss,
                    now_dt=now_dt,
                )
                if eval_assumed
                else ([], [])
            )
            if corrupt_db_assumed:
                if "corrupt_assumed_state_json" not in v_preds:
                    v_preds.append("corrupt_assumed_state_json")
                v_reasons.append("Stored assumed_state_json in triage_decisions is malformed JSON")
            if require_bod_3day:
                fe_viols, fe_reasons = _validate_bod_3day_forensic_waiver(
                    fe_obj=t_assumed_state_db.get("forensic_evidence"),
                    asset_id=asset_id,
                    finding_id=finding_id,
                    triage_runs_by_id=triage_runs_by_id,
                    run_id_label=run_id_label,
                )
                for fv in fe_viols:
                    if fv not in v_preds:
                        v_preds.append(fv)
                for fr in fe_reasons:
                    if fr not in v_reasons:
                        v_reasons.append(fr)
            if v_preds:
                if _has_valid_db_vex_suppression():
                    effective_status = "vex_not_affected"
                    is_explicit_invalidated = False
                    explicit_violated = []
                    explicit_reasons = []
                else:
                    is_explicit_invalidated = True
                    base_stat = "mitigated" if db_stat_low == "mitigated" else db_stat_low.removesuffix("_valid")
                    effective_status = f"{base_stat}_invalidated"
                    explicit_violated = v_preds
                    explicit_reasons = v_reasons
        elif db_stat_low == "vex_not_affected":
            if not _has_valid_db_vex_suppression():
                effective_status = "open"
                effective_id = None

    is_valid_suppressed = (not is_explicit_invalidated) and _is_validly_suppressed_status(effective_status)
    return (
        effective_status,
        effective_id,
        not is_valid_suppressed,
        is_explicit_invalidated,
        explicit_violated,
        explicit_reasons,
        explicit_assumed,
    )


def _detect_threat_intel_escalations(
    *,
    b_in_kev: bool,
    t_in_kev: bool,
    b_epss: Optional[float],
    t_epss: Optional[float],
    b_epss_pct: Optional[float],
    t_epss_pct: Optional[float],
    b_cvss: Optional[float],
    t_cvss: Optional[float],
    b_cvss_prov: str,
    t_cvss_prov: str,
    b_facing: Optional[bool],
    t_facing: Optional[bool],
) -> Tuple[List[str], bool, bool]:
    """Return (escalation_reasons, prov_upgraded, exposure_flipped) for persisting findings."""
    reasons: List[str] = []
    if (not b_in_kev) and t_in_kev:
        reasons.append("in_kev_added")

    if t_epss is not None:
        for thresh in EPSS_SCORE_THRESHOLDS:
            if (b_epss is None or b_epss < thresh) and t_epss >= thresh:
                reasons.append(f"epss_score_crossed_{thresh:.2f}")

    if t_epss_pct is not None:
        for thresh in EPSS_PERCENTILE_THRESHOLDS:
            if (b_epss_pct is None or b_epss_pct < thresh) and t_epss_pct >= thresh:
                reasons.append(f"epss_percentile_crossed_{thresh:.2f}")

    if b_cvss is not None and t_cvss is not None and round(t_cvss - b_cvss, 6) >= CVSS_DELTA_THRESHOLD:
        reasons.append(f"cvss_increased_{b_cvss:.1f}_to_{t_cvss:.1f}")

    prov_upgraded = (
        b_cvss_prov.lower() == "missing"
        and t_cvss_prov.lower() != "missing"
        and t_cvss is not None
    )
    if prov_upgraded:
        reasons.append(f"cvss_provenance_upgraded_Missing_to_{t_cvss_prov}")

    exposure_flipped = (not bool(b_facing)) and (t_facing is True)
    if exposure_flipped:
        reasons.append("internet_facing_flipped_true")

    return reasons, prov_upgraded, exposure_flipped


def _detect_implicit_baseline_drift(
    *,
    r: Dict[str, Any],
    b_in_kev: bool,
    t_in_kev: bool,
    b_epss: Optional[float],
    t_epss: Optional[float],
    b_epss_pct: Optional[float],
    t_epss_pct: Optional[float],
    b_cvss: Optional[float],
    t_cvss: Optional[float],
    b_cvss_prov: str,
    t_cvss_prov: str,
    prov_upgraded: bool,
    exposure_flipped: bool,
    b_verified_exploit: bool,
    t_verified_exploit: bool,
) -> Tuple[List[str], List[str]]:
    """Detect implicit P3/P4 (or Fix on Upgrade / 60-day) -> P1/P2 baseline drift."""
    b_rank = _urgency_rank(
        r["b_priority_tier"],
        r["b_sla_bucket"],
        oal_compat=r["b_oal_compat"],
        ssvc_action=r["b_ssvc_action"],
    )
    t_rank = _urgency_rank(
        r["t_priority_tier"],
        r["t_sla_bucket"],
        oal_compat=r["t_oal_compat"],
        ssvc_action=r["t_ssvc_action"],
    )
    base_was_baseline = _is_baseline_for_implicit_drift(
        r["b_priority_tier"],
        r["b_sla_bucket"],
        oal_compat=r["b_oal_compat"],
        ssvc_action=r["b_ssvc_action"],
    )
    target_is_urgent = _is_p1_or_p2(
        r["t_priority_tier"],
        r["t_sla_bucket"],
        oal_compat=r["t_oal_compat"],
        ssvc_action=r["t_ssvc_action"],
    )
    if not (base_was_baseline and target_is_urgent and t_rank < b_rank):
        return [], []

    drivers: List[str] = []
    texts: List[str] = []
    if (not b_in_kev) and t_in_kev:
        drivers.append("kev_flipped")
        texts.append("in_kev changed False -> True")
    if t_epss is not None and (b_epss is None or t_epss > b_epss):
        drivers.append("epss_increased")
        texts.append(f"epss_score increased {b_epss} -> {t_epss}")
    if t_epss_pct is not None and (b_epss_pct is None or t_epss_pct > b_epss_pct):
        drivers.append("epss_percentile_increased")
        texts.append(f"epss_percentile increased {b_epss_pct} -> {t_epss_pct}")
    if (t_cvss is not None and b_cvss is not None and t_cvss > b_cvss) or prov_upgraded:
        drivers.append("cvss_increased")
        texts.append(f"cvss changed {b_cvss} ({b_cvss_prov}) -> {t_cvss} ({t_cvss_prov})")
    if exposure_flipped:
        drivers.append("exposure_flipped")
        texts.append("internet_facing changed False -> True")
    if (not b_verified_exploit) and t_verified_exploit:
        drivers.append("verified_exploit_added")
        texts.append("verified_exploit changed False -> True")

    if not drivers:
        return [], []

    reason = (
        f"Implicit baseline drift ({r['b_priority_tier'] or r['b_sla_bucket']} -> "
        f"{r['t_priority_tier'] or r['t_sla_bucket']}): " + "; ".join(texts)
    )
    return drivers, [reason]


@dataclass(frozen=True)
class NewlyIntroducedFinding:
    """Finding newly observed in the target run and absent from the base run."""

    asset_id: str
    finding_id: str
    primary_cve: Optional[str]
    title: str
    scoring_track: str
    hostname: Optional[str]
    ip_address: Optional[str]
    inventory_status: Optional[str]
    internet_facing: Optional[bool]
    priority_tier: Optional[str]
    sla_bucket: Optional[str]
    sla_days: Optional[int]
    ssvc_action: Optional[str]
    operational_score: Optional[float]
    raw_risk_score: Optional[float]
    risk_band: Optional[str]
    cvss_score: Optional[float]
    cvss_provenance: Optional[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    in_kev: bool
    decision_status: Optional[str]
    decision_id: Optional[str]
    is_active: bool
    oal_compat: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ThreatIntelEscalatedFinding:
    """Persisting finding whose threat-intel or exposure posture escalated."""

    asset_id: str
    finding_id: str
    primary_cve: Optional[str]
    title: str
    hostname: Optional[str]
    ip_address: Optional[str]
    escalation_reasons: List[str]
    base_in_kev: bool
    target_in_kev: bool
    base_epss_score: Optional[float]
    target_epss_score: Optional[float]
    base_epss_percentile: Optional[float]
    target_epss_percentile: Optional[float]
    base_cvss_score: Optional[float]
    target_cvss_score: Optional[float]
    base_cvss_provenance: Optional[str]
    target_cvss_provenance: Optional[str]
    base_internet_facing: Optional[bool]
    target_internet_facing: Optional[bool]
    base_priority_tier: Optional[str]
    target_priority_tier: Optional[str]
    base_sla_bucket: Optional[str]
    target_sla_bucket: Optional[str]
    base_operational_score: Optional[float]
    target_operational_score: Optional[float]
    decision_status: Optional[str]
    decision_id: Optional[str]
    is_active: bool
    base_oal_compat: Optional[str] = None
    target_oal_compat: Optional[str] = None
    base_ssvc_action: Optional[str] = None
    target_ssvc_action: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerifiedRemediatedFinding:
    """Finding present in base run and absent in target run, annotated by host presence."""

    asset_id: str
    finding_id: str
    primary_cve: Optional[str]
    title: str
    hostname: Optional[str]
    ip_address: Optional[str]
    asset_still_present: bool
    remediation_status: str
    base_priority_tier: Optional[str]
    base_sla_bucket: Optional[str]
    base_operational_score: Optional[float]
    base_in_kev: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InvalidatedAssumptionFinding:
    """Finding with explicit deferral/acceptance invalidation or implicit baseline drift."""

    asset_id: str
    finding_id: str
    primary_cve: Optional[str]
    title: str
    hostname: Optional[str]
    ip_address: Optional[str]
    invalidation_kind: str
    decision_id: Optional[str]
    decision_status: Optional[str]
    violated_predicates: List[str]
    reasons: List[str]
    assumed_state: Dict[str, Any]
    target_state: Dict[str, Any]
    base_priority_tier: Optional[str]
    target_priority_tier: Optional[str]
    base_sla_bucket: Optional[str]
    target_sla_bucket: Optional[str]
    base_oal_compat: Optional[str] = None
    target_oal_compat: Optional[str] = None
    base_ssvc_action: Optional[str] = None
    target_ssvc_action: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PreKEVBreakoutFinding:
    """Finding whose CVE was newly flagged or surged in Pre-KEV breakout scoring."""

    asset_id: str
    finding_id: str
    primary_cve: Optional[str]
    title: str
    hostname: Optional[str]
    ip_address: Optional[str]
    base_pre_kev_flag: bool
    target_pre_kev_flag: bool
    base_pre_kev_score: Optional[float]
    target_pre_kev_score: Optional[float]
    epss_score: Optional[float]
    epss_delta_7d: Optional[float]
    epss_delta_30d: Optional[float]
    epss_slope: Optional[float]
    pre_kev_reasons: List[str]
    breakout_kind: str
    is_active: bool
    decision_status: Optional[str] = None
    decision_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ShadowAssetDeltaItem:
    """Asset-level shadow inventory transition between base and target runs."""

    asset_id: str
    canonical_key: Optional[str]
    hostname: Optional[str]
    ip_address: Optional[str]
    target_uri: Optional[str]
    image_or_repo: Optional[str]
    delta_kind: str
    base_inventory_status: Optional[str]
    target_inventory_status: Optional[str]
    matched_rule_id: Optional[str]
    internet_facing: Optional[bool]
    finding_count: int
    kev_count: int
    max_operational_score: Optional[float]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ShadowAssetsDelta:
    """Grouped shadow asset changes across runs."""

    newly_observed: List[ShadowAssetDeltaItem] = field(default_factory=list)
    resolved: List[ShadowAssetDeltaItem] = field(default_factory=list)
    became_shadow: List[ShadowAssetDeltaItem] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "newly_observed": [x.to_dict() for x in self.newly_observed],
            "resolved": [x.to_dict() for x in self.resolved],
            "became_shadow": [x.to_dict() for x in self.became_shadow],
        }


@dataclass(frozen=True)
class RunMetadataDelta:
    """Config, asset/decision registry, and threat-intel metadata changes between runs."""

    base_run_id: str
    target_run_id: str
    base_created_at_utc: Optional[str]
    target_created_at_utc: Optional[str]
    vpp_version_changed: bool
    profile_changed: bool
    config_changed: bool
    assets_changed: bool
    decisions_changed: bool
    manifest_changed: bool
    intel_changed: bool
    field_changes: Dict[str, Dict[str, Any]]
    intel_changes: Dict[str, Dict[str, Any]]
    base_intel_metadata: Dict[str, Any]
    target_intel_metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HandoffVerificationResult:
    """Closed-loop post-patch verification result for a RemediationHandoff@1.0 contract."""

    handoff_id: str
    source: str
    base_run_id: str
    target_run_id: str
    status: str
    expected_findings_count: int
    closed_finding_ids: List[str]
    remaining_finding_ids: List[str]
    new_p1_or_kev_finding_ids: List[str]
    projected_risk_reduced: float
    observed_risk_reduced: float
    integrity_verified: bool
    summary: str
    forensic_triage_status: str = "NOT_REQUIRED"
    unverified_3day_finding_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiffSummary:
    """Aggregate summary counts for a DiffReport."""

    base_run_id: str
    target_run_id: str
    base_total_findings: int
    target_total_findings: int
    persisting_findings: int
    newly_introduced_all: int
    newly_introduced_high_risk: int
    threat_intel_escalated: int
    verified_remediated: int
    verified_remediated_confirmed: int
    verified_remediated_asset_missing: int
    invalidated_assumptions: int
    shadow_assets_new: int
    shadow_assets_resolved: int
    new_pre_kev_count: int = 0
    handoffs_verified: int = 0
    handoffs_closed: int = 0
    handoffs_unverified: int = 0
    unverified_3day_triage_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiffReport:
    """Complete structured cross-run diff report."""

    diff_id: str
    base_run_id: str
    target_run_id: str
    generated_at_utc: str
    newly_introduced_high_risk: List[NewlyIntroducedFinding]
    newly_introduced_all: int
    newly_introduced_active_kev_count: int
    threat_intel_escalated: List[ThreatIntelEscalatedFinding]
    verified_remediated: List[VerifiedRemediatedFinding]
    invalidated_assumptions: List[InvalidatedAssumptionFinding]
    shadow_assets_delta: ShadowAssetsDelta
    metadata_delta: RunMetadataDelta
    summary: DiffSummary
    persisted_events_count: int = 0
    pre_kev_breakouts: List[PreKEVBreakoutFinding] = field(default_factory=list)
    new_pre_kev_count: int = 0
    handoff_verifications: List[HandoffVerificationResult] = field(default_factory=list)
    unverified_3day_finding_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "diff_id": self.diff_id,
            "base_run_id": self.base_run_id,
            "target_run_id": self.target_run_id,
            "generated_at_utc": self.generated_at_utc,
            "summary": self.summary.to_dict(),
            "metadata_delta": self.metadata_delta.to_dict(),
            "newly_introduced_all": self.newly_introduced_all,
            "newly_introduced_active_kev_count": self.newly_introduced_active_kev_count,
            "newly_introduced_high_risk": [x.to_dict() for x in self.newly_introduced_high_risk],
            "threat_intel_escalated": [x.to_dict() for x in self.threat_intel_escalated],
            "verified_remediated": [x.to_dict() for x in self.verified_remediated],
            "invalidated_assumptions": [x.to_dict() for x in self.invalidated_assumptions],
            "pre_kev_breakouts": [x.to_dict() for x in self.pre_kev_breakouts],
            "new_pre_kev_count": self.new_pre_kev_count,
            "handoff_verifications": [x.to_dict() for x in self.handoff_verifications],
            "unverified_3day_finding_ids": list(self.unverified_3day_finding_ids),
            "shadow_assets_delta": self.shadow_assets_delta.to_dict(),
            "persisted_events_count": self.persisted_events_count,
        }


def resolve_run_ids(
    db: Any,
    base_run_id: Optional[str] = None,
    target_run_id: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Resolve `(base_run_id, target_run_id)`.

    If either `base_run_id` or `target_run_id` is omitted, resolves against runs
    ordered by `created_at_utc DESC`, failing with `ValueError` if fewer than 2
    runs exist or if an explicitly named run is missing.
    """
    conn = _get_conn(db)
    rows = conn.execute(
        """
        SELECT run_id, created_at_utc, baseline_run_id
        FROM runs
        ORDER BY created_at_utc DESC, run_id DESC
        """
    ).fetchall()
    run_map = {str(r[0]): (idx, r[1], r[2]) for idx, r in enumerate(rows)}

    if base_run_id is not None and base_run_id not in run_map:
        raise ValueError(f"Base run_id '{base_run_id}' does not exist in runs.")
    if target_run_id is not None and target_run_id not in run_map:
        raise ValueError(f"Target run_id '{target_run_id}' does not exist in runs.")

    if base_run_id is not None and target_run_id is not None:
        return str(base_run_id), str(target_run_id)

    if len(rows) < 2:
        if target_run_id is not None:
            _, _, explicit_baseline = run_map[str(target_run_id)]
            if explicit_baseline and explicit_baseline != target_run_id and explicit_baseline not in run_map:
                raise ValueError(
                    f"Target run_id '{target_run_id}' references missing baseline_run_id '{explicit_baseline}'."
                )
        raise NoBaselineRunError(
            f"At least 2 runs are required to resolve default diff runs (found {len(rows)})."
        )

    if base_run_id is None and target_run_id is None:
        return str(rows[1][0]), str(rows[0][0])

    if base_run_id is None and target_run_id is not None:
        target_idx, _, explicit_baseline = run_map[str(target_run_id)]
        if explicit_baseline and explicit_baseline in run_map and explicit_baseline != target_run_id:
            return str(explicit_baseline), str(target_run_id)
        if target_idx + 1 < len(rows):
            return str(rows[target_idx + 1][0]), str(target_run_id)
        if explicit_baseline and explicit_baseline != target_run_id and explicit_baseline not in run_map:
            raise ValueError(
                f"Target run_id '{target_run_id}' references missing baseline_run_id '{explicit_baseline}'."
            )
        raise NoBaselineRunError(
            f"Target run_id '{target_run_id}' is the oldest recorded run and has no preceding baseline run."
        )

    assert base_run_id is not None
    for r in rows:
        cand = str(r[0])
        if cand != base_run_id:
            return str(base_run_id), cand
    raise ValueError("Unable to resolve a distinct target_run_id.")


def resolve_re_enrich_run_ids(
    db: Any,
    base_run_id: Optional[str] = None,
    target_run_id: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Resolve `(base_run_id, target_source_run_id)` for `--re-enrich` across both
    1-run and multi-run DuckDB workspaces without mutating historical runs.
    """
    conn = _get_conn(db)
    rows = conn.execute(
        """
        SELECT run_id, created_at_utc, baseline_run_id
        FROM runs
        ORDER BY created_at_utc DESC, run_id DESC
        """
    ).fetchall()
    if not rows:
        raise ValueError("No runs recorded in DuckDB workspace.")

    run_ids = {str(r[0]) for r in rows}
    if base_run_id is not None and str(base_run_id) not in run_ids:
        raise ValueError(f"Base run_id '{base_run_id}' does not exist in runs.")
    if target_run_id is not None and str(target_run_id) not in run_ids:
        raise ValueError(f"Target run_id '{target_run_id}' does not exist in runs.")

    if base_run_id is not None and target_run_id is not None:
        return str(base_run_id), str(target_run_id)

    if len(rows) == 1:
        only_id = str(rows[0][0])
        return only_id, only_id

    return resolve_run_ids(conn, base_run_id=base_run_id, target_run_id=target_run_id)


def clone_run_for_re_enrichment(
    db: Any,
    source_run_id: str,
    new_run_id: str,
    *,
    baseline_run_id: Optional[str] = None,
    decisions_sha256: Optional[str] = None,
    profile: Optional[str] = None,
) -> str:
    """
    Clone a stored run's metadata, assets, aliases, findings, evidence, and CVEs
    into an ephemeral target run ID so enrichment and scoring/triage passes can
    be re-evaluated cleanly without mutating the source run.
    """
    conn = _get_conn(db)
    run_cols = _table_columns(conn, "runs")
    has_vex_sha_col = "vex_sha256" in run_cols
    if has_vex_sha_col:
        row = conn.execute(
            """
            SELECT vpp_version, profile, config_sha256, assets_sha256,
                   decisions_sha256, input_files_json, vex_sha256
            FROM runs
            WHERE run_id = ?
            """,
            [str(source_run_id)],
        ).fetchone()
    else:
        row = conn.execute(
            """
            SELECT vpp_version, profile, config_sha256, assets_sha256,
                   decisions_sha256, input_files_json
            FROM runs
            WHERE run_id = ?
            """,
            [str(source_run_id)],
        ).fetchone()
    if row is None:
        raise ValueError(f"Target run_id '{source_run_id}' does not exist in runs.")

    if has_vex_sha_col:
        vpp_version, stored_profile, cfg_sha, assets_sha, stored_dec_sha, input_files_json, stored_vex_sha = row
    else:
        vpp_version, stored_profile, cfg_sha, assets_sha, stored_dec_sha, input_files_json = row
        stored_vex_sha = None
    eff_profile = profile or stored_profile or "default"
    eff_dec_sha = decisions_sha256 or stored_dec_sha

    with _db_transaction(db) as tx_conn:
        if has_vex_sha_col:
            tx_conn.execute(
                """
                INSERT INTO runs (
                    run_id, created_at_utc, vpp_version, profile,
                    config_sha256, assets_sha256, decisions_sha256, vex_sha256,
                    intel_metadata_json, manifest_digest, input_files_json, baseline_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                [
                    str(new_run_id),
                    _utc_now_z(),
                    vpp_version,
                    eff_profile,
                    cfg_sha,
                    assets_sha,
                    eff_dec_sha,
                    stored_vex_sha,
                    input_files_json,
                    baseline_run_id,
                ],
            )
        else:
            tx_conn.execute(
                """
                INSERT INTO runs (
                    run_id, created_at_utc, vpp_version, profile,
                    config_sha256, assets_sha256, decisions_sha256,
                    intel_metadata_json, manifest_digest, input_files_json, baseline_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                [
                    str(new_run_id),
                    _utc_now_z(),
                    vpp_version,
                    eff_profile,
                    cfg_sha,
                    assets_sha,
                    eff_dec_sha,
                    input_files_json,
                    baseline_run_id,
                ],
            )
        tx_conn.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
                image_or_repo, os, declared_criticality, derived_criticality,
                internet_facing, owner, env_tags_json, inventory_status,
                matched_rule_id, open_ports_json
            )
            SELECT
                ?, asset_id, canonical_key, hostname, ip_address, target_uri,
                image_or_repo, os, declared_criticality, derived_criticality,
                internet_facing, owner, env_tags_json, inventory_status,
                matched_rule_id, open_ports_json
            FROM assets
            WHERE run_id = ?
            """,
            [str(new_run_id), str(source_run_id)],
        )
        tx_conn.execute(
            """
            INSERT INTO asset_aliases (run_id, asset_id, alias_type, alias_value)
            SELECT ?, asset_id, alias_type, alias_value
            FROM asset_aliases
            WHERE run_id = ?
            """,
            [str(new_run_id), str(source_run_id)],
        )
        tx_conn.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json,
                cwes_json, ghsa_ids_json, title, description, solution, plugin_output,
                affected_port, protocol, service_name, location_uri, line_number,
                package_purl, scanner_severity, scanner_cvss_score, scanner_cvss_vector,
                detection_mode, signal_reliability, ingestion_confidence, fidelity_tier,
                source_format, references_json, tags_json, exploit_evidence,
                is_deduplicated, source_count
            )
            SELECT
                ?, finding_id, asset_id, scoring_track, primary_cve, cves_json,
                cwes_json, ghsa_ids_json, title, description, solution, plugin_output,
                affected_port, protocol, service_name, location_uri, line_number,
                package_purl, scanner_severity, scanner_cvss_score, scanner_cvss_vector,
                detection_mode, signal_reliability, ingestion_confidence, fidelity_tier,
                source_format, references_json, tags_json, exploit_evidence,
                is_deduplicated, source_count
            FROM findings
            WHERE run_id = ?
            """,
            [str(new_run_id), str(source_run_id)],
        )
        tx_conn.execute(
            """
            INSERT INTO finding_evidence (
                run_id, finding_id, evidence_idx, source_format, scanner_sig,
                raw_severity, raw_cvss, raw_location, evidence_excerpt
            )
            SELECT
                ?, finding_id, evidence_idx, source_format, scanner_sig,
                raw_severity, raw_cvss, raw_location, evidence_excerpt
            FROM finding_evidence
            WHERE run_id = ?
            """,
            [str(new_run_id), str(source_run_id)],
        )
        tx_conn.execute(
            """
            INSERT INTO finding_cves (run_id, finding_id, cve_id)
            SELECT ?, finding_id, cve_id
            FROM finding_cves
            WHERE run_id = ?
            """,
            [str(new_run_id), str(source_run_id)],
        )
        if _table_exists(tx_conn, "vex_statements"):
            vex_cols = _table_columns(tx_conn, "vex_statements")
            if "requires_subcomponent_purl" in vex_cols:
                tx_conn.execute(
                    """
                    INSERT INTO vex_statements (
                        run_id, statement_id, source_format, document_id, document_sha256,
                        source_file, vuln_id, status, justification, impact_statement,
                        action_statement, timestamp, product_purls_json, product_refs_json,
                        asset_selectors_json, author, valid_for_suppression, validation_note,
                        requires_subcomponent_purl
                    )
                    SELECT
                        ?, statement_id, source_format, document_id, document_sha256,
                        source_file, vuln_id, status, justification, impact_statement,
                        action_statement, timestamp, product_purls_json, product_refs_json,
                        asset_selectors_json, author, valid_for_suppression, validation_note,
                        COALESCE(requires_subcomponent_purl, FALSE)
                    FROM vex_statements
                    WHERE run_id = ?
                    """,
                    [str(new_run_id), str(source_run_id)],
                )
            else:
                tx_conn.execute(
                    """
                    INSERT INTO vex_statements (
                        run_id, statement_id, source_format, document_id, document_sha256,
                        source_file, vuln_id, status, justification, impact_statement,
                        action_statement, timestamp, product_purls_json, product_refs_json,
                        asset_selectors_json, author, valid_for_suppression, validation_note
                    )
                    SELECT
                        ?, statement_id, source_format, document_id, document_sha256,
                        source_file, vuln_id, status, justification, impact_statement,
                        action_statement, timestamp, product_purls_json, product_refs_json,
                        asset_selectors_json, author, valid_for_suppression, validation_note
                    FROM vex_statements
                    WHERE run_id = ?
                    """,
                    [str(new_run_id), str(source_run_id)],
                )
        if _table_exists(tx_conn, "triage_runs"):
            existing_tr_cnt = tx_conn.execute(
                "SELECT COUNT(*) FROM triage_runs WHERE run_id = ?",
                [str(new_run_id)],
            ).fetchone()
            if existing_tr_cnt is not None and int(existing_tr_cnt[0] or 0) > 0:
                raise ValueError(
                    f"Destination run_id '{new_run_id}' already has pre-existing triage_runs rows."
                )
            tx_conn.execute(
                """
                INSERT INTO triage_runs (
                    triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                    schema_version, status, verdict, selector_json,
                    target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                    routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                    manifest_json, bundle_path, ioc_hit_count, metadata_json
                )
                SELECT
                    triage_id, ?, handoff_id, created_at_utc, updated_at_utc,
                    schema_version, status, verdict, selector_json,
                    target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                    routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                    manifest_json, bundle_path, ioc_hit_count, metadata_json
                FROM triage_runs
                WHERE run_id = ?
                """,
                [str(new_run_id), str(source_run_id)],
            )
    return str(new_run_id)


def compare_run_metadata(db: Any, base_run_id: str, target_run_id: str) -> RunMetadataDelta:
    """Compare config/assets/decisions hashes and threat-intel metadata between two runs."""
    conn = _get_conn(db)
    base_id = str(base_run_id)
    target_id = str(target_run_id)

    def _fetch_run(rid: str) -> Dict[str, Any]:
        cur = conn.execute(
            """
            SELECT
                run_id, created_at_utc, vpp_version, profile,
                config_sha256, assets_sha256, decisions_sha256,
                intel_metadata_json, manifest_digest, input_files_json
            FROM runs
            WHERE run_id = ?
            """,
            [rid],
        )
        row = cur.fetchone()
        if row is None:
            raise ValueError(f"Run '{rid}' does not exist in runs.")
        cols = [d[0] for d in cur.description]
        rec = dict(zip(cols, row))
        rec["intel_metadata"] = _json_loads_safe(rec.pop("intel_metadata_json", None), {})
        rec["input_files"] = _json_loads_safe(rec.pop("input_files_json", None), [])

        if not isinstance(rec["intel_metadata"], dict):
            rec["intel_metadata"] = {}

        if "epss_model_version" not in rec["intel_metadata"] or "epss_score_date" not in rec["intel_metadata"]:
            snap_row = conn.execute(
                """
                SELECT MAX(epss_model_version), MAX(epss_date)
                FROM enrichment_snapshots
                WHERE run_id = ?
                """,
                [rid],
            ).fetchone()
            if snap_row is not None:
                if snap_row[0] and "epss_model_version" not in rec["intel_metadata"]:
                    rec["intel_metadata"]["epss_model_version"] = snap_row[0]
                if snap_row[1] and "epss_score_date" not in rec["intel_metadata"]:
                    rec["intel_metadata"]["epss_score_date"] = snap_row[1]
        return rec

    base_rec = _fetch_run(base_id)
    target_rec = _fetch_run(target_id)

    tracked_fields = (
        "vpp_version",
        "profile",
        "config_sha256",
        "assets_sha256",
        "decisions_sha256",
        "manifest_digest",
        "input_files",
    )
    field_changes: Dict[str, Dict[str, Any]] = {}
    for fname in tracked_fields:
        bval = base_rec.get(fname)
        tval = target_rec.get(fname)
        if bval != tval:
            field_changes[fname] = {"base": bval, "target": tval}

    base_intel = dict(base_rec["intel_metadata"])
    target_intel = dict(target_rec["intel_metadata"])
    intel_changes: Dict[str, Dict[str, Any]] = {}

    all_intel_keys = sorted(
        (set(base_intel.keys()) | set(target_intel.keys()) | set(_CORE_INTEL_METADATA_KEYS))
        - {"updated_at_utc", "populated_cves"}
    )
    for key in all_intel_keys:
        bval = base_intel.get(key)
        tval = target_intel.get(key)
        if bval != tval and (bval is not None or tval is not None):
            intel_changes[key] = {"base": bval, "target": tval}

    return RunMetadataDelta(
        base_run_id=base_id,
        target_run_id=target_id,
        base_created_at_utc=base_rec.get("created_at_utc"),
        target_created_at_utc=target_rec.get("created_at_utc"),
        vpp_version_changed="vpp_version" in field_changes,
        profile_changed="profile" in field_changes,
        config_changed="config_sha256" in field_changes,
        assets_changed="assets_sha256" in field_changes,
        decisions_changed="decisions_sha256" in field_changes,
        manifest_changed="manifest_digest" in field_changes,
        intel_changed=len(intel_changes) > 0,
        field_changes=field_changes,
        intel_changes=intel_changes,
        base_intel_metadata=base_intel,
        target_intel_metadata=target_intel,
    )


def _escalated_to_p1(item: Union[ThreatIntelEscalatedFinding, InvalidatedAssumptionFinding]) -> bool:
    return _is_p1(
        item.target_priority_tier,
        item.target_sla_bucket,
        oal_compat=item.target_oal_compat,
        ssvc_action=item.target_ssvc_action,
    ) and not _is_p1(
        item.base_priority_tier,
        item.base_sla_bucket,
        oal_compat=item.base_oal_compat,
        ssvc_action=item.base_ssvc_action,
    )


def _escalated_into_p2(item: Union[ThreatIntelEscalatedFinding, InvalidatedAssumptionFinding]) -> bool:
    if not _is_p1_or_p2(
        item.target_priority_tier,
        item.target_sla_bucket,
        oal_compat=item.target_oal_compat,
        ssvc_action=item.target_ssvc_action,
    ):
        return False
    t_rank = _urgency_rank(
        item.target_priority_tier,
        item.target_sla_bucket,
        oal_compat=item.target_oal_compat,
        ssvc_action=item.target_ssvc_action,
    )
    b_rank = _urgency_rank(
        item.base_priority_tier,
        item.base_sla_bucket,
        oal_compat=item.base_oal_compat,
        ssvc_action=item.base_ssvc_action,
    )
    return t_rank < b_rank


def evaluate_fail_gate(report: DiffReport, fail_on: Optional[str]) -> int:
    """
    Evaluate CI exit gate against a DiffReport.

    Returns 0 on pass, 2 on policy breach, and raises ValueError on unknown fail_on mode.
    """
    if fail_on is None:
        return 0
    mode = str(fail_on).strip().lower()
    if mode not in VALID_FAIL_ON_VALUES:
        allowed = ", ".join(sorted(VALID_FAIL_ON_VALUES))
        raise ValueError(f"Unknown fail_on mode '{fail_on}'. Expected one of: {allowed}")

    if mode == "none":
        return 0

    if mode == "stale-assumption":
        return 2 if len(report.invalidated_assumptions) > 0 else 0

    if mode == "p1":
        if any(
            item.is_active
            and _is_p1(
                item.priority_tier,
                item.sla_bucket,
                oal_compat=item.oal_compat,
                ssvc_action=item.ssvc_action,
            )
            for item in report.newly_introduced_high_risk
        ):
            return 2
        if any(item.is_active and _escalated_to_p1(item) for item in report.threat_intel_escalated):
            return 2
        if any(
            _escalated_to_p1(item)
            or (
                item.invalidation_kind != "implicit"
                and _is_p1(
                    item.target_priority_tier,
                    item.target_sla_bucket,
                    oal_compat=item.target_oal_compat,
                    ssvc_action=item.target_ssvc_action,
                )
            )
            for item in report.invalidated_assumptions
        ):
            return 2
        return 0

    if mode == "p2":
        if any(
            item.is_active
            and _is_p1_or_p2(
                item.priority_tier,
                item.sla_bucket,
                oal_compat=item.oal_compat,
                ssvc_action=item.ssvc_action,
            )
            for item in report.newly_introduced_high_risk
        ):
            return 2
        if any(item.is_active and _escalated_into_p2(item) for item in report.threat_intel_escalated):
            return 2
        if any(
            _escalated_into_p2(item)
            or (
                item.invalidation_kind != "implicit"
                and _is_p1_or_p2(
                    item.target_priority_tier,
                    item.target_sla_bucket,
                    oal_compat=item.target_oal_compat,
                    ssvc_action=item.target_ssvc_action,
                )
            )
            for item in report.invalidated_assumptions
        ):
            return 2
        return 0

    if mode == "kev":
        if report.newly_introduced_active_kev_count > 0:
            return 2
        if any(item.is_active and item.in_kev for item in report.newly_introduced_high_risk):
            return 2
        if any(
            item.is_active and (not item.base_in_kev) and item.target_in_kev
            for item in report.threat_intel_escalated
        ):
            return 2
        return 0

    if mode == "pre-kev":
        breakouts = getattr(report, "pre_kev_breakouts", ()) or ()
        if any(getattr(item, "is_active", True) for item in breakouts):
            return 2
        if not breakouts and int(getattr(report, "new_pre_kev_count", 0) or 0) > 0:
            return 2
        return 0

    if mode == "handoff-unverified":
        verifications = getattr(report, "handoff_verifications", ()) or ()
        if len(verifications) == 0:
            return 2
        if any(getattr(item, "status", None) != "VERIFIED_CLOSED" for item in verifications):
            return 2
        return 0

    if mode == "triage-unverified":
        verifications = getattr(report, "handoff_verifications", ()) or ()
        if any(
            getattr(item, "forensic_triage_status", "NOT_REQUIRED")
            in ("ESCALATED_IR", "UNVERIFIED_MISSING")
            for item in verifications
        ):
            return 2
        if len(getattr(report, "unverified_3day_finding_ids", ()) or ()) > 0:
            return 2
        return 0

    raise ValueError(f"Unhandled fail_on mode: {fail_on}")


def should_fail(report: DiffReport, fail_on: Optional[str]) -> bool:
    """Return True when the configured CI fail-on gate triggers."""
    return evaluate_fail_gate(report, fail_on) != 0


class DiffEngine:
    """
    Cross-run DuckDB diff engine computing the 4 Playbook delta categories +
    shadow asset deltas, assumption invalidations, run metadata deltas, and CI gates.
    """

    def __init__(
        self,
        db: Any,
        *,
        decisions_registry: Optional[
            Union[DecisionsRegistry, Path, str, Dict[str, Any], Sequence[Dict[str, Any]]]
        ] = None,
        now_utc: Optional[Union[datetime, date, str]] = None,
    ) -> None:
        self.db = db
        self.conn = _get_conn(db)
        self.decisions_registry = _coerce_decisions_registry(decisions_registry)
        self.now_utc = now_utc

    def resolve_run_ids(
        self,
        base_run_id: Optional[str] = None,
        target_run_id: Optional[str] = None,
    ) -> Tuple[str, str]:
        return resolve_run_ids(self.conn, base_run_id=base_run_id, target_run_id=target_run_id)

    def compare_run_metadata(self, base_run_id: str, target_run_id: str) -> RunMetadataDelta:
        return compare_run_metadata(self.conn, base_run_id, target_run_id)

    @staticmethod
    def evaluate_fail_gate(report: DiffReport, fail_on: Optional[str]) -> int:
        return evaluate_fail_gate(report, fail_on)

    def _load_target_decision_lookups(
        self,
        target_run_id: str,
        registry: Optional[DecisionsRegistry],
        *,
        vex_registry: Optional[VexRegistry] = None,
    ) -> Tuple[Dict[str, List[str]], Dict[str, List[str]], Dict[str, List[str]]]:
        aliases_by_asset: Dict[str, List[str]] = {}
        sigs_by_finding: Dict[str, List[str]] = {}
        fc_cves_by_finding: Dict[str, List[str]] = {}
        need_reg = bool(registry is not None and registry.entries)
        need_vex = bool(vex_registry is not None and getattr(vex_registry, "statements", ()))
        if not need_reg and not need_vex:
            return aliases_by_asset, sigs_by_finding, fc_cves_by_finding
        if _table_exists(self.conn, "asset_aliases"):
            for aid, aval in self.conn.execute(
                "SELECT asset_id, alias_value FROM asset_aliases WHERE run_id = ? ORDER BY asset_id, alias_value",
                [target_run_id],
            ).fetchall():
                if aid and aval:
                    aliases_by_asset.setdefault(str(aid), []).append(str(aval))
        if need_reg and _table_exists(self.conn, "finding_evidence"):
            for fid, sig in self.conn.execute(
                """
                SELECT DISTINCT finding_id, scanner_sig
                FROM finding_evidence
                WHERE run_id = ? AND scanner_sig IS NOT NULL AND scanner_sig <> ''
                ORDER BY finding_id, scanner_sig
                """,
                [target_run_id],
            ).fetchall():
                if fid and sig:
                    sigs_by_finding.setdefault(str(fid), []).append(str(sig))
        if need_vex and _table_exists(self.conn, "finding_cves"):
            for fid, cve in self.conn.execute(
                """
                SELECT DISTINCT finding_id, UPPER(TRIM(cve_id))
                FROM finding_cves
                WHERE run_id = ? AND cve_id IS NOT NULL AND TRIM(cve_id) <> ''
                ORDER BY finding_id, 2
                """,
                [target_run_id],
            ).fetchall():
                if fid and cve:
                    fc_cves_by_finding.setdefault(str(fid), []).append(str(cve))
        return aliases_by_asset, sigs_by_finding, fc_cves_by_finding

    def _query_joined_findings(self, base_run_id: str, target_run_id: str) -> List[Dict[str, Any]]:
        snap_cols = {
            str(row[1])
            for row in self.conn.execute("PRAGMA table_info('enrichment_snapshots')").fetchall()
            if row and len(row) > 1
        }
        finding_cols = {
            str(row[1]).lower()
            for row in self.conn.execute("PRAGMA table_info('findings')").fetchall()
            if row and len(row) > 1
        }
        finding_vex_cols_sql = "\n".join(
            [
                "f.package_purl," if "package_purl" in finding_cols else "CAST(NULL AS VARCHAR) AS package_purl,",
                "f.ghsa_ids_json," if "ghsa_ids_json" in finding_cols else "'[]' AS ghsa_ids_json,",
                "f.detection_mode," if "detection_mode" in finding_cols else "CAST(NULL AS VARCHAR) AS detection_mode,",
                "COALESCE(f.exploit_evidence, FALSE) AS exploit_evidence,"
                if "exploit_evidence" in finding_cols
                else "FALSE AS exploit_evidence,",
            ]
        )
        has_pre_kev = "pre_kev_flag" in snap_cols
        if has_pre_kev:
            pre_kev_cols_sql = """
        e.epss_delta_7d,
        e.epss_delta_30d,
        e.epss_slope,
        COALESCE(e.pre_kev_score, fc_agg.fc_pre_kev_score) AS pre_kev_score,
        (COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.fc_pre_kev, FALSE)) AS pre_kev_flag,
        e.pre_kev_reasons_json,"""
            fc_pre_kev_agg_sql = """,
            BOOL_OR(COALESCE(es.pre_kev_flag, FALSE)) AS fc_pre_kev,
            MAX(es.pre_kev_score) AS fc_pre_kev_score"""
        else:
            pre_kev_cols_sql = """
        CAST(NULL AS DOUBLE) AS epss_delta_7d,
        CAST(NULL AS DOUBLE) AS epss_delta_30d,
        CAST(NULL AS DOUBLE) AS epss_slope,
        CAST(NULL AS DOUBLE) AS pre_kev_score,
        FALSE AS pre_kev_flag,
        '[]' AS pre_kev_reasons_json,"""
            fc_pre_kev_agg_sql = ""

        cte_sql = _FINDING_RUN_CTE_PRE_KEV_TEMPLATE.format(
            finding_vex_cols_sql=finding_vex_cols_sql,
            pre_kev_cols_sql=pre_kev_cols_sql,
            fc_pre_kev_agg_sql=fc_pre_kev_agg_sql,
        )
        query = (
            f"WITH base_rows AS ({cte_sql}),\n"
            f"target_rows AS ({cte_sql})\n"
            """
            SELECT
                COALESCE(t.asset_id, b.asset_id) AS asset_id,
                COALESCE(t.finding_id, b.finding_id) AS finding_id,
                (b.finding_id IS NOT NULL) AS in_base,
                (t.finding_id IS NOT NULL) AS in_target,
                (ta.asset_id IS NOT NULL) AS target_asset_still_present,
                b.scoring_track AS b_scoring_track,
                b.primary_cve AS b_primary_cve,
                b.cves_json AS b_cves_json,
                b.title AS b_title,
                b.scanner_cvss_score AS b_scanner_cvss_score,
                b.scanner_cvss_vector AS b_scanner_cvss_vector,
                b.canonical_key AS b_canonical_key,
                b.hostname AS b_hostname,
                b.ip_address AS b_ip_address,
                b.target_uri AS b_target_uri,
                b.image_or_repo AS b_image_or_repo,
                b.internet_facing AS b_internet_facing,
                b.inventory_status AS b_inventory_status,
                b.matched_rule_id AS b_matched_rule_id,
                b.cvss_score AS b_cvss_score,
                b.cvss_provenance AS b_cvss_provenance,
                b.epss_score AS b_epss_score,
                b.epss_percentile AS b_epss_percentile,
                b.epss_delta_7d AS b_epss_delta_7d,
                b.epss_delta_30d AS b_epss_delta_30d,
                b.epss_slope AS b_epss_slope,
                b.pre_kev_score AS b_pre_kev_score,
                b.pre_kev_flag AS b_pre_kev_flag,
                b.pre_kev_reasons_json AS b_pre_kev_reasons_json,
                b.in_kev AS b_in_kev,
                b.verified_exploit AS b_verified_exploit,
                b.raw_risk_score AS b_raw_risk_score,
                b.operational_score AS b_operational_score,
                b.risk_band AS b_risk_band,
                b.score_trace_json AS b_score_trace_json,
                b.priority_tier AS b_priority_tier,
                b.oal_compat AS b_oal_compat,
                b.ssvc_action AS b_ssvc_action,
                b.sla_bucket AS b_sla_bucket,
                b.sla_days AS b_sla_days,
                b.decision_status AS b_decision_status,
                b.decision_id AS b_decision_id,
                t.scoring_track AS t_scoring_track,
                t.primary_cve AS t_primary_cve,
                t.cves_json AS t_cves_json,
                t.package_purl AS t_package_purl,
                t.ghsa_ids_json AS t_ghsa_ids_json,
                t.detection_mode AS t_detection_mode,
                t.exploit_evidence AS t_exploit_evidence,
                t.title AS t_title,
                t.scanner_cvss_score AS t_scanner_cvss_score,
                t.scanner_cvss_vector AS t_scanner_cvss_vector,
                t.canonical_key AS t_canonical_key,
                t.hostname AS t_hostname,
                t.ip_address AS t_ip_address,
                t.target_uri AS t_target_uri,
                t.image_or_repo AS t_image_or_repo,
                t.internet_facing AS t_internet_facing,
                t.inventory_status AS t_inventory_status,
                t.matched_rule_id AS t_matched_rule_id,
                t.cvss_score AS t_cvss_score,
                t.cvss_provenance AS t_cvss_provenance,
                t.epss_score AS t_epss_score,
                t.epss_percentile AS t_epss_percentile,
                t.epss_delta_7d AS t_epss_delta_7d,
                t.epss_delta_30d AS t_epss_delta_30d,
                t.epss_slope AS t_epss_slope,
                t.pre_kev_score AS t_pre_kev_score,
                t.pre_kev_flag AS t_pre_kev_flag,
                t.pre_kev_reasons_json AS t_pre_kev_reasons_json,
                t.in_kev AS t_in_kev,
                t.verified_exploit AS t_verified_exploit,
                t.raw_risk_score AS t_raw_risk_score,
                t.operational_score AS t_operational_score,
                t.risk_band AS t_risk_band,
                t.score_trace_json AS t_score_trace_json,
                t.priority_tier AS t_priority_tier,
                t.oal_compat AS t_oal_compat,
                t.ssvc_action AS t_ssvc_action,
                t.sla_bucket AS t_sla_bucket,
                t.sla_days AS t_sla_days,
                t.decision_status AS t_decision_status,
                t.decision_id AS t_decision_id,
                t.assumed_state_json AS t_assumed_state_json,
                t.rationale_summary AS t_rationale_summary,
                t.run_profile AS t_run_profile
            FROM base_rows b
            FULL OUTER JOIN target_rows t
                ON b.asset_id = t.asset_id AND b.finding_id = t.finding_id
            LEFT JOIN assets ta
                ON ta.run_id = ? AND ta.asset_id = COALESCE(t.asset_id, b.asset_id)
            ORDER BY asset_id ASC, finding_id ASC
            """
        )
        cursor = self.conn.execute(query, [base_run_id, base_run_id, target_run_id, target_run_id, target_run_id])
        cols = [d[0] for d in cursor.description]
        return [dict(zip(cols, raw)) for raw in cursor.fetchall()]

    def _load_and_verify_handoffs(
        self,
        *,
        base_run_id: str,
        verify_handoffs: Optional[Sequence[Union[str, Path, Dict[str, Any]]]],
        handoff_hmac_key: Optional[str],
        auto_verify_recorded_handoffs: bool,
        pfh: Optional[Any],
    ) -> List[Tuple[str, Dict[str, Any]]]:
        if handoff_hmac_key is not None and (
            not isinstance(handoff_hmac_key, str) or not handoff_hmac_key
        ):
            raise ValueError("handoff_hmac_key must be a non-empty string when provided.")

        require_hmac = handoff_hmac_key is not None
        loaded: List[Tuple[str, Dict[str, Any]]] = []
        seen_ids: Set[str] = set()

        if verify_handoffs is not None:
            if isinstance(verify_handoffs, (bytes, bytearray)):
                raise TypeError("verify_handoffs must not be bytes.")
            if isinstance(verify_handoffs, (str, Path, dict)):
                raw_items: Sequence[Any] = [verify_handoffs]
            else:
                raw_items = list(verify_handoffs)

            for item in raw_items:
                if isinstance(item, dict):
                    verify_handoff_integrity(
                        item,
                        hmac_key=handoff_hmac_key,
                        require_hmac=require_hmac,
                    )
                    payload = item
                    source = "inline"
                elif isinstance(item, Path):
                    payload = load_handoff_file(
                        item,
                        pfh=pfh,
                        hmac_key=handoff_hmac_key,
                        require_hmac=require_hmac,
                    )
                    source = f"file:{item}"
                elif isinstance(item, str):
                    ref = item.strip()
                    if not ref:
                        raise ValueError("Empty handoff reference in verify_handoffs.")
                    if _HANDOFF_ID_RE.fullmatch(ref) and not os.path.lexists(ref):
                        rec = get_remediation_handoff(self.conn, ref, run_id=base_run_id)
                        if rec is None:
                            raise ValueError(
                                f"Recorded remediation handoff '{ref}' not found in database for baseline run '{base_run_id}'."
                            )
                        payload = rec["handoff"]
                        verify_handoff_integrity(
                            payload,
                            hmac_key=handoff_hmac_key,
                            require_hmac=require_hmac,
                        )
                        source = f"db:{ref}"
                    else:
                        payload = load_handoff_file(
                            Path(ref),
                            pfh=pfh,
                            hmac_key=handoff_hmac_key,
                            require_hmac=require_hmac,
                        )
                        source = f"file:{ref}"
                else:
                    raise TypeError(
                        f"Unsupported verify_handoffs entry type: {type(item).__name__}"
                    )

                hid = str(payload["handoff_id"])
                payload_run_id = str(payload.get("run_id") or "")
                if payload_run_id != str(base_run_id):
                    raise ValueError(
                        f"Remediation handoff '{hid}' baseline run_id '{payload_run_id}' "
                        f"does not match diff base_run_id '{base_run_id}'."
                    )
                if hid not in seen_ids:
                    seen_ids.add(hid)
                    loaded.append((source, payload))

        if auto_verify_recorded_handoffs:
            recorded_rows = list_remediation_handoffs(
                self.conn,
                run_id=base_run_id,
                limit=1000,
            )
            for rec in recorded_rows:
                hid = str(rec.get("handoff_id") or "")
                if not hid or hid in seen_ids:
                    continue
                payload = rec["handoff"]
                verify_handoff_integrity(
                    payload,
                    hmac_key=handoff_hmac_key,
                    require_hmac=require_hmac,
                )
                payload_run_id = str(payload.get("run_id") or "")
                if payload_run_id != str(base_run_id):
                    raise ValueError(
                        f"Recorded remediation handoff '{hid}' baseline run_id '{payload_run_id}' "
                        f"does not match diff base_run_id '{base_run_id}'."
                    )
                seen_ids.add(hid)
                loaded.append((f"db:{hid}", payload))

        return loaded

    def _load_single_run_forensic_coverage(
        self,
        run_id: str,
        asset_by_fid: Optional[Dict[str, str]] = None,
    ) -> Tuple[Set[str], Set[str], Set[str]]:
        """Return (clean_fids, suspicious_fids, non_clean_fids) for a single run, bound to asset_id."""
        if not _table_exists(self.conn, "triage_runs"):
            return set(), set(), set()
        clean_fids: Set[str] = set()
        suspicious_fids: Set[str] = set()
        clean_empty_ts_fids: Set[str] = set()
        non_clean_empty_ts_fids: Set[str] = set()
        latest_clean_ts: Dict[str, str] = {}
        latest_non_clean_ts: Dict[str, str] = {}
        seen_tids: Set[str] = set()
        rows = self.conn.execute(
            """
            SELECT triage_id, verdict, status, target_asset_ids_json, target_finding_ids_json, updated_at_utc, manifest_sha256
            FROM triage_runs
            WHERE run_id = ?
            """,
            [str(run_id)],
        ).fetchall()
        for r_tid, r_verdict, r_status, r_aids_json, r_fids_json, r_updated, r_manifest_sha in rows:
            tid_key = str(r_tid or "")
            if tid_key in seen_tids:
                continue
            seen_tids.add(tid_key)
            verdict = str(r_verdict or "").strip()
            status_u = str(r_status or "").strip().upper()
            ts = str(r_updated or "").strip()
            has_valid_sha = isinstance(r_manifest_sha, str) and bool(
                _FORENSIC_SHA256_RE.fullmatch(r_manifest_sha.strip())
            )
            try:
                raw_aids = json.loads(r_aids_json) if isinstance(r_aids_json, str) else []
            except (ValueError, TypeError):
                raw_aids = []
            aids_set = (
                {str(a).strip() for a in raw_aids if str(a or "").strip()}
                if isinstance(raw_aids, list)
                else set()
            )
            try:
                raw_fids = json.loads(r_fids_json) if isinstance(r_fids_json, str) else []
            except (ValueError, TypeError):
                raw_fids = []
            if not isinstance(raw_fids, list):
                raw_fids = []
            fids: List[str] = []
            for raw_f in raw_fids:
                fid_s = str(raw_f or "").strip()
                if not fid_s:
                    continue
                if asset_by_fid is not None:
                    expected_aid = str(asset_by_fid.get(fid_s) or "").strip()
                    if not expected_aid or expected_aid not in aids_set:
                        continue
                fids.append(fid_s)
            if verdict == _FORENSIC_SUSPICIOUS_VERDICT:
                suspicious_fids.update(fids)
            elif status_u in ("PACKED", "VERIFIED"):
                if verdict == _FORENSIC_CLEAN_VERDICT:
                    if has_valid_sha:
                        for fid in fids:
                            clean_fids.add(fid)
                            if not ts:
                                clean_empty_ts_fids.add(fid)
                            elif ts > latest_clean_ts.get(fid, ""):
                                latest_clean_ts[fid] = ts
                else:
                    for fid in fids:
                        if not ts:
                            non_clean_empty_ts_fids.add(fid)
                        elif ts >= latest_non_clean_ts.get(fid, ""):
                            latest_non_clean_ts[fid] = ts
        non_clean_override_fids: Set[str] = set(non_clean_empty_ts_fids)
        for fid, nc_ts in latest_non_clean_ts.items():
            if (
                fid not in clean_fids
                or fid in clean_empty_ts_fids
                or nc_ts >= latest_clean_ts.get(fid, "")
            ):
                non_clean_override_fids.add(fid)
        clean_fids.difference_update(suspicious_fids)
        clean_fids.difference_update(non_clean_override_fids)
        return clean_fids, suspicious_fids, non_clean_override_fids

    def _load_forensic_triage_coverage(
        self,
        base_run_id: str,
        target_run_id: str,
        *,
        base_asset_by_fid: Optional[Dict[str, str]] = None,
        target_asset_by_fid: Optional[Dict[str, str]] = None,
    ) -> Tuple[Set[str], Set[str], Set[str], Set[str], Set[str], Set[str]]:
        """Return per-run asset-bound (base_clean, base_susp, base_non_clean, target_clean, target_susp, target_non_clean)."""
        base_map = (
            {**(target_asset_by_fid or {}), **(base_asset_by_fid or {})}
            if (base_asset_by_fid is not None or target_asset_by_fid is not None)
            else None
        )
        target_map = (
            {**(base_asset_by_fid or {}), **(target_asset_by_fid or {})}
            if (base_asset_by_fid is not None or target_asset_by_fid is not None)
            else None
        )
        base_clean, base_susp, base_non_clean = self._load_single_run_forensic_coverage(
            base_run_id, asset_by_fid=base_map
        )
        target_clean, target_susp, target_non_clean = self._load_single_run_forensic_coverage(
            target_run_id, asset_by_fid=target_map
        )
        return base_clean, base_susp, base_non_clean, target_clean, target_susp, target_non_clean

    @staticmethod
    def _evaluate_handoff_verifications(
        *,
        loaded_handoffs: Sequence[Tuple[str, Dict[str, Any]]],
        base_run_id: str,
        target_run_id: str,
        base_score_by_fid: Dict[str, float],
        base_asset_by_fid: Dict[str, str],
        target_asset_ids: Set[str],
        target_state_by_fid: Dict[str, Tuple[bool, Optional[str], bool]],
        new_p1_or_kev_by_asset: Dict[str, List[str]],
        base_3day_fids: Optional[Set[str]] = None,
        target_3day_fids: Optional[Set[str]] = None,
        clean_triage_fids: Optional[Set[str]] = None,
        suspicious_triage_fids: Optional[Set[str]] = None,
        base_clean_triage_fids: Optional[Set[str]] = None,
        base_suspicious_triage_fids: Optional[Set[str]] = None,
        target_clean_triage_fids: Optional[Set[str]] = None,
        target_suspicious_triage_fids: Optional[Set[str]] = None,
        target_non_clean_triage_fids: Optional[Set[str]] = None,
    ) -> List[HandoffVerificationResult]:
        results: List[HandoffVerificationResult] = []
        for source, payload in loaded_handoffs:
            handoff_id = str(payload["handoff_id"])
            payload_run_id = str(payload.get("run_id") or "")
            if payload_run_id != str(base_run_id):
                raise ValueError(
                    f"Remediation handoff '{handoff_id}' baseline run_id '{payload_run_id}' "
                    f"does not match diff base_run_id '{base_run_id}'."
                )
            vc = payload.get("verification_contract")
            if not isinstance(vc, dict):
                raise ValueError(
                    f"Remediation handoff '{handoff_id}' is missing a valid verification_contract."
                )
            expected_fids = sorted(
                {str(fid) for fid in (vc.get("expected_closed_finding_ids") or []) if fid}
            )
            touched_assets = sorted(
                {str(aid) for aid in (vc.get("touched_asset_ids") or []) if aid}
            )
            expected_count = len(expected_fids)
            if expected_count == 0:
                raise ValueError(
                    f"Remediation handoff '{handoff_id}' has zero expected_closed_finding_ids."
                )
            if not touched_assets:
                raise ValueError(
                    f"Remediation handoff '{handoff_id}' has zero touched_asset_ids."
                )
            if vc.get("disallow_new_p1_or_kev_on_touched_assets") is not True:
                raise ValueError(
                    f"Remediation handoff '{handoff_id}' must enforce "
                    "disallow_new_p1_or_kev_on_touched_assets=True."
                )
            unknown_base_fids = [fid for fid in expected_fids if fid not in base_asset_by_fid]
            if unknown_base_fids:
                sample = ", ".join(unknown_base_fids[:10])
                raise ValueError(
                    f"Remediation handoff '{handoff_id}' references {len(unknown_base_fids)} "
                    f"expected_closed_finding_id(s) absent from baseline run '{base_run_id}': {sample}"
                )

            proj_risk = round(
                max(0.0, _safe_float(vc.get("expected_risk_reduced")) or 0.0),
                4,
            )

            closed_fids: List[str] = []
            remaining_fids: List[str] = []
            observed_risk_raw = 0.0

            for fid in expected_fids:
                st = target_state_by_fid.get(fid)
                if st is None:
                    base_aid = base_asset_by_fid.get(fid)
                    is_closed = bool(base_aid) and (base_aid in target_asset_ids)
                else:
                    is_active_t, eff_status_t, is_inv_t = st
                    is_closed = (
                        (not is_active_t)
                        and (not is_inv_t)
                        and str(eff_status_t or "").strip().lower() == "mitigated"
                    )
                if is_closed:
                    closed_fids.append(fid)
                    observed_risk_raw += base_score_by_fid.get(fid, 0.0)
                else:
                    remaining_fids.append(fid)

            missing_touched_assets = [aid for aid in touched_assets if aid not in target_asset_ids]

            new_reg_set: Set[str] = set()
            for aid in touched_assets:
                for fid in new_p1_or_kev_by_asset.get(aid, ()):
                    new_reg_set.add(fid)
            new_p1_or_kev_fids = sorted(new_reg_set)

            observed_risk = round(max(0.0, observed_risk_raw), 4)

            if len(new_p1_or_kev_fids) > 0:
                status = "REGRESSED_OR_NEW_EXPOSURE"
                summary_text = (
                    f"Regression detected: {len(new_p1_or_kev_fids)} new P1/KEV finding(s) "
                    f"introduced on touched assets ({len(closed_fids)}/{expected_count} expected "
                    f"finding(s) closed; observed risk reduced {observed_risk:.2f}/{proj_risk:.2f})."
                )
            elif len(missing_touched_assets) > 0:
                status = "UNVERIFIED_ASSET_MISSING"
                summary_text = (
                    f"Unverified asset missing: {len(missing_touched_assets)}/{len(touched_assets)} "
                    f"touched asset(s) absent from target run ({len(closed_fids)}/{expected_count} "
                    f"expected finding(s) closed, {len(remaining_fids)} remaining; "
                    f"observed risk reduced {observed_risk:.2f}/{proj_risk:.2f})."
                )
            elif len(remaining_fids) == 0:
                status = "VERIFIED_CLOSED"
                summary_text = (
                    f"Verified closed: all {expected_count} expected finding(s) resolved "
                    f"(observed risk reduced {observed_risk:.2f}/{proj_risk:.2f}); "
                    "0 new P1/KEV regressions on touched assets."
                )
            elif len(closed_fids) > 0:
                status = "PARTIALLY_CLOSED"
                summary_text = (
                    f"Partially closed: {len(closed_fids)}/{expected_count} expected finding(s) "
                    f"resolved, {len(remaining_fids)} remaining "
                    f"(observed risk reduced {observed_risk:.2f}/{proj_risk:.2f})."
                )
            else:
                status = "UNRESOLVED"
                summary_text = (
                    f"Unresolved: 0/{expected_count} expected finding(s) resolved "
                    f"({len(remaining_fids)} still active in target run)."
                )

            target_3day_set = target_3day_fids or set()
            scoped_3day_pool = (base_3day_fids or set()) | target_3day_set
            closed_fids_set = set(closed_fids)
            use_split = (
                base_clean_triage_fids is not None
                or target_clean_triage_fids is not None
                or base_suspicious_triage_fids is not None
                or target_suspicious_triage_fids is not None
                or target_non_clean_triage_fids is not None
            )
            b_clean = base_clean_triage_fids or set()
            b_susp = base_suspicious_triage_fids or set()
            t_clean = target_clean_triage_fids or set()
            t_susp = target_suspicious_triage_fids or set()
            t_non_clean = target_non_clean_triage_fids or set()
            legacy_clean = clean_triage_fids or set()
            legacy_susp = suspicious_triage_fids or set()
            scoped_3day = [fid for fid in expected_fids if fid in scoped_3day_pool]
            if not scoped_3day:
                forensic_triage_status = "NOT_REQUIRED"
                unverified_3day_fids: List[str] = []
            else:
                esc_3day: List[str] = []
                miss_3day: List[str] = []
                for fid in scoped_3day:
                    if not use_split:
                        if fid in legacy_susp:
                            esc_3day.append(fid)
                        elif fid not in legacy_clean:
                            miss_3day.append(fid)
                    elif (fid in target_3day_set) or (fid not in closed_fids_set):
                        if fid in t_susp or fid in b_susp:
                            esc_3day.append(fid)
                        elif fid not in t_clean:
                            miss_3day.append(fid)
                    else:
                        if fid in b_susp or fid in t_susp:
                            esc_3day.append(fid)
                        elif (fid in t_non_clean) or ((fid not in b_clean) and (fid not in t_clean)):
                            miss_3day.append(fid)
                unverified_3day_fids = sorted(set(esc_3day) | set(miss_3day))
                if esc_3day:
                    forensic_triage_status = "ESCALATED_IR"
                elif miss_3day:
                    forensic_triage_status = "UNVERIFIED_MISSING"
                else:
                    forensic_triage_status = "VERIFIED_CLEAN"

            results.append(
                HandoffVerificationResult(
                    handoff_id=handoff_id,
                    source=source,
                    base_run_id=base_run_id,
                    target_run_id=target_run_id,
                    status=status,
                    expected_findings_count=expected_count,
                    closed_finding_ids=closed_fids,
                    remaining_finding_ids=remaining_fids,
                    new_p1_or_kev_finding_ids=new_p1_or_kev_fids,
                    projected_risk_reduced=proj_risk,
                    observed_risk_reduced=observed_risk,
                    integrity_verified=True,
                    summary=summary_text,
                    forensic_triage_status=forensic_triage_status,
                    unverified_3day_finding_ids=unverified_3day_fids,
                )
            )
        return results

    def compare(
        self,
        base_run_id: Optional[str] = None,
        target_run_id: Optional[str] = None,
        *,
        persist: bool = False,
        decisions_registry: Optional[
            Union[DecisionsRegistry, Path, str, Dict[str, Any], Sequence[Dict[str, Any]]]
        ] = None,
        now_utc: Optional[Union[datetime, date, str]] = None,
        verify_handoffs: Optional[Sequence[Union[str, Path, Dict[str, Any]]]] = None,
        handoff_hmac_key: Optional[str] = None,
        auto_verify_recorded_handoffs: bool = True,
        pfh: Optional[Any] = None,
    ) -> DiffReport:
        """
        Execute cross-run comparison across all 4 Playbook delta categories +
        shadow assets delta and closed-loop handoff verification, optionally
        persisting events into `diff_events`.
        """
        resolved_base, resolved_target = self.resolve_run_ids(base_run_id, target_run_id)
        loaded_handoffs = self._load_and_verify_handoffs(
            base_run_id=resolved_base,
            verify_handoffs=verify_handoffs,
            handoff_hmac_key=handoff_hmac_key,
            auto_verify_recorded_handoffs=auto_verify_recorded_handoffs,
            pfh=pfh,
        )
        metadata_delta = compare_run_metadata(self.conn, resolved_base, resolved_target)
        registry = (
            _coerce_decisions_registry(decisions_registry)
            if decisions_registry is not None
            else self.decisions_registry
        )
        effective_now = now_utc if now_utc is not None else self.now_utc
        now_dt = (
            _parse_iso_datetime(effective_now, end_of_day_for_date=False)
            if effective_now is not None
            else datetime.now(timezone.utc)
        )

        target_vex_registry = load_vex_registry_from_db(self.conn, resolved_target)
        (
            target_aliases_by_asset,
            target_sigs_by_finding,
            target_fc_cves_by_finding,
        ) = self._load_target_decision_lookups(
            resolved_target,
            registry,
            vex_registry=target_vex_registry,
        )
        target_profile_row = self.conn.execute(
            "SELECT profile FROM runs WHERE run_id = ?",
            [resolved_target],
        ).fetchone()
        target_run_profile: Optional[str] = (
            str(target_profile_row[0]).strip()
            if target_profile_row and target_profile_row[0] is not None
            else None
        )
        target_triage_runs_by_id = TriageDecisionPass._load_run_triage_runs_map(
            self.conn, resolved_target
        )
        joined_rows = self._query_joined_findings(resolved_base, resolved_target)

        newly_introduced_high_risk: List[NewlyIntroducedFinding] = []
        newly_introduced_all = 0
        newly_introduced_active_kev_count = 0
        threat_intel_escalated: List[ThreatIntelEscalatedFinding] = []
        verified_remediated: List[VerifiedRemediatedFinding] = []
        invalidated_assumptions: List[InvalidatedAssumptionFinding] = []
        pre_kev_breakouts: List[PreKEVBreakoutFinding] = []

        base_score_by_fid: Dict[str, float] = {}
        base_asset_by_fid: Dict[str, str] = {}
        target_asset_by_fid: Dict[str, str] = {}
        base_3day_fids: Set[str] = set()
        target_3day_fids: Set[str] = set()
        target_state_by_fid: Dict[str, Tuple[bool, Optional[str], bool]] = {}
        new_p1_or_kev_by_asset: Dict[str, List[str]] = {}

        base_total_findings = 0
        target_total_findings = 0
        persisting_findings = 0

        for r in joined_rows:
            asset_id = str(r["asset_id"])
            finding_id = str(r["finding_id"])
            in_base = bool(r["in_base"])
            in_target = bool(r["in_target"])

            if in_base:
                base_total_findings += 1
                b_op_score = _safe_float(r["b_operational_score"])
                base_score_by_fid[finding_id] = max(0.0, b_op_score) if b_op_score is not None else 0.0
                base_asset_by_fid[finding_id] = asset_id
                if _is_3day_sla_bucket(r["b_sla_bucket"]):
                    base_3day_fids.add(finding_id)
            if in_target:
                target_total_findings += 1
                target_asset_by_fid[finding_id] = asset_id

            # Category 3: verified_remediated (in base, absent in target)
            if in_base and not in_target:
                b_trace_rem = _json_loads_safe(r["b_score_trace_json"], {})
                if not isinstance(b_trace_rem, dict):
                    b_trace_rem = {}
                still_present = bool(r["target_asset_still_present"])
                verified_remediated.append(
                    VerifiedRemediatedFinding(
                        asset_id=asset_id,
                        finding_id=finding_id,
                        primary_cve=r["b_primary_cve"],
                        title=str(r["b_title"] or ""),
                        hostname=r["b_hostname"],
                        ip_address=r["b_ip_address"],
                        asset_still_present=still_present,
                        remediation_status="verified_patched" if still_present else "asset_missing",
                        base_priority_tier=r["b_priority_tier"],
                        base_sla_bucket=r["b_sla_bucket"],
                        base_operational_score=_safe_float(r["b_operational_score"]),
                        base_in_kev=bool(r["b_in_kev"]) or bool(b_trace_rem.get("in_kev")),
                    )
                )
                continue

            t_score_trace = _json_loads_safe(r["t_score_trace_json"], {})
            if not isinstance(t_score_trace, dict):
                t_score_trace = {}
            t_cves = _json_loads_safe(r["t_cves_json"], [])
            if not isinstance(t_cves, list):
                t_cves = []
            if r["t_primary_cve"] and r["t_primary_cve"] not in t_cves:
                t_cves = [r["t_primary_cve"], *t_cves]

            t_cvss = _effective_cvss(
                r["t_cvss_score"],
                r["t_scanner_cvss_score"],
                t_score_trace,
                snapshot_prov=r["t_cvss_provenance"],
                scanner_vec=r["t_scanner_cvss_vector"],
            )
            t_cvss_prov = _effective_cvss_provenance(
                r["t_cvss_provenance"],
                r["t_cvss_score"],
                r["t_scanner_cvss_score"],
                t_score_trace,
                scanner_vec=r["t_scanner_cvss_vector"],
            )
            t_epss = _safe_float(r["t_epss_score"])
            if t_epss is None:
                t_epss = _safe_float(t_score_trace.get("epss_score"))
            t_epss_pct = _safe_float(r["t_epss_percentile"])
            if t_epss_pct is None:
                t_epss_pct = _safe_float(t_score_trace.get("epss_percentile"))
            t_in_kev = bool(r["t_in_kev"]) or bool(t_score_trace.get("in_kev"))
            t_pre_kev_flag = bool(r.get("t_pre_kev_flag")) and (not t_in_kev)
            t_pre_kev_score = _safe_float(r.get("t_pre_kev_score"))
            t_pre_kev_reasons_raw = _json_loads_safe(r.get("t_pre_kev_reasons_json"), [])
            t_pre_kev_reasons = (
                [str(x) for x in t_pre_kev_reasons_raw]
                if isinstance(t_pre_kev_reasons_raw, list)
                else []
            )
            t_epss_d7 = _safe_float(r.get("t_epss_delta_7d"))
            t_epss_d30 = _safe_float(r.get("t_epss_delta_30d"))
            t_epss_slope = _safe_float(r.get("t_epss_slope"))
            t_facing: Optional[bool] = (
                bool(r["t_internet_facing"]) if r["t_internet_facing"] is not None else None
            )

            raw_t_epss = r["t_epss_score"] if r["t_epss_score"] is not None else t_score_trace.get("epss_score")
            eval_t_epss = t_epss if (raw_t_epss is None or _safe_float(raw_t_epss) is not None) else raw_t_epss
            raw_t_epss_pct = (
                r["t_epss_percentile"] if r["t_epss_percentile"] is not None else t_score_trace.get("epss_percentile")
            )
            eval_t_epss_pct = (
                t_epss_pct if (raw_t_epss_pct is None or _safe_float(raw_t_epss_pct) is not None) else raw_t_epss_pct
            )
            raw_t_cvss = r["t_cvss_score"]
            if raw_t_cvss is None:
                raw_t_cvss = r["t_scanner_cvss_score"]
            if raw_t_cvss is None:
                raw_t_cvss = t_score_trace.get("cvss_score")
            eval_t_cvss = t_cvss if (raw_t_cvss is None or _safe_float(raw_t_cvss) is not None) else raw_t_cvss

            (
                effective_decision_status,
                effective_decision_id,
                is_active,
                is_explicit_invalidated,
                explicit_violated,
                explicit_reasons,
                explicit_assumed,
            ) = _resolve_target_decision_state(
                r=r,
                asset_id=asset_id,
                finding_id=finding_id,
                registry=registry,
                target_aliases_by_asset=target_aliases_by_asset,
                target_sigs_by_finding=target_sigs_by_finding,
                t_cves=t_cves,
                t_in_kev=t_in_kev,
                t_epss=eval_t_epss,
                t_epss_pct=eval_t_epss_pct,
                t_cvss=eval_t_cvss,
                t_facing=t_facing,
                now_dt=now_dt,
                run_profile=r.get("t_run_profile") or target_run_profile,
                triage_runs_by_id=target_triage_runs_by_id,
                run_id_label=resolved_target,
                vex_registry=target_vex_registry,
                target_fc_cves_by_finding=target_fc_cves_by_finding,
                t_score_trace=t_score_trace,
            )

            target_state_by_fid[finding_id] = (
                is_active,
                effective_decision_status,
                is_explicit_invalidated,
            )
            if in_target and _is_3day_sla_bucket(r["t_sla_bucket"]):
                target_3day_fids.add(finding_id)

            # Category 1: newly_introduced_high_risk (absent in base)
            if not in_base and in_target:
                newly_introduced_all += 1
                if is_active and t_in_kev:
                    newly_introduced_active_kev_count += 1
                if is_active and (
                    t_in_kev
                    or _is_p1(
                        r["t_priority_tier"],
                        r["t_sla_bucket"],
                        oal_compat=r["t_oal_compat"],
                        ssvc_action=r["t_ssvc_action"],
                    )
                ):
                    new_p1_or_kev_by_asset.setdefault(asset_id, []).append(finding_id)
                if t_pre_kev_flag:
                    pre_kev_breakouts.append(
                        PreKEVBreakoutFinding(
                            asset_id=asset_id,
                            finding_id=finding_id,
                            primary_cve=r["t_primary_cve"],
                            title=str(r["t_title"] or ""),
                            hostname=r["t_hostname"],
                            ip_address=r["t_ip_address"],
                            base_pre_kev_flag=False,
                            target_pre_kev_flag=True,
                            base_pre_kev_score=None,
                            target_pre_kev_score=t_pre_kev_score,
                            epss_score=t_epss,
                            epss_delta_7d=t_epss_d7,
                            epss_delta_30d=t_epss_d30,
                            epss_slope=t_epss_slope,
                            pre_kev_reasons=t_pre_kev_reasons,
                            breakout_kind="new_finding_pre_kev",
                            is_active=is_active,
                            decision_status=effective_decision_status,
                            decision_id=effective_decision_id,
                        )
                    )

                if _is_p1_or_p2(
                    r["t_priority_tier"],
                    r["t_sla_bucket"],
                    oal_compat=r["t_oal_compat"],
                    ssvc_action=r["t_ssvc_action"],
                ):
                    newly_introduced_high_risk.append(
                        NewlyIntroducedFinding(
                            asset_id=asset_id,
                            finding_id=finding_id,
                            primary_cve=r["t_primary_cve"],
                            title=str(r["t_title"] or ""),
                            scoring_track=str(r["t_scoring_track"] or ""),
                            hostname=r["t_hostname"],
                            ip_address=r["t_ip_address"],
                            inventory_status=r["t_inventory_status"],
                            internet_facing=t_facing,
                            priority_tier=r["t_priority_tier"],
                            sla_bucket=r["t_sla_bucket"],
                            sla_days=_safe_int(r["t_sla_days"]),
                            ssvc_action=r["t_ssvc_action"],
                            operational_score=_safe_float(r["t_operational_score"]),
                            raw_risk_score=_safe_float(r["t_raw_risk_score"]),
                            risk_band=r["t_risk_band"],
                            cvss_score=t_cvss,
                            cvss_provenance=t_cvss_prov,
                            epss_score=t_epss,
                            epss_percentile=t_epss_pct,
                            in_kev=t_in_kev,
                            decision_status=effective_decision_status,
                            decision_id=effective_decision_id,
                            is_active=is_active,
                            oal_compat=r["t_oal_compat"],
                        )
                    )

                if is_explicit_invalidated:
                    invalidated_assumptions.append(
                        InvalidatedAssumptionFinding(
                            asset_id=asset_id,
                            finding_id=finding_id,
                            primary_cve=r["t_primary_cve"],
                            title=str(r["t_title"] or ""),
                            hostname=r["t_hostname"],
                            ip_address=r["t_ip_address"],
                            invalidation_kind="explicit",
                            decision_id=effective_decision_id,
                            decision_status=effective_decision_status,
                            violated_predicates=explicit_violated,
                            reasons=explicit_reasons,
                            assumed_state=explicit_assumed,
                            target_state={
                                "in_kev": t_in_kev,
                                "epss_score": t_epss,
                                "epss_percentile": t_epss_pct,
                                "cvss_score": t_cvss,
                                "cvss_provenance": t_cvss_prov,
                                "internet_facing": t_facing,
                            },
                            base_priority_tier=None,
                            target_priority_tier=r["t_priority_tier"],
                            base_sla_bucket=None,
                            target_sla_bucket=r["t_sla_bucket"],
                            base_oal_compat=None,
                            target_oal_compat=r["t_oal_compat"],
                            base_ssvc_action=None,
                            target_ssvc_action=r["t_ssvc_action"],
                        )
                    )
                continue

            # Persisting findings (in_base and in_target)
            persisting_findings += 1
            b_score_trace = _json_loads_safe(r["b_score_trace_json"], {})
            if not isinstance(b_score_trace, dict):
                b_score_trace = {}

            b_cvss = _effective_cvss(
                r["b_cvss_score"],
                r["b_scanner_cvss_score"],
                b_score_trace,
                snapshot_prov=r["b_cvss_provenance"],
                scanner_vec=r["b_scanner_cvss_vector"],
            )
            b_cvss_prov = _effective_cvss_provenance(
                r["b_cvss_provenance"],
                r["b_cvss_score"],
                r["b_scanner_cvss_score"],
                b_score_trace,
                scanner_vec=r["b_scanner_cvss_vector"],
            )
            b_epss = _safe_float(r["b_epss_score"])
            if b_epss is None:
                b_epss = _safe_float(b_score_trace.get("epss_score"))
            b_epss_pct = _safe_float(r["b_epss_percentile"])
            if b_epss_pct is None:
                b_epss_pct = _safe_float(b_score_trace.get("epss_percentile"))
            b_in_kev = bool(r["b_in_kev"]) or bool(b_score_trace.get("in_kev"))
            b_pre_kev_flag = bool(r.get("b_pre_kev_flag")) and (not b_in_kev)
            b_pre_kev_score = _safe_float(r.get("b_pre_kev_score"))
            if t_pre_kev_flag:
                bk_kind: Optional[str] = None
                if not b_pre_kev_flag:
                    bk_kind = "newly_flagged"
                elif (
                    t_pre_kev_score is not None
                    and b_pre_kev_score is not None
                    and round(t_pre_kev_score - b_pre_kev_score, 6) >= 0.10
                ):
                    bk_kind = "surging"
                if bk_kind is not None:
                    pre_kev_breakouts.append(
                        PreKEVBreakoutFinding(
                            asset_id=asset_id,
                            finding_id=finding_id,
                            primary_cve=r["t_primary_cve"] or r["b_primary_cve"],
                            title=str(r["t_title"] or r["b_title"] or ""),
                            hostname=r["t_hostname"] or r["b_hostname"],
                            ip_address=r["t_ip_address"] or r["b_ip_address"],
                            base_pre_kev_flag=b_pre_kev_flag,
                            target_pre_kev_flag=True,
                            base_pre_kev_score=b_pre_kev_score,
                            target_pre_kev_score=t_pre_kev_score,
                            epss_score=t_epss,
                            epss_delta_7d=t_epss_d7,
                            epss_delta_30d=t_epss_d30,
                            epss_slope=t_epss_slope,
                            pre_kev_reasons=t_pre_kev_reasons,
                            breakout_kind=bk_kind,
                            is_active=is_active,
                            decision_status=effective_decision_status,
                            decision_id=effective_decision_id,
                        )
                    )
            b_facing: Optional[bool] = (
                bool(r["b_internet_facing"]) if r["b_internet_facing"] is not None else None
            )

            # Category 2: threat_intel_escalated
            escalation_reasons, prov_upgraded, exposure_flipped = _detect_threat_intel_escalations(
                b_in_kev=b_in_kev,
                t_in_kev=t_in_kev,
                b_epss=b_epss,
                t_epss=t_epss,
                b_epss_pct=b_epss_pct,
                t_epss_pct=t_epss_pct,
                b_cvss=b_cvss,
                t_cvss=t_cvss,
                b_cvss_prov=b_cvss_prov,
                t_cvss_prov=t_cvss_prov,
                b_facing=b_facing,
                t_facing=t_facing,
            )
            if escalation_reasons:
                threat_intel_escalated.append(
                    ThreatIntelEscalatedFinding(
                        asset_id=asset_id,
                        finding_id=finding_id,
                        primary_cve=r["t_primary_cve"] or r["b_primary_cve"],
                        title=str(r["t_title"] or r["b_title"] or ""),
                        hostname=r["t_hostname"] or r["b_hostname"],
                        ip_address=r["t_ip_address"] or r["b_ip_address"],
                        escalation_reasons=escalation_reasons,
                        base_in_kev=b_in_kev,
                        target_in_kev=t_in_kev,
                        base_epss_score=b_epss,
                        target_epss_score=t_epss,
                        base_epss_percentile=b_epss_pct,
                        target_epss_percentile=t_epss_pct,
                        base_cvss_score=b_cvss,
                        target_cvss_score=t_cvss,
                        base_cvss_provenance=b_cvss_prov,
                        target_cvss_provenance=t_cvss_prov,
                        base_internet_facing=b_facing,
                        target_internet_facing=t_facing,
                        base_priority_tier=r["b_priority_tier"],
                        target_priority_tier=r["t_priority_tier"],
                        base_sla_bucket=r["b_sla_bucket"],
                        target_sla_bucket=r["t_sla_bucket"],
                        base_operational_score=_safe_float(r["b_operational_score"]),
                        target_operational_score=_safe_float(r["t_operational_score"]),
                        decision_status=effective_decision_status,
                        decision_id=effective_decision_id,
                        is_active=is_active,
                        base_oal_compat=r["b_oal_compat"],
                        target_oal_compat=r["t_oal_compat"],
                        base_ssvc_action=r["b_ssvc_action"],
                        target_ssvc_action=r["t_ssvc_action"],
                    )
                )

            # Category 4: invalidated_assumptions (explicit OR implicit baseline drift)
            implicit_violated: List[str] = []
            implicit_reasons: List[str] = []
            if is_active:
                implicit_violated, implicit_reasons = _detect_implicit_baseline_drift(
                    r=r,
                    b_in_kev=b_in_kev,
                    t_in_kev=t_in_kev,
                    b_epss=b_epss,
                    t_epss=t_epss,
                    b_epss_pct=b_epss_pct,
                    t_epss_pct=t_epss_pct,
                    b_cvss=b_cvss,
                    t_cvss=t_cvss,
                    b_cvss_prov=b_cvss_prov,
                    t_cvss_prov=t_cvss_prov,
                    prov_upgraded=prov_upgraded,
                    exposure_flipped=exposure_flipped,
                    b_verified_exploit=bool(r["b_verified_exploit"]) or bool(b_score_trace.get("verified_exploit")),
                    t_verified_exploit=bool(r["t_verified_exploit"]) or bool(t_score_trace.get("verified_exploit")),
                )

            is_implicit_drift = len(implicit_violated) > 0
            if is_explicit_invalidated or is_implicit_drift:
                if is_explicit_invalidated and is_implicit_drift:
                    inv_kind = "explicit+implicit"
                elif is_explicit_invalidated:
                    inv_kind = "explicit"
                else:
                    inv_kind = "implicit"

                assumed_payload = (
                    dict(explicit_assumed)
                    if is_explicit_invalidated
                    else {
                        "priority_tier": r["b_priority_tier"],
                        "sla_bucket": r["b_sla_bucket"],
                        "in_kev": b_in_kev,
                        "epss_score": b_epss,
                        "epss_percentile": b_epss_pct,
                        "cvss_score": b_cvss,
                        "internet_facing": b_facing,
                    }
                )
                invalidated_assumptions.append(
                    InvalidatedAssumptionFinding(
                        asset_id=asset_id,
                        finding_id=finding_id,
                        primary_cve=r["t_primary_cve"] or r["b_primary_cve"],
                        title=str(r["t_title"] or r["b_title"] or ""),
                        hostname=r["t_hostname"] or r["b_hostname"],
                        ip_address=r["t_ip_address"] or r["b_ip_address"],
                        invalidation_kind=inv_kind,
                        decision_id=effective_decision_id,
                        decision_status=effective_decision_status,
                        violated_predicates=list(dict.fromkeys([*explicit_violated, *implicit_violated])),
                        reasons=list(dict.fromkeys([*explicit_reasons, *implicit_reasons])),
                        assumed_state=assumed_payload,
                        target_state={
                            "priority_tier": r["t_priority_tier"],
                            "sla_bucket": r["t_sla_bucket"],
                            "in_kev": t_in_kev,
                            "epss_score": t_epss,
                            "epss_percentile": t_epss_pct,
                            "cvss_score": t_cvss,
                            "cvss_provenance": t_cvss_prov,
                            "internet_facing": t_facing,
                        },
                        base_priority_tier=r["b_priority_tier"],
                        target_priority_tier=r["t_priority_tier"],
                        base_sla_bucket=r["b_sla_bucket"],
                        target_sla_bucket=r["t_sla_bucket"],
                        base_oal_compat=r["b_oal_compat"],
                        target_oal_compat=r["t_oal_compat"],
                        base_ssvc_action=r["b_ssvc_action"],
                        target_ssvc_action=r["t_ssvc_action"],
                    )
                )

        # Category 5: shadow_assets_delta
        shadow_delta = self._compute_shadow_assets_delta(resolved_base, resolved_target)

        # Category 6: closed-loop remediation handoff verifications
        target_asset_ids: Set[str] = {
            str(r[0])
            for r in self.conn.execute(
                "SELECT asset_id FROM assets WHERE run_id = ?",
                [resolved_target],
            ).fetchall()
            if r and r[0]
        }
        (
            base_clean_fids,
            base_susp_fids,
            _base_non_clean_fids,
            target_clean_fids,
            target_susp_fids,
            target_non_clean_fids,
        ) = self._load_forensic_triage_coverage(
            resolved_base,
            resolved_target,
            base_asset_by_fid=base_asset_by_fid,
            target_asset_by_fid=target_asset_by_fid,
        )
        handoff_verifications = self._evaluate_handoff_verifications(
            loaded_handoffs=loaded_handoffs,
            base_run_id=resolved_base,
            target_run_id=resolved_target,
            base_score_by_fid=base_score_by_fid,
            base_asset_by_fid=base_asset_by_fid,
            target_asset_ids=target_asset_ids,
            target_state_by_fid=target_state_by_fid,
            new_p1_or_kev_by_asset=new_p1_or_kev_by_asset,
            base_3day_fids=base_3day_fids,
            target_3day_fids=target_3day_fids,
            base_clean_triage_fids=base_clean_fids,
            base_suspicious_triage_fids=base_susp_fids,
            target_clean_triage_fids=target_clean_fids,
            target_suspicious_triage_fids=target_susp_fids,
            target_non_clean_triage_fids=target_non_clean_fids,
        )
        handoffs_verified_count = len(handoff_verifications)
        handoffs_closed_count = sum(
            1 for item in handoff_verifications if item.status == "VERIFIED_CLOSED"
        )
        handoffs_unverified_count = handoffs_verified_count - handoffs_closed_count

        closed_3day_fids: Set[str] = {
            item.finding_id
            for item in verified_remediated
            if _is_3day_sla_bucket(item.base_sla_bucket)
        }
        unverified_3day_set: Set[str] = set()
        for fid in target_3day_fids:
            if (fid not in target_clean_fids) or (fid in target_susp_fids) or (fid in base_susp_fids):
                unverified_3day_set.add(fid)
        for fid in closed_3day_fids:
            if (
                (fid in base_susp_fids)
                or (fid in target_susp_fids)
                or (fid in target_non_clean_fids)
                or ((fid not in base_clean_fids) and (fid not in target_clean_fids))
            ):
                unverified_3day_set.add(fid)
        for hv in handoff_verifications:
            unverified_3day_set.update(hv.unverified_3day_finding_ids)
        unverified_3day_finding_ids = sorted(unverified_3day_set)

        diff_id = compute_diff_id(resolved_base, resolved_target)
        new_pre_kev_count = len(pre_kev_breakouts)
        summary = DiffSummary(
            base_run_id=resolved_base,
            target_run_id=resolved_target,
            base_total_findings=base_total_findings,
            target_total_findings=target_total_findings,
            persisting_findings=persisting_findings,
            newly_introduced_all=newly_introduced_all,
            newly_introduced_high_risk=len(newly_introduced_high_risk),
            threat_intel_escalated=len(threat_intel_escalated),
            verified_remediated=len(verified_remediated),
            verified_remediated_confirmed=sum(1 for x in verified_remediated if x.asset_still_present),
            verified_remediated_asset_missing=sum(
                1 for x in verified_remediated if not x.asset_still_present
            ),
            invalidated_assumptions=len(invalidated_assumptions),
            shadow_assets_new=len(shadow_delta.newly_observed),
            shadow_assets_resolved=len(shadow_delta.resolved),
            new_pre_kev_count=new_pre_kev_count,
            handoffs_verified=handoffs_verified_count,
            handoffs_closed=handoffs_closed_count,
            handoffs_unverified=handoffs_unverified_count,
            unverified_3day_triage_count=len(unverified_3day_finding_ids),
        )

        persisted_count = 0
        if persist:
            persisted_count = self._persist_diff_events(
                diff_id=diff_id,
                base_run_id=resolved_base,
                target_run_id=resolved_target,
                newly_introduced_high_risk=newly_introduced_high_risk,
                threat_intel_escalated=threat_intel_escalated,
                verified_remediated=verified_remediated,
                invalidated_assumptions=invalidated_assumptions,
                shadow_assets_delta=shadow_delta,
                pre_kev_breakouts=pre_kev_breakouts,
                handoff_verifications=handoff_verifications,
            )

        return DiffReport(
            diff_id=diff_id,
            base_run_id=resolved_base,
            target_run_id=resolved_target,
            generated_at_utc=_utc_now_z(),
            newly_introduced_high_risk=newly_introduced_high_risk,
            newly_introduced_all=newly_introduced_all,
            newly_introduced_active_kev_count=newly_introduced_active_kev_count,
            threat_intel_escalated=threat_intel_escalated,
            verified_remediated=verified_remediated,
            invalidated_assumptions=invalidated_assumptions,
            shadow_assets_delta=shadow_delta,
            metadata_delta=metadata_delta,
            summary=summary,
            persisted_events_count=persisted_count,
            pre_kev_breakouts=pre_kev_breakouts,
            new_pre_kev_count=new_pre_kev_count,
            handoff_verifications=handoff_verifications,
            unverified_3day_finding_ids=unverified_3day_finding_ids,
        )

    def _compute_shadow_assets_delta(self, base_run_id: str, target_run_id: str) -> ShadowAssetsDelta:
        query = (
            f"WITH base_assets AS ({_ASSET_RUN_CTE_SQL}),\n"
            f"target_assets AS ({_ASSET_RUN_CTE_SQL})\n"
            """
            SELECT
                COALESCE(t.asset_id, b.asset_id) AS asset_id,
                (b.asset_id IS NOT NULL) AS in_base,
                (t.asset_id IS NOT NULL) AS in_target,
                b.canonical_key AS b_canonical_key,
                b.hostname AS b_hostname,
                b.ip_address AS b_ip_address,
                b.target_uri AS b_target_uri,
                b.image_or_repo AS b_image_or_repo,
                b.internet_facing AS b_internet_facing,
                b.inventory_status AS b_inventory_status,
                b.matched_rule_id AS b_matched_rule_id,
                b.finding_count AS b_finding_count,
                b.max_operational_score AS b_max_operational_score,
                b.kev_count AS b_kev_count,
                t.canonical_key AS t_canonical_key,
                t.hostname AS t_hostname,
                t.ip_address AS t_ip_address,
                t.target_uri AS t_target_uri,
                t.image_or_repo AS t_image_or_repo,
                t.internet_facing AS t_internet_facing,
                t.inventory_status AS t_inventory_status,
                t.matched_rule_id AS t_matched_rule_id,
                t.finding_count AS t_finding_count,
                t.max_operational_score AS t_max_operational_score,
                t.kev_count AS t_kev_count
            FROM base_assets b
            FULL OUTER JOIN target_assets t ON b.asset_id = t.asset_id
            ORDER BY asset_id ASC
            """
        )
        cursor = self.conn.execute(query, [base_run_id, base_run_id, target_run_id, target_run_id])
        cols = [d[0] for d in cursor.description]

        newly_observed: List[ShadowAssetDeltaItem] = []
        resolved: List[ShadowAssetDeltaItem] = []
        became_shadow: List[ShadowAssetDeltaItem] = []

        for raw in cursor.fetchall():
            r = dict(zip(cols, raw))
            in_base = bool(r["in_base"])
            in_target = bool(r["in_target"])
            b_status = r["b_inventory_status"]
            t_status = r["t_inventory_status"]

            if (not in_base) and in_target and t_status == "unmatched_shadow":
                newly_observed.append(self._make_shadow_item(r, "new_shadow", use_target=True))
            elif in_base and b_status == "unmatched_shadow" and (
                (not in_target) or t_status != "unmatched_shadow"
            ):
                kind = "resolved_matched" if in_target else "resolved_absent"
                resolved.append(self._make_shadow_item(r, kind, use_target=in_target))
            elif in_base and b_status != "unmatched_shadow" and in_target and t_status == "unmatched_shadow":
                became_shadow.append(self._make_shadow_item(r, "became_shadow", use_target=True))

        return ShadowAssetsDelta(
            newly_observed=newly_observed,
            resolved=resolved,
            became_shadow=became_shadow,
        )

    @staticmethod
    def _make_shadow_item(
        r: Dict[str, Any],
        delta_kind: str,
        *,
        use_target: bool,
    ) -> ShadowAssetDeltaItem:
        in_target = bool(r["in_target"])
        facing_raw = r["t_internet_facing"] if use_target else r["b_internet_facing"]
        if facing_raw is None and in_target:
            facing_raw = r["b_internet_facing"]
        return ShadowAssetDeltaItem(
            asset_id=str(r["asset_id"]),
            canonical_key=r["t_canonical_key"] or r["b_canonical_key"],
            hostname=r["t_hostname"] or r["b_hostname"],
            ip_address=r["t_ip_address"] or r["b_ip_address"],
            target_uri=r["t_target_uri"] or r["b_target_uri"],
            image_or_repo=r["t_image_or_repo"] or r["b_image_or_repo"],
            delta_kind=delta_kind,
            base_inventory_status=r["b_inventory_status"],
            target_inventory_status=r["t_inventory_status"],
            matched_rule_id=r["t_matched_rule_id"],
            internet_facing=bool(facing_raw) if facing_raw is not None else None,
            finding_count=int((r["t_finding_count"] if use_target else r["b_finding_count"]) or 0),
            kev_count=int((r["t_kev_count"] if use_target else r["b_kev_count"]) or 0),
            max_operational_score=_safe_float(
                r["t_max_operational_score"] if use_target else r["b_max_operational_score"]
            ),
        )

    def _persist_diff_events(
        self,
        *,
        diff_id: str,
        base_run_id: str,
        target_run_id: str,
        newly_introduced_high_risk: Sequence[NewlyIntroducedFinding],
        threat_intel_escalated: Sequence[ThreatIntelEscalatedFinding],
        verified_remediated: Sequence[VerifiedRemediatedFinding],
        invalidated_assumptions: Sequence[InvalidatedAssumptionFinding],
        shadow_assets_delta: ShadowAssetsDelta,
        pre_kev_breakouts: Sequence[PreKEVBreakoutFinding] = (),
        handoff_verifications: Sequence[HandoffVerificationResult] = (),
    ) -> int:
        events: List[Dict[str, Any]] = []
        finding_groups: Tuple[Tuple[str, Sequence[Any]], ...] = (
            ("newly_introduced_high_risk", newly_introduced_high_risk),
            ("threat_intel_escalated", threat_intel_escalated),
            ("verified_remediated", verified_remediated),
            ("invalidated_assumptions", invalidated_assumptions),
            ("pre_kev_breakouts", pre_kev_breakouts),
        )
        for category, items in finding_groups:
            for item in items:
                events.append(
                    {
                        "category": category,
                        "finding_id": item.finding_id,
                        "asset_id": item.asset_id,
                        "cve_id": item.primary_cve,
                        "details": item.to_dict(),
                    }
                )

        for hv in handoff_verifications:
            events.append(
                {
                    "category": "handoff_verification",
                    "finding_id": hv.handoff_id,
                    "asset_id": None,
                    "cve_id": None,
                    "details": hv.to_dict(),
                }
            )

        for item in (
            *shadow_assets_delta.newly_observed,
            *shadow_assets_delta.resolved,
            *shadow_assets_delta.became_shadow,
        ):
            events.append(
                {
                    "category": "shadow_assets_delta",
                    "finding_id": None,
                    "asset_id": item.asset_id,
                    "cve_id": None,
                    "details": item.to_dict(),
                }
            )

        events.sort(
            key=lambda ev: (
                str(ev["category"]),
                str(ev.get("asset_id") or ""),
                str(ev.get("finding_id") or ""),
                str(ev.get("cve_id") or ""),
                str((ev.get("details") or {}).get("delta_kind") or ""),
            )
        )

        return insert_diff_events(
            self.db,
            diff_id,
            base_run_id,
            target_run_id,
            events,
            replace_existing=True,
        )
