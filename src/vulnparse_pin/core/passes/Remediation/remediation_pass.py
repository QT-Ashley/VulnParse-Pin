# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Remediation@1.0 Pass: Minimum Patch Set optimization and read-only simulation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import fnmatch
import hashlib
import heapq
import json
import math
import re
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, TYPE_CHECKING
import unicodedata

from vulnparse_pin.core.classes.pass_classes import DerivedPassResult, Pass, PassMeta
from vulnparse_pin.core.id import normalize_image_or_repo, normalize_target_uri
from vulnparse_pin.storage.repositories import (
    _table_columns,
    _table_exists,
    upsert_remediation_actions,
)

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext, ScanResult


SUPPRESSED_DECISION_STATUSES: FrozenSet[str] = frozenset(
    {"deferred_valid", "accepted_valid", "mitigated", "vex_not_affected", "deferred", "accepted"}
)
_P1_TIERS: FrozenSet[str] = frozenset({"P1", "P1B", "OAL-1", "ACT"})
_P2_TIERS: FrozenSet[str] = frozenset({"P2", "OAL-2", "ATTEND"})
_SERVICE_MODES: FrozenSet[str] = frozenset(
    {"credentialed_host", "uncredentialed_banner", "network_probe", "active_dast"}
)

_CWE_NUM_RE = re.compile(r"CWE[-_:\s]*0*([0-9]+)", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|\x07)"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_CTRL_ALL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ACTION_TYPES: Tuple[str, ...] = (
    "upgrade_package",
    "rebuild_image",
    "remediate_service",
    "fix_code_location",
)
SIMULATION_GOALS: Tuple[str, ...] = (
    "clear-kev",
    "clear-p1",
    "clear-3day",
    "clear-pre-kev",
    "risk-pct",
)
_CANONICAL_SLA_BUCKETS: Tuple[str, ...] = (
    "3-day + Forensic Triage",
    "14-day",
    "60-day",
    "Fix on Upgrade",
)
_PRIORITY_BUCKETS: Tuple[str, ...] = ("P1", "P2", "P3", "P4")
_GLOB_CHARS: Tuple[str, ...] = tuple("*?[")


@dataclass(frozen=True)
class RemediationAction:
    """Canonical minimum-patch-set remediation action produced by Remediation@1.0."""

    action_id: str
    rank: int
    action_type: str
    target_key: str
    title: str
    summary: str
    finding_count: int
    asset_count: int
    kev_count: int
    p1_count: int
    p2_count: int
    pre_kev_count: int
    operational_risk_reduced: float
    cumulative_risk_share: float
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class _ActiveFinding:
    finding_id: str
    asset_id: str
    title: str
    solution: str
    primary_cve: Optional[str]
    cwes: Tuple[str, ...]
    affected_port: Optional[int]
    protocol: Optional[str]
    service_name: Optional[str]
    location_uri: Optional[str]
    package_purl: Optional[str]
    detection_mode: str
    image_or_repo: Optional[str]
    scanner_sig: Optional[str]
    in_kev: bool
    pre_kev_flag: bool
    priority_tier: str
    operational_score: float
    decision_status: str
    sla_bucket: str = ""
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    target_uri: Optional[str] = None
    inventory_status: str = ""
    scoring_track: str = "cve_threat"


@dataclass
class _CandidateCluster:
    action_id: str
    action_type: str
    target_key: str
    title: str
    metadata: Dict[str, Any]
    finding_ids: Set[str] = field(default_factory=set)


class _MaxScoreKey:
    """Adapter allowing Python's min-heap ``heapq`` to pop the largest score tuple."""

    __slots__ = ("score_tuple",)

    def __init__(self, score_tuple: Tuple[int, int, int, int, float, int, str]) -> None:
        self.score_tuple = score_tuple

    def __lt__(self, other: "_MaxScoreKey") -> bool:
        return self.score_tuple > other.score_tuple

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _MaxScoreKey):
            return NotImplemented
        return self.score_tuple == other.score_tuple


def _resolve_duckdb_conn(db_obj: Any) -> Any:
    if db_obj is None:
        return None
    inner = getattr(db_obj, "conn", None)
    if inner is not None and hasattr(inner, "execute"):
        return inner
    if hasattr(db_obj, "execute"):
        return db_obj
    return None


def _safe_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "" or isinstance(val, bool):
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    return max(0.0, f)


def _safe_int(val: Any, default: Optional[int] = None) -> Optional[int]:
    if val is None or val == "" or isinstance(val, bool):
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return default
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _json_loads_safe(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if parsed is not None else default
    except Exception:
        return default


def _normalize_cwe(val: Any) -> Optional[str]:
    if not val:
        return None
    m = _CWE_NUM_RE.search(str(val))
    if not m:
        return None
    return f"CWE-{int(m.group(1))}"


def _strip_ansi_and_control(value: Any) -> str:
    """Strip ANSI/OSC escape sequences, C0/C1 controls, and Unicode Cf/BiDi format chars."""
    if value is None:
        return ""
    s = str(value)
    s = _ANSI_ESCAPE_RE.sub("", s)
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
    s = _CTRL_ALL_RE.sub("", s)
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf").strip()


def _normalize_purl_base(raw_purl: Optional[str]) -> Optional[Tuple[str, str, str]]:
    """
    Normalize a package PURL (or package@version string) by stripping version pins,
    qualifiers, and subpaths while preserving ecosystem and scoped namespaces.
    """
    if not raw_purl:
        return None
    raw = _strip_ansi_and_control(raw_purl)
    if not raw:
        return None
    raw = raw.split("#", 1)[0].split("?", 1)[0].strip()
    if not raw:
        return None

    if raw.lower().startswith("pkg:"):
        body = raw[4:].strip("/")
        if not body:
            return None
        if "/" in body:
            eco_raw, rest = body.split("/", 1)
            ecosystem = eco_raw.strip().lower() or "generic"
            rest = rest.strip("/")
        else:
            ecosystem = "generic"
            rest = body
        if not rest:
            return None
        rest = rest.replace("%40", "@").replace("%2F", "/").replace("%2f", "/")
        segs = [s.strip() for s in rest.split("/") if s.strip()]
        if not segs:
            return None
        last = segs[-1]
        at_idx = last.rfind("@")
        if at_idx > 0:
            last = last[:at_idx]
        segs[-1] = last
        norm_segs = [s.lower() for s in segs if s]
        if not norm_segs:
            return None
        pkg_path = "/".join(norm_segs)
        base_purl = f"pkg:{ecosystem}/{pkg_path}"
        return base_purl, ecosystem, norm_segs[-1]

    at_idx = raw.rfind("@")
    if at_idx > 0:
        raw = raw[:at_idx]
    cleaned = raw.strip().lower()
    if not cleaned:
        return None
    return f"pkg:generic/{cleaned}", "generic", cleaned


def _canonical_solution_key(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    cleaned = _strip_ansi_and_control(text)
    norm = _WS_RE.sub(" ", cleaned.lower()).strip(" .,:;")
    if not norm:
        return None
    if len(norm) > 96:
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:8]
        return f"{norm[:72]}#{digest}"
    return norm


def _normalize_location_uri(raw_loc: Optional[str]) -> Optional[str]:
    if not raw_loc:
        return None
    cleaned_raw = _strip_ansi_and_control(raw_loc)
    if not cleaned_raw:
        return None
    norm = normalize_target_uri(cleaned_raw)
    if norm:
        return norm
    cleaned = cleaned_raw.replace("\\", "/").strip()
    return cleaned or None


def _make_action_id(action_type: str, target_key: str) -> str:
    canon = f"vpp:remediation:v1|type={action_type}|target={target_key}"
    return "rem_" + hashlib.sha256(canon.encode("utf-8")).hexdigest()[:12]


def _compute_uncovered_tuple(
    action_id: str,
    uncovered_fids: Set[str],
    by_fid: Dict[str, _ActiveFinding],
) -> Tuple[Tuple[int, int, int, int, float, int, str], int]:
    kev_cnt = 0
    p1_cnt = 0
    pre_kev_cnt = 0
    p2_cnt = 0
    risk_sum = 0.0
    assets: Set[str] = set()
    for fid in uncovered_fids:
        f = by_fid[fid]
        if f.in_kev:
            kev_cnt += 1
        if f.priority_tier in _P1_TIERS:
            p1_cnt += 1
        if f.pre_kev_flag:
            pre_kev_cnt += 1
        if f.priority_tier in _P2_TIERS:
            p2_cnt += 1
        risk_sum += _safe_float(f.operational_score, 0.0)
        assets.add(f.asset_id)
    risk_reduced = round(risk_sum, 4)
    score_tuple = (
        kev_cnt,
        p1_cnt,
        pre_kev_cnt,
        p2_cnt,
        risk_reduced,
        len(uncovered_fids),
        action_id,
    )
    return score_tuple, len(assets)


def _cluster_and_solve_set_cover(
    active_findings: Sequence[_ActiveFinding],
) -> Tuple[List[RemediationAction], List[Dict[str, Any]], float]:
    """
    Deterministically cluster active findings into 4 canonical action types and
    select a minimum patch set via greedy weighted set-cover (lazy priority heap).
    """
    if not active_findings:
        return [], [], 0.0

    ordered_findings = sorted(active_findings, key=lambda item: item.finding_id)
    by_fid: Dict[str, _ActiveFinding] = {f.finding_id: f for f in ordered_findings}
    candidates: Dict[Tuple[str, str], _CandidateCluster] = {}

    def _register(
        action_type: str,
        target_key: str,
        title: str,
        finding_id: str,
        meta: Dict[str, Any],
    ) -> None:
        key = (action_type, target_key)
        cand = candidates.get(key)
        if cand is None:
            cand = _CandidateCluster(
                action_id=_make_action_id(action_type, target_key),
                action_type=action_type,
                target_key=target_key,
                title=title,
                metadata=dict(meta),
            )
            candidates[key] = cand
        cand.finding_ids.add(finding_id)

    for f in ordered_findings:
        generated_any = False

        if f.package_purl:
            parsed_purl = _normalize_purl_base(f.package_purl)
            if parsed_purl is not None:
                base_purl, eco, pkg_name = parsed_purl
                _register(
                    "upgrade_package",
                    base_purl,
                    f"Upgrade package {pkg_name} ({eco})",
                    f.finding_id,
                    {"ecosystem": eco, "package_name": pkg_name, "base_purl": base_purl},
                )
                generated_any = True

        if f.image_or_repo and (f.detection_mode != "static_sast" or not f.location_uri):
            clean_img = _strip_ansi_and_control(f.image_or_repo)
            norm_img = normalize_image_or_repo(clean_img) if clean_img else None
            if norm_img:
                norm_img_clean = _strip_ansi_and_control(norm_img)
                _register(
                    "rebuild_image",
                    norm_img_clean,
                    f"Rebuild and redeploy image {norm_img_clean}",
                    f.finding_id,
                    {"image_or_repo": norm_img_clean},
                )
                generated_any = True

        if f.location_uri and (f.detection_mode == "static_sast" or not f.package_purl):
            norm_loc = _normalize_location_uri(f.location_uri)
            if norm_loc:
                cwe_key = next((c for c in (_normalize_cwe(x) for x in f.cwes) if c), None)
                sig_clean = _strip_ansi_and_control(f.scanner_sig).lower() if f.scanner_sig else ""
                sig_key = sig_clean or None
                cve_clean = _strip_ansi_and_control(f.primary_cve).upper() if f.primary_cve else ""
                cve_key = cve_clean or None
                rule_key = cwe_key or sig_key or cve_key or _canonical_solution_key(f.title) or "code_issue"
                loc_target = f"{norm_loc}|{rule_key}"
                _register(
                    "fix_code_location",
                    loc_target,
                    f"Fix {rule_key} in {norm_loc}",
                    f.finding_id,
                    {"location_uri": norm_loc, "rule_key": rule_key, "cwe": cwe_key},
                )
                generated_any = True

        if (
            f.affected_port is not None
            or bool(_strip_ansi_and_control(f.service_name))
            or f.detection_mode in _SERVICE_MODES
            or not generated_any
        ):
            clean_asset_id = _strip_ansi_and_control(f.asset_id) or "unknown-asset"
            port_val = int(f.affected_port) if f.affected_port is not None and f.affected_port >= 0 else 0
            proto_val = _strip_ansi_and_control(f.protocol).lower() or "unknown"
            svc_norm = _strip_ansi_and_control(f.service_name).lower()
            sol_key = _canonical_solution_key(f.solution)

            if svc_norm and sol_key:
                svc_sol_key = f"{svc_norm}:{sol_key}"
                svc_label = f"{svc_norm} ({proto_val}/{port_val})" if port_val > 0 else svc_norm
            elif sol_key:
                svc_sol_key = sol_key
                svc_label = f"{proto_val}/{port_val}" if port_val > 0 else "service"
            elif svc_norm:
                svc_sol_key = svc_norm
                svc_label = f"{svc_norm} ({proto_val}/{port_val})" if port_val > 0 else svc_norm
            else:
                cve_clean = _strip_ansi_and_control(f.primary_cve).upper() if f.primary_cve else ""
                sig_clean = _strip_ansi_and_control(f.scanner_sig).lower() if f.scanner_sig else ""
                fallback = (
                    (cve_clean or None)
                    or (sig_clean or None)
                    or _canonical_solution_key(f.title)
                    or "finding"
                )
                svc_sol_key = fallback
                svc_label = f"{proto_val}/{port_val}" if port_val > 0 else "host"

            svc_target = f"{clean_asset_id}|{port_val}|{proto_val}|{svc_sol_key}"
            sol_stripped = _strip_ansi_and_control(f.solution)
            if sol_stripped:
                sol_clean = _WS_RE.sub(" ", sol_stripped).strip()
                if len(sol_clean) > 80:
                    sol_clean = sol_clean[:77] + "..."
                svc_title = f"Remediate {svc_label}: {sol_clean}"
            else:
                svc_title = f"Remediate {svc_label} ({svc_sol_key})"

            _register(
                "remediate_service",
                svc_target,
                svc_title,
                f.finding_id,
                {
                    "asset_id": clean_asset_id,
                    "affected_port": port_val if port_val > 0 else None,
                    "protocol": proto_val,
                    "service_name": svc_norm or None,
                    "solution_key": svc_sol_key,
                },
            )

    total_active_risk = round(sum(_safe_float(f.operational_score, 0.0) for f in ordered_findings), 4)
    uncovered: Set[str] = set(by_fid.keys())

    heap: List[Tuple[_MaxScoreKey, str, _CandidateCluster]] = []
    for cand in sorted(candidates.values(), key=lambda c: c.action_id):
        score_tuple, _ = _compute_uncovered_tuple(cand.action_id, cand.finding_ids, by_fid)
        heapq.heappush(heap, (_MaxScoreKey(score_tuple), cand.action_id, cand))

    selected_actions: List[RemediationAction] = []
    action_findings_rows: List[Dict[str, Any]] = []
    cum_risk = 0.0
    rank = 0

    while uncovered and heap:
        _, _, cand = heapq.heappop(heap)
        current_u = cand.finding_ids & uncovered
        if not current_u:
            continue

        actual_tuple, asset_cnt = _compute_uncovered_tuple(cand.action_id, current_u, by_fid)
        if heap and actual_tuple < heap[0][0].score_tuple:
            heapq.heappush(heap, (_MaxScoreKey(actual_tuple), cand.action_id, cand))
            continue

        rank += 1
        kev_cnt, p1_cnt, pre_kev_cnt, p2_cnt, risk_red, f_cnt, _ = actual_tuple
        cum_risk += risk_red
        cum_share = (
            round(min(1.0, cum_risk / total_active_risk), 6)
            if total_active_risk > 0.0
            else 0.0
        )

        meta = dict(cand.metadata)
        meta["total_cluster_findings"] = len(cand.finding_ids)
        meta["marginal_finding_count"] = f_cnt
        meta["overlapping_finding_count"] = len(cand.finding_ids) - f_cnt

        summary = (
            f"Covers {f_cnt} active finding(s) across {asset_cnt} asset(s) "
            f"(KEV={kev_cnt}, P1={p1_cnt}, Pre-KEV={pre_kev_cnt}, P2={p2_cnt}), "
            f"reducing {risk_red:.2f} operational risk."
        )
        selected_actions.append(
            RemediationAction(
                action_id=cand.action_id,
                rank=rank,
                action_type=cand.action_type,
                target_key=cand.target_key,
                title=cand.title,
                summary=summary,
                finding_count=f_cnt,
                asset_count=asset_cnt,
                kev_count=kev_cnt,
                p1_count=p1_cnt,
                p2_count=p2_cnt,
                pre_kev_count=pre_kev_cnt,
                operational_risk_reduced=risk_red,
                cumulative_risk_share=cum_share,
                metadata=meta,
            )
        )
        for fid in sorted(cand.finding_ids):
            action_findings_rows.append(
                {
                    "action_id": cand.action_id,
                    "finding_id": fid,
                    "is_primary_action": fid in current_u,
                }
            )
        uncovered -= current_u

    return selected_actions, action_findings_rows, total_active_risk


def _normalize_sla_bucket(raw: Any) -> str:
    cleaned = _strip_ansi_and_control(raw)
    if not cleaned:
        return "Unclassified"
    low = cleaned.lower()
    if low.startswith("3-day"):
        return "3-day + Forensic Triage"
    if low == "14-day":
        return "14-day"
    if low == "60-day":
        return "60-day"
    if low == "fix on upgrade":
        return "Fix on Upgrade"
    return cleaned


def _is_3day_sla(raw: Any) -> bool:
    return _strip_ansi_and_control(raw).lower().startswith("3-day")


def _normalize_priority_bucket(tier: Any) -> str:
    t = str(tier or "").strip().upper()
    if t in _P1_TIERS:
        return "P1"
    if t in _P2_TIERS:
        return "P2"
    if t in {"P3", "OAL-3", "TRACK*"}:
        return "P3"
    return "P4"


def _asset_label(finding: _ActiveFinding) -> str:
    for candidate in (
        finding.hostname,
        finding.ip_address,
        finding.target_uri,
        finding.image_or_repo,
        finding.asset_id,
    ):
        cleaned = _strip_ansi_and_control(candidate)
        if cleaned:
            return cleaned
    return "unknown-asset"


def _collect_metadata_strings(obj: Any, *, _depth: int = 0) -> List[str]:
    if obj is None or _depth > 8:
        return []
    if isinstance(obj, str):
        return [obj] if obj.strip() else []
    if isinstance(obj, dict):
        out: List[str] = []
        for val in obj.values():
            out.extend(_collect_metadata_strings(val, _depth=_depth + 1))
        return out
    if isinstance(obj, (list, tuple, set)):
        out = []
        for item in obj:
            out.extend(_collect_metadata_strings(item, _depth=_depth + 1))
        return out
    return []


def _matches_target_filter(action: Dict[str, Any], needle_lower: str, has_glob: bool) -> bool:
    haystacks: List[Any] = [
        action.get("target_key"),
        action.get("title"),
        action.get("summary"),
    ]
    haystacks.extend(_collect_metadata_strings(action.get("metadata")))
    for raw in haystacks:
        text = _strip_ansi_and_control(raw).lower()
        if not text:
            continue
        if has_glob:
            if fnmatch.fnmatchcase(text, needle_lower):
                return True
        else:
            if needle_lower in text:
                return True
    return False


def _fetch_active_findings_from_db(conn: Any, run_id: str) -> List[_ActiveFinding]:
    """Query active (non-suppressed) findings from DuckDB, safely introspecting v2.0/v2.1 columns."""
    has_assets = _table_exists(conn, "assets")
    has_scores = _table_exists(conn, "scores")
    has_snap = _table_exists(conn, "enrichment_snapshots")
    has_fc = _table_exists(conn, "finding_cves")
    has_ev = _table_exists(conn, "finding_evidence")
    has_td = _table_exists(conn, "triage_decisions")

    finding_cols = _table_columns(conn, "findings")
    asset_cols = _table_columns(conn, "assets") if has_assets else set()
    snap_cols = _table_columns(conn, "enrichment_snapshots") if has_snap else set()
    td_cols = _table_columns(conn, "triage_decisions") if has_td else set()

    has_pre_kev = "pre_kev_flag" in snap_cols
    pre_kev_col_sql = "COALESCE(e.pre_kev_flag, FALSE)" if (has_snap and has_pre_kev) else "FALSE"
    fc_pre_kev_sql = (
        "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE))" if (has_snap and has_pre_kev) else "FALSE"
    )

    ctes: List[str] = []
    params: List[Any] = []
    rid = str(run_id)

    if has_fc and has_snap:
        ctes.append(
            f"""
            fc_agg AS (
                SELECT
                    fc.finding_id,
                    BOOL_OR(COALESCE(es.in_kev, FALSE)) AS any_in_kev,
                    {fc_pre_kev_sql} AS any_pre_kev
                FROM finding_cves fc
                JOIN enrichment_snapshots es
                  ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
                WHERE fc.run_id = ?
                GROUP BY fc.finding_id
            )
            """
        )
        params.append(rid)

    if has_ev:
        ctes.append(
            """
            ev_agg AS (
                SELECT
                    finding_id,
                    MIN(NULLIF(TRIM(scanner_sig), '')) AS primary_sig
                FROM finding_evidence
                WHERE run_id = ? AND scanner_sig IS NOT NULL AND TRIM(scanner_sig) != ''
                GROUP BY finding_id
            )
            """
        )
        params.append(rid)

    with_sql = f"WITH {', '.join(ctes)}" if ctes else ""

    eff_cve_sql = (
        "COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve))"
        if has_scores
        else "UPPER(f.primary_cve)"
    )
    img_col_sql = "a.image_or_repo" if "image_or_repo" in asset_cols else "NULL"
    hostname_col_sql = "a.hostname" if "hostname" in asset_cols else "NULL"
    ip_col_sql = "a.ip_address" if "ip_address" in asset_cols else "NULL"
    target_uri_col_sql = "a.target_uri" if "target_uri" in asset_cols else "NULL"
    inv_status_col_sql = (
        "COALESCE(a.inventory_status, '')" if "inventory_status" in asset_cols else "''"
    )
    primary_sig_sql = "ev_agg.primary_sig" if has_ev else "NULL"

    in_kev_parts: List[str] = []
    if has_snap:
        in_kev_parts.append("COALESCE(e.in_kev, FALSE)")
    if has_fc and has_snap:
        in_kev_parts.append("COALESCE(fc_agg.any_in_kev, FALSE)")
    if has_scores:
        in_kev_parts.append(
            "COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)"
        )
    in_kev_sql = f"({' OR '.join(in_kev_parts)})" if in_kev_parts else "FALSE"

    pre_kev_parts: List[str] = [pre_kev_col_sql]
    if has_fc and has_snap:
        pre_kev_parts.append("COALESCE(fc_agg.any_pre_kev, FALSE)")
    pre_kev_sql = f"({' OR '.join(pre_kev_parts)})"

    priority_col_sql = (
        "COALESCE(td.priority_tier, '')" if (has_td and "priority_tier" in td_cols) else "''"
    )
    op_score_col_sql = "COALESCE(s.operational_score, 0.0)" if has_scores else "0.0"
    decision_status_col_sql = (
        "LOWER(TRIM(COALESCE(td.decision_status, 'active')))"
        if (has_td and "decision_status" in td_cols)
        else "'active'"
    )
    sla_bucket_col_sql = (
        "COALESCE(td.sla_bucket, '')" if (has_td and "sla_bucket" in td_cols) else "''"
    )
    scoring_track_col_sql = (
        "COALESCE(NULLIF(TRIM(f.scoring_track), ''), 'cve_threat')"
        if "scoring_track" in finding_cols
        else "'cve_threat'"
    )

    joins: List[str] = []
    if has_assets:
        joins.append("LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id")
    if has_scores:
        joins.append("LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id")
    if has_snap:
        joins.append(
            f"LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id AND UPPER(e.cve_id) = {eff_cve_sql}"
        )
    if has_fc and has_snap:
        joins.append("LEFT JOIN fc_agg ON fc_agg.finding_id = f.finding_id")
    if has_ev:
        joins.append("LEFT JOIN ev_agg ON ev_agg.finding_id = f.finding_id")
    if has_td:
        joins.append(
            "LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id"
        )

    suppressed_filter_sql = (
        """
          AND LOWER(TRIM(COALESCE(td.decision_status, 'active'))) NOT IN (
              'deferred_valid', 'accepted_valid', 'mitigated', 'vex_not_affected', 'deferred', 'accepted'
          )
        """
        if (has_td and "decision_status" in td_cols)
        else ""
    )

    params.append(rid)
    rows = conn.execute(
        f"""
        {with_sql}
        SELECT
            f.finding_id,
            f.asset_id,
            f.title,
            f.solution,
            {eff_cve_sql} AS eff_cve,
            f.cwes_json,
            f.affected_port,
            f.protocol,
            f.service_name,
            f.location_uri,
            f.package_purl,
            f.detection_mode,
            {img_col_sql} AS image_or_repo,
            {primary_sig_sql} AS primary_sig,
            {in_kev_sql} AS in_kev,
            {pre_kev_sql} AS pre_kev_flag,
            {priority_col_sql} AS priority_tier,
            {op_score_col_sql} AS operational_score,
            {decision_status_col_sql} AS decision_status,
            {sla_bucket_col_sql} AS sla_bucket,
            {hostname_col_sql} AS hostname,
            {ip_col_sql} AS ip_address,
            {target_uri_col_sql} AS target_uri,
            {inv_status_col_sql} AS inventory_status,
            {scoring_track_col_sql} AS scoring_track
        FROM findings f
        {' '.join(joins)}
        WHERE f.run_id = ?
        {suppressed_filter_sql}
        ORDER BY f.finding_id ASC
        """,
        params,
    ).fetchall()

    active: List[_ActiveFinding] = []
    for r in rows:
        cwes_raw = _json_loads_safe(r[5], [])
        cwes = tuple(str(c) for c in cwes_raw if c) if isinstance(cwes_raw, list) else ()
        active.append(
            _ActiveFinding(
                finding_id=str(r[0]),
                asset_id=str(r[1]),
                title=str(r[2] or ""),
                solution=str(r[3] or ""),
                primary_cve=str(r[4]) if r[4] else None,
                cwes=cwes,
                affected_port=_safe_int(r[6]),
                protocol=str(r[7]) if r[7] else None,
                service_name=str(r[8]) if r[8] else None,
                location_uri=str(r[9]) if r[9] else None,
                package_purl=str(r[10]) if r[10] else None,
                detection_mode=str(r[11] or "").strip().lower(),
                image_or_repo=str(r[12]) if r[12] else None,
                scanner_sig=str(r[13]) if r[13] else None,
                in_kev=bool(r[14]),
                pre_kev_flag=bool(r[15]),
                priority_tier=str(r[16] or "").strip().upper(),
                operational_score=_safe_float(r[17], 0.0),
                decision_status=str(r[18] or "active").strip().lower(),
                sla_bucket=str(r[19] or "").strip(),
                hostname=str(r[20]) if r[20] else None,
                ip_address=str(r[21]) if r[21] else None,
                target_uri=str(r[22]) if r[22] else None,
                inventory_status=str(r[23] or "").strip(),
                scoring_track=str(r[24] or "cve_threat").strip().lower() or "cve_threat",
            )
        )
    return active


def _metrics_from_findings(findings: Iterable[_ActiveFinding]) -> Dict[str, Any]:
    finding_count = 0
    kev_count = 0
    p1_count = 0
    p2_count = 0
    pre_kev_count = 0
    risk_sum = 0.0

    for f in findings:
        finding_count += 1
        if f.in_kev:
            kev_count += 1
        if f.priority_tier in _P1_TIERS:
            p1_count += 1
        if f.priority_tier in _P2_TIERS:
            p2_count += 1
        if f.pre_kev_flag:
            pre_kev_count += 1
        risk_sum += _safe_float(f.operational_score, 0.0)

    return {
        "finding_count": finding_count,
        "kev_count": kev_count,
        "p1_count": p1_count,
        "p2_count": p2_count,
        "pre_kev_count": pre_kev_count,
        "total_operational_risk": round(risk_sum, 4),
    }


def _ensure_run_exists(conn: Any, rid: str) -> None:
    run_exists = conn.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", [rid]).fetchone()
    if run_exists is None:
        f_exists = conn.execute("SELECT 1 FROM findings WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if f_exists is None:
            raise ValueError(f"Run '{rid}' does not exist in workspace.")


def _fetch_ranked_actions(conn: Any, rid: str) -> List[Dict[str, Any]]:
    if not _table_exists(conn, "remediation_actions"):
        return []
    rows = conn.execute(
        """
        SELECT
            action_id, rank, action_type, target_key, title, summary,
            finding_count, asset_count, kev_count, p1_count, p2_count,
            pre_kev_count, operational_risk_reduced, cumulative_risk_share,
            metadata_json
        FROM remediation_actions
        WHERE run_id = ?
        ORDER BY rank ASC, action_id ASC
        """,
        [rid],
    ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        meta = _json_loads_safe(r[14], {})
        if not isinstance(meta, dict):
            meta = {}
        out.append(
            {
                "action_id": str(r[0]),
                "rank": int(r[1] or 0),
                "action_type": str(r[2] or ""),
                "target_key": str(r[3] or ""),
                "title": str(r[4] or ""),
                "summary": str(r[5] or ""),
                "finding_count": int(r[6] or 0),
                "asset_count": int(r[7] or 0),
                "kev_count": int(r[8] or 0),
                "p1_count": int(r[9] or 0),
                "p2_count": int(r[10] or 0),
                "pre_kev_count": int(r[11] or 0),
                "operational_risk_reduced": round(_safe_float(r[12], 0.0), 4),
                "cumulative_risk_share": round(_safe_float(r[13], 0.0), 6),
                "metadata": meta,
            }
        )
    return out


def _fetch_action_finding_links(
    conn: Any,
    rid: str,
    action_ids: Sequence[str],
) -> Dict[str, Set[str]]:
    if not action_ids or not _table_exists(conn, "remediation_action_findings"):
        return {}
    links: Dict[str, Set[str]] = {}
    chunk_size = 500
    for idx in range(0, len(action_ids), chunk_size):
        batch = list(action_ids[idx : idx + chunk_size])
        placeholders = ", ".join("?" for _ in batch)
        rows = conn.execute(
            f"""
            SELECT action_id, finding_id
            FROM remediation_action_findings
            WHERE run_id = ? AND action_id IN ({placeholders})
            """,
            [rid, *batch],
        ).fetchall()
        for aid, fid in rows:
            if aid and fid:
                links.setdefault(str(aid), set()).add(str(fid))
    return links


def _format_selected_action(act: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "rank": int(act.get("rank") or 0),
        "action_id": str(act.get("action_id") or ""),
        "action_type": str(act.get("action_type") or ""),
        "target_key": str(act.get("target_key") or ""),
        "title": str(act.get("title") or ""),
        "finding_count": int(act.get("finding_count") or 0),
        "asset_count": int(act.get("asset_count") or 0),
        "kev_count": int(act.get("kev_count") or 0),
        "p1_count": int(act.get("p1_count") or 0),
        "pre_kev_count": int(act.get("pre_kev_count") or 0),
        "operational_risk_reduced": round(_safe_float(act.get("operational_risk_reduced"), 0.0), 4),
        "cumulative_risk_share": round(_safe_float(act.get("cumulative_risk_share"), 0.0), 6),
    }


def _resolve_selection_internal(
    conn: Any,
    rid: str,
    *,
    action_ids: Optional[Sequence[str]] = None,
    top_n: Optional[int] = None,
    action_types: Optional[Sequence[str]] = None,
    target_filter: Optional[str] = None,
    goal: Optional[str] = None,
    target_risk_pct: Optional[float] = None,
) -> Tuple[Dict[str, Any], List[_ActiveFinding], Dict[str, Set[str]]]:
    _ensure_run_exists(conn, rid)

    if action_ids is not None and isinstance(action_ids, (str, bytes)):
        raise ValueError("'action_ids' must be a sequence of action ID strings.")
    requested_ids: List[str] = []
    seen_req: Set[str] = set()
    if action_ids is not None:
        for raw_aid in action_ids:
            if not isinstance(raw_aid, str) or not raw_aid.strip():
                raise ValueError("action_ids entries must be non-empty strings.")
            aid = raw_aid.strip()
            if aid not in seen_req:
                seen_req.add(aid)
                requested_ids.append(aid)

    allowed_types: Optional[Set[str]] = None
    if action_types is not None:
        if isinstance(action_types, (str, bytes)):
            raise ValueError("'action_types' must be a sequence of action type strings.")
        allowed_types = set()
        for raw_t in action_types:
            t_norm = str(raw_t or "").strip().lower()
            if t_norm not in _ACTION_TYPES:
                raise ValueError(
                    f"Unsupported action_type '{raw_t}'. Expected one of: {', '.join(_ACTION_TYPES)}."
                )
            allowed_types.add(t_norm)

    norm_filter: Optional[str] = None
    if target_filter is not None:
        if not isinstance(target_filter, str) or not target_filter.strip():
            raise ValueError("'target_filter' must be a non-empty string.")
        norm_filter = target_filter.strip()

    goal_norm: Optional[str] = None
    if goal is not None:
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError(
                f"Unsupported simulation goal '{goal}'. Expected one of: {', '.join(SIMULATION_GOALS)}."
            )
        goal_norm = goal.strip().lower()
        if goal_norm not in SIMULATION_GOALS:
            raise ValueError(
                f"Unsupported simulation goal '{goal}'. Expected one of: {', '.join(SIMULATION_GOALS)}."
            )

    eff_target_risk_pct: Optional[float] = None
    if target_risk_pct is not None:
        if goal_norm != "risk-pct":
            raise ValueError("'target_risk_pct' requires goal='risk-pct'.")
        if isinstance(target_risk_pct, bool):
            raise ValueError("'target_risk_pct' must be a finite number between 0 and 100.")
        try:
            pct_val = float(target_risk_pct)
        except (TypeError, ValueError) as exc:
            raise ValueError("'target_risk_pct' must be a finite number between 0 and 100.") from exc
        if not math.isfinite(pct_val) or pct_val <= 0.0 or pct_val > 100.0:
            raise ValueError("'target_risk_pct' must be > 0 and <= 100.")
        eff_target_risk_pct = pct_val
    elif goal_norm == "risk-pct":
        eff_target_risk_pct = 80.0

    norm_top_n: Optional[int] = None
    if top_n is not None:
        if isinstance(top_n, bool) or not isinstance(top_n, int):
            raise ValueError("'top_n' must be an integer between 1 and 500.")
        if top_n < 1 or top_n > 500:
            raise ValueError("'top_n' must be between 1 and 500.")
        norm_top_n = top_n

    has_selector = any(
        v is not None for v in (norm_top_n, allowed_types, norm_filter, goal_norm)
    )

    all_actions = _fetch_ranked_actions(conn, rid)
    by_aid: Dict[str, Dict[str, Any]] = {a["action_id"]: a for a in all_actions}

    unknown_ids: List[str] = []
    if action_ids is not None:
        if not requested_ids:
            candidates = []
        else:
            unknown_ids = [aid for aid in requested_ids if aid not in by_aid]
            candidates = [by_aid[aid] for aid in requested_ids if aid in by_aid]
            if goal_norm is not None:
                candidates.sort(key=lambda a: (int(a["rank"]), str(a["action_id"])))
    elif has_selector:
        candidates = list(all_actions)
    else:
        candidates = []

    if allowed_types is not None:
        candidates = [
            a for a in candidates if str(a.get("action_type") or "").strip().lower() in allowed_types
        ]

    if norm_filter is not None:
        needle_lower = norm_filter.lower()
        has_glob = any(ch in needle_lower for ch in _GLOB_CHARS)
        candidates = [a for a in candidates if _matches_target_filter(a, needle_lower, has_glob)]

    active_findings = _fetch_active_findings_from_db(conn, rid)
    by_fid: Dict[str, _ActiveFinding] = {f.finding_id: f for f in active_findings}
    active_fid_set: Set[str] = set(by_fid.keys())

    goal_summary: Optional[Dict[str, Any]] = None
    if goal_norm is not None:
        cand_ids = [a["action_id"] for a in candidates]
        action_links = _fetch_action_finding_links(conn, rid, cand_ids)
        chosen: List[Dict[str, Any]] = []

        if goal_norm == "risk-pct":
            assert eff_target_risk_pct is not None
            total_risk_raw = sum(_safe_float(f.operational_score, 0.0) for f in active_findings)
            covered_fids: Set[str] = set()
            covered_risk_raw = 0.0
            if total_risk_raw > 0.0:
                for act in candidates:
                    act_new = (action_links.get(act["action_id"], set()) & active_fid_set) - covered_fids
                    if not act_new:
                        continue
                    marginal_risk = sum(
                        _safe_float(by_fid[fid].operational_score, 0.0) for fid in act_new
                    )
                    if marginal_risk <= 0.0:
                        continue
                    chosen.append(act)
                    covered_fids |= act_new
                    covered_risk_raw += marginal_risk
                    if ((covered_risk_raw / total_risk_raw) * 100.0) + 1e-9 >= eff_target_risk_pct:
                        break
            selected = chosen[:norm_top_n] if norm_top_n is not None else chosen
            final_resolved: Set[str] = set()
            for act in selected:
                final_resolved |= action_links.get(act["action_id"], set()) & active_fid_set
            if total_risk_raw > 0.0:
                final_risk_red = sum(
                    _safe_float(by_fid[fid].operational_score, 0.0) for fid in final_resolved
                )
                goal_met = ((final_risk_red / total_risk_raw) * 100.0) + 1e-9 >= eff_target_risk_pct
            else:
                goal_met = False
            goal_summary = {
                "goal": goal_norm,
                "target_risk_pct": float(eff_target_risk_pct),
                "goal_met": bool(goal_met),
                "selected_count": len(selected),
            }
        else:
            if goal_norm == "clear-kev":
                target_fids = {f.finding_id for f in active_findings if f.in_kev}
            elif goal_norm == "clear-p1":
                target_fids = {f.finding_id for f in active_findings if f.priority_tier in _P1_TIERS}
            elif goal_norm == "clear-3day":
                target_fids = {f.finding_id for f in active_findings if _is_3day_sla(f.sla_bucket)}
            else:
                target_fids = {f.finding_id for f in active_findings if f.pre_kev_flag}

            remaining_targets = set(target_fids)
            for act in candidates:
                if not remaining_targets:
                    break
                act_fids = action_links.get(act["action_id"], set()) & active_fid_set
                if act_fids & remaining_targets:
                    chosen.append(act)
                    remaining_targets -= act_fids

            selected = chosen[:norm_top_n] if norm_top_n is not None else chosen
            final_resolved = set()
            for act in selected:
                final_resolved |= action_links.get(act["action_id"], set()) & active_fid_set
            goal_met = len(target_fids - final_resolved) == 0
            goal_summary = {
                "goal": goal_norm,
                "target_risk_pct": None,
                "goal_met": bool(goal_met),
                "selected_count": len(selected),
            }
    else:
        selected = candidates[:norm_top_n] if norm_top_n is not None else candidates
        sel_ids = [a["action_id"] for a in selected]
        action_links = _fetch_action_finding_links(conn, rid, sel_ids)

    selected_ids = [a["action_id"] for a in selected]
    selection = {
        "run_id": rid,
        "selected_action_ids": selected_ids,
        "matched_action_ids": list(selected_ids),
        "unknown_action_ids": unknown_ids,
        "selected_actions": [_format_selected_action(a) for a in selected],
        "candidate_count": len(candidates),
        "goal_summary": goal_summary,
    }
    return selection, active_findings, action_links


def resolve_simulation_selection(
    db: Any,
    run_id: str,
    *,
    action_ids: Optional[Sequence[str]] = None,
    top_n: Optional[int] = None,
    action_types: Optional[Sequence[str]] = None,
    target_filter: Optional[str] = None,
    goal: Optional[str] = None,
    target_risk_pct: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Resolve a deterministic subset of Remediation@1.0 actions from selector criteria
    (action_ids, action_types, target_filter, goal, top_n) without mutating DuckDB.
    """
    conn = _resolve_duckdb_conn(db)
    if conn is None:
        raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}")
    selection, _, _ = _resolve_selection_internal(
        conn,
        str(run_id),
        action_ids=action_ids,
        top_n=top_n,
        action_types=action_types,
        target_filter=target_filter,
        goal=goal,
        target_risk_pct=target_risk_pct,
    )
    return selection


def _build_sla_breakdown(
    active_findings: Sequence[_ActiveFinding],
    remediated_fids: Set[str],
) -> Dict[str, Dict[str, int]]:
    by_sla: Dict[str, Dict[str, int]] = {
        bucket: {"before": 0, "after": 0, "resolved": 0}
        for bucket in _CANONICAL_SLA_BUCKETS
    }
    for f in active_findings:
        bucket = _normalize_sla_bucket(f.sla_bucket)
        entry = by_sla.setdefault(bucket, {"before": 0, "after": 0, "resolved": 0})
        entry["before"] += 1
        if f.finding_id in remediated_fids:
            entry["resolved"] += 1
        else:
            entry["after"] += 1
    return by_sla


def _build_priority_breakdown(
    active_findings: Sequence[_ActiveFinding],
    remediated_fids: Set[str],
) -> Dict[str, Dict[str, int]]:
    by_priority: Dict[str, Dict[str, int]] = {
        tier: {"before": 0, "after": 0, "resolved": 0}
        for tier in _PRIORITY_BUCKETS
    }
    for f in active_findings:
        bucket = _normalize_priority_bucket(f.priority_tier)
        entry = by_priority[bucket]
        entry["before"] += 1
        if f.finding_id in remediated_fids:
            entry["resolved"] += 1
        else:
            entry["after"] += 1
    return by_priority


def _build_asset_breakdown(
    active_findings: Sequence[_ActiveFinding],
    remediated_fids: Set[str],
    *,
    limit: int = 50,
) -> Tuple[List[Dict[str, Any]], int]:
    agg: Dict[str, Dict[str, Any]] = {}
    for f in active_findings:
        entry = agg.get(f.asset_id)
        if entry is None:
            entry = {
                "asset_id": f.asset_id,
                "label": _asset_label(f),
                "inventory_status": _strip_ansi_and_control(f.inventory_status) or "unknown",
                "risk_before_raw": 0.0,
                "risk_after_raw": 0.0,
                "findings_before": 0,
                "findings_after": 0,
            }
            agg[f.asset_id] = entry
        score = _safe_float(f.operational_score, 0.0)
        entry["risk_before_raw"] += score
        entry["findings_before"] += 1
        if f.finding_id not in remediated_fids:
            entry["risk_after_raw"] += score
            entry["findings_after"] += 1

    rows: List[Dict[str, Any]] = []
    for entry in agg.values():
        r_before = round(entry["risk_before_raw"], 4)
        r_after = round(entry["risk_after_raw"], 4)
        r_reduced = round(max(0.0, r_before - r_after), 4)
        f_before = int(entry["findings_before"])
        f_after = int(entry["findings_after"])
        rows.append(
            {
                "asset_id": entry["asset_id"],
                "label": entry["label"],
                "inventory_status": entry["inventory_status"],
                "risk_before": r_before,
                "risk_after": r_after,
                "risk_reduced": r_reduced,
                "findings_before": f_before,
                "findings_after": f_after,
                "findings_resolved": f_before - f_after,
            }
        )
    rows.sort(key=lambda item: (-item["risk_before"], item["asset_id"]))
    total_asset_count = len(rows)
    return rows[:limit], total_asset_count


def _build_burn_down_curve(
    active_findings: Sequence[_ActiveFinding],
    selected_actions: Sequence[Dict[str, Any]],
    action_links: Dict[str, Set[str]],
    before: Dict[str, Any],
    after: Dict[str, Any],
    final_risk_reduction_pct: float,
) -> List[Dict[str, Any]]:
    by_fid: Dict[str, _ActiveFinding] = {f.finding_id: f for f in active_findings}
    active_fid_set: Set[str] = set(by_fid.keys())
    before_risk = float(before["total_operational_risk"])
    total_risk_raw = sum(_safe_float(f.operational_score, 0.0) for f in active_findings)

    curve: List[Dict[str, Any]] = [
        {
            "step": 0,
            "action_id": None,
            "rank": 0,
            "title": "Baseline (No Actions)",
            "remaining_risk": before_risk,
            "cumulative_risk_reduction_pct": 0.0,
            "remaining_findings": int(before["finding_count"]),
            "remaining_kev": int(before["kev_count"]),
            "remaining_p1": int(before["p1_count"]),
        }
    ]

    cum_resolved: Set[str] = set()
    resolved_risk_raw = 0.0
    rem_findings = int(before["finding_count"])
    rem_kev = int(before["kev_count"])
    rem_p1 = int(before["p1_count"])
    total_steps = len(selected_actions)

    for idx, act in enumerate(selected_actions, start=1):
        aid = str(act["action_id"])
        newly = (action_links.get(aid, set()) & active_fid_set) - cum_resolved
        for fid in newly:
            f = by_fid[fid]
            resolved_risk_raw += _safe_float(f.operational_score, 0.0)
            rem_findings -= 1
            if f.in_kev:
                rem_kev -= 1
            if f.priority_tier in _P1_TIERS:
                rem_p1 -= 1
        cum_resolved |= newly

        if idx == total_steps:
            rem_risk = float(after["total_operational_risk"])
            cum_pct = float(final_risk_reduction_pct)
        elif rem_findings <= 0:
            rem_risk = 0.0
            cum_pct = 100.0 if before_risk > 0.0 else 0.0
        else:
            rem_risk = round(max(0.0, total_risk_raw - resolved_risk_raw), 4)
            if before_risk > 0.0:
                cum_pct = round(
                    max(0.0, min(100.0, ((before_risk - rem_risk) / before_risk) * 100.0)),
                    2,
                )
            else:
                cum_pct = 0.0

        curve.append(
            {
                "step": idx,
                "action_id": aid,
                "rank": int(act.get("rank") or 0),
                "title": str(act.get("title") or ""),
                "remaining_risk": rem_risk,
                "cumulative_risk_reduction_pct": cum_pct,
                "remaining_findings": max(0, rem_findings),
                "remaining_kev": max(0, rem_kev),
                "remaining_p1": max(0, rem_p1),
            }
        )
    return curve


def simulate_remediation(
    db: Any,
    run_id: str,
    action_ids: Optional[Sequence[str]] = None,
    *,
    top_n: Optional[int] = None,
    action_types: Optional[Sequence[str]] = None,
    target_filter: Optional[str] = None,
    goal: Optional[str] = None,
    target_risk_pct: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Strictly read-only simulation of applying a subset of Remediation@1.0 actions.

    Does NOT mutate or migrate the DuckDB workspace (safe on read_only=True and v2.0.x DBs).
    Returns exact before, after, delta, SLA/priority/asset shifts, residual KEV/Pre-KEV
    guardrails, and a non-double-counted burn-down curve.
    """
    conn = _resolve_duckdb_conn(db)
    if conn is None:
        raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}")

    rid = str(run_id)
    selection, active_findings, action_links = _resolve_selection_internal(
        conn,
        rid,
        action_ids=action_ids,
        top_n=top_n,
        action_types=action_types,
        target_filter=target_filter,
        goal=goal,
        target_risk_pct=target_risk_pct,
    )

    matched_ids: List[str] = selection["matched_action_ids"]
    unknown_ids: List[str] = selection["unknown_action_ids"]
    selected_actions: List[Dict[str, Any]] = selection["selected_actions"]
    goal_summary: Optional[Dict[str, Any]] = selection["goal_summary"]

    active_fid_set: Set[str] = {f.finding_id for f in active_findings}
    remediated_fids: Set[str] = set()
    for aid in matched_ids:
        remediated_fids |= action_links.get(aid, set())
    remediated_fids &= active_fid_set

    before = _metrics_from_findings(active_findings)
    remaining = [f for f in active_findings if f.finding_id not in remediated_fids]
    after = _metrics_from_findings(remaining)

    delta = {
        "finding_count": before["finding_count"] - after["finding_count"],
        "kev_count": before["kev_count"] - after["kev_count"],
        "p1_count": before["p1_count"] - after["p1_count"],
        "p2_count": before["p2_count"] - after["p2_count"],
        "pre_kev_count": before["pre_kev_count"] - after["pre_kev_count"],
        "total_operational_risk": round(
            before["total_operational_risk"] - after["total_operational_risk"], 4
        ),
    }

    before_risk = before["total_operational_risk"]
    if before_risk > 0.0:
        risk_reduction_pct = round((delta["total_operational_risk"] / before_risk) * 100.0, 2)
    else:
        risk_reduction_pct = 0.0

    by_sla = _build_sla_breakdown(active_findings, remediated_fids)
    by_priority = _build_priority_breakdown(active_findings, remediated_fids)
    by_asset, by_asset_total_count = _build_asset_breakdown(active_findings, remediated_fids, limit=50)
    by_asset_truncated = by_asset_total_count > len(by_asset)
    unresolved_kevs = sorted(
        {
            (f.primary_cve.upper() if f.primary_cve else f.finding_id)
            for f in remaining
            if f.in_kev
        }
    )
    unresolved_pre_kevs = sorted(
        {
            (f.primary_cve.upper() if f.primary_cve else f.finding_id)
            for f in remaining
            if f.pre_kev_flag
        }
    )
    burn_down_curve = _build_burn_down_curve(
        active_findings,
        selected_actions,
        action_links,
        before,
        after,
        risk_reduction_pct,
    )

    return {
        "run_id": rid,
        "before": before,
        "after": after,
        "delta": delta,
        "risk_reduction_pct": risk_reduction_pct,
        "matched_action_ids": matched_ids,
        "unknown_action_ids": unknown_ids,
        "selected_actions": selected_actions,
        "by_sla": by_sla,
        "by_priority": by_priority,
        "by_asset": by_asset,
        "by_asset_total_count": by_asset_total_count,
        "by_asset_truncated": by_asset_truncated,
        "unresolved_kevs": unresolved_kevs,
        "unresolved_pre_kevs": unresolved_pre_kevs,
        "burn_down_curve": burn_down_curve,
        "goal_summary": goal_summary,
    }


class RemediationPass(Pass):
    """
    Remediation@1.0: clusters active findings into canonical remediation actions and
    computes deterministic Minimum Patch Sets via greedy weighted set-cover.
    """

    name: str = "Remediation"
    version: str = "1.0"
    requires_passes: Tuple[str, ...] = ("Triage@2.0",)

    def run(self, ctx: "RunContext", scan: Optional["ScanResult"] = None) -> DerivedPassResult:
        services = getattr(ctx, "services", None)
        db = getattr(ctx, "db", None) or getattr(services, "db", None)
        run_id = getattr(ctx, "run_id", None) or getattr(services, "run_id", None)
        conn = _resolve_duckdb_conn(db) if (db is not None and run_id is not None) else None

        if conn is not None and run_id is not None:
            return self._run_duckdb(ctx, db, conn, str(run_id))

        if scan is None:
            raise ValueError("RemediationPass requires either DuckDB (ctx.db + ctx.run_id) or ScanResult.")
        return self._run_scan_result(ctx, scan)

    def _run_duckdb(
        self,
        ctx: "RunContext",
        db: Any,
        conn: Any,
        run_id: str,
    ) -> DerivedPassResult:
        active_findings = _fetch_active_findings_from_db(conn, run_id)
        actions, action_findings_rows, total_active_risk = _cluster_and_solve_set_cover(active_findings)
        action_dicts = [a.to_dict() for a in actions]

        upsert_remediation_actions(db, run_id, action_dicts, action_findings_rows)
        output_data = self._build_output_payload(
            run_id=run_id,
            active_findings=active_findings,
            actions=actions,
            action_findings_rows=action_findings_rows,
            total_active_risk=total_active_risk,
        )
        self._emit_ledger(ctx, run_id, output_data)

        logger = getattr(ctx, "logger", None)
        if logger is not None and hasattr(logger, "info"):
            logger.info(
                "[pass:remediation@1.0] run=%s | active_findings=%d | actions=%d | risk_total=%.2f",
                run_id,
                len(active_findings),
                len(actions),
                total_active_risk,
                extra={"vp_label": "RemediationPass"},
            )

        meta = PassMeta(
            name=self.name,
            version=self.version,
            created_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            notes="Remediation@1.0 greedy weighted set-cover minimum patch set optimization.",
        )
        return DerivedPassResult(meta=meta, data=output_data)

    def _run_scan_result(self, ctx: "RunContext", scan: "ScanResult") -> DerivedPassResult:
        """In-memory ScanResult fallback when DuckDB is not attached."""
        triage_res = scan.derived.get("Triage@2.0")
        scoring_res = scan.derived.get("Scoring@3.0") or scan.derived.get("Scoring@2.0")
        triage_map = (triage_res.data or {}).get("decisions", {}) if triage_res else {}
        scored_map = (scoring_res.data or {}).get("scored_findings", {}) if scoring_res else {}

        active_findings: List[_ActiveFinding] = []
        for asset in scan.assets:
            aid = str(getattr(asset, "asset_id", None) or getattr(asset, "ip_address", "") or "")
            img = getattr(asset, "image_or_repo", None)
            for f in getattr(asset, "findings", []) or []:
                fid = str(getattr(f, "finding_id", ""))
                if not fid:
                    continue
                td = triage_map.get(fid) or {}
                dec_status = str(
                    td.get("decision_status") or getattr(f, "decision_status", None) or "active"
                ).strip().lower()
                if dec_status in SUPPRESSED_DECISION_STATUSES:
                    continue

                sf = scored_map.get(fid)
                if isinstance(sf, dict):
                    op_score = _safe_float(sf.get("operational_score"), 0.0)
                    trace = sf.get("score_trace") if isinstance(sf.get("score_trace"), dict) else {}
                elif sf is not None:
                    op_score = _safe_float(getattr(sf, "operational_score", None), 0.0)
                    trace = getattr(sf, "score_trace", None) or {}
                else:
                    raw_op = getattr(f, "operational_score", None)
                    if raw_op is None:
                        raw_op = getattr(f, "risk_score", None)
                    op_score = _safe_float(raw_op, 0.0)
                    trace = getattr(f, "score_trace", None) or {}

                cves = list(getattr(f, "cves", None) or ())
                primary_cve = trace.get("primary_cve") or (cves[0] if cves else None)
                cwes = tuple(str(c) for c in (getattr(f, "cwes", None) or ()) if c)
                in_kev = bool(trace.get("in_kev", getattr(f, "cisa_kev", False)))
                pre_kev = bool(trace.get("pre_kev_flag", getattr(f, "pre_kev_flag", False)))
                tier = str(
                    td.get("priority_tier") or getattr(f, "triage_priority", None) or ""
                ).strip().upper()

                active_findings.append(
                    _ActiveFinding(
                        finding_id=fid,
                        asset_id=aid,
                        title=str(getattr(f, "title", None) or ""),
                        solution=str(getattr(f, "solution", None) or ""),
                        primary_cve=str(primary_cve).upper() if primary_cve else None,
                        cwes=cwes,
                        affected_port=_safe_int(getattr(f, "affected_port", None)),
                        protocol=getattr(f, "protocol", None),
                        service_name=getattr(f, "service_name", None),
                        location_uri=getattr(f, "location_uri", None),
                        package_purl=getattr(f, "package_purl", None),
                        detection_mode=str(getattr(f, "detection_mode", None) or "").strip().lower(),
                        image_or_repo=getattr(f, "image_or_repo", None) or img,
                        scanner_sig=getattr(f, "detection_plugin", None) or getattr(f, "scanner_sig", None),
                        in_kev=in_kev,
                        pre_kev_flag=pre_kev,
                        priority_tier=tier,
                        operational_score=op_score,
                        decision_status=dec_status,
                        sla_bucket=str(td.get("sla_bucket") or "").strip(),
                        hostname=getattr(asset, "hostname", None),
                        ip_address=getattr(asset, "ip_address", None),
                        target_uri=getattr(asset, "target_uri", None),
                        inventory_status=str(getattr(asset, "inventory_status", None) or "").strip(),
                        scoring_track=str(getattr(f, "scoring_track", None) or "cve_threat").strip().lower() or "cve_threat",
                    )
                )

        actions, action_findings_rows, total_active_risk = _cluster_and_solve_set_cover(active_findings)
        run_id = str(getattr(ctx, "run_id", None) or "in-memory")
        output_data = self._build_output_payload(
            run_id=run_id,
            active_findings=active_findings,
            actions=actions,
            action_findings_rows=action_findings_rows,
            total_active_risk=total_active_risk,
        )
        self._emit_ledger(ctx, run_id, output_data)

        meta = PassMeta(
            name=self.name,
            version=self.version,
            created_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            notes="Remediation@1.0 minimum patch set optimization (ScanResult fallback).",
        )
        return DerivedPassResult(meta=meta, data=output_data)

    @staticmethod
    def _build_output_payload(
        *,
        run_id: str,
        active_findings: Sequence[_ActiveFinding],
        actions: Sequence[RemediationAction],
        action_findings_rows: Sequence[Dict[str, Any]],
        total_active_risk: float,
    ) -> Dict[str, Any]:
        by_type: Dict[str, int] = {t: 0 for t in _ACTION_TYPES}
        for a in actions:
            by_type[a.action_type] = by_type.get(a.action_type, 0) + 1

        return {
            "run_id": run_id,
            "active_finding_count": len(active_findings),
            "action_count": len(actions),
            "total_operational_risk": total_active_risk,
            "by_action_type": by_type,
            "actions": [a.to_dict() for a in actions],
            "action_findings_count": len(action_findings_rows),
        }

    @staticmethod
    def _emit_ledger(ctx: "RunContext", run_id: str, output_data: Dict[str, Any]) -> None:
        ledger = getattr(getattr(ctx, "services", None), "ledger", None)
        if ledger is None:
            return
        ledger.append_event(
            component="Remediation",
            event_type="decision",
            subject_ref=f"run:{run_id}",
            reason_code="REMEDIATION_PLAN_COMPUTED",
            reason_text="Computed minimum patch set remediation actions via greedy weighted set-cover.",
            factor_refs=[
                "remediation.kev_count",
                "remediation.p1_count",
                "remediation.pre_kev_count",
                "remediation.p2_count",
                "remediation.operational_risk_reduced",
            ],
            evidence={
                "active_finding_count": output_data["active_finding_count"],
                "action_count": output_data["action_count"],
                "total_operational_risk": output_data["total_operational_risk"],
                "by_action_type": output_data["by_action_type"],
            },
        )


__all__ = [
    "RemediationAction",
    "RemediationPass",
    "SIMULATION_GOALS",
    "SUPPRESSED_DECISION_STATUSES",
    "resolve_simulation_selection",
    "simulate_remediation",
]
