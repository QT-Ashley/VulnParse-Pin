# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Remediation@1.0 Pass: Minimum Patch Set optimization and read-only simulation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import heapq
import json
import math
import re
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, TYPE_CHECKING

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
    {"deferred_valid", "accepted_valid", "mitigated", "deferred", "accepted"}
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
    if val is None or val == "":
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    return max(0.0, f)


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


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
    """Strip ANSI/OSC escape sequences and C0/C1 control characters from cluster strings."""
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
    return _CTRL_ALL_RE.sub("", s).strip()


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


def _fetch_active_findings_from_db(conn: Any, run_id: str) -> List[_ActiveFinding]:
    """Query active (non-suppressed) findings from DuckDB, safely introspecting v2.1 columns."""
    snap_cols = _table_columns(conn, "enrichment_snapshots")
    has_pre_kev = "pre_kev_flag" in snap_cols
    pre_kev_col_sql = "COALESCE(e.pre_kev_flag, FALSE)" if has_pre_kev else "FALSE"
    fc_pre_kev_sql = "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE))" if has_pre_kev else "FALSE"

    rows = conn.execute(
        f"""
        WITH fc_agg AS (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS any_in_kev,
                {fc_pre_kev_sql} AS any_pre_kev
            FROM finding_cves fc
            JOIN enrichment_snapshots es
              ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ?
            GROUP BY fc.finding_id
        ),
        ev_agg AS (
            SELECT
                finding_id,
                MIN(NULLIF(TRIM(scanner_sig), '')) AS primary_sig
            FROM finding_evidence
            WHERE run_id = ? AND scanner_sig IS NOT NULL AND TRIM(scanner_sig) != ''
            GROUP BY finding_id
        )
        SELECT
            f.finding_id,
            f.asset_id,
            f.title,
            f.solution,
            COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve)) AS eff_cve,
            f.cwes_json,
            f.affected_port,
            f.protocol,
            f.service_name,
            f.location_uri,
            f.package_purl,
            f.detection_mode,
            a.image_or_repo,
            ev_agg.primary_sig,
            (
                COALESCE(e.in_kev, FALSE)
                OR COALESCE(fc_agg.any_in_kev, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
            ) AS in_kev,
            (
                {pre_kev_col_sql}
                OR COALESCE(fc_agg.any_pre_kev, FALSE)
            ) AS pre_kev_flag,
            COALESCE(td.priority_tier, '') AS priority_tier,
            COALESCE(s.operational_score, 0.0) AS operational_score,
            LOWER(TRIM(COALESCE(td.decision_status, 'active'))) AS decision_status
        FROM findings f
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
        LEFT JOIN fc_agg
          ON fc_agg.finding_id = f.finding_id
        LEFT JOIN ev_agg
          ON ev_agg.finding_id = f.finding_id
        LEFT JOIN triage_decisions td
          ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        WHERE f.run_id = ?
          AND LOWER(TRIM(COALESCE(td.decision_status, 'active'))) NOT IN (
              'deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted'
          )
        ORDER BY f.finding_id ASC
        """,
        [str(run_id), str(run_id), str(run_id)],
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


def simulate_remediation(db: Any, run_id: str, action_ids: Sequence[str]) -> Dict[str, Any]:
    """
    Strictly read-only simulation of applying a subset of Remediation@1.0 actions.

    Does NOT mutate or migrate the DuckDB workspace (safe on read_only=True and v2.0.x DBs).
    Returns exact before, after, and delta metrics without double-counting overlapping findings.
    """
    conn = _resolve_duckdb_conn(db)
    if conn is None:
        raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}")

    rid = str(run_id)
    requested_ids: List[str] = []
    seen_req: Set[str] = set()
    for raw_aid in action_ids or ():
        aid = str(raw_aid or "").strip()
        if aid and aid not in seen_req:
            seen_req.add(aid)
            requested_ids.append(aid)

    has_actions_table = _table_exists(conn, "remediation_actions")
    has_links_table = _table_exists(conn, "remediation_action_findings")

    matched_ids: List[str] = []
    unknown_ids: List[str] = list(requested_ids)
    remediated_fids: Set[str] = set()

    if requested_ids and has_actions_table:
        placeholders = ", ".join("?" for _ in requested_ids)
        found_rows = conn.execute(
            f"SELECT action_id FROM remediation_actions WHERE run_id = ? AND action_id IN ({placeholders})",
            [rid, *requested_ids],
        ).fetchall()
        known_set = {str(r[0]) for r in found_rows if r and r[0]}
        matched_ids = [aid for aid in requested_ids if aid in known_set]
        unknown_ids = [aid for aid in requested_ids if aid not in known_set]

        if matched_ids and has_links_table:
            m_placeholders = ", ".join("?" for _ in matched_ids)
            link_rows = conn.execute(
                f"""
                SELECT DISTINCT finding_id
                FROM remediation_action_findings
                WHERE run_id = ? AND action_id IN ({m_placeholders})
                """,
                [rid, *matched_ids],
            ).fetchall()
            remediated_fids = {str(r[0]) for r in link_rows if r and r[0]}

    active_findings = _fetch_active_findings_from_db(conn, rid)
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

    return {
        "run_id": rid,
        "before": before,
        "after": after,
        "delta": delta,
        "risk_reduction_pct": risk_reduction_pct,
        "matched_action_ids": matched_ids,
        "unknown_action_ids": unknown_ids,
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
                    op_score = _safe_float(
                        getattr(f, "operational_score", None) or getattr(f, "risk_score", None),
                        0.0,
                    )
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
    "SUPPRESSED_DECISION_STATUSES",
    "simulate_remediation",
]
