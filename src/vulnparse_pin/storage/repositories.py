# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import inspect
import json
import math
import re
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

import duckdb

from vulnparse_pin.core.id import (
    canonicalize_target_key,
    make_asset_id_v2,
    make_finding_id_v2,
    normalize_cloud_resource_id,
    normalize_hostname_value,
    normalize_image_or_repo,
    normalize_ip_value,
    normalize_target_uri,
)
from vulnparse_pin.utils.cvss_utils import resolve_effective_cvss_fields

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

_DETECTION_MODE_RELIABILITY: Dict[str, float] = {
    "credentialed_host": 1.0,
    "active_dast": 1.0,
    "sca_container": 0.90,
    "uncredentialed_banner": 0.85,
    "cloud_cspm": 0.85,
    "static_sast": 0.55,
    "network_probe": 0.80,
}

_SEVERITY_RANK: Dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
    "info": 1,
    "none": 0,
    "unknown": 0,
}

_PRIORITY_ORDER_SQL = """
CASE UPPER(COALESCE(td.priority_tier, 'ZZZZ'))
    WHEN 'P1' THEN 1
    WHEN 'OAL-1' THEN 1
    WHEN 'ACT' THEN 1
    WHEN 'P1B' THEN 2
    WHEN 'OAL-2' THEN 2
    WHEN 'P2' THEN 3
    WHEN 'ATTEND' THEN 3
    WHEN 'OAL-3' THEN 4
    WHEN 'P3' THEN 5
    WHEN 'TRACK*' THEN 5
    WHEN 'P4' THEN 6
    WHEN 'TRACK' THEN 6
    WHEN 'ZZZZ' THEN 999
    ELSE 100
END ASC,
COALESCE(td.priority_tier, 'ZZZZ') ASC,
s.operational_score DESC NULLS LAST,
e.epss_score DESC NULLS LAST,
f.finding_id ASC
""".strip()

_FAST_EFFECTIVE_PRIMARY_CVE_SQL = (
    "CASE "
    "WHEN s.score_trace_json IS NULL OR NOT CONTAINS(s.score_trace_json, 'primary_cve') THEN UPPER(f.primary_cve) "
    "WHEN f.primary_cve IS NOT NULL AND ("
    "CONTAINS(s.score_trace_json, '\"primary_cve\":\"' || f.primary_cve || '\"') "
    "OR CONTAINS(s.score_trace_json, '\"primary_cve\": \"' || f.primary_cve || '\"')"
    ") THEN UPPER(f.primary_cve) "
    "WHEN CONTAINS(s.score_trace_json, '\"primary_cve\":null') "
    "OR CONTAINS(s.score_trace_json, '\"primary_cve\": null') THEN UPPER(f.primary_cve) "
    "ELSE COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve)) "
    "END"
)

_FAST_SCORE_TRACE_IN_KEV_SQL = (
    "CASE "
    "WHEN s.score_trace_json IS NULL OR NOT CONTAINS(s.score_trace_json, 'in_kev') THEN FALSE "
    "WHEN (CONTAINS(s.score_trace_json, '\"in_kev\":false') OR CONTAINS(s.score_trace_json, '\"in_kev\": false')) "
    "AND NOT CONTAINS(s.score_trace_json, '\"in_kev\":true') "
    "AND NOT CONTAINS(s.score_trace_json, '\"in_kev\": true') THEN FALSE "
    "ELSE COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE) "
    "END"
)

_KEV_CTES_SQL = (
    "WITH e_kev AS ("
    "SELECT DISTINCT UPPER(cve_id) AS cve_u "
    "FROM enrichment_snapshots WHERE run_id = ? AND COALESCE(in_kev, FALSE)"
    "), "
    "fc_kev AS ("
    "SELECT DISTINCT fc.finding_id "
    "FROM finding_cves fc "
    "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
    "WHERE fc.run_id = ? AND COALESCE(es.in_kev, FALSE)"
    "), "
    "s_kev AS ("
    "SELECT DISTINCT s.finding_id "
    "FROM scores s "
    "LEFT JOIN findings f2 ON f2.run_id = s.run_id AND f2.finding_id = s.finding_id "
    "LEFT JOIN e_kev e2 ON e2.cve_u = ("
    "CASE "
    "WHEN s.score_trace_json IS NULL OR NOT CONTAINS(s.score_trace_json, 'primary_cve') THEN NULL "
    "WHEN f2.primary_cve IS NOT NULL AND ("
    "CONTAINS(s.score_trace_json, '\"primary_cve\":\"' || f2.primary_cve || '\"') "
    "OR CONTAINS(s.score_trace_json, '\"primary_cve\": \"' || f2.primary_cve || '\"')"
    ") THEN NULL "
    "WHEN CONTAINS(s.score_trace_json, '\"primary_cve\":null') "
    "OR CONTAINS(s.score_trace_json, '\"primary_cve\": null') THEN NULL "
    "ELSE UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')) "
    "END"
    ") "
    f"WHERE s.run_id = ? AND s.score_trace_json IS NOT NULL AND (e2.cve_u IS NOT NULL OR ({_FAST_SCORE_TRACE_IN_KEV_SQL}))"
    ") "
)


def _get_conn(db: Any) -> duckdb.DuckDBPyConnection:
    if isinstance(db, duckdb.DuckDBPyConnection):
        return db
    conn = getattr(db, "conn", None)
    if conn is not None:
        return conn
    if callable(getattr(db, "execute", None)):
        return db
    raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}")


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_loads_safe(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not allowed: {token!r}")


def _strict_json_dumps(obj: Any, **kwargs: Any) -> str:
    kwargs.setdefault("ensure_ascii", True)
    kwargs["allow_nan"] = False
    return json.dumps(obj, **kwargs)


def _validate_json_passthrough(raw_str: str, label: str) -> str:
    if not isinstance(raw_str, str):
        raise ValueError(f"Expected JSON string for {label}, got {type(raw_str).__name__}.")
    try:
        json.loads(raw_str, parse_constant=_reject_non_finite_json_constant)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Invalid or non-finite JSON string for {label}: {exc}") from exc
    return raw_str


def _serialize_json_field(
    record: Dict[str, Any],
    obj_key: str,
    json_key: str,
    *,
    default: Any,
    sort_keys: bool = False,
) -> str:
    raw_obj = record.get(obj_key)
    if raw_obj is None:
        raw_json = record.get(json_key)
        if isinstance(raw_json, str):
            return _validate_json_passthrough(raw_json, json_key)
        if raw_json is not None:
            return _strict_json_dumps(raw_json, sort_keys=sort_keys)
        return _strict_json_dumps(default, sort_keys=sort_keys)
    if isinstance(raw_obj, str):
        return _validate_json_passthrough(raw_obj, obj_key)
    return _strict_json_dumps(raw_obj, sort_keys=sort_keys)


@contextmanager
def _db_transaction(db: Any) -> Iterator[duckdb.DuckDBPyConnection]:
    tx_fn = getattr(db, "transaction", None)
    if callable(tx_fn):
        with tx_fn() as conn:
            yield conn
        return
    conn = _get_conn(db)
    conn.execute("BEGIN TRANSACTION")
    try:
        yield conn
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    else:
        try:
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise


def _json_dumps_list(items: Optional[Sequence[Any]], cache: Optional[Dict[Tuple[Any, ...], str]] = None) -> str:
    if not items:
        return "[]"
    if cache is not None and len(items) <= 8:
        key = tuple(items)
        cached = cache.get(key)
        if cached is not None:
            return cached
        encoded = _strict_json_dumps(list(items))
        if len(cache) < 50_000:
            cache[key] = encoded
        return encoded
    return _strict_json_dumps(list(items))


class _PendingFinding:
    __slots__ = (
        "finding_id",
        "asset_id",
        "scoring_track",
        "primary_cve",
        "cves",
        "cwes",
        "ghsa_ids",
        "title",
        "description",
        "solution",
        "plugin_output",
        "affected_port",
        "protocol",
        "service_name",
        "location_uri",
        "line_number",
        "package_purl",
        "scanner_severity",
        "scanner_cvss_score",
        "scanner_cvss_vector",
        "detection_mode",
        "signal_reliability",
        "ingestion_confidence",
        "fidelity_tier",
        "source_format",
        "references",
        "tags",
        "exploit_evidence",
        "source_count",
        "initial_source_sig",
        "seen_sigs",
    )

    def __init__(
        self,
        finding_id: str,
        asset_id: str,
        scoring_track: str,
        primary_cve: Optional[str],
        cves: List[str],
        cwes: List[str],
        ghsa_ids: List[str],
        title: str,
        description: str,
        solution: str,
        plugin_output: str,
        affected_port: Optional[int],
        protocol: Optional[str],
        service_name: Optional[str],
        location_uri: Optional[str],
        line_number: Optional[int],
        package_purl: Optional[str],
        scanner_severity: Optional[str],
        scanner_cvss_score: Optional[float],
        scanner_cvss_vector: Optional[str],
        detection_mode: Optional[str],
        signal_reliability: float,
        ingestion_confidence: float,
        fidelity_tier: Optional[str],
        source_format: Optional[str],
        references: List[str],
        tags: List[str],
        exploit_evidence: Optional[bool],
        source_count: int,
        initial_source_sig: Tuple[Any, ...],
    ) -> None:
        self.finding_id = finding_id
        self.asset_id = asset_id
        self.scoring_track = scoring_track
        self.primary_cve = primary_cve
        self.cves = cves
        self.cwes = cwes
        self.ghsa_ids = ghsa_ids
        self.title = title
        self.description = description
        self.solution = solution
        self.plugin_output = plugin_output
        self.affected_port = affected_port
        self.protocol = protocol
        self.service_name = service_name
        self.location_uri = location_uri
        self.line_number = line_number
        self.package_purl = package_purl
        self.scanner_severity = scanner_severity
        self.scanner_cvss_score = scanner_cvss_score
        self.scanner_cvss_vector = scanner_cvss_vector
        self.detection_mode = detection_mode
        self.signal_reliability = signal_reliability
        self.ingestion_confidence = ingestion_confidence
        self.fidelity_tier = fidelity_tier
        self.source_format = source_format
        self.references = references
        self.tags = tags
        self.exploit_evidence = exploit_evidence
        self.source_count = source_count
        self.initial_source_sig = initial_source_sig
        self.seen_sigs: Optional[Set[Tuple[Any, ...]]] = None


def _merge_unique_strs(existing: List[str], incoming: Sequence[Any]) -> List[str]:
    if not incoming:
        return existing
    if not existing:
        if len(incoming) == 1:
            item = incoming[0]
            if item is not None:
                s = item.strip() if type(item) is str else str(item).strip()
                if s and not s.startswith("SENTINEL:"):
                    return [s]
            return []
        seen: Set[str] = set()
        out: List[str] = []
        for item in incoming:
            if item is None:
                continue
            s = item.strip() if type(item) is str else str(item).strip()
            if s and not s.startswith("SENTINEL:") and s not in seen:
                seen.add(s)
                out.append(s)
        return out
    if len(incoming) == 1 and len(existing) <= 4:
        item = incoming[0]
        if item is not None:
            s = item.strip() if type(item) is str else str(item).strip()
            if s and not s.startswith("SENTINEL:") and s not in existing:
                existing.append(s)
        return existing
    seen_existing = set(existing)
    for item in incoming:
        if item is None:
            continue
        s = item.strip() if type(item) is str else str(item).strip()
        if s and not s.startswith("SENTINEL:") and s not in seen_existing:
            seen_existing.add(s)
            existing.append(s)
    return existing


def _extract_clean_cves(raw_cves: Any, cve_cache: Dict[str, Optional[str]]) -> List[str]:
    if not raw_cves:
        return []
    if isinstance(raw_cves, str):
        raw_list: Sequence[Any] = [raw_cves]
    else:
        raw_list = raw_cves
    out: List[str] = []
    seen: Set[str] = set()
    for item in raw_list:
        if not item:
            continue
        key = str(item).strip()
        cached = cve_cache.get(key, "__MISS__")
        if cached == "__MISS__":
            norm = key.upper() if _CVE_RE.match(key) else None
            cve_cache[key] = norm
        else:
            norm = cached  # type: ignore[assignment]
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _safe_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool) or val == "":
        return None
    if isinstance(val, float) and not math.isfinite(val):
        return None
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return None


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


def _safe_euvd_score(val: Any) -> Optional[float]:
    f = _safe_float(val)
    if f is None or f < 0.0 or f > 10.0:
        return None
    return 0.0 if f == 0.0 else f


def _safe_optional_str(val: Any) -> Optional[str]:
    if not isinstance(val, str):
        return None
    cleaned = val.strip()
    return cleaned if cleaned else None


def _normalize_euvd_id(val: Any) -> Optional[str]:
    cleaned = _safe_optional_str(val)
    if cleaned is None:
        return None
    return cleaned.upper() if cleaned.lower().startswith("euvd-") else cleaned


def _safe_bool(val: Any) -> Optional[bool]:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, float) and not math.isfinite(val):
        return None
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
        return None
    return bool(val)


def _iter_normalized_batches(
    batches: Iterable[Sequence[Dict[str, Any]]] | Sequence[Dict[str, Any]],
) -> Iterable[Sequence[Dict[str, Any]]]:
    if isinstance(batches, (list, tuple)):
        if not batches:
            return
        if isinstance(batches[0], dict):
            yield batches  # type: ignore[misc]
            return
    for batch in batches:
        if batch:
            yield batch  # type: ignore[misc]


def _default_signal_reliability(detection_mode: Optional[str], ingestion_confidence: Optional[float]) -> float:
    if detection_mode:
        val = _DETECTION_MODE_RELIABILITY.get(str(detection_mode).strip().lower())
        if val is not None:
            return val
    safe_conf = _safe_float(ingestion_confidence)
    if safe_conf is not None:
        return max(0.0, min(1.0, safe_conf))
    return 0.7


def _table_exists(conn: duckdb.DuckDBPyConnection, table_name: str) -> bool:
    """Return True if a base table exists in the connected DuckDB workspace."""
    row = conn.execute(
        "SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ? LIMIT 1",
        [str(table_name)],
    ).fetchone()
    return row is not None


def _table_columns(conn: duckdb.DuckDBPyConnection, table_name: str) -> Set[str]:
    """Return lowercase column names present on `table_name` in current schema."""
    rows = conn.execute(
        "SELECT LOWER(column_name) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?",
        [str(table_name)],
    ).fetchall()
    return {str(r[0]) for r in rows if r and r[0]}


def ensure_v21_schema(db: Any) -> None:
    """
    Idempotently add VulnParse-Pin v2.1/v2.2 columns (`runs`, `enrichment_snapshots`,
    `aci_signals`, `triage_decisions`) and tables (`remediation_actions`,
    `remediation_action_findings`, `remediation_handoffs`, `vex_statements`) so
    existing pre-v2.2 `.vpp.db` files migrate cleanly on write.
    """
    conn = _get_conn(db)
    migrations = (
        (
            "runs",
            (
                ("vex_sha256", "VARCHAR"),
            ),
        ),
        (
            "enrichment_snapshots",
            (
                ("epss_delta_7d", "DOUBLE"),
                ("epss_delta_30d", "DOUBLE"),
                ("epss_slope", "DOUBLE"),
                ("pre_kev_score", "DOUBLE"),
                ("pre_kev_flag", "BOOLEAN DEFAULT FALSE"),
                ("pre_kev_reasons_json", "VARCHAR DEFAULT '[]'"),
                ("in_vulncheck_kev", "BOOLEAN DEFAULT FALSE"),
                ("vulncheck_ransomware", "BOOLEAN DEFAULT FALSE"),
                ("euvd_id", "VARCHAR"),
                ("euvd_exploited", "BOOLEAN DEFAULT FALSE"),
                ("euvd_score", "DOUBLE"),
            ),
        ),
        (
            "aci_signals",
            (
                ("ml_capabilities_json", "VARCHAR DEFAULT '{}'"),
                ("ml_attributions_json", "VARCHAR DEFAULT '[]'"),
                ("ml_confidence", "DOUBLE"),
                ("ml_model_id", "VARCHAR"),
            ),
        ),
        (
            "triage_decisions",
            (
                ("vex_status", "VARCHAR"),
                ("vex_statement_id", "VARCHAR"),
                ("vex_rationale", "VARCHAR"),
            ),
        ),
        (
            "vex_statements",
            (
                ("requires_subcomponent_purl", "BOOLEAN DEFAULT FALSE"),
            ),
        ),
    )
    for table_name, cols in migrations:
        if not _table_exists(conn, table_name):
            continue
        existing = _table_columns(conn, table_name)
        for col_name, col_ddl in cols:
            if col_name.lower() not in existing:
                conn.execute(f"ALTER TABLE {table_name} ADD COLUMN IF NOT EXISTS {col_name} {col_ddl}")
                if table_name == "vex_statements" and col_name == "requires_subcomponent_purl":
                    legacy_rows = conn.execute(
                        """
                        SELECT run_id, statement_id, product_purls_json, asset_selectors_json
                        FROM vex_statements
                        WHERE LOWER(COALESCE(source_format, '')) = 'openvex'
                        """
                    ).fetchall()
                    for l_rid, l_sid, l_purls_j, l_assets_j in legacy_rows:
                        purls = _json_loads_safe(l_purls_j, [])
                        assets = _json_loads_safe(l_assets_j, [])
                        if (
                            isinstance(purls, list)
                            and any(isinstance(x, str) and x.strip() for x in purls)
                            and isinstance(assets, list)
                            and any(isinstance(x, str) and x.strip() for x in assets)
                        ):
                            conn.execute(
                                "UPDATE vex_statements SET requires_subcomponent_purl = TRUE WHERE run_id = ? AND statement_id = ?",
                                [l_rid, l_sid],
                            )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS remediation_actions (
            run_id VARCHAR NOT NULL,
            action_id VARCHAR NOT NULL,
            rank INTEGER NOT NULL,
            action_type VARCHAR NOT NULL,
            target_key VARCHAR NOT NULL,
            title VARCHAR NOT NULL,
            summary VARCHAR,
            finding_count INTEGER NOT NULL DEFAULT 0,
            asset_count INTEGER NOT NULL DEFAULT 0,
            kev_count INTEGER NOT NULL DEFAULT 0,
            p1_count INTEGER NOT NULL DEFAULT 0,
            p2_count INTEGER NOT NULL DEFAULT 0,
            pre_kev_count INTEGER NOT NULL DEFAULT 0,
            operational_risk_reduced DOUBLE NOT NULL DEFAULT 0.0,
            cumulative_risk_share DOUBLE NOT NULL DEFAULT 0.0,
            metadata_json VARCHAR DEFAULT '{}',
            PRIMARY KEY (run_id, action_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS remediation_action_findings (
            run_id VARCHAR NOT NULL,
            action_id VARCHAR NOT NULL,
            finding_id VARCHAR NOT NULL,
            is_primary_action BOOLEAN NOT NULL DEFAULT TRUE,
            PRIMARY KEY (run_id, action_id, finding_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS remediation_handoffs (
            handoff_id VARCHAR NOT NULL,
            run_id VARCHAR NOT NULL,
            created_at_utc VARCHAR NOT NULL,
            schema_version VARCHAR NOT NULL,
            selector_json VARCHAR,
            action_ids_json VARCHAR,
            target_finding_ids_json VARCHAR,
            target_asset_ids_json VARCHAR,
            projected_findings_closed INTEGER NOT NULL DEFAULT 0,
            projected_risk_reduced DOUBLE NOT NULL DEFAULT 0.0,
            payload_sha256 VARCHAR NOT NULL,
            handoff_json VARCHAR NOT NULL,
            bundle_path VARCHAR,
            metadata_json VARCHAR DEFAULT '{}',
            PRIMARY KEY (run_id, handoff_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vex_statements (
            run_id VARCHAR NOT NULL,
            statement_id VARCHAR NOT NULL,
            source_format VARCHAR NOT NULL,
            document_id VARCHAR,
            document_sha256 VARCHAR NOT NULL,
            source_file VARCHAR,
            vuln_id VARCHAR NOT NULL,
            status VARCHAR NOT NULL,
            justification VARCHAR,
            impact_statement VARCHAR,
            action_statement VARCHAR,
            timestamp VARCHAR,
            product_purls_json VARCHAR DEFAULT '[]',
            product_refs_json VARCHAR DEFAULT '[]',
            asset_selectors_json VARCHAR DEFAULT '[]',
            author VARCHAR,
            valid_for_suppression BOOLEAN NOT NULL DEFAULT FALSE,
            validation_note VARCHAR,
            requires_subcomponent_purl BOOLEAN NOT NULL DEFAULT FALSE,
            PRIMARY KEY (run_id, statement_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS triage_runs (
            triage_id VARCHAR NOT NULL,
            run_id VARCHAR NOT NULL,
            handoff_id VARCHAR,
            created_at_utc VARCHAR NOT NULL,
            updated_at_utc VARCHAR NOT NULL,
            schema_version VARCHAR NOT NULL,
            status VARCHAR NOT NULL,
            verdict VARCHAR,
            selector_json VARCHAR,
            target_asset_ids_json VARCHAR NOT NULL,
            target_finding_ids_json VARCHAR NOT NULL,
            playbook_ids_json VARCHAR NOT NULL,
            routing_trace_json VARCHAR DEFAULT '{}',
            plan_sha256 VARCHAR NOT NULL,
            manifest_sha256 VARCHAR,
            plan_json VARCHAR NOT NULL,
            manifest_json VARCHAR,
            bundle_path VARCHAR,
            ioc_hit_count INTEGER NOT NULL DEFAULT 0,
            metadata_json VARCHAR DEFAULT '{}',
            PRIMARY KEY (run_id, triage_id)
        )
        """
    )


_RUN_SCOPED_CHILD_TABLES: Tuple[str, ...] = (
    "triage_runs",
    "vex_statements",
    "remediation_handoffs",
    "remediation_action_findings",
    "remediation_actions",
    "ledger_events",
    "triage_decisions",
    "scores",
    "aci_signals",
    "enrichment_snapshots",
    "finding_cves",
    "finding_evidence",
    "findings",
    "asset_aliases",
    "assets",
)


def _clear_run_children(conn: duckdb.DuckDBPyConnection, run_id: str) -> None:
    """Remove all run-scoped child rows for ``run_id`` prior to overwriting or deleting a run."""
    for table in _RUN_SCOPED_CHILD_TABLES:
        if (
            table in (
                "triage_runs",
                "vex_statements",
                "remediation_handoffs",
                "remediation_action_findings",
                "remediation_actions",
            )
            and not _table_exists(conn, table)
        ):
            continue
        conn.execute(f"DELETE FROM {table} WHERE run_id = ?", [run_id])
    conn.execute("DELETE FROM diff_events WHERE base_run_id = ? OR target_run_id = ?", [run_id, run_id])


def delete_run(db: Any, run_id: str) -> None:
    """Atomically delete a run row and all associated child records from DuckDB."""
    with _db_transaction(db) as conn:
        _clear_run_children(conn, run_id)
        conn.execute("DELETE FROM runs WHERE run_id = ?", [run_id])


def ensure_run(
    db: Any,
    run_id: str,
    *,
    created_at_utc: Optional[str] = None,
    vpp_version: Optional[str] = None,
    profile: Optional[str] = None,
    config_sha256: Optional[str] = None,
    assets_sha256: Optional[str] = None,
    decisions_sha256: Optional[str] = None,
    vex_sha256: Optional[str] = None,
    intel_metadata: Optional[Dict[str, Any]] = None,
    manifest_digest: Optional[str] = None,
    input_files: Optional[Sequence[str]] = None,
    baseline_run_id: Optional[str] = None,
    overwrite: bool = False,
) -> None:
    """Create or update a row in `runs`."""
    conn = _get_conn(db)
    ts = created_at_utc or _utc_now_z()
    intel_json = _strict_json_dumps(intel_metadata, sort_keys=True) if intel_metadata is not None else None
    files_json = _strict_json_dumps(list(input_files)) if input_files is not None else None
    if vex_sha256 is not None and not isinstance(vex_sha256, str):
        raise ValueError(f"vex_sha256 must be a string or None, got {type(vex_sha256).__name__}.")
    vex_sha_clean = _safe_optional_str(vex_sha256)
    run_cols = _table_columns(conn, "runs")
    has_vex_col = "vex_sha256" in run_cols
    if not has_vex_col and vex_sha_clean is not None:
        conn.execute("ALTER TABLE runs ADD COLUMN IF NOT EXISTS vex_sha256 VARCHAR")
        has_vex_col = True

    if overwrite:
        with _db_transaction(db) as conn:
            _clear_run_children(conn, run_id)
            if has_vex_col:
                conn.execute(
                    """
                    INSERT INTO runs (
                        run_id, created_at_utc, vpp_version, profile,
                        config_sha256, assets_sha256, decisions_sha256, vex_sha256,
                        intel_metadata_json, manifest_digest, input_files_json, baseline_run_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (run_id) DO UPDATE SET
                        created_at_utc = EXCLUDED.created_at_utc,
                        vpp_version = COALESCE(EXCLUDED.vpp_version, runs.vpp_version),
                        profile = COALESCE(EXCLUDED.profile, runs.profile),
                        config_sha256 = COALESCE(EXCLUDED.config_sha256, runs.config_sha256),
                        assets_sha256 = COALESCE(EXCLUDED.assets_sha256, runs.assets_sha256),
                        decisions_sha256 = COALESCE(EXCLUDED.decisions_sha256, runs.decisions_sha256),
                        vex_sha256 = COALESCE(EXCLUDED.vex_sha256, runs.vex_sha256),
                        intel_metadata_json = COALESCE(EXCLUDED.intel_metadata_json, runs.intel_metadata_json),
                        manifest_digest = COALESCE(EXCLUDED.manifest_digest, runs.manifest_digest),
                        input_files_json = COALESCE(EXCLUDED.input_files_json, runs.input_files_json),
                        baseline_run_id = COALESCE(EXCLUDED.baseline_run_id, runs.baseline_run_id)
                    """,
                    [
                        run_id,
                        ts,
                        vpp_version,
                        profile,
                        config_sha256,
                        assets_sha256,
                        decisions_sha256,
                        vex_sha_clean,
                        intel_json,
                        manifest_digest,
                        files_json,
                        baseline_run_id,
                    ],
                )
            else:
                conn.execute(
                    """
                    INSERT INTO runs (
                        run_id, created_at_utc, vpp_version, profile,
                        config_sha256, assets_sha256, decisions_sha256,
                        intel_metadata_json, manifest_digest, input_files_json, baseline_run_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (run_id) DO UPDATE SET
                        created_at_utc = EXCLUDED.created_at_utc,
                        vpp_version = COALESCE(EXCLUDED.vpp_version, runs.vpp_version),
                        profile = COALESCE(EXCLUDED.profile, runs.profile),
                        config_sha256 = COALESCE(EXCLUDED.config_sha256, runs.config_sha256),
                        assets_sha256 = COALESCE(EXCLUDED.assets_sha256, runs.assets_sha256),
                        decisions_sha256 = COALESCE(EXCLUDED.decisions_sha256, runs.decisions_sha256),
                        intel_metadata_json = COALESCE(EXCLUDED.intel_metadata_json, runs.intel_metadata_json),
                        manifest_digest = COALESCE(EXCLUDED.manifest_digest, runs.manifest_digest),
                        input_files_json = COALESCE(EXCLUDED.input_files_json, runs.input_files_json),
                        baseline_run_id = COALESCE(EXCLUDED.baseline_run_id, runs.baseline_run_id)
                    """,
                    [
                        run_id,
                        ts,
                        vpp_version,
                        profile,
                        config_sha256,
                        assets_sha256,
                        decisions_sha256,
                        intel_json,
                        manifest_digest,
                        files_json,
                        baseline_run_id,
                    ],
                )
    else:
        if has_vex_col:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, created_at_utc, vpp_version, profile,
                    config_sha256, assets_sha256, decisions_sha256, vex_sha256,
                    intel_metadata_json, manifest_digest, input_files_json, baseline_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (run_id) DO NOTHING
                """,
                [
                    run_id,
                    ts,
                    vpp_version,
                    profile,
                    config_sha256,
                    assets_sha256,
                    decisions_sha256,
                    vex_sha_clean,
                    intel_json,
                    manifest_digest,
                    files_json,
                    baseline_run_id,
                ],
            )
        else:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, created_at_utc, vpp_version, profile,
                    config_sha256, assets_sha256, decisions_sha256,
                    intel_metadata_json, manifest_digest, input_files_json, baseline_run_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (run_id) DO NOTHING
                """,
                [
                    run_id,
                    ts,
                    vpp_version,
                    profile,
                    config_sha256,
                    assets_sha256,
                    decisions_sha256,
                    intel_json,
                    manifest_digest,
                    files_json,
                    baseline_run_id,
                ],
            )


def ingest_normalized_batches(
    db: Any,
    run_id: str,
    batches: Iterable[Sequence[Dict[str, Any]]] | Sequence[Dict[str, Any]],
    asset_matcher: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    High-speed columnar ingestion of normalized finding batches into DuckDB.

    Deduplicates findings deterministically per run on:
      - (canonical_asset_id, primary_cve) when CVEs are present (`scoring_track = "cve_threat"`)
      - (canonical_asset_id, nocve_key) when CVEs are absent (`scoring_track = "exposure_weakness"`)

    Preserves all contributing scanner detections in `finding_evidence` and distinct CVEs
    in `finding_cves`. Uses DuckDB Appender (`append_rows`) for high throughput.
    """
    conn = _get_conn(db)

    existing_count = conn.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?", [run_id]).fetchone()[0]
    existing_assets_count = conn.execute("SELECT COUNT(*) FROM assets WHERE run_id = ?", [run_id]).fetchone()[0]
    existing_aliases_count = conn.execute("SELECT COUNT(*) FROM asset_aliases WHERE run_id = ?", [run_id]).fetchone()[0]
    incremental = existing_count > 0

    cve_cache: Dict[str, Optional[str]] = {}
    asset_resolve_cache: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    fid_cache: Dict[Tuple[str, str], str] = {}
    sig_rel_cache: Dict[Tuple[Any, Any], float] = {}
    json_list_cache: Dict[Tuple[Any, ...], str] = {}
    seen_target_tuples: Set[Tuple[Any, ...]] = set()

    # Track assets & aliases
    assets_map: Dict[str, Dict[str, Any]] = {}
    existing_asset_ids: Set[str] = set()
    existing_shadow_asset_ids: Set[str] = set()
    existing_asset_ports: Dict[str, Set[int]] = {}
    shadow_ip_host_to_aid: Dict[Tuple[str, str], str] = {}
    shadow_ip_nameless_aid: Dict[str, str] = {}
    shadow_ip_aids: Dict[str, List[str]] = {}
    shadow_aid_real_host: Dict[str, Optional[str]] = {}
    shadow_aid_has_img: Set[str] = set()
    shadow_cloud_to_aid: Dict[str, str] = {}
    shadow_aid_cloud_arn: Dict[str, str] = {}
    alias_set: Set[Tuple[str, str, str]] = set()
    existing_alias_set: Set[Tuple[str, str, str]] = set()

    matcher_supports_cloud = False
    if asset_matcher is not None:
        try:
            resolve_params = inspect.signature(asset_matcher.resolve).parameters
            matcher_supports_cloud = (
                "cloud_arn" in resolve_params
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in resolve_params.values())
            )
        except (TypeError, ValueError):
            matcher_supports_cloud = False

    def _real_non_ip_host(raw_h: Optional[str]) -> Optional[str]:
        if not raw_h:
            return None
        if normalize_ip_value(raw_h) is not None:
            return None
        nh = normalize_hostname_value(raw_h)
        if not nh or normalize_ip_value(nh) is not None:
            return None
        return nh

    # Track deduplicated findings (keyed by finding_id)
    findings_map: Dict[str, _PendingFinding] = {}
    existing_finding_ids: Set[str] = set()
    existing_finding_cves: Set[Tuple[str, str]] = set()
    ev_next_idx: Dict[str, int] = {}

    if existing_assets_count > 0:
        for row in conn.execute(
            "SELECT asset_id, open_ports_json, inventory_status, ip_address, hostname, image_or_repo "
            "FROM assets WHERE run_id = ? ORDER BY asset_id ASC",
            [run_id],
        ).fetchall():
            aid_ex = row[0]
            existing_asset_ids.add(aid_ex)
            if row[2] == "unmatched_shadow":
                existing_shadow_asset_ids.add(aid_ex)
                if row[5]:
                    shadow_aid_has_img.add(aid_ex)
                elif row[3]:
                    nip_ex = normalize_ip_value(row[3])
                    if nip_ex:
                        real_h_ex = _real_non_ip_host(row[4])
                        shadow_aid_real_host[aid_ex] = real_h_ex
                        shadow_ip_aids.setdefault(nip_ex, []).append(aid_ex)
                        if real_h_ex is not None:
                            shadow_ip_host_to_aid.setdefault((nip_ex, real_h_ex), aid_ex)
                        else:
                            shadow_ip_nameless_aid.setdefault(nip_ex, aid_ex)
            existing_asset_ports[aid_ex] = {
                int(p) for p in _json_loads_safe(row[1], []) if _safe_int(p) is not None
            }
    if existing_aliases_count > 0:
        for row in conn.execute(
            "SELECT asset_id, alias_type, alias_value FROM asset_aliases WHERE run_id = ?",
            [run_id],
        ).fetchall():
            existing_alias_set.add((row[0], row[1], row[2]))
            if row[1] == "cloud_arn" and row[0] in existing_shadow_asset_ids and row[2]:
                carn_ex = str(row[2]).strip().lower()
                shadow_cloud_to_aid.setdefault(carn_ex, row[0])
                shadow_aid_cloud_arn.setdefault(row[0], carn_ex)

    if incremental:
        for row in conn.execute(
            "SELECT finding_id, COALESCE(MAX(evidence_idx), -1) + 1 FROM finding_evidence WHERE run_id = ? GROUP BY finding_id",
            [run_id],
        ).fetchall():
            ev_next_idx[row[0]] = int(row[1])
        for row in conn.execute(
            "SELECT finding_id, cve_id FROM finding_cves WHERE run_id = ?",
            [run_id],
        ).fetchall():
            existing_finding_cves.add((row[0], row[1]))
        for row in conn.execute(
            """
            SELECT finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, ghsa_ids_json,
                   title, description, solution, plugin_output, affected_port, protocol, service_name,
                   location_uri, line_number, package_purl, scanner_severity, scanner_cvss_score,
                   scanner_cvss_vector, detection_mode, signal_reliability, ingestion_confidence,
                   fidelity_tier, source_format, references_json, tags_json, exploit_evidence,
                   is_deduplicated, source_count
            FROM findings WHERE run_id = ?
            """,
            [run_id],
        ).fetchall():
            fid = row[0]
            existing_finding_ids.add(fid)
            pf = _PendingFinding(
                finding_id=fid,
                asset_id=row[1],
                scoring_track=row[2],
                primary_cve=row[3],
                cves=_json_loads_safe(row[4], []),
                cwes=_json_loads_safe(row[5], []),
                ghsa_ids=_json_loads_safe(row[6], []),
                title=row[7],
                description=row[8] or "",
                solution=row[9] or "",
                plugin_output=row[10] or "",
                affected_port=row[11],
                protocol=row[12],
                service_name=row[13],
                location_uri=row[14],
                line_number=row[15],
                package_purl=row[16],
                scanner_severity=row[17],
                scanner_cvss_score=row[18],
                scanner_cvss_vector=row[19],
                detection_mode=row[20],
                signal_reliability=row[21] if row[21] is not None else 0.7,
                ingestion_confidence=row[22] if row[22] is not None else 0.0,
                fidelity_tier=row[23],
                source_format=row[24],
                references=_json_loads_safe(row[25], []),
                tags=_json_loads_safe(row[26], []),
                exploit_evidence=row[27],
                source_count=int(row[29] or 1),
                initial_source_sig=(row[24], None),
            )
            pf.seen_sigs = set()
            findings_map[fid] = pf

    raw_count = 0
    evidence_buffer: List[Tuple[Any, ...]] = []
    evidence_flush_threshold = 25_000

    strict_json_dumps = _strict_json_dumps
    severity_rank = _SEVERITY_RANK

    def _extract_cloud_tuple(rec: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str], Tuple[str, ...]]:
        meta = rec.get("asset_metadata")
        meta_d = meta if isinstance(meta, dict) else {}
        raw_carn = rec.get("cloud_arn") or meta_d.get("cloud_arn")
        raw_cres = rec.get("cloud_resource_id") or meta_d.get("cloud_resource_id")
        raw_cacct = rec.get("cloud_account") or meta_d.get("cloud_account")
        raw_cal = rec.get("cloud_aliases") or meta_d.get("cloud_aliases") or ()
        cal_tuple = tuple(str(x).strip() for x in raw_cal if x is not None and str(x).strip()) if isinstance(raw_cal, (list, tuple)) else ()
        return (
            str(raw_carn).strip() if raw_carn else None,
            str(raw_cres).strip() if raw_cres else None,
            str(raw_cacct).strip() if raw_cacct else None,
            cal_tuple,
        )

    def _resolve_asset(rec: Dict[str, Any]) -> Dict[str, Any]:
        raw_ip = rec.get("ip_address")
        raw_host = rec.get("hostname")
        raw_uri = rec.get("target_uri")
        raw_img = rec.get("image_or_repo")
        raw_explicit_aid = rec.get("asset_id")
        explicit_aid = (str(raw_explicit_aid).strip() if raw_explicit_aid is not None else "") or None
        raw_cloud_arn, raw_cloud_res_id, raw_cloud_acct, raw_cloud_aliases = _extract_cloud_tuple(rec)
        norm_cloud_arn = normalize_cloud_resource_id(raw_cloud_arn) if raw_cloud_arn else None
        cache_key = (
            raw_ip,
            raw_host,
            raw_uri,
            raw_img,
            raw_explicit_aid,
            raw_cloud_arn,
            raw_cloud_res_id,
            raw_cloud_acct,
            raw_cloud_aliases,
        )
        cached = asset_resolve_cache.get(cache_key)
        if cached is not None:
            return cached

        if asset_matcher is not None:
            if matcher_supports_cloud:
                matched = asset_matcher.resolve(
                    ip=raw_ip,
                    hostname=raw_host,
                    target_uri=raw_uri,
                    image_or_repo=raw_img,
                    asset_id=explicit_aid,
                    cloud_arn=raw_cloud_arn,
                    cloud_resource_id=raw_cloud_res_id,
                    cloud_account=raw_cloud_acct,
                    cloud_aliases=raw_cloud_aliases,
                )
            else:
                matched = asset_matcher.resolve(
                    ip=raw_ip,
                    hostname=raw_host,
                    target_uri=raw_uri,
                    image_or_repo=raw_img,
                    asset_id=explicit_aid,
                )
            info = {
                "asset_id": matched.asset_id,
                "canonical_key": matched.canonical_key,
                "hostname": normalize_hostname_value(raw_host),
                "ip_address": normalize_ip_value(raw_ip),
                "target_uri": normalize_target_uri(raw_uri),
                "image_or_repo": normalize_image_or_repo(raw_img),
                "cloud_arn": norm_cloud_arn,
                "cloud_resource_id": raw_cloud_res_id.lower() if raw_cloud_res_id else None,
                "cloud_account": raw_cloud_acct,
                "cloud_aliases": raw_cloud_aliases,
                "declared_criticality": matched.declared_criticality,
                "internet_facing": matched.internet_facing,
                "owner": matched.owner,
                "env_tags": list(matched.env_tags) if getattr(matched, "env_tags", None) else [],
                "tags": dict(matched.tags) if getattr(matched, "tags", None) else {},
                "inventory_status": matched.inventory_status,
                "matched_rule_id": matched.matched_rule_id,
                "rule_aliases": list(getattr(matched, "aliases", ()) or ()),
            }
        else:
            ckey = canonicalize_target_key(
                ip=raw_ip,
                hostname=raw_host,
                target_uri=raw_uri,
                image_or_repo=raw_img,
                explicit_asset_id=explicit_aid,
                cloud_resource_id=norm_cloud_arn,
            )
            aid = explicit_aid or make_asset_id_v2(ckey)
            info = {
                "asset_id": aid,
                "canonical_key": ckey,
                "hostname": normalize_hostname_value(raw_host),
                "ip_address": normalize_ip_value(raw_ip),
                "target_uri": normalize_target_uri(raw_uri),
                "image_or_repo": normalize_image_or_repo(raw_img),
                "cloud_arn": norm_cloud_arn,
                "cloud_resource_id": raw_cloud_res_id.lower() if raw_cloud_res_id else None,
                "cloud_account": raw_cloud_acct,
                "cloud_aliases": raw_cloud_aliases,
                "declared_criticality": None,
                "internet_facing": None,
                "owner": None,
                "env_tags": [],
                "tags": {},
                "inventory_status": "unmatched_shadow",
                "matched_rule_id": None,
                "rule_aliases": [],
            }

        host_ip_norm = normalize_ip_value(raw_host) if raw_host else (
            normalize_ip_value(info["hostname"]) if info["hostname"] else None
        )
        if host_ip_norm is not None:
            info["hostname"] = host_ip_norm

        if explicit_aid is None and info["inventory_status"] == "unmatched_shadow":
            if norm_cloud_arn and norm_cloud_arn in shadow_cloud_to_aid:
                info["asset_id"] = shadow_cloud_to_aid[norm_cloud_arn]
            elif info["ip_address"] and not info["image_or_repo"]:
                nip = info["ip_address"]
                cur_real_host = _real_non_ip_host(raw_host or info["hostname"])
                if cur_real_host is not None:
                    existing_vhost_aid = shadow_ip_host_to_aid.get((nip, cur_real_host))
                    if existing_vhost_aid is not None and existing_vhost_aid not in shadow_aid_has_img:
                        info["asset_id"] = existing_vhost_aid
                    elif nip in shadow_ip_nameless_aid and shadow_ip_nameless_aid[nip] not in shadow_aid_has_img:
                        claimed_aid = shadow_ip_nameless_aid.pop(nip)
                        info["asset_id"] = claimed_aid
                        shadow_aid_real_host[claimed_aid] = cur_real_host
                        shadow_ip_host_to_aid[(nip, cur_real_host)] = claimed_aid
                    else:
                        new_aid = info["asset_id"]
                        shadow_aid_real_host[new_aid] = cur_real_host
                        shadow_ip_host_to_aid[(nip, cur_real_host)] = new_aid
                        if new_aid not in shadow_ip_aids.get(nip, ()):
                            shadow_ip_aids.setdefault(nip, []).append(new_aid)
                else:
                    if nip in shadow_ip_nameless_aid and shadow_ip_nameless_aid[nip] not in shadow_aid_has_img:
                        info["asset_id"] = shadow_ip_nameless_aid[nip]
                    elif len(shadow_ip_aids.get(nip, ())) == 1 and shadow_ip_aids[nip][0] not in shadow_aid_has_img:
                        info["asset_id"] = shadow_ip_aids[nip][0]
                    else:
                        new_aid = info["asset_id"]
                        shadow_ip_nameless_aid[nip] = new_aid
                        shadow_aid_real_host[new_aid] = None
                        if new_aid not in shadow_ip_aids.get(nip, ()):
                            shadow_ip_aids.setdefault(nip, []).append(new_aid)

            if norm_cloud_arn:
                existing_aid_carn = shadow_aid_cloud_arn.get(info["asset_id"])
                if existing_aid_carn is not None and existing_aid_carn != norm_cloud_arn:
                    distinct_ckey = f"cloud={norm_cloud_arn}"
                    info["canonical_key"] = distinct_ckey
                    info["asset_id"] = make_asset_id_v2(distinct_ckey)
                shadow_cloud_to_aid.setdefault(norm_cloud_arn, info["asset_id"])
                shadow_aid_cloud_arn.setdefault(info["asset_id"], norm_cloud_arn)

        asset_resolve_cache[cache_key] = info
        return info

    with _db_transaction(db) as conn:
        ensure_run(conn, run_id)
        with conn.appender("finding_evidence") as ev_appender:
            for batch in _iter_normalized_batches(batches):
                for rec in batch:
                    raw_count += 1
                    rec_get = rec.get
                    raw_ip = rec_get("ip_address")
                    raw_host = rec_get("hostname")
                    raw_uri = rec_get("target_uri")
                    raw_img = rec_get("image_or_repo")
                    explicit_aid = rec_get("asset_id")
                    raw_cloud_arn, raw_cloud_res_id, raw_cloud_acct, raw_cloud_aliases = _extract_cloud_tuple(rec)
                    t_key = (
                        raw_ip,
                        raw_host,
                        raw_uri,
                        raw_img,
                        explicit_aid,
                        raw_cloud_arn,
                        raw_cloud_res_id,
                        raw_cloud_acct,
                        raw_cloud_aliases,
                    )

                    ainfo = asset_resolve_cache.get(t_key)
                    if ainfo is None:
                        ainfo = _resolve_asset(rec)
                    aid = ainfo["asset_id"]

                    raw_aff_port = rec_get("affected_port")
                    aff_port = raw_aff_port if type(raw_aff_port) is int else _safe_int(raw_aff_port)

                    asset_rec = assets_map.get(aid)
                    if asset_rec is None or t_key not in seen_target_tuples:
                        seen_target_tuples.add(t_key)
                        asset_meta = rec_get("asset_metadata") or {}
                        rec_ports = asset_meta.get("open_ports") or ()

                        if asset_rec is None:
                            ports_set: Set[int] = set(existing_asset_ports.get(aid, ()))
                            for p in rec_ports:
                                pi = p if type(p) is int else _safe_int(p)
                                if pi is not None and 0 < pi <= 65535:
                                    ports_set.add(pi)
                            if aff_port is not None and 0 < aff_port <= 65535:
                                ports_set.add(aff_port)

                            env_payload: Dict[str, Any] = {
                                "env": ainfo["env_tags"],
                                "tags": ainfo["tags"],
                            }

                            asset_rec = {
                                "asset_id": aid,
                                "canonical_key": ainfo["canonical_key"],
                                "hostname": ainfo["hostname"] or raw_host,
                                "ip_address": ainfo["ip_address"] or raw_ip,
                                "target_uri": ainfo["target_uri"] or raw_uri,
                                "image_or_repo": ainfo["image_or_repo"] or raw_img,
                                "os": rec_get("os"),
                                "declared_criticality": ainfo["declared_criticality"],
                                "derived_criticality": None,
                                "internet_facing": ainfo["internet_facing"],
                                "owner": ainfo["owner"],
                                "env_tags_payload": env_payload,
                                "inventory_status": ainfo["inventory_status"],
                                "matched_rule_id": ainfo["matched_rule_id"],
                                "open_ports": ports_set,
                            }
                            assets_map[aid] = asset_rec

                            for rule_alias in ainfo["rule_aliases"]:
                                pair = (aid, "rule_alias", str(rule_alias))
                                if pair not in existing_alias_set:
                                    alias_set.add(pair)
                        else:
                            cand_host = ainfo["hostname"] or raw_host
                            if cand_host and (
                                not asset_rec["hostname"]
                                or (
                                    normalize_ip_value(asset_rec["hostname"]) is not None
                                    and normalize_ip_value(cand_host) is None
                                )
                            ):
                                asset_rec["hostname"] = cand_host
                            if not asset_rec["ip_address"] and (ainfo["ip_address"] or raw_ip):
                                asset_rec["ip_address"] = ainfo["ip_address"] or raw_ip
                            if not asset_rec["target_uri"] and (ainfo["target_uri"] or raw_uri):
                                asset_rec["target_uri"] = ainfo["target_uri"] or raw_uri
                            if not asset_rec["image_or_repo"] and (ainfo["image_or_repo"] or raw_img):
                                asset_rec["image_or_repo"] = ainfo["image_or_repo"] or raw_img
                            if not asset_rec["os"] and rec_get("os"):
                                asset_rec["os"] = rec_get("os")
                            ports_set = asset_rec["open_ports"]
                            for p in rec_ports:
                                pi = p if type(p) is int else _safe_int(p)
                                if pi is not None and 0 < pi <= 65535:
                                    ports_set.add(pi)
                            if aff_port is not None and 0 < aff_port <= 65535:
                                ports_set.add(aff_port)

                        if ainfo["ip_address"]:
                            ip_alias = (aid, "ip", ainfo["ip_address"])
                            if ip_alias not in existing_alias_set:
                                alias_set.add(ip_alias)
                        if ainfo["hostname"]:
                            host_alias = (aid, "hostname", ainfo["hostname"])
                            if host_alias not in existing_alias_set:
                                alias_set.add(host_alias)
                        if ainfo["target_uri"]:
                            uri_alias = (aid, "target_uri", ainfo["target_uri"])
                            if uri_alias not in existing_alias_set:
                                alias_set.add(uri_alias)
                        if ainfo["image_or_repo"]:
                            img_alias = (aid, "image_or_repo", ainfo["image_or_repo"])
                            if img_alias not in existing_alias_set:
                                alias_set.add(img_alias)
                        if ainfo.get("cloud_arn"):
                            carn_alias = (aid, "cloud_arn", ainfo["cloud_arn"])
                            if carn_alias not in existing_alias_set:
                                alias_set.add(carn_alias)
                        if ainfo.get("cloud_resource_id"):
                            cres_alias = (aid, "cloud_resource_id", ainfo["cloud_resource_id"])
                            if cres_alias not in existing_alias_set:
                                alias_set.add(cres_alias)
                        if ainfo.get("cloud_account"):
                            cacct_alias = (aid, "cloud_account", ainfo["cloud_account"])
                            if cacct_alias not in existing_alias_set:
                                alias_set.add(cacct_alias)
                        for extra_ca in ainfo.get("cloud_aliases") or ():
                            norm_extra = normalize_cloud_resource_id(extra_ca) or str(extra_ca).strip().lower()
                            if (
                                norm_extra
                                and norm_extra != ainfo.get("cloud_arn")
                                and norm_extra != ainfo.get("cloud_resource_id")
                            ):
                                ca_pair = (aid, "cloud_alias", norm_extra)
                                if ca_pair not in existing_alias_set:
                                    alias_set.add(ca_pair)
                    elif aff_port is not None and 0 < aff_port <= 65535:
                        asset_rec["open_ports"].add(aff_port)

                    raw_cves = rec_get("cves")
                    explicit_pcve = rec_get("primary_cve")
                    if (
                        not explicit_pcve
                        and type(raw_cves) is list
                        and len(raw_cves) == 1
                        and type(raw_cves[0]) is str
                    ):
                        c0 = raw_cves[0]
                        norm_c0 = cve_cache.get(c0, "__MISS__")
                        if norm_c0 == "__MISS__":
                            c0_s = c0.strip()
                            norm_c0 = c0_s.upper() if _CVE_RE.match(c0_s) else None
                            cve_cache[c0] = norm_c0
                        if norm_c0 is not None:
                            clean_cves = [norm_c0]
                            primary_cve: Optional[str] = norm_c0
                        else:
                            clean_cves = []
                            primary_cve = None
                    elif not raw_cves and not explicit_pcve:
                        clean_cves = []
                        primary_cve = None
                    else:
                        clean_cves = _extract_clean_cves(raw_cves, cve_cache)
                        primary_cve = None
                        if explicit_pcve:
                            ep_list = _extract_clean_cves([explicit_pcve], cve_cache)
                            if ep_list:
                                primary_cve = ep_list[0]
                                if primary_cve not in clean_cves:
                                    clean_cves.insert(0, primary_cve)
                        if primary_cve is None and clean_cves:
                            primary_cve = clean_cves[0] if len(clean_cves) == 1 else sorted(clean_cves)[0]

                    scanner_sig = rec_get("scanner_sig") or ""
                    if type(scanner_sig) is not str:
                        scanner_sig = str(scanner_sig)
                    scanner_sig = scanner_sig.strip()

                    raw_title = rec_get("title")
                    title = raw_title.strip() if type(raw_title) is str and raw_title.strip() else (str(raw_title or scanner_sig or "Untitled Finding").strip())

                    raw_proto = rec_get("protocol")
                    proto = raw_proto.strip().lower() if type(raw_proto) is str and raw_proto.strip() else None
                    loc_uri = rec_get("location_uri")
                    raw_line = rec_get("line_number")
                    line_num = raw_line if type(raw_line) is int else _safe_int(raw_line)
                    purl = rec_get("package_purl")

                    if primary_cve is not None:
                        scoring_track = "cve_threat"
                        fid_key = (aid, primary_cve)
                        fid = fid_cache.get(fid_key)
                        if fid is None:
                            fid = make_finding_id_v2(aid, f"cve={primary_cve}")
                            if len(fid_cache) < 250_000:
                                fid_cache[fid_key] = fid
                    else:
                        scoring_track = "exposure_weakness"
                        loc_part = str(loc_uri or raw_uri or "").strip()
                        sig_part = scanner_sig.lower()
                        norm_title = " ".join(title.lower().split())[:120]
                        dedup_key = (
                            f"nocve|sig={sig_part}|svc={proto or '-'}:{aff_port if aff_port is not None else '-'}|"
                            f"loc={loc_part}|line={line_num if line_num is not None else '-'}|"
                            f"purl={purl or '-'}|title={norm_title}"
                        )
                        fid = make_finding_id_v2(aid, dedup_key)

                    ev_idx = ev_next_idx.get(fid, 0)
                    ev_next_idx[fid] = ev_idx + 1

                    source_fmt = rec_get("source_format")
                    raw_sev = rec_get("severity")
                    raw_cvss_in = rec_get("scanner_cvss_score")
                    raw_cvss = (
                        raw_cvss_in
                        if (type(raw_cvss_in) is float and math.isfinite(raw_cvss_in))
                        else _safe_float(raw_cvss_in)
                    )
                    raw_loc = (
                        rec_get("raw_location")
                        or loc_uri
                        or raw_uri
                        or (f"{proto or 'tcp'}:{aff_port}" if aff_port is not None else None)
                    )
                    ev_excerpt = rec_get("raw_evidence_excerpt")
                    if ev_excerpt is None:
                        ev_excerpt = (rec_get("plugin_output") or "")[:512]
                    elif type(ev_excerpt) is not str:
                        ev_excerpt = str(ev_excerpt)

                    evidence_buffer.append(
                        (
                            run_id,
                            fid,
                            ev_idx,
                            source_fmt,
                            scanner_sig,
                            raw_sev,
                            raw_cvss,
                            raw_loc,
                            ev_excerpt,
                        )
                    )
                    if len(evidence_buffer) >= evidence_flush_threshold:
                        ev_appender.append_rows(evidence_buffer)
                        evidence_buffer.clear()

                    raw_ing = rec_get("ingestion_confidence")
                    ing_conf = (
                        raw_ing
                        if (type(raw_ing) is float and math.isfinite(raw_ing))
                        else _safe_float(raw_ing)
                    )
                    det_mode = rec_get("detection_mode")
                    raw_sig_rel = rec_get("signal_reliability")
                    sig_rel: Optional[float] = None
                    if raw_sig_rel is not None:
                        sig_rel = (
                            raw_sig_rel
                            if (type(raw_sig_rel) is float and math.isfinite(raw_sig_rel))
                            else _safe_float(raw_sig_rel)
                        )
                    if sig_rel is None:
                        sr_key = (det_mode, ing_conf)
                        sig_rel = sig_rel_cache.get(sr_key)
                        if sig_rel is None:
                            sig_rel = _default_signal_reliability(det_mode, ing_conf)
                            sig_rel_cache[sr_key] = sig_rel

                    raw_exp = rec_get("exploit_evidence")
                    exp_ev = raw_exp if (raw_exp is None or type(raw_exp) is bool) else _safe_bool(raw_exp)

                    existing_f = findings_map.get(fid)
                    if existing_f is None:
                        raw_cwes = rec_get("cwes")
                        raw_ghsa = rec_get("ghsa_ids")
                        raw_refs = rec_get("references")
                        raw_tags = rec_get("tags")
                        findings_map[fid] = _PendingFinding(
                            finding_id=fid,
                            asset_id=aid,
                            scoring_track=scoring_track,
                            primary_cve=primary_cve,
                            cves=clean_cves,
                            cwes=_merge_unique_strs([], raw_cwes) if raw_cwes else [],
                            ghsa_ids=_merge_unique_strs([], raw_ghsa) if raw_ghsa else [],
                            title=title,
                            description=rec_get("description") or "",
                            solution=rec_get("solution") or "",
                            plugin_output=rec_get("plugin_output") or "",
                            affected_port=aff_port,
                            protocol=proto,
                            service_name=rec_get("service_name"),
                            location_uri=loc_uri,
                            line_number=line_num,
                            package_purl=purl,
                            scanner_severity=raw_sev,
                            scanner_cvss_score=raw_cvss,
                            scanner_cvss_vector=rec_get("scanner_cvss_vector"),
                            detection_mode=det_mode,
                            signal_reliability=sig_rel,
                            ingestion_confidence=ing_conf if ing_conf is not None else 0.0,
                            fidelity_tier=rec_get("fidelity_tier"),
                            source_format=source_fmt,
                            references=_merge_unique_strs([], raw_refs) if raw_refs else [],
                            tags=_merge_unique_strs([], raw_tags) if raw_tags else [],
                            exploit_evidence=exp_ev,
                            source_count=1,
                            initial_source_sig=(source_fmt, scanner_sig),
                        )
                    else:
                        existing_f.source_count += 1
                        if len(clean_cves) > 1 or (clean_cves and clean_cves[0] not in existing_f.cves):
                            existing_f.cves = _merge_unique_strs(existing_f.cves, clean_cves)

                        raw_cwes = rec_get("cwes")
                        if raw_cwes:
                            existing_f.cwes = _merge_unique_strs(existing_f.cwes, raw_cwes)
                        raw_ghsa = rec_get("ghsa_ids")
                        if raw_ghsa:
                            existing_f.ghsa_ids = _merge_unique_strs(existing_f.ghsa_ids, raw_ghsa)
                        raw_refs = rec_get("references")
                        if raw_refs:
                            existing_f.references = _merge_unique_strs(existing_f.references, raw_refs)
                        raw_tags = rec_get("tags")
                        if raw_tags:
                            existing_f.tags = _merge_unique_strs(existing_f.tags, raw_tags)

                        if exp_ev is True:
                            existing_f.exploit_evidence = True
                        elif exp_ev is False and existing_f.exploit_evidence is None:
                            existing_f.exploit_evidence = False

                        # Prefer richer signal detection for primary display metadata
                        cur_score = (
                            float(existing_f.signal_reliability or 0.0),
                            float(existing_f.ingestion_confidence or 0.0),
                            severity_rank.get(str(existing_f.scanner_severity or "").lower(), 0),
                        )
                        new_score = (
                            float(sig_rel or 0.0),
                            float(ing_conf or 0.0),
                            severity_rank.get(str(raw_sev or "").lower(), 0),
                        )
                        if new_score > cur_score:
                            existing_f.title = title or existing_f.title
                            existing_f.scanner_severity = raw_sev or existing_f.scanner_severity
                            existing_f.detection_mode = det_mode or existing_f.detection_mode
                            existing_f.signal_reliability = sig_rel
                            existing_f.ingestion_confidence = ing_conf if ing_conf is not None else existing_f.ingestion_confidence
                            existing_f.fidelity_tier = rec_get("fidelity_tier") or existing_f.fidelity_tier
                            existing_f.source_format = source_fmt or existing_f.source_format
                            if rec_get("description"):
                                existing_f.description = str(rec_get("description"))
                            if rec_get("solution"):
                                existing_f.solution = str(rec_get("solution"))
                            if rec_get("plugin_output"):
                                existing_f.plugin_output = str(rec_get("plugin_output"))
                            if aff_port is not None:
                                existing_f.affected_port = aff_port
                            if proto:
                                existing_f.protocol = proto
                            if rec_get("service_name"):
                                existing_f.service_name = rec_get("service_name")
                            if loc_uri:
                                existing_f.location_uri = loc_uri
                            if line_num is not None:
                                existing_f.line_number = line_num
                            if purl:
                                existing_f.package_purl = purl
                            if raw_cvss is not None:
                                existing_f.scanner_cvss_score = raw_cvss
                            if rec_get("scanner_cvss_vector"):
                                existing_f.scanner_cvss_vector = rec_get("scanner_cvss_vector")

                        if not existing_f.description and rec_get("description"):
                            existing_f.description = str(rec_get("description"))
                        if not existing_f.solution and rec_get("solution"):
                            existing_f.solution = str(rec_get("solution"))
                        if not existing_f.plugin_output and rec_get("plugin_output"):
                            existing_f.plugin_output = str(rec_get("plugin_output"))
                        if existing_f.affected_port is None and aff_port is not None:
                            existing_f.affected_port = aff_port
                        if not existing_f.protocol and proto:
                            existing_f.protocol = proto
                        if not existing_f.service_name and rec_get("service_name"):
                            existing_f.service_name = rec_get("service_name")
                        if not existing_f.location_uri and loc_uri:
                            existing_f.location_uri = loc_uri
                        if existing_f.line_number is None and line_num is not None:
                            existing_f.line_number = line_num
                        if not existing_f.package_purl and purl:
                            existing_f.package_purl = purl
                        if existing_f.scanner_cvss_score is None and raw_cvss is not None:
                            existing_f.scanner_cvss_score = raw_cvss
                        if not existing_f.scanner_cvss_vector and rec_get("scanner_cvss_vector"):
                            existing_f.scanner_cvss_vector = rec_get("scanner_cvss_vector")

            if evidence_buffer:
                ev_appender.append_rows(evidence_buffer)
                evidence_buffer.clear()

        ev_next_idx.clear()

        # Prepare bulk tuples for assets, asset_aliases, findings, finding_cves
        new_asset_rows: List[Tuple[Any, ...]] = []
        update_asset_rows: List[Tuple[Any, ...]] = []
        for aid, a in assets_map.items():
            ports_json = strict_json_dumps(sorted(a["open_ports"])) if a["open_ports"] else "[]"
            env_tags_json = strict_json_dumps(a["env_tags_payload"], sort_keys=True)
            row_tuple = (
                run_id,
                aid,
                a["canonical_key"],
                a["hostname"],
                a["ip_address"],
                a["target_uri"],
                a["image_or_repo"],
                a["os"],
                a["declared_criticality"],
                a["derived_criticality"],
                a["internet_facing"],
                a["owner"],
                env_tags_json,
                a["inventory_status"],
                a["matched_rule_id"],
                ports_json,
            )
            if aid in existing_asset_ids:
                update_asset_rows.append(row_tuple)
            else:
                new_asset_rows.append(row_tuple)

        if new_asset_rows:
            with conn.appender("assets") as asset_app:
                asset_app.append_rows(new_asset_rows)

        if update_asset_rows:
            conn.execute(
                """
                CREATE TEMP TABLE _stg_assets (
                    run_id VARCHAR, asset_id VARCHAR, canonical_key VARCHAR, hostname VARCHAR,
                    ip_address VARCHAR, target_uri VARCHAR, image_or_repo VARCHAR, os VARCHAR,
                    declared_criticality VARCHAR, derived_criticality VARCHAR, internet_facing BOOLEAN,
                    owner VARCHAR, env_tags_json VARCHAR, inventory_status VARCHAR,
                    matched_rule_id VARCHAR, open_ports_json VARCHAR
                )
                """
            )
            with conn.appender("_stg_assets") as stg_a_app:
                stg_a_app.append_rows(update_asset_rows)
            conn.execute(
                """
                INSERT INTO assets
                SELECT * FROM _stg_assets
                ON CONFLICT (run_id, asset_id) DO UPDATE SET
                    hostname = COALESCE(
                        NULLIF(assets.hostname, assets.ip_address),
                        NULLIF(EXCLUDED.hostname, EXCLUDED.ip_address),
                        assets.hostname,
                        EXCLUDED.hostname
                    ),
                    ip_address = COALESCE(assets.ip_address, EXCLUDED.ip_address),
                    target_uri = COALESCE(assets.target_uri, EXCLUDED.target_uri),
                    image_or_repo = COALESCE(assets.image_or_repo, EXCLUDED.image_or_repo),
                    os = COALESCE(assets.os, EXCLUDED.os),
                    open_ports_json = EXCLUDED.open_ports_json
                """
            )
            conn.execute("DROP TABLE _stg_assets")

        new_aliases = alias_set - existing_alias_set
        if new_aliases:
            alias_rows = [(run_id, aid, atype, aval) for (aid, atype, aval) in sorted(new_aliases)]
            with conn.appender("asset_aliases") as alias_app:
                alias_app.append_rows(alias_rows)

        update_finding_rows: List[Tuple[Any, ...]] = []
        dedup_count = 0
        cve_links_count = 0
        all_asset_ids = existing_asset_ids | set(assets_map.keys())
        assets_count = len(all_asset_ids)
        shadow_asset_ids = (
            existing_shadow_asset_ids
            - {aid for aid, a in assets_map.items() if a["inventory_status"] != "unmatched_shadow"}
        ) | {aid for aid, a in assets_map.items() if a["inventory_status"] == "unmatched_shadow"}
        shadow_count = len(shadow_asset_ids)
        unique_findings_count = len(findings_map)
        assets_map.clear()
        fid_cache.clear()
        asset_resolve_cache.clear()
        seen_target_tuples.clear()

        finding_buf: List[Tuple[Any, ...]] = []
        with conn.appender("findings") as f_app:
            for fid, f in findings_map.items():
                src_cnt = int(f.source_count)
                is_dedup = src_cnt > 1
                if is_dedup:
                    dedup_count += 1

                row_tuple = (
                    run_id,
                    fid,
                    f.asset_id,
                    f.scoring_track,
                    f.primary_cve,
                    _json_dumps_list(f.cves, json_list_cache),
                    _json_dumps_list(f.cwes, json_list_cache),
                    _json_dumps_list(f.ghsa_ids, json_list_cache),
                    f.title,
                    f.description,
                    f.solution,
                    f.plugin_output,
                    f.affected_port,
                    f.protocol,
                    f.service_name,
                    f.location_uri,
                    f.line_number,
                    f.package_purl,
                    f.scanner_severity,
                    f.scanner_cvss_score,
                    f.scanner_cvss_vector,
                    f.detection_mode,
                    f.signal_reliability,
                    f.ingestion_confidence,
                    f.fidelity_tier,
                    f.source_format,
                    _json_dumps_list(f.references, json_list_cache),
                    _json_dumps_list(f.tags, json_list_cache),
                    f.exploit_evidence,
                    is_dedup,
                    src_cnt,
                )
                if incremental and fid in existing_finding_ids:
                    update_finding_rows.append(row_tuple)
                else:
                    finding_buf.append(row_tuple)
                    if len(finding_buf) >= 25_000:
                        f_app.append_rows(finding_buf)
                        finding_buf.clear()
            if finding_buf:
                f_app.append_rows(finding_buf)
                finding_buf.clear()

        if update_finding_rows:
            conn.execute(
                """
                CREATE TEMP TABLE _stg_findings (
                    run_id VARCHAR, finding_id VARCHAR, asset_id VARCHAR, scoring_track VARCHAR,
                    primary_cve VARCHAR, cves_json VARCHAR, cwes_json VARCHAR, ghsa_ids_json VARCHAR,
                    title VARCHAR, description VARCHAR, solution VARCHAR, plugin_output VARCHAR,
                    affected_port INTEGER, protocol VARCHAR, service_name VARCHAR, location_uri VARCHAR,
                    line_number INTEGER, package_purl VARCHAR, scanner_severity VARCHAR,
                    scanner_cvss_score DOUBLE, scanner_cvss_vector VARCHAR, detection_mode VARCHAR,
                    signal_reliability DOUBLE, ingestion_confidence DOUBLE, fidelity_tier VARCHAR,
                    source_format VARCHAR, references_json VARCHAR, tags_json VARCHAR,
                    exploit_evidence BOOLEAN, is_deduplicated BOOLEAN, source_count INTEGER
                )
                """
            )
            with conn.appender("_stg_findings") as stg_f_app:
                for off in range(0, len(update_finding_rows), 25_000):
                    stg_f_app.append_rows(update_finding_rows[off : off + 25_000])
            conn.execute(
                """
                INSERT INTO findings
                SELECT * FROM _stg_findings
                ON CONFLICT (run_id, finding_id) DO UPDATE SET
                    cves_json = EXCLUDED.cves_json,
                    cwes_json = EXCLUDED.cwes_json,
                    ghsa_ids_json = EXCLUDED.ghsa_ids_json,
                    title = EXCLUDED.title,
                    description = EXCLUDED.description,
                    solution = EXCLUDED.solution,
                    plugin_output = EXCLUDED.plugin_output,
                    affected_port = EXCLUDED.affected_port,
                    protocol = EXCLUDED.protocol,
                    service_name = EXCLUDED.service_name,
                    location_uri = EXCLUDED.location_uri,
                    line_number = EXCLUDED.line_number,
                    package_purl = EXCLUDED.package_purl,
                    scanner_severity = EXCLUDED.scanner_severity,
                    scanner_cvss_score = EXCLUDED.scanner_cvss_score,
                    scanner_cvss_vector = EXCLUDED.scanner_cvss_vector,
                    detection_mode = EXCLUDED.detection_mode,
                    signal_reliability = EXCLUDED.signal_reliability,
                    ingestion_confidence = EXCLUDED.ingestion_confidence,
                    fidelity_tier = EXCLUDED.fidelity_tier,
                    source_format = EXCLUDED.source_format,
                    references_json = EXCLUDED.references_json,
                    tags_json = EXCLUDED.tags_json,
                    exploit_evidence = EXCLUDED.exploit_evidence,
                    is_deduplicated = EXCLUDED.is_deduplicated,
                    source_count = EXCLUDED.source_count
                """
            )
            conn.execute("DROP TABLE _stg_findings")
            update_finding_rows.clear()

        cve_buf: List[Tuple[str, str, str]] = []
        with conn.appender("finding_cves") as fc_app:
            if incremental:
                for fid, f in findings_map.items():
                    for cve_id in f.cves:
                        cve_norm = str(cve_id).strip().upper()
                        if not cve_norm:
                            continue
                        pair = (fid, cve_norm)
                        if pair not in existing_finding_cves:
                            existing_finding_cves.add(pair)
                            cve_buf.append((run_id, fid, cve_norm))
                            cve_links_count += 1
                            if len(cve_buf) >= 25_000:
                                fc_app.append_rows(cve_buf)
                                cve_buf.clear()
            else:
                for fid, f in findings_map.items():
                    f_cves = f.cves
                    if len(f_cves) == 1:
                        cve_norm = str(f_cves[0]).strip().upper()
                        if cve_norm:
                            cve_buf.append((run_id, fid, cve_norm))
                            cve_links_count += 1
                    elif f_cves:
                        seen_cves: Set[str] = set()
                        for cve_id in f_cves:
                            cve_norm = str(cve_id).strip().upper()
                            if cve_norm and cve_norm not in seen_cves:
                                seen_cves.add(cve_norm)
                                cve_buf.append((run_id, fid, cve_norm))
                                cve_links_count += 1
                    if len(cve_buf) >= 25_000:
                        fc_app.append_rows(cve_buf)
                        cve_buf.clear()
            if cve_buf:
                fc_app.append_rows(cve_buf)
                cve_buf.clear()

        existing_finding_cves.clear()
        findings_map.clear()
        json_list_cache.clear()

    return {
        "run_id": run_id,
        "assets_ingested": assets_count,
        "shadow_assets": shadow_count,
        "raw_findings_ingested": raw_count,
        "unique_findings_ingested": unique_findings_count,
        "deduplicated_findings": dedup_count,
        "cve_links_ingested": cve_links_count,
    }


def upsert_enrichment_snapshots(db: Any, run_id: str, snapshots: Sequence[Dict[str, Any]]) -> int:
    """Bulk upsert CVE enrichment snapshots for a run (with explicit v2.1/v2.2 column mapping)."""
    if not snapshots:
        return 0
    conn = _get_conn(db)
    ensure_v21_schema(conn)
    ensure_run(conn, run_id)
    dedup_rows: Dict[Tuple[str, str], Tuple[Any, ...]] = {}
    for s in snapshots:
        cve_key = str(s["cve_id"]).upper()
        reasons_json = _serialize_json_field(s, "pre_kev_reasons", "pre_kev_reasons_json", default=[])
        dedup_rows[(run_id, cve_key)] = (
            run_id,
            cve_key,
            _safe_float(s.get("cvss_score")),
            s.get("cvss_vector"),
            s.get("cvss_version"),
            s.get("cvss_provenance"),
            _safe_float(s.get("epss_score")),
            _safe_float(s.get("epss_percentile")),
            s.get("epss_model_version"),
            s.get("epss_date"),
            _safe_bool(s.get("in_kev")),
            s.get("kev_date_added"),
            s.get("kev_due_date"),
            s.get("kev_ransomware"),
            s.get("kev_required_action"),
            _safe_bool(s.get("verified_exploit")),
            _safe_bool(s.get("heuristic_exploit_mention")),
            _serialize_json_field(s, "exploit_refs", "exploit_refs_json", default=[]),
            _serialize_json_field(s, "ghsa_ids", "ghsa_ids_json", default=[]),
            _serialize_json_field(s, "osv_ids", "osv_ids_json", default=[]),
            _safe_float(s.get("enrichment_confidence")),
            _serialize_json_field(s, "sources", "sources_json", default=[]),
            _safe_float(s.get("epss_delta_7d")),
            _safe_float(s.get("epss_delta_30d")),
            _safe_float(s.get("epss_slope")),
            _safe_float(s.get("pre_kev_score")),
            _safe_bool(s.get("pre_kev_flag")),
            reasons_json,
            bool(_safe_bool(s.get("in_vulncheck_kev"))),
            bool(_safe_bool(s.get("vulncheck_ransomware"))),
            _normalize_euvd_id(s.get("euvd_id")),
            bool(_safe_bool(s.get("euvd_exploited"))),
            _safe_euvd_score(s.get("euvd_score")),
        )
    rows = list(dedup_rows.values())
    with _db_transaction(db) as conn:
        conn.execute(
            """
            CREATE TEMP TABLE _stg_enrich (
                run_id VARCHAR, cve_id VARCHAR, cvss_score DOUBLE, cvss_vector VARCHAR,
                cvss_version VARCHAR, cvss_provenance VARCHAR, epss_score DOUBLE,
                epss_percentile DOUBLE, epss_model_version VARCHAR, epss_date VARCHAR,
                in_kev BOOLEAN, kev_date_added VARCHAR, kev_due_date VARCHAR,
                kev_ransomware VARCHAR, kev_required_action VARCHAR, verified_exploit BOOLEAN,
                heuristic_exploit_mention BOOLEAN, exploit_refs_json VARCHAR, ghsa_ids_json VARCHAR,
                osv_ids_json VARCHAR, enrichment_confidence DOUBLE, sources_json VARCHAR,
                epss_delta_7d DOUBLE, epss_delta_30d DOUBLE, epss_slope DOUBLE,
                pre_kev_score DOUBLE, pre_kev_flag BOOLEAN, pre_kev_reasons_json VARCHAR,
                in_vulncheck_kev BOOLEAN, vulncheck_ransomware BOOLEAN, euvd_id VARCHAR,
                euvd_exploited BOOLEAN, euvd_score DOUBLE
            )
            """
        )
        with conn.appender("_stg_enrich") as app:
            app.append_rows(rows)
        conn.execute(
            """
            INSERT INTO enrichment_snapshots (
                run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
                epss_score, epss_percentile, epss_model_version, epss_date, in_kev,
                kev_date_added, kev_due_date, kev_ransomware, kev_required_action,
                verified_exploit, heuristic_exploit_mention, exploit_refs_json,
                ghsa_ids_json, osv_ids_json, enrichment_confidence, sources_json,
                epss_delta_7d, epss_delta_30d, epss_slope, pre_kev_score,
                pre_kev_flag, pre_kev_reasons_json,
                in_vulncheck_kev, vulncheck_ransomware, euvd_id, euvd_exploited, euvd_score
            )
            SELECT
                run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
                epss_score, epss_percentile, epss_model_version, epss_date, in_kev,
                kev_date_added, kev_due_date, kev_ransomware, kev_required_action,
                verified_exploit, heuristic_exploit_mention, exploit_refs_json,
                ghsa_ids_json, osv_ids_json, enrichment_confidence, sources_json,
                epss_delta_7d, epss_delta_30d, epss_slope, pre_kev_score,
                pre_kev_flag, pre_kev_reasons_json,
                in_vulncheck_kev, vulncheck_ransomware, euvd_id, euvd_exploited, euvd_score
            FROM _stg_enrich
            ON CONFLICT (run_id, cve_id) DO UPDATE SET
                cvss_score = EXCLUDED.cvss_score,
                cvss_vector = EXCLUDED.cvss_vector,
                cvss_version = EXCLUDED.cvss_version,
                cvss_provenance = EXCLUDED.cvss_provenance,
                epss_score = EXCLUDED.epss_score,
                epss_percentile = EXCLUDED.epss_percentile,
                epss_model_version = EXCLUDED.epss_model_version,
                epss_date = EXCLUDED.epss_date,
                in_kev = EXCLUDED.in_kev,
                kev_date_added = EXCLUDED.kev_date_added,
                kev_due_date = EXCLUDED.kev_due_date,
                kev_ransomware = EXCLUDED.kev_ransomware,
                kev_required_action = EXCLUDED.kev_required_action,
                verified_exploit = EXCLUDED.verified_exploit,
                heuristic_exploit_mention = EXCLUDED.heuristic_exploit_mention,
                exploit_refs_json = EXCLUDED.exploit_refs_json,
                ghsa_ids_json = EXCLUDED.ghsa_ids_json,
                osv_ids_json = EXCLUDED.osv_ids_json,
                enrichment_confidence = EXCLUDED.enrichment_confidence,
                sources_json = EXCLUDED.sources_json,
                epss_delta_7d = EXCLUDED.epss_delta_7d,
                epss_delta_30d = EXCLUDED.epss_delta_30d,
                epss_slope = EXCLUDED.epss_slope,
                pre_kev_score = EXCLUDED.pre_kev_score,
                pre_kev_flag = EXCLUDED.pre_kev_flag,
                pre_kev_reasons_json = EXCLUDED.pre_kev_reasons_json,
                in_vulncheck_kev = EXCLUDED.in_vulncheck_kev,
                vulncheck_ransomware = EXCLUDED.vulncheck_ransomware,
                euvd_id = EXCLUDED.euvd_id,
                euvd_exploited = EXCLUDED.euvd_exploited,
                euvd_score = EXCLUDED.euvd_score
            """
        )
        conn.execute("DROP TABLE _stg_enrich")
    return len(rows)


def upsert_aci_signals(db: Any, run_id: str, signals: Sequence[Dict[str, Any]]) -> int:
    """Bulk upsert ACI signals for a run (with explicit v2.1 ML column mapping)."""
    if not signals:
        return 0
    conn = _get_conn(db)
    ensure_v21_schema(conn)
    dedup_rows: Dict[Tuple[str, Any], Tuple[Any, ...]] = {}
    for s in signals:
        ml_caps_json = _serialize_json_field(s, "ml_capabilities", "ml_capabilities_json", default={})
        ml_attr_json = _serialize_json_field(s, "ml_attributions", "ml_attributions_json", default=[])
        fid = s["finding_id"]
        dedup_rows[(run_id, fid)] = (
            run_id,
            fid,
            s["asset_id"],
            _serialize_json_field(s, "capabilities", "capabilities_json", default=[]),
            _serialize_json_field(s, "chains", "chains_json", default=[]),
            _serialize_json_field(s, "matched_tokens", "matched_tokens_json", default=[]),
            _safe_float(s.get("confidence")),
            _safe_float(s.get("uplift_score")),
            ml_caps_json,
            ml_attr_json,
            _safe_float(s.get("ml_confidence")),
            s.get("ml_model_id"),
        )
    rows = list(dedup_rows.values())
    with _db_transaction(db) as conn:
        conn.execute(
            """
            CREATE TEMP TABLE _stg_aci (
                run_id VARCHAR, finding_id VARCHAR, asset_id VARCHAR,
                capabilities_json VARCHAR, chains_json VARCHAR, matched_tokens_json VARCHAR,
                confidence DOUBLE, uplift_score DOUBLE,
                ml_capabilities_json VARCHAR, ml_attributions_json VARCHAR,
                ml_confidence DOUBLE, ml_model_id VARCHAR
            )
            """
        )
        with conn.appender("_stg_aci") as app:
            app.append_rows(rows)
        conn.execute(
            """
            INSERT INTO aci_signals (
                run_id, finding_id, asset_id, capabilities_json, chains_json,
                matched_tokens_json, confidence, uplift_score,
                ml_capabilities_json, ml_attributions_json, ml_confidence, ml_model_id
            )
            SELECT
                run_id, finding_id, asset_id, capabilities_json, chains_json,
                matched_tokens_json, confidence, uplift_score,
                ml_capabilities_json, ml_attributions_json, ml_confidence, ml_model_id
            FROM _stg_aci
            ON CONFLICT (run_id, finding_id) DO UPDATE SET
                asset_id = EXCLUDED.asset_id,
                capabilities_json = EXCLUDED.capabilities_json,
                chains_json = EXCLUDED.chains_json,
                matched_tokens_json = EXCLUDED.matched_tokens_json,
                confidence = EXCLUDED.confidence,
                uplift_score = EXCLUDED.uplift_score,
                ml_capabilities_json = EXCLUDED.ml_capabilities_json,
                ml_attributions_json = EXCLUDED.ml_attributions_json,
                ml_confidence = EXCLUDED.ml_confidence,
                ml_model_id = EXCLUDED.ml_model_id
            """
        )
        conn.execute("DROP TABLE _stg_aci")
    return len(rows)


def upsert_scores(db: Any, run_id: str, scores: Sequence[Dict[str, Any]]) -> int:
    """Bulk upsert finding scores for a run."""
    if not scores:
        return 0
    conn = _get_conn(db)
    dedup_rows: Dict[Tuple[str, Any], Tuple[Any, ...]] = {}
    for s in scores:
        fid = s["finding_id"]
        dedup_rows[(run_id, fid)] = (
            run_id,
            fid,
            s["asset_id"],
            s.get("scoring_track") or "cve_threat",
            _safe_float(s.get("raw_risk_score")),
            _safe_float(s.get("operational_score")),
            s.get("risk_band"),
            _serialize_json_field(s, "score_trace", "score_trace_json", default={}, sort_keys=True),
        )
    rows = list(dedup_rows.values())
    with _db_transaction(db) as conn:
        conn.execute(
            """
            CREATE TEMP TABLE _stg_scores (
                run_id VARCHAR, finding_id VARCHAR, asset_id VARCHAR,
                scoring_track VARCHAR, raw_risk_score DOUBLE, operational_score DOUBLE,
                risk_band VARCHAR, score_trace_json VARCHAR
            )
            """
        )
        with conn.appender("_stg_scores") as app:
            app.append_rows(rows)
        conn.execute(
            """
            INSERT INTO scores
            SELECT * FROM _stg_scores
            ON CONFLICT (run_id, finding_id) DO UPDATE SET
                asset_id = EXCLUDED.asset_id,
                scoring_track = EXCLUDED.scoring_track,
                raw_risk_score = EXCLUDED.raw_risk_score,
                operational_score = EXCLUDED.operational_score,
                risk_band = EXCLUDED.risk_band,
                score_trace_json = EXCLUDED.score_trace_json
            """
        )
        conn.execute("DROP TABLE _stg_scores")
    return len(rows)


def upsert_triage_decisions(db: Any, run_id: str, decisions: Sequence[Dict[str, Any]]) -> int:
    """Bulk upsert triage decisions for a run (including v2.2 VEX governance fields)."""
    if not decisions:
        return 0
    conn = _get_conn(db)
    ensure_v21_schema(conn)
    dedup_rows: Dict[Tuple[str, Any], Tuple[Any, ...]] = {}
    for d in decisions:
        fid = d["finding_id"]
        dedup_rows[(run_id, fid)] = (
            run_id,
            fid,
            d["asset_id"],
            d.get("profile"),
            d.get("priority_tier"),
            d.get("oal_compat"),
            d.get("ssvc_action"),
            d.get("sla_bucket"),
            _safe_int(d.get("sla_days")),
            d.get("decision_status"),
            d.get("decision_id"),
            _serialize_json_field(d, "assumed_state", "assumed_state_json", default={}, sort_keys=True),
            d.get("rationale_summary"),
            _safe_optional_str(d.get("vex_status")),
            _safe_optional_str(d.get("vex_statement_id")),
            _safe_optional_str(d.get("vex_rationale")),
        )
    rows = list(dedup_rows.values())
    with _db_transaction(db) as conn:
        conn.execute(
            """
            CREATE TEMP TABLE _stg_td (
                run_id VARCHAR, finding_id VARCHAR, asset_id VARCHAR,
                profile VARCHAR, priority_tier VARCHAR, oal_compat VARCHAR,
                ssvc_action VARCHAR, sla_bucket VARCHAR, sla_days INTEGER,
                decision_status VARCHAR, decision_id VARCHAR, assumed_state_json VARCHAR,
                rationale_summary VARCHAR,
                vex_status VARCHAR, vex_statement_id VARCHAR, vex_rationale VARCHAR
            )
            """
        )
        with conn.appender("_stg_td") as app:
            app.append_rows(rows)
        conn.execute(
            """
            INSERT INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, decision_id,
                assumed_state_json, rationale_summary,
                vex_status, vex_statement_id, vex_rationale
            )
            SELECT
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, decision_id,
                assumed_state_json, rationale_summary,
                vex_status, vex_statement_id, vex_rationale
            FROM _stg_td
            ON CONFLICT (run_id, finding_id) DO UPDATE SET
                asset_id = EXCLUDED.asset_id,
                profile = EXCLUDED.profile,
                priority_tier = EXCLUDED.priority_tier,
                oal_compat = EXCLUDED.oal_compat,
                ssvc_action = EXCLUDED.ssvc_action,
                sla_bucket = EXCLUDED.sla_bucket,
                sla_days = EXCLUDED.sla_days,
                decision_status = EXCLUDED.decision_status,
                decision_id = EXCLUDED.decision_id,
                assumed_state_json = EXCLUDED.assumed_state_json,
                rationale_summary = EXCLUDED.rationale_summary,
                vex_status = EXCLUDED.vex_status,
                vex_statement_id = EXCLUDED.vex_statement_id,
                vex_rationale = EXCLUDED.vex_rationale
            """
        )
        conn.execute("DROP TABLE _stg_td")
    return len(rows)


def upsert_vex_statements(
    db: Any,
    run_id: str,
    rows: Sequence[Mapping[str, Any]],
    *,
    replace_existing: bool = True,
) -> int:
    """Atomically upsert (or replace) validated VEX statements for a run in `vex_statements`."""
    rid = _safe_optional_str(run_id)
    if not rid:
        raise ValueError("run_id must be a non-empty string for upsert_vex_statements().")
    if isinstance(rows, (str, bytes, Mapping)):
        raise ValueError("rows must be a sequence of VEX statement mappings.")
    if not rows and not replace_existing:
        return 0

    dedup_rows: Dict[Tuple[str, str], Tuple[Any, ...]] = {}
    for raw_row in rows:
        if not isinstance(raw_row, Mapping):
            raise ValueError(f"Expected mapping row in upsert_vex_statements(), got {type(raw_row).__name__}.")
        row_dict = dict(raw_row)
        stmt_id = _safe_optional_str(row_dict.get("statement_id"))
        src_fmt = _safe_optional_str(row_dict.get("source_format"))
        doc_sha = _safe_optional_str(row_dict.get("document_sha256"))
        vuln_id = _safe_optional_str(row_dict.get("vuln_id"))
        status = _safe_optional_str(row_dict.get("status"))
        if not stmt_id:
            raise ValueError("VEX statement row is missing required non-empty 'statement_id'.")
        if not src_fmt:
            raise ValueError(f"VEX statement '{stmt_id}' is missing required non-empty 'source_format'.")
        if not doc_sha:
            raise ValueError(f"VEX statement '{stmt_id}' is missing required non-empty 'document_sha256'.")
        if not vuln_id:
            raise ValueError(f"VEX statement '{stmt_id}' is missing required non-empty 'vuln_id'.")
        if not status:
            raise ValueError(f"VEX statement '{stmt_id}' is missing required non-empty 'status'.")

        purls_json = _serialize_json_field(row_dict, "product_purls", "product_purls_json", default=[])
        refs_json = _serialize_json_field(row_dict, "product_refs", "product_refs_json", default=[])
        assets_json = _serialize_json_field(row_dict, "asset_selectors", "asset_selectors_json", default=[])
        valid_supp = bool(_safe_bool(row_dict.get("valid_for_suppression")))
        req_subcomp_purl = bool(_safe_bool(row_dict.get("requires_subcomponent_purl")))

        dedup_rows[(rid, stmt_id)] = (
            rid,
            stmt_id,
            src_fmt,
            _safe_optional_str(row_dict.get("document_id")),
            doc_sha,
            _safe_optional_str(row_dict.get("source_file")),
            vuln_id.upper(),
            status.lower(),
            _safe_optional_str(row_dict.get("justification")),
            _safe_optional_str(row_dict.get("impact_statement")),
            _safe_optional_str(row_dict.get("action_statement")),
            _safe_optional_str(row_dict.get("timestamp")),
            purls_json,
            refs_json,
            assets_json,
            _safe_optional_str(row_dict.get("author")),
            valid_supp,
            _safe_optional_str(row_dict.get("validation_note")),
            req_subcomp_purl,
        )

    conn = _get_conn(db)
    ensure_v21_schema(conn)
    ensure_run(conn, rid)
    tuple_rows = list(dedup_rows.values())

    with _db_transaction(db) as tx_conn:
        if replace_existing:
            tx_conn.execute("DELETE FROM vex_statements WHERE run_id = ?", [rid])
        if tuple_rows:
            tx_conn.execute(
                """
                CREATE TEMP TABLE _stg_vex (
                    run_id VARCHAR, statement_id VARCHAR, source_format VARCHAR,
                    document_id VARCHAR, document_sha256 VARCHAR, source_file VARCHAR,
                    vuln_id VARCHAR, status VARCHAR, justification VARCHAR,
                    impact_statement VARCHAR, action_statement VARCHAR, timestamp VARCHAR,
                    product_purls_json VARCHAR, product_refs_json VARCHAR,
                    asset_selectors_json VARCHAR, author VARCHAR,
                    valid_for_suppression BOOLEAN, validation_note VARCHAR,
                    requires_subcomponent_purl BOOLEAN
                )
                """
            )
            try:
                with tx_conn.appender("_stg_vex") as app:
                    app.append_rows(tuple_rows)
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
                        run_id, statement_id, source_format, document_id, document_sha256,
                        source_file, vuln_id, status, justification, impact_statement,
                        action_statement, timestamp, product_purls_json, product_refs_json,
                        asset_selectors_json, author, valid_for_suppression, validation_note,
                        requires_subcomponent_purl
                    FROM _stg_vex
                    ON CONFLICT (run_id, statement_id) DO UPDATE SET
                        source_format = EXCLUDED.source_format,
                        document_id = EXCLUDED.document_id,
                        document_sha256 = EXCLUDED.document_sha256,
                        source_file = EXCLUDED.source_file,
                        vuln_id = EXCLUDED.vuln_id,
                        status = EXCLUDED.status,
                        justification = EXCLUDED.justification,
                        impact_statement = EXCLUDED.impact_statement,
                        action_statement = EXCLUDED.action_statement,
                        timestamp = EXCLUDED.timestamp,
                        product_purls_json = EXCLUDED.product_purls_json,
                        product_refs_json = EXCLUDED.product_refs_json,
                        asset_selectors_json = EXCLUDED.asset_selectors_json,
                        author = EXCLUDED.author,
                        valid_for_suppression = EXCLUDED.valid_for_suppression,
                        validation_note = EXCLUDED.validation_note,
                        requires_subcomponent_purl = EXCLUDED.requires_subcomponent_purl
                    """
                )
            finally:
                tx_conn.execute("DROP TABLE IF EXISTS _stg_vex")
    return len(tuple_rows)


def list_vex_statements(
    db: Any,
    run_id: str,
    *,
    vuln_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List persisted VEX statements for a run (gracefully returning [] on pre-v2.2 RO DBs)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "vex_statements"):
        return []
    vex_cols = _table_columns(conn, "vex_statements")
    has_req_sub_col = "requires_subcomponent_purl" in vex_cols
    req_sub_select = ", requires_subcomponent_purl" if has_req_sub_col else ""
    rid = str(run_id)
    clauses = ["run_id = ?"]
    params: List[Any] = [rid]
    clean_vuln = _safe_optional_str(vuln_id)
    if clean_vuln is not None:
        clauses.append("UPPER(vuln_id) = UPPER(?)")
        params.append(clean_vuln)
    where_sql = " AND ".join(clauses)
    cursor = conn.execute(
        f"""
        SELECT
            run_id, statement_id, source_format, document_id, document_sha256,
            source_file, vuln_id, status, justification, impact_statement,
            action_statement, timestamp, product_purls_json, product_refs_json,
            asset_selectors_json, author, valid_for_suppression, validation_note{req_sub_select}
        FROM vex_statements
        WHERE {where_sql}
        ORDER BY vuln_id ASC, statement_id ASC
        """,
        params,
    )
    cols = [d[0] for d in cursor.description]
    out: List[Dict[str, Any]] = []
    for raw in cursor.fetchall():
        item = dict(zip(cols, raw))
        item["product_purls"] = _json_loads_safe(item.pop("product_purls_json", None), [])
        item["product_refs"] = _json_loads_safe(item.pop("product_refs_json", None), [])
        item["asset_selectors"] = _json_loads_safe(item.pop("asset_selectors_json", None), [])
        item["valid_for_suppression"] = bool(item.get("valid_for_suppression"))
        if has_req_sub_col:
            item["requires_subcomponent_purl"] = bool(item.get("requires_subcomponent_purl"))
        else:
            has_nonempty_purls = isinstance(item["product_purls"], list) and any(
                isinstance(x, str) and x.strip() for x in item["product_purls"]
            )
            has_nonempty_assets = isinstance(item["asset_selectors"], list) and any(
                isinstance(x, str) and x.strip() for x in item["asset_selectors"]
            )
            item["requires_subcomponent_purl"] = (
                str(item.get("source_format") or "").strip().lower() == "openvex"
                and has_nonempty_purls
                and has_nonempty_assets
            )
        out.append(item)
    return out


def insert_ledger_events(
    db: Any,
    run_id: str,
    events: Sequence[Dict[str, Any]],
    *,
    replace_existing: bool = False,
) -> int:
    """Insert (or atomically replace) ledger events for a run."""
    if not events and not replace_existing:
        return 0
    rows: List[Tuple[Any, ...]] = []
    for ev in events:
        seq_val = _safe_int(ev.get("seq"))
        if seq_val is None:
            raise ValueError(f"Invalid ledger event seq: {ev.get('seq')!r}")
        rows.append(
            (
                run_id,
                seq_val,
                str(ev["ts"]),
                str(ev["component"]),
                str(ev["event_type"]),
                str(ev["subject_ref"]),
                _serialize_json_field(ev, "why", "why_json", default={}, sort_keys=True),
                ev.get("evidence_digest"),
                ev.get("prev_hash"),
                ev.get("entry_hash"),
            )
        )
    with _db_transaction(db) as conn:
        if replace_existing:
            conn.execute("DELETE FROM ledger_events WHERE run_id = ?", [run_id])
        if rows:
            with conn.appender("ledger_events") as app:
                app.append_rows(rows)
    return len(rows)


def insert_diff_events(
    db: Any,
    diff_id: str,
    base_run_id: str,
    target_run_id: str,
    events: Sequence[Dict[str, Any]],
    *,
    replace_existing: bool = False,
) -> int:
    """Insert (or atomically replace) diff events comparing base_run_id and target_run_id."""
    if not events and not replace_existing:
        return 0
    rows = [
        (
            diff_id,
            base_run_id,
            target_run_id,
            str(ev["category"]),
            ev.get("finding_id"),
            ev.get("asset_id"),
            ev.get("cve_id"),
            _serialize_json_field(ev, "details", "details_json", default={}, sort_keys=True),
        )
        for ev in events
    ]
    with _db_transaction(db) as conn:
        if replace_existing:
            conn.execute("DELETE FROM diff_events WHERE diff_id = ?", [diff_id])
        if rows:
            with conn.appender("diff_events") as app:
                app.append_rows(rows)
    return len(rows)


_ALLOWED_EXACT_DECISION_STATUSES = frozenset(
    {
        "active",
        "deferred_valid",
        "accepted_valid",
        "mitigated",
        "vex_not_affected",
        "deferred_invalidated",
        "accepted_invalidated",
        "mitigated_invalidated",
        "deferred",
        "accepted",
    }
)
_ALLOWED_DECISION_STATUS_FILTERS = _ALLOWED_EXACT_DECISION_STATUSES | frozenset(
    {"waived", "invalidated", "non_active", "all"}
)


def _ext_intel_and_vex_sql_fragments(
    snap_cols: Set[str],
    td_cols: Set[str],
) -> Tuple[str, str, str]:
    """Return (fc_agg_ext_sql, select_ext_sql, select_vex_td_sql) safely gated on schema columns."""
    has_vc_kev = "in_vulncheck_kev" in snap_cols
    has_vc_ransom = "vulncheck_ransomware" in snap_cols
    has_euvd_id = "euvd_id" in snap_cols
    has_euvd_exp = "euvd_exploited" in snap_cols
    has_euvd_score = "euvd_score" in snap_cols

    fc_parts: List[str] = [
        "BOOL_OR(COALESCE(es.in_vulncheck_kev, FALSE)) AS fc_in_vulncheck_kev"
        if has_vc_kev
        else "FALSE AS fc_in_vulncheck_kev",
        "BOOL_OR(COALESCE(es.vulncheck_ransomware, FALSE)) AS fc_vulncheck_ransomware"
        if has_vc_ransom
        else "FALSE AS fc_vulncheck_ransomware",
        (
            "ARG_MIN(NULLIF(CAST(es.euvd_id AS VARCHAR), ''), "
            "CASE WHEN NULLIF(CAST(es.euvd_id AS VARCHAR), '') IS NOT NULL THEN "
            "(CASE WHEN COALESCE(es.euvd_exploited, FALSE) THEN '0:' ELSE '1:' END || UPPER(es.cve_id)) END) AS fc_euvd_id"
            if (has_euvd_id and has_euvd_exp)
            else (
                "ARG_MIN(NULLIF(CAST(es.euvd_id AS VARCHAR), ''), "
                "CASE WHEN NULLIF(CAST(es.euvd_id AS VARCHAR), '') IS NOT NULL THEN UPPER(es.cve_id) END) AS fc_euvd_id"
                if has_euvd_id
                else "CAST(NULL AS VARCHAR) AS fc_euvd_id"
            )
        ),
        "BOOL_OR(COALESCE(es.euvd_exploited, FALSE)) AS fc_euvd_exploited"
        if has_euvd_exp
        else "FALSE AS fc_euvd_exploited",
        "MAX(es.euvd_score) AS fc_euvd_score"
        if has_euvd_score
        else "CAST(NULL AS DOUBLE) AS fc_euvd_score",
    ]
    fc_agg_ext_sql = ", ".join(fc_parts) + ", "

    ext_select_parts: List[str] = [
        (
            "(COALESCE(e.in_vulncheck_kev, FALSE) OR COALESCE(fc_agg.fc_in_vulncheck_kev, FALSE) "
            "OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_vulncheck_kev') AS BOOLEAN), FALSE)) AS in_vulncheck_kev"
            if has_vc_kev
            else "COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_vulncheck_kev') AS BOOLEAN), FALSE) AS in_vulncheck_kev"
        ),
        (
            "(COALESCE(e.vulncheck_ransomware, FALSE) OR COALESCE(fc_agg.fc_vulncheck_ransomware, FALSE) "
            "OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.vulncheck_ransomware') AS BOOLEAN), FALSE)) AS vulncheck_ransomware"
            if has_vc_ransom
            else "COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.vulncheck_ransomware') AS BOOLEAN), FALSE) AS vulncheck_ransomware"
        ),
        (
            "COALESCE(NULLIF(CAST(e.euvd_id AS VARCHAR), ''), "
            "NULLIF(json_extract_string(s.score_trace_json, '$.euvd_id'), ''), fc_agg.fc_euvd_id) AS euvd_id"
            if has_euvd_id
            else "NULLIF(json_extract_string(s.score_trace_json, '$.euvd_id'), '') AS euvd_id"
        ),
        (
            "(COALESCE(e.euvd_exploited, FALSE) OR COALESCE(fc_agg.fc_euvd_exploited, FALSE) "
            "OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.euvd_exploited') AS BOOLEAN), FALSE)) AS euvd_exploited"
            if has_euvd_exp
            else "COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.euvd_exploited') AS BOOLEAN), FALSE) AS euvd_exploited"
        ),
        (
            "COALESCE(e.euvd_score, TRY_CAST(json_extract(s.score_trace_json, '$.euvd_score') AS DOUBLE), "
            "fc_agg.fc_euvd_score) AS euvd_score"
            if has_euvd_score
            else "TRY_CAST(json_extract(s.score_trace_json, '$.euvd_score') AS DOUBLE) AS euvd_score"
        ),
    ]
    select_ext_sql = ", ".join(ext_select_parts) + ", "

    vex_td_parts: List[str] = [
        "td.vex_status" if "vex_status" in td_cols else "CAST(NULL AS VARCHAR) AS vex_status",
        "td.vex_statement_id" if "vex_statement_id" in td_cols else "CAST(NULL AS VARCHAR) AS vex_statement_id",
        "td.vex_rationale" if "vex_rationale" in td_cols else "CAST(NULL AS VARCHAR) AS vex_rationale",
    ]
    select_vex_td_sql = ", ".join(vex_td_parts) + ", "

    return fc_agg_ext_sql, select_ext_sql, select_vex_td_sql


def query_findings_page(
    db: Any,
    run_id: str,
    priority_tier: Optional[str] = None,
    sla_bucket: Optional[str] = None,
    scoring_track: Optional[str] = None,
    in_kev: Optional[bool] = None,
    pre_kev: Optional[bool] = None,
    inventory_status: Optional[str] = None,
    decision_status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Parameterized paged query over findings joined with asset, enrichment, score,
    triage_decision, and aci_signal views. Zero dynamic string interpolation of user inputs.
    """
    conn = _get_conn(db)
    bounded_limit = max(1, min(int(limit), 10_000))
    bounded_offset = max(0, int(offset))
    snap_cols = _table_columns(conn, "enrichment_snapshots")
    aci_cols = _table_columns(conn, "aci_signals")
    td_cols = _table_columns(conn, "triage_decisions")
    has_pre_kev_col = "pre_kev_flag" in snap_cols
    has_ml_aci_cols = "ml_attributions_json" in aci_cols
    fc_ext_agg_sql, ext_select_sql, vex_td_select_sql = _ext_intel_and_vex_sql_fragments(snap_cols, td_cols)

    clauses = ["f.run_id = ?"]
    params: List[Any] = [str(run_id)]

    if priority_tier is not None:
        raw_pt = str(priority_tier)
        if "," in raw_pt:
            tiers = list(dict.fromkeys(t.strip().upper() for t in raw_pt.split(",") if t.strip()))
            if tiers:
                placeholders = ", ".join("?" for _ in tiers)
                clauses.append(f"UPPER(COALESCE(td.priority_tier, '')) IN ({placeholders})")
                params.extend(tiers)
            else:
                clauses.append("1 = 0")
        else:
            clauses.append("UPPER(COALESCE(td.priority_tier, '')) = UPPER(?)")
            params.append(raw_pt)
    if sla_bucket is not None:
        clauses.append("LOWER(COALESCE(td.sla_bucket, '')) = LOWER(?)")
        params.append(str(sla_bucket))
    if scoring_track is not None:
        clauses.append("f.scoring_track = ?")
        params.append(str(scoring_track))
    if in_kev is not None:
        clauses.append(
            "("
            "COALESCE(e.in_kev, FALSE) "
            "OR (fc_kev.finding_id IS NOT NULL) "
            f"OR ({_FAST_SCORE_TRACE_IN_KEV_SQL})"
            ") = ?"
        )
        params.append(bool(in_kev))
    if pre_kev is not None:
        if has_pre_kev_col:
            clauses.append(
                "(COALESCE(e.pre_kev_flag, FALSE) OR (fc_pre_kev.finding_id IS NOT NULL)) = ?"
            )
        else:
            clauses.append("FALSE = ?")
        params.append(bool(pre_kev))
    if inventory_status is not None:
        clauses.append("a.inventory_status = ?")
        params.append(str(inventory_status))
    ds_filter_active = False
    if decision_status is not None:
        ds_norm = str(decision_status).strip().lower()
        if ds_norm not in _ALLOWED_DECISION_STATUS_FILTERS:
            raise ValueError(
                f"Unsupported decision_status filter '{decision_status}'. "
                f"Allowed: {', '.join(sorted(_ALLOWED_DECISION_STATUS_FILTERS))}."
            )
        if ds_norm == "all":
            ds_filter_active = False
        elif ds_norm == "waived":
            ds_filter_active = True
            clauses.append(
                "LOWER(TRIM(COALESCE(td.decision_status, 'active'))) IN "
                "('deferred_valid', 'accepted_valid', 'mitigated', 'deferred', 'accepted')"
            )
        elif ds_norm == "invalidated":
            ds_filter_active = True
            clauses.append(
                "LOWER(TRIM(COALESCE(td.decision_status, 'active'))) IN "
                "('deferred_invalidated', 'accepted_invalidated', 'mitigated_invalidated')"
            )
        elif ds_norm == "non_active":
            ds_filter_active = True
            clauses.append("LOWER(TRIM(COALESCE(td.decision_status, 'active'))) != 'active'")
        else:
            ds_filter_active = True
            clauses.append("LOWER(TRIM(COALESCE(td.decision_status, 'active'))) = ?")
            params.append(ds_norm)
    has_search = search is not None and bool(str(search).strip())
    if has_search:
        needle = str(search).strip().lower()
        clauses.append(
            "("
            "CONTAINS(LOWER(COALESCE(f.finding_id, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), ''), f.primary_cve, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(f.cves_json, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(f.title, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(f.package_purl, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(f.location_uri, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(a.hostname, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(a.ip_address, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(a.target_uri, '')), ?) OR "
            "CONTAINS(LOWER(COALESCE(a.image_or_repo, '')), ?)"
            ")"
        )
        params.extend([needle] * 10)

    where_sql = " AND ".join(clauses)
    need_a = (inventory_status is not None) or has_search
    need_e_count = (in_kev is not None) or (pre_kev is not None and has_pre_kev_col)
    need_s_count = need_e_count or has_search
    need_td_count = (priority_tier is not None) or (sla_bucket is not None) or ds_filter_active

    count_join_parts = ["FROM findings f"]
    count_prefix_params: List[Any] = []
    if need_a:
        count_join_parts.append("LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id")
    if need_s_count:
        count_join_parts.append("LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id")
    if need_e_count:
        count_join_parts.append(
            "LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id "
            f"AND UPPER(e.cve_id) = {_FAST_EFFECTIVE_PRIMARY_CVE_SQL}"
        )
    if in_kev is not None:
        count_join_parts.append(
            "LEFT JOIN ("
            "SELECT DISTINCT fc.finding_id "
            "FROM finding_cves fc "
            "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
            "WHERE fc.run_id = ? AND COALESCE(es.in_kev, FALSE)"
            ") fc_kev ON fc_kev.finding_id = f.finding_id"
        )
        count_prefix_params.append(str(run_id))
    if pre_kev is not None and has_pre_kev_col:
        count_join_parts.append(
            "LEFT JOIN ("
            "SELECT DISTINCT fc.finding_id "
            "FROM finding_cves fc "
            "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
            "WHERE fc.run_id = ? AND COALESCE(es.pre_kev_flag, FALSE)"
            ") fc_pre_kev ON fc_pre_kev.finding_id = f.finding_id"
        )
        count_prefix_params.append(str(run_id))
    if need_td_count:
        count_join_parts.append("LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id")
    count_joins = " ".join(count_join_parts)

    total_count = int(
        conn.execute(f"SELECT COUNT(*) {count_joins} WHERE {where_sql}", [*count_prefix_params, *params]).fetchone()[0]
    )
    if total_count == 0:
        return [], 0

    paged_join_parts = [
        "FROM findings f",
        "LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id",
        "LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id "
        f"AND UPPER(e.cve_id) = {_FAST_EFFECTIVE_PRIMARY_CVE_SQL}",
        "LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id",
    ]
    paged_prefix_params: List[Any] = []
    if need_a:
        paged_join_parts.append("LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id")
    if in_kev is not None:
        paged_join_parts.append(
            "LEFT JOIN ("
            "SELECT DISTINCT fc.finding_id "
            "FROM finding_cves fc "
            "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
            "WHERE fc.run_id = ? AND COALESCE(es.in_kev, FALSE)"
            ") fc_kev ON fc_kev.finding_id = f.finding_id"
        )
        paged_prefix_params.append(str(run_id))
    if pre_kev is not None and has_pre_kev_col:
        paged_join_parts.append(
            "LEFT JOIN ("
            "SELECT DISTINCT fc.finding_id "
            "FROM finding_cves fc "
            "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
            "WHERE fc.run_id = ? AND COALESCE(es.pre_kev_flag, FALSE)"
            ") fc_pre_kev ON fc_pre_kev.finding_id = f.finding_id"
        )
        paged_prefix_params.append(str(run_id))
    paged_joins = " ".join(paged_join_parts)

    fc_pre_kev_agg_sql = (
        "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE)) AS fc_pre_kev, "
        if has_pre_kev_col
        else "FALSE AS fc_pre_kev, "
    )

    outer_joins = (
        "FROM paged p "
        "JOIN findings f ON f.run_id = p.run_id AND f.finding_id = p.finding_id "
        "LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id "
        "LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id "
        "LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id "
        "AND UPPER(e.cve_id) = COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve)) "
        "LEFT JOIN ("
        "SELECT fc.finding_id, "
        "BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev, "
        f"{fc_pre_kev_agg_sql}"
        f"{fc_ext_agg_sql}"
        "BOOL_OR(COALESCE(es.verified_exploit, FALSE)) AS fc_verified_exploit, "
        "BOOL_OR(COALESCE(es.heuristic_exploit_mention, FALSE)) AS fc_heuristic_exploit, "
        "ARG_MIN(NULLIF(CAST(es.kev_date_added AS VARCHAR), ''), "
        "CASE WHEN COALESCE(es.in_kev, FALSE) AND NULLIF(CAST(es.kev_date_added AS VARCHAR), '') IS NOT NULL THEN UPPER(es.cve_id) END) AS fc_kev_date_added, "
        "ARG_MIN(NULLIF(CAST(es.kev_due_date AS VARCHAR), ''), "
        "CASE WHEN COALESCE(es.in_kev, FALSE) AND NULLIF(CAST(es.kev_due_date AS VARCHAR), '') IS NOT NULL THEN UPPER(es.cve_id) END) AS fc_kev_due_date, "
        "ARG_MIN(NULLIF(CAST(es.kev_ransomware AS VARCHAR), ''), "
        "CASE WHEN COALESCE(es.in_kev, FALSE) AND NULLIF(CAST(es.kev_ransomware AS VARCHAR), '') IS NOT NULL THEN UPPER(es.cve_id) END) AS fc_kev_ransomware "
        "FROM finding_cves fc "
        "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
        "WHERE fc.run_id = ? AND fc.finding_id IN (SELECT finding_id FROM paged) "
        "GROUP BY fc.finding_id"
        ") fc_agg ON fc_agg.finding_id = f.finding_id "
        "LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id "
        "LEFT JOIN aci_signals aci ON aci.run_id = f.run_id AND aci.finding_id = f.finding_id"
    )

    pre_kev_select_sql = (
        "e.epss_delta_7d, e.epss_delta_30d, e.epss_slope, e.pre_kev_score, "
        "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.fc_pre_kev, FALSE)) AS pre_kev_flag, "
        "e.pre_kev_reasons_json, "
        if has_pre_kev_col
        else "NULL AS epss_delta_7d, NULL AS epss_delta_30d, NULL AS epss_slope, NULL AS pre_kev_score, FALSE AS pre_kev_flag, '[]' AS pre_kev_reasons_json, "
    )
    ml_aci_select_sql = (
        "aci.ml_capabilities_json, aci.ml_attributions_json, aci.ml_confidence, aci.ml_model_id "
        if has_ml_aci_cols
        else "'{}' AS ml_capabilities_json, '[]' AS ml_attributions_json, NULL AS ml_confidence, NULL AS ml_model_id "
    )

    select_sql = (
        "WITH paged AS ("
        f"SELECT f.run_id, f.finding_id {paged_joins} "
        f"WHERE {where_sql} "
        f"ORDER BY {_PRIORITY_ORDER_SQL} "
        "LIMIT ? OFFSET ?"
        ") "
        "SELECT "
        "f.run_id, f.finding_id, f.asset_id, f.scoring_track, "
        "COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), f.primary_cve) AS primary_cve, "
        "f.cves_json, f.cwes_json, f.ghsa_ids_json, f.title, f.description, f.solution, "
        "f.plugin_output, f.affected_port, f.protocol, f.service_name, f.location_uri, "
        "f.line_number, f.package_purl, f.scanner_severity, f.scanner_cvss_score, "
        "f.scanner_cvss_vector, f.detection_mode, f.signal_reliability, "
        "f.ingestion_confidence, f.fidelity_tier, f.source_format, f.references_json, "
        "f.tags_json, f.exploit_evidence, f.is_deduplicated, f.source_count, "
        "a.canonical_key, a.hostname, a.ip_address, a.target_uri, a.image_or_repo, "
        "a.os, a.declared_criticality, a.derived_criticality, a.internet_facing, "
        "a.owner, a.env_tags_json, a.inventory_status, a.matched_rule_id, "
        "e.cvss_score, e.cvss_vector, e.cvss_version, e.cvss_provenance, "
        "e.epss_score, e.epss_percentile, "
        f"{pre_kev_select_sql}"
        f"{ext_select_sql}"
        "(COALESCE(e.in_kev, FALSE) OR COALESCE(fc_agg.fc_in_kev, FALSE) OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)) AS in_kev, "
        "CASE WHEN (COALESCE(e.in_kev, FALSE) OR COALESCE(fc_agg.fc_in_kev, FALSE) OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)) "
        "THEN COALESCE(CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_date_added AS VARCHAR), '') END, NULLIF(json_extract_string(s.score_trace_json, '$.kev_date_added'), ''), fc_agg.fc_kev_date_added) "
        "ELSE e.kev_date_added END AS kev_date_added, "
        "CASE WHEN (COALESCE(e.in_kev, FALSE) OR COALESCE(fc_agg.fc_in_kev, FALSE) OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)) "
        "THEN COALESCE(CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_due_date AS VARCHAR), '') END, NULLIF(json_extract_string(s.score_trace_json, '$.kev_due_date'), ''), fc_agg.fc_kev_due_date) "
        "ELSE e.kev_due_date END AS kev_due_date, "
        "CASE WHEN (COALESCE(e.in_kev, FALSE) OR COALESCE(fc_agg.fc_in_kev, FALSE) OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)) "
        "THEN COALESCE(CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_ransomware AS VARCHAR), '') END, NULLIF(json_extract_string(s.score_trace_json, '$.kev_ransomware'), ''), fc_agg.fc_kev_ransomware) "
        "ELSE e.kev_ransomware END AS kev_ransomware, "
        "(COALESCE(e.verified_exploit, FALSE) OR COALESCE(fc_agg.fc_verified_exploit, FALSE) OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.verified_exploit') AS BOOLEAN), FALSE)) AS verified_exploit, "
        "(COALESCE(e.heuristic_exploit_mention, FALSE) OR COALESCE(fc_agg.fc_heuristic_exploit, FALSE) OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.heuristic_exploit_mention') AS BOOLEAN), FALSE)) AS heuristic_exploit_mention, "
        "e.enrichment_confidence, "
        "s.raw_risk_score, s.operational_score, s.risk_band, s.score_trace_json, "
        "td.profile, td.priority_tier, td.oal_compat, td.ssvc_action, td.sla_bucket, "
        "td.sla_days, td.decision_status, td.decision_id, td.rationale_summary, "
        f"{vex_td_select_sql}"
        "aci.confidence AS aci_confidence, aci.uplift_score AS aci_uplift_score, "
        f"aci.capabilities_json, aci.chains_json, {ml_aci_select_sql} "
        f"{outer_joins} "
        f"ORDER BY {_PRIORITY_ORDER_SQL}"
    )
    cursor = conn.execute(select_sql, [*paged_prefix_params, *params, bounded_limit, bounded_offset, str(run_id)])
    cols = [d[0] for d in cursor.description]
    raw_rows = cursor.fetchall()

    results: List[Dict[str, Any]] = []
    for raw in raw_rows:
        item = dict(zip(cols, raw))
        item["cves"] = _json_loads_safe(item.pop("cves_json", None), [])
        item["cwes"] = _json_loads_safe(item.pop("cwes_json", None), [])
        item["ghsa_ids"] = _json_loads_safe(item.pop("ghsa_ids_json", None), [])
        item["references"] = _json_loads_safe(item.pop("references_json", None), [])
        item["tags"] = _json_loads_safe(item.pop("tags_json", None), [])
        item["env_tags"] = _json_loads_safe(item.pop("env_tags_json", None), {})
        item["capabilities"] = _json_loads_safe(item.pop("capabilities_json", None), [])
        item["chains"] = _json_loads_safe(item.pop("chains_json", None), [])
        item["pre_kev_reasons"] = _json_loads_safe(item.pop("pre_kev_reasons_json", None), [])
        item["ml_capabilities"] = _json_loads_safe(item.pop("ml_capabilities_json", None), {})
        item["ml_attributions"] = _json_loads_safe(item.pop("ml_attributions_json", None), [])
        score_trace = _json_loads_safe(item.pop("score_trace_json", None), {})
        if not isinstance(score_trace, dict):
            score_trace = {}
        eff_cvss, eff_prov, eff_ver, eff_vec = resolve_effective_cvss_fields(
            snap_cvss=item.get("cvss_score"),
            snap_prov=item.get("cvss_provenance"),
            snap_ver=item.get("cvss_version"),
            snap_vec=item.get("cvss_vector"),
            scanner_cvss=item.get("scanner_cvss_score"),
            scanner_vec=item.get("scanner_cvss_vector"),
            score_trace=score_trace,
        )
        item["cvss_score"] = eff_cvss
        item["cvss_provenance"] = eff_prov
        item["cvss_version"] = eff_ver
        item["cvss_vector"] = eff_vec
        item["in_vulncheck_kev"] = bool(item.get("in_vulncheck_kev"))
        item["vulncheck_ransomware"] = bool(item.get("vulncheck_ransomware"))
        item["euvd_exploited"] = bool(item.get("euvd_exploited"))
        item["euvd_score"] = _safe_float(item.get("euvd_score"))
        if item.get("in_kev"):
            item["kev_date_added"] = item.get("kev_date_added") or score_trace.get("kev_date_added")
            item["kev_due_date"] = item.get("kev_due_date") or score_trace.get("kev_due_date")
            if item.get("kev_ransomware") is None or item.get("kev_ransomware") == "":
                item["kev_ransomware"] = score_trace.get("kev_ransomware")
        results.append(item)

    return results, total_count


def get_finding_detail(db: Any, run_id: str, finding_id: str) -> Optional[Dict[str, Any]]:
    """Fetch complete detail for a single finding, including all raw evidence, CVEs, v2.1 ML/Pre-KEV, v2.2 VEX/extended intel, and remediation actions."""
    conn = _get_conn(db)
    snap_cols = _table_columns(conn, "enrichment_snapshots")
    aci_cols = _table_columns(conn, "aci_signals")
    td_cols = _table_columns(conn, "triage_decisions")
    has_pre_kev_col = "pre_kev_flag" in snap_cols
    has_ml_aci_cols = "ml_attributions_json" in aci_cols
    detail_fc_ext_sql, detail_ext_select_sql, detail_vex_td_sql = _ext_intel_and_vex_sql_fragments(
        snap_cols, td_cols
    )

    detail_fc_pre_kev_sql = (
        "BOOL_OR(COALESCE(es.pre_kev_flag, FALSE)) AS fc_pre_kev,"
        if has_pre_kev_col
        else "FALSE AS fc_pre_kev,"
    )
    pre_kev_select_sql = (
        "e.epss_delta_7d, e.epss_delta_30d, e.epss_slope, e.pre_kev_score, "
        "(COALESCE(e.pre_kev_flag, FALSE) OR COALESCE(fc_agg.fc_pre_kev, FALSE)) AS pre_kev_flag, "
        "e.pre_kev_reasons_json,"
        if has_pre_kev_col
        else "NULL AS epss_delta_7d, NULL AS epss_delta_30d, NULL AS epss_slope, NULL AS pre_kev_score, FALSE AS pre_kev_flag, '[]' AS pre_kev_reasons_json,"
    )
    ml_aci_select_sql = (
        ", aci.ml_capabilities_json, aci.ml_attributions_json, aci.ml_confidence, aci.ml_model_id"
        if has_ml_aci_cols
        else ", '{}' AS ml_capabilities_json, '[]' AS ml_attributions_json, NULL AS ml_confidence, NULL AS ml_model_id"
    )

    cursor = conn.execute(
        f"""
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
            {pre_kev_select_sql}
            {detail_ext_select_sql}
            (
                COALESCE(e.in_kev, FALSE)
                OR COALESCE(fc_agg.fc_in_kev, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
            ) AS in_kev,
            CASE
                WHEN (
                    COALESCE(e.in_kev, FALSE)
                    OR COALESCE(fc_agg.fc_in_kev, FALSE)
                    OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
                )
                THEN COALESCE(
                    CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_date_added AS VARCHAR), '') END,
                    NULLIF(json_extract_string(s.score_trace_json, '$.kev_date_added'), ''),
                    fc_agg.fc_kev_date_added
                )
                ELSE e.kev_date_added
            END AS kev_date_added,
            CASE
                WHEN (
                    COALESCE(e.in_kev, FALSE)
                    OR COALESCE(fc_agg.fc_in_kev, FALSE)
                    OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
                )
                THEN COALESCE(
                    CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_due_date AS VARCHAR), '') END,
                    NULLIF(json_extract_string(s.score_trace_json, '$.kev_due_date'), ''),
                    fc_agg.fc_kev_due_date
                )
                ELSE e.kev_due_date
            END AS kev_due_date,
            CASE
                WHEN (
                    COALESCE(e.in_kev, FALSE)
                    OR COALESCE(fc_agg.fc_in_kev, FALSE)
                    OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)
                )
                THEN COALESCE(
                    CASE WHEN COALESCE(e.in_kev, FALSE) THEN NULLIF(CAST(e.kev_ransomware AS VARCHAR), '') END,
                    NULLIF(json_extract_string(s.score_trace_json, '$.kev_ransomware'), ''),
                    fc_agg.fc_kev_ransomware
                )
                ELSE e.kev_ransomware
            END AS kev_ransomware,
            e.kev_required_action,
            (
                COALESCE(e.verified_exploit, FALSE)
                OR COALESCE(fc_agg.fc_verified_exploit, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.verified_exploit') AS BOOLEAN), FALSE)
            ) AS verified_exploit,
            (
                COALESCE(e.heuristic_exploit_mention, FALSE)
                OR COALESCE(fc_agg.fc_heuristic_exploit, FALSE)
                OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.heuristic_exploit_mention') AS BOOLEAN), FALSE)
            ) AS heuristic_exploit_mention,
            e.exploit_refs_json, e.ghsa_ids_json AS enriched_ghsa_ids_json,
            e.osv_ids_json, e.enrichment_confidence, e.sources_json,
            s.raw_risk_score, s.operational_score, s.risk_band, s.score_trace_json,
            td.profile, td.priority_tier, td.oal_compat, td.ssvc_action, td.sla_bucket,
            td.sla_days, td.decision_status, td.decision_id, td.assumed_state_json,
            td.rationale_summary,
            {detail_vex_td_sql}
            aci.capabilities_json, aci.chains_json, aci.matched_tokens_json,
            aci.confidence AS aci_confidence, aci.uplift_score AS aci_uplift_score
            {ml_aci_select_sql}
        FROM findings f
        LEFT JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id
            AND UPPER(e.cve_id) = COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve))
        LEFT JOIN (
            SELECT
                fc.finding_id,
                BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev,
                {detail_fc_pre_kev_sql}
                {detail_fc_ext_sql}
                BOOL_OR(COALESCE(es.verified_exploit, FALSE)) AS fc_verified_exploit,
                BOOL_OR(COALESCE(es.heuristic_exploit_mention, FALSE)) AS fc_heuristic_exploit,
                ARG_MIN(
                    NULLIF(CAST(es.kev_date_added AS VARCHAR), ''),
                    CASE
                        WHEN COALESCE(es.in_kev, FALSE) AND NULLIF(CAST(es.kev_date_added AS VARCHAR), '') IS NOT NULL
                        THEN UPPER(es.cve_id)
                    END
                ) AS fc_kev_date_added,
                ARG_MIN(
                    NULLIF(CAST(es.kev_due_date AS VARCHAR), ''),
                    CASE
                        WHEN COALESCE(es.in_kev, FALSE) AND NULLIF(CAST(es.kev_due_date AS VARCHAR), '') IS NOT NULL
                        THEN UPPER(es.cve_id)
                    END
                ) AS fc_kev_due_date,
                ARG_MIN(
                    NULLIF(CAST(es.kev_ransomware AS VARCHAR), ''),
                    CASE
                        WHEN COALESCE(es.in_kev, FALSE) AND NULLIF(CAST(es.kev_ransomware AS VARCHAR), '') IS NOT NULL
                        THEN UPPER(es.cve_id)
                    END
                ) AS fc_kev_ransomware
            FROM finding_cves fc
            JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
            WHERE fc.run_id = ? AND fc.finding_id = ?
            GROUP BY fc.finding_id
        ) fc_agg ON fc_agg.finding_id = f.finding_id
        LEFT JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
        LEFT JOIN aci_signals aci ON aci.run_id = f.run_id AND aci.finding_id = f.finding_id
        WHERE f.run_id = ? AND f.finding_id = ?
        """,
        [str(run_id), str(finding_id), str(run_id), str(finding_id)],
    )
    row = cursor.fetchone()
    if row is None:
        return None

    cols = [d[0] for d in cursor.description]
    detail = dict(zip(cols, row))

    detail["cves"] = _json_loads_safe(detail.pop("cves_json", None), [])
    detail["cwes"] = _json_loads_safe(detail.pop("cwes_json", None), [])
    detail["ghsa_ids"] = _json_loads_safe(detail.pop("ghsa_ids_json", None), [])
    detail["references"] = _json_loads_safe(detail.pop("references_json", None), [])
    detail["tags"] = _json_loads_safe(detail.pop("tags_json", None), [])
    detail["env_tags"] = _json_loads_safe(detail.pop("env_tags_json", None), {})
    detail["open_ports"] = _json_loads_safe(detail.pop("open_ports_json", None), [])
    detail["exploit_refs"] = _json_loads_safe(detail.pop("exploit_refs_json", None), [])
    detail["enriched_ghsa_ids"] = _json_loads_safe(detail.pop("enriched_ghsa_ids_json", None), [])
    detail["osv_ids"] = _json_loads_safe(detail.pop("osv_ids_json", None), [])
    detail["enrichment_sources"] = _json_loads_safe(detail.pop("sources_json", None), [])
    detail["pre_kev_reasons"] = _json_loads_safe(detail.pop("pre_kev_reasons_json", None), [])
    detail["ml_capabilities"] = _json_loads_safe(detail.pop("ml_capabilities_json", None), {})
    detail["ml_attributions"] = _json_loads_safe(detail.pop("ml_attributions_json", None), [])
    detail["score_trace"] = _json_loads_safe(detail.pop("score_trace_json", None), {})
    score_trace_dict = detail["score_trace"] if isinstance(detail["score_trace"], dict) else {}
    eff_cvss, eff_prov, eff_ver, eff_vec = resolve_effective_cvss_fields(
        snap_cvss=detail.get("cvss_score"),
        snap_prov=detail.get("cvss_provenance"),
        snap_ver=detail.get("cvss_version"),
        snap_vec=detail.get("cvss_vector"),
        scanner_cvss=detail.get("scanner_cvss_score"),
        scanner_vec=detail.get("scanner_cvss_vector"),
        score_trace=score_trace_dict,
    )
    detail["cvss_score"] = eff_cvss
    detail["cvss_provenance"] = eff_prov
    detail["cvss_version"] = eff_ver
    detail["cvss_vector"] = eff_vec
    detail["in_vulncheck_kev"] = bool(detail.get("in_vulncheck_kev"))
    detail["vulncheck_ransomware"] = bool(detail.get("vulncheck_ransomware"))
    detail["euvd_exploited"] = bool(detail.get("euvd_exploited"))
    detail["euvd_score"] = _safe_float(detail.get("euvd_score"))
    if detail.get("in_kev"):
        detail["kev_date_added"] = detail.get("kev_date_added") or score_trace_dict.get("kev_date_added")
        detail["kev_due_date"] = detail.get("kev_due_date") or score_trace_dict.get("kev_due_date")
        if detail.get("kev_ransomware") is None or detail.get("kev_ransomware") == "":
            detail["kev_ransomware"] = score_trace_dict.get("kev_ransomware")
    detail["assumed_state"] = _json_loads_safe(detail.pop("assumed_state_json", None), {})
    detail["capabilities"] = _json_loads_safe(detail.pop("capabilities_json", None), [])
    detail["chains"] = _json_loads_safe(detail.pop("chains_json", None), [])
    detail["matched_tokens"] = _json_loads_safe(detail.pop("matched_tokens_json", None), [])

    ev_cursor = conn.execute(
        """
        SELECT evidence_idx, source_format, scanner_sig, raw_severity, raw_cvss, raw_location, evidence_excerpt
        FROM finding_evidence
        WHERE run_id = ? AND finding_id = ?
        ORDER BY evidence_idx ASC
        """,
        [str(run_id), str(finding_id)],
    )
    ev_cols = [d[0] for d in ev_cursor.description]
    detail["evidence"] = [dict(zip(ev_cols, r)) for r in ev_cursor.fetchall()]

    detail["finding_cves"] = [
        r[0]
        for r in conn.execute(
            "SELECT DISTINCT cve_id FROM finding_cves WHERE run_id = ? AND finding_id = ? ORDER BY cve_id ASC",
            [str(run_id), str(finding_id)],
        ).fetchall()
    ]

    if detail.get("asset_id"):
        al_cursor = conn.execute(
            "SELECT alias_type, alias_value FROM asset_aliases WHERE run_id = ? AND asset_id = ? ORDER BY alias_type ASC, alias_value ASC",
            [str(run_id), str(detail["asset_id"])],
        )
        detail["asset_aliases"] = [{"alias_type": r[0], "alias_value": r[1]} for r in al_cursor.fetchall()]
    else:
        detail["asset_aliases"] = []

    detail["remediation_actions"] = get_remediation_for_finding(conn, str(run_id), str(finding_id))
    return detail


def upsert_remediation_actions(
    db: Any,
    run_id: str,
    actions: Sequence[Dict[str, Any]],
    action_findings: Sequence[Dict[str, Any]],
) -> int:
    """Atomically replace and bulk-insert Remediation@1.0 actions and finding memberships for a run."""
    conn = _get_conn(db)
    ensure_v21_schema(conn)
    ensure_run(conn, str(run_id))

    action_rows: List[Tuple[Any, ...]] = []
    for a in actions:
        rank_val = _safe_int(a.get("rank", 1))
        finding_cnt = _safe_int(a.get("finding_count"))
        asset_cnt = _safe_int(a.get("asset_count"))
        kev_cnt = _safe_int(a.get("kev_count"))
        p1_cnt = _safe_int(a.get("p1_count"))
        p2_cnt = _safe_int(a.get("p2_count"))
        pre_kev_cnt = _safe_int(a.get("pre_kev_count"))
        op_risk_red = _safe_float(a.get("operational_risk_reduced"))
        cum_risk_share = _safe_float(a.get("cumulative_risk_share"))
        action_rows.append(
            (
                str(run_id),
                str(a["action_id"]),
                rank_val if rank_val is not None else 1,
                str(a.get("action_type") or "remediate_service"),
                str(a.get("target_key") or ""),
                str(a.get("title") or a.get("target_key") or a["action_id"]),
                a.get("summary"),
                finding_cnt if finding_cnt is not None else 0,
                asset_cnt if asset_cnt is not None else 0,
                kev_cnt if kev_cnt is not None else 0,
                p1_cnt if p1_cnt is not None else 0,
                p2_cnt if p2_cnt is not None else 0,
                pre_kev_cnt if pre_kev_cnt is not None else 0,
                op_risk_red if op_risk_red is not None else 0.0,
                cum_risk_share if cum_risk_share is not None else 0.0,
                _serialize_json_field(a, "metadata", "metadata_json", default={}, sort_keys=True),
            )
        )

    link_rows: List[Tuple[Any, ...]] = [
        (
            str(run_id),
            str(link["action_id"]),
            str(link["finding_id"]),
            bool(link.get("is_primary_action", True)),
        )
        for link in action_findings
    ]

    with _db_transaction(db) as conn:
        conn.execute("DELETE FROM remediation_action_findings WHERE run_id = ?", [str(run_id)])
        conn.execute("DELETE FROM remediation_actions WHERE run_id = ?", [str(run_id)])
        if action_rows:
            conn.execute(
                """
                CREATE TEMP TABLE _stg_remed_actions (
                    run_id VARCHAR, action_id VARCHAR, rank INTEGER, action_type VARCHAR,
                    target_key VARCHAR, title VARCHAR, summary VARCHAR,
                    finding_count INTEGER, asset_count INTEGER, kev_count INTEGER,
                    p1_count INTEGER, p2_count INTEGER, pre_kev_count INTEGER,
                    operational_risk_reduced DOUBLE, cumulative_risk_share DOUBLE, metadata_json VARCHAR
                )
                """
            )
            with conn.appender("_stg_remed_actions") as app:
                app.append_rows(action_rows)
            conn.execute(
                """
                INSERT INTO remediation_actions (
                    run_id, action_id, rank, action_type, target_key, title, summary,
                    finding_count, asset_count, kev_count, p1_count, p2_count,
                    pre_kev_count, operational_risk_reduced, cumulative_risk_share, metadata_json
                )
                SELECT
                    run_id, action_id, rank, action_type, target_key, title, summary,
                    finding_count, asset_count, kev_count, p1_count, p2_count,
                    pre_kev_count, operational_risk_reduced, cumulative_risk_share, metadata_json
                FROM _stg_remed_actions
                """
            )
            conn.execute("DROP TABLE _stg_remed_actions")
        if link_rows:
            conn.execute(
                """
                CREATE TEMP TABLE _stg_remed_links (
                    run_id VARCHAR, action_id VARCHAR, finding_id VARCHAR, is_primary_action BOOLEAN
                )
                """
            )
            with conn.appender("_stg_remed_links") as app:
                app.append_rows(link_rows)
            conn.execute(
                """
                INSERT INTO remediation_action_findings (run_id, action_id, finding_id, is_primary_action)
                SELECT run_id, action_id, finding_id, is_primary_action FROM _stg_remed_links
                """
            )
            conn.execute("DROP TABLE _stg_remed_links")
    return len(action_rows)


def query_remediation_actions(
    db: Any,
    run_id: str,
    *,
    action_type: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """Query ranked Remediation@1.0 actions for a run (gracefully returning [] on unmigrated RO DBs)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "remediation_actions"):
        return []
    bounded_limit = max(1, min(int(limit), 10_000))
    bounded_offset = max(0, int(offset))
    clauses = ["run_id = ?"]
    params: List[Any] = [str(run_id)]
    if action_type is not None:
        clauses.append("action_type = ?")
        params.append(str(action_type))
    where_sql = " AND ".join(clauses)
    cursor = conn.execute(
        f"""
        SELECT
            run_id, action_id, rank, action_type, target_key, title, summary,
            finding_count, asset_count, kev_count, p1_count, p2_count,
            pre_kev_count, operational_risk_reduced, cumulative_risk_share, metadata_json
        FROM remediation_actions
        WHERE {where_sql}
        ORDER BY rank ASC, operational_risk_reduced DESC, action_id ASC
        LIMIT ? OFFSET ?
        """,
        [*params, bounded_limit, bounded_offset],
    )
    cols = [d[0] for d in cursor.description]
    out: List[Dict[str, Any]] = []
    for raw in cursor.fetchall():
        item = dict(zip(cols, raw))
        item["metadata"] = _json_loads_safe(item.pop("metadata_json", None), {})
        out.append(item)
    return out


def get_remediation_for_finding(db: Any, run_id: str, finding_id: str) -> List[Dict[str, Any]]:
    """Return Remediation@1.0 action(s) linked to a single finding (empty list if unmigrated)."""
    conn = _get_conn(db)
    if not (_table_exists(conn, "remediation_actions") and _table_exists(conn, "remediation_action_findings")):
        return []
    cursor = conn.execute(
        """
        SELECT
            ra.action_id, ra.rank, ra.action_type, ra.target_key, ra.title, ra.summary,
            ra.finding_count, ra.asset_count, ra.kev_count, ra.p1_count, ra.p2_count,
            ra.pre_kev_count, ra.operational_risk_reduced, ra.cumulative_risk_share,
            raf.is_primary_action
        FROM remediation_action_findings raf
        JOIN remediation_actions ra
          ON ra.run_id = raf.run_id AND ra.action_id = raf.action_id
        WHERE raf.run_id = ? AND raf.finding_id = ?
        ORDER BY raf.is_primary_action DESC, ra.rank ASC
        """,
        [str(run_id), str(finding_id)],
    )
    cols = [d[0] for d in cursor.description]
    return [dict(zip(cols, r)) for r in cursor.fetchall()]


def _decode_remediation_handoff_row(cols: Sequence[str], raw: Tuple[Any, ...]) -> Dict[str, Any]:
    item = dict(zip(cols, raw))
    item["selector"] = _json_loads_safe(item.pop("selector_json", None), {})
    item["action_ids"] = _json_loads_safe(item.pop("action_ids_json", None), [])
    item["target_finding_ids"] = _json_loads_safe(item.pop("target_finding_ids_json", None), [])
    item["target_asset_ids"] = _json_loads_safe(item.pop("target_asset_ids_json", None), [])
    item["metadata"] = _json_loads_safe(item.pop("metadata_json", None), {})
    raw_handoff = item.pop("handoff_json", None)
    if not isinstance(raw_handoff, str) or not raw_handoff.strip():
        raise ValueError(f"Stored remediation handoff '{item.get('handoff_id')}' has empty handoff_json.")
    try:
        parsed_handoff = json.loads(raw_handoff, parse_constant=_reject_non_finite_json_constant)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"Stored remediation handoff '{item.get('handoff_id')}' has invalid handoff_json: {exc}"
        ) from exc
    if not isinstance(parsed_handoff, dict):
        raise ValueError(
            f"Stored remediation handoff '{item.get('handoff_id')}' handoff_json must be a JSON object."
        )
    item["handoff"] = parsed_handoff
    item["projected_findings_closed"] = int(item.get("projected_findings_closed") or 0)
    proj_risk = _safe_float(item.get("projected_risk_reduced"))
    item["projected_risk_reduced"] = proj_risk if proj_risk is not None else 0.0
    return item


def save_remediation_handoff(
    db: Any,
    handoff: Dict[str, Any],
    *,
    bundle_path: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """Atomically upsert a RemediationHandoff@1.0 record into `remediation_handoffs`."""
    if not isinstance(handoff, dict):
        raise ValueError(f"Expected dict handoff payload, got {type(handoff).__name__}.")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError(f"Expected dict metadata or None, got {type(metadata).__name__}.")

    handoff_id = str(handoff.get("handoff_id") or "").strip()
    run_id = str(handoff.get("run_id") or "").strip()
    created_at_utc = str(handoff.get("created_at_utc") or "").strip() or _utc_now_z()
    schema_version = str(handoff.get("schema_version") or "").strip()
    integrity = handoff.get("integrity") if isinstance(handoff.get("integrity"), dict) else {}
    payload_sha256 = str(integrity.get("payload_sha256") or "").strip()

    if not handoff_id:
        raise ValueError("Handoff payload is missing required 'handoff_id'.")
    if not run_id:
        raise ValueError("Handoff payload is missing required 'run_id'.")
    if not schema_version:
        raise ValueError("Handoff payload is missing required 'schema_version'.")
    if not payload_sha256:
        raise ValueError("Handoff payload is missing required 'integrity.payload_sha256'.")

    selector = handoff.get("selector") if isinstance(handoff.get("selector"), dict) else {}
    actions_raw = handoff.get("actions") if isinstance(handoff.get("actions"), list) else []
    action_ids = [
        str(a["action_id"]).strip()
        for a in actions_raw
        if isinstance(a, dict) and str(a.get("action_id") or "").strip()
    ]
    vc = handoff.get("verification_contract") if isinstance(handoff.get("verification_contract"), dict) else {}
    target_finding_ids = [
        str(fid).strip()
        for fid in (vc.get("expected_closed_finding_ids") or [])
        if str(fid or "").strip()
    ]
    target_asset_ids = [
        str(aid).strip()
        for aid in (vc.get("touched_asset_ids") or [])
        if str(aid or "").strip()
    ]
    pi = handoff.get("projected_impact") if isinstance(handoff.get("projected_impact"), dict) else {}
    proj_closed = _safe_int(pi.get("findings_closed"))
    proj_risk = _safe_float(pi.get("risk_reduced"))

    selector_json = _strict_json_dumps(selector, sort_keys=True)
    action_ids_json = _strict_json_dumps(action_ids)
    target_fids_json = _strict_json_dumps(target_finding_ids)
    target_aids_json = _strict_json_dumps(target_asset_ids)
    handoff_json = _strict_json_dumps(handoff, sort_keys=True)
    metadata_json = _strict_json_dumps(metadata or {}, sort_keys=True)
    bundle_path_str = str(bundle_path) if bundle_path is not None else None

    ensure_v21_schema(db)
    with _db_transaction(db) as conn:
        conn.execute(
            """
            INSERT INTO remediation_handoffs (
                handoff_id, run_id, created_at_utc, schema_version,
                selector_json, action_ids_json, target_finding_ids_json, target_asset_ids_json,
                projected_findings_closed, projected_risk_reduced,
                payload_sha256, handoff_json, bundle_path, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (run_id, handoff_id) DO UPDATE SET
                created_at_utc = EXCLUDED.created_at_utc,
                schema_version = EXCLUDED.schema_version,
                selector_json = EXCLUDED.selector_json,
                action_ids_json = EXCLUDED.action_ids_json,
                target_finding_ids_json = EXCLUDED.target_finding_ids_json,
                target_asset_ids_json = EXCLUDED.target_asset_ids_json,
                projected_findings_closed = EXCLUDED.projected_findings_closed,
                projected_risk_reduced = EXCLUDED.projected_risk_reduced,
                payload_sha256 = EXCLUDED.payload_sha256,
                handoff_json = EXCLUDED.handoff_json,
                bundle_path = COALESCE(EXCLUDED.bundle_path, remediation_handoffs.bundle_path),
                metadata_json = EXCLUDED.metadata_json
            """,
            [
                handoff_id,
                run_id,
                created_at_utc,
                schema_version,
                selector_json,
                action_ids_json,
                target_fids_json,
                target_aids_json,
                proj_closed if proj_closed is not None else len(target_finding_ids),
                proj_risk if proj_risk is not None else 0.0,
                payload_sha256,
                handoff_json,
                bundle_path_str,
                metadata_json,
            ],
        )
    return handoff_id


def get_remediation_handoff(
    db: Any,
    handoff_id: str,
    *,
    run_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a stored remediation handoff by ID (returning None on pre-v2.2 RO DBs)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "remediation_handoffs"):
        return None
    hid = str(handoff_id or "").strip()
    if not hid:
        return None
    if run_id is not None:
        cursor = conn.execute(
            """
            SELECT
                handoff_id, run_id, created_at_utc, schema_version,
                selector_json, action_ids_json, target_finding_ids_json, target_asset_ids_json,
                projected_findings_closed, projected_risk_reduced,
                payload_sha256, handoff_json, bundle_path, metadata_json
            FROM remediation_handoffs
            WHERE handoff_id = ? AND run_id = ?
            ORDER BY created_at_utc DESC
            LIMIT 1
            """,
            [hid, str(run_id)],
        )
    else:
        cursor = conn.execute(
            """
            SELECT
                handoff_id, run_id, created_at_utc, schema_version,
                selector_json, action_ids_json, target_finding_ids_json, target_asset_ids_json,
                projected_findings_closed, projected_risk_reduced,
                payload_sha256, handoff_json, bundle_path, metadata_json
            FROM remediation_handoffs
            WHERE handoff_id = ?
            ORDER BY created_at_utc DESC, run_id DESC
            LIMIT 1
            """,
            [hid],
        )
    row = cursor.fetchone()
    if row is None:
        return None
    cols = [d[0] for d in cursor.description]
    return _decode_remediation_handoff_row(cols, row)


def list_remediation_handoffs(
    db: Any,
    *,
    run_id: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """List recorded remediation handoffs newest-first (returning [] on pre-v2.2 RO DBs)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "remediation_handoffs"):
        return []
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError(f"limit must be an integer, got {limit!r}.")
    bounded_limit = max(1, min(int(limit), 10_000))
    if run_id is not None:
        cursor = conn.execute(
            """
            SELECT
                handoff_id, run_id, created_at_utc, schema_version,
                selector_json, action_ids_json, target_finding_ids_json, target_asset_ids_json,
                projected_findings_closed, projected_risk_reduced,
                payload_sha256, handoff_json, bundle_path, metadata_json
            FROM remediation_handoffs
            WHERE run_id = ?
            ORDER BY created_at_utc DESC, handoff_id ASC
            LIMIT ?
            """,
            [str(run_id), bounded_limit],
        )
    else:
        cursor = conn.execute(
            """
            SELECT
                handoff_id, run_id, created_at_utc, schema_version,
                selector_json, action_ids_json, target_finding_ids_json, target_asset_ids_json,
                projected_findings_closed, projected_risk_reduced,
                payload_sha256, handoff_json, bundle_path, metadata_json
            FROM remediation_handoffs
            ORDER BY created_at_utc DESC, handoff_id ASC
            LIMIT ?
            """,
            [bounded_limit],
        )
    cols = [d[0] for d in cursor.description]
    return [_decode_remediation_handoff_row(cols, r) for r in cursor.fetchall()]


def _decode_triage_run_row(cols: Sequence[str], raw: Tuple[Any, ...]) -> Dict[str, Any]:
    item = dict(zip(cols, raw))
    tid = item.get("triage_id")
    item["selector"] = _json_loads_safe(item.pop("selector_json", None), {})
    item["target_asset_ids"] = _json_loads_safe(item.pop("target_asset_ids_json", None), [])
    item["target_finding_ids"] = _json_loads_safe(item.pop("target_finding_ids_json", None), [])
    item["playbook_ids"] = _json_loads_safe(item.pop("playbook_ids_json", None), [])
    item["routing_trace"] = _json_loads_safe(item.pop("routing_trace_json", None), {})
    item["metadata"] = _json_loads_safe(item.pop("metadata_json", None), {})

    raw_plan = item.pop("plan_json", None)
    if not isinstance(raw_plan, str) or not raw_plan.strip():
        raise ValueError(f"Stored triage run '{tid}' has empty plan_json.")
    try:
        parsed_plan = json.loads(raw_plan, parse_constant=_reject_non_finite_json_constant)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Stored triage run '{tid}' has invalid plan_json: {exc}") from exc
    if not isinstance(parsed_plan, dict):
        raise ValueError(f"Stored triage run '{tid}' plan_json must be a JSON object.")
    item["plan"] = parsed_plan

    raw_manifest = item.pop("manifest_json", None)
    if raw_manifest is None:
        item["manifest"] = None
    else:
        if not isinstance(raw_manifest, str) or not raw_manifest.strip():
            raise ValueError(f"Stored triage run '{tid}' has empty manifest_json.")
        try:
            parsed_manifest = json.loads(raw_manifest, parse_constant=_reject_non_finite_json_constant)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Stored triage run '{tid}' has invalid manifest_json: {exc}") from exc
        if not isinstance(parsed_manifest, dict):
            raise ValueError(f"Stored triage run '{tid}' manifest_json must be a JSON object.")
        item["manifest"] = parsed_manifest

    item["ioc_hit_count"] = int(item.get("ioc_hit_count") or 0)
    return item


def _clean_str_list(raw: Any) -> List[str]:
    if not isinstance(raw, (list, tuple)):
        return []
    out: List[str] = []
    for elem in raw:
        s = str(elem or "").strip()
        if s:
            out.append(s)
    return out


def save_triage_run(
    db: Any,
    *,
    run_id: str,
    plan: Dict[str, Any],
    bundle_path: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Atomically upsert a BOD 26-04 forensic triage run plan into `triage_runs`."""
    if not isinstance(plan, dict):
        raise ValueError(f"Expected dict plan payload, got {type(plan).__name__}.")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError(f"Expected dict metadata or None, got {type(metadata).__name__}.")

    rid = str(run_id or "").strip()
    if not rid or "\x00" in rid:
        raise ValueError("save_triage_run requires a non-empty 'run_id'.")
    plan_run_id = _safe_optional_str(plan.get("run_id"))
    if plan_run_id is not None and plan_run_id != rid:
        raise ValueError(
            f"Triage plan run_id '{plan_run_id}' does not match target run_id '{rid}'."
        )

    triage_id = str(plan.get("triage_id") or "").strip()
    if not triage_id or "\x00" in triage_id:
        raise ValueError("Triage plan is missing required 'triage_id'.")

    handoff_id = _safe_optional_str(plan.get("handoff_id"))
    created_at_utc = _safe_optional_str(plan.get("created_at_utc")) or _utc_now_z()
    updated_at_utc = _safe_optional_str(plan.get("updated_at_utc")) or _utc_now_z()
    schema_version = _safe_optional_str(plan.get("schema_version")) or "TriagePlan@1.0"
    raw_status_val = plan.get("status")
    if raw_status_val is not None and not isinstance(raw_status_val, str):
        raise ValueError(
            f"save_triage_run accepts only 'PLANNED' or 'no_matching_findings' status, "
            f"got {raw_status_val!r}; use update_triage_run_evidence for PACKED/VERIFIED."
        )
    raw_status = (_safe_optional_str(raw_status_val) or "PLANNED").strip()
    if raw_status.upper() == "PLANNED":
        status = "PLANNED"
    elif raw_status.lower() == "no_matching_findings":
        status = "no_matching_findings"
    else:
        raise ValueError(
            f"save_triage_run accepts only 'PLANNED' or 'no_matching_findings' status, "
            f"got {raw_status!r}; use update_triage_run_evidence for PACKED/VERIFIED."
        )

    raw_verdict_val = plan.get("verdict")
    if (
        (raw_verdict_val is not None and not isinstance(raw_verdict_val, str))
        or _safe_optional_str(raw_verdict_val) is not None
    ):
        raise ValueError(
            "save_triage_run cannot set a forensic verdict; use update_triage_run_evidence."
        )
    verdict = None

    selector = plan.get("selector") if isinstance(plan.get("selector"), dict) else {}
    scope_obj = plan.get("scope") if isinstance(plan.get("scope"), dict) else {}

    raw_assets = (
        plan.get("target_asset_ids")
        if plan.get("target_asset_ids") is not None
        else scope_obj.get("asset_ids", plan.get("asset_ids", []))
    )
    raw_findings = (
        plan.get("target_finding_ids")
        if plan.get("target_finding_ids") is not None
        else scope_obj.get("finding_ids", plan.get("finding_ids", []))
    )
    raw_playbooks = (
        plan.get("playbook_ids")
        if plan.get("playbook_ids") is not None
        else scope_obj.get("playbook_ids", [])
    )
    raw_routing = (
        plan.get("routing_trace")
        if plan.get("routing_trace") is not None
        else scope_obj.get("routing_trace", {})
    )
    if not isinstance(raw_routing, (dict, list)):
        raw_routing = {}

    target_asset_ids = _clean_str_list(raw_assets)
    target_finding_ids = _clean_str_list(raw_findings)
    playbook_ids = _clean_str_list(raw_playbooks)

    selector_json = _strict_json_dumps(selector, sort_keys=True)
    target_aids_json = _strict_json_dumps(target_asset_ids)
    target_fids_json = _strict_json_dumps(target_finding_ids)
    playbook_ids_json = _strict_json_dumps(playbook_ids)
    routing_trace_json = _strict_json_dumps(raw_routing, sort_keys=True)
    plan_json = _strict_json_dumps(plan, sort_keys=True)
    eff_metadata = (
        metadata
        if metadata is not None
        else (plan.get("metadata") if isinstance(plan.get("metadata"), dict) else {})
    )
    metadata_json = _strict_json_dumps(eff_metadata, sort_keys=True)

    integrity_obj = plan.get("integrity") if isinstance(plan.get("integrity"), dict) else {}
    plan_sha256 = (
        _safe_optional_str(plan.get("plan_sha256"))
        or _safe_optional_str(integrity_obj.get("payload_sha256"))
        or hashlib.sha256(plan_json.encode("utf-8")).hexdigest()
    )
    bundle_path_str = str(bundle_path) if bundle_path is not None else _safe_optional_str(plan.get("bundle_path"))

    ensure_v21_schema(db)
    with _db_transaction(db) as conn:
        existing_row = conn.execute(
            """
            SELECT status, manifest_sha256, verdict, target_asset_ids_json, target_finding_ids_json
            FROM triage_runs
            WHERE run_id = ? AND triage_id = ?
            LIMIT 1
            """,
            [rid, triage_id],
        ).fetchone()
        if existing_row is not None:
            ex_status, ex_manifest_sha, _ex_verdict, ex_assets_json, ex_findings_json = existing_row
            ex_status_norm = str(ex_status or "").strip().upper()
            has_manifest = bool(str(ex_manifest_sha or "").strip())
            if ex_status_norm in ("PACKED", "VERIFIED") or has_manifest:
                try:
                    stored_assets_raw = json.loads(ex_assets_json) if ex_assets_json else []
                    stored_findings_raw = json.loads(ex_findings_json) if ex_findings_json else []
                except Exception as exc:
                    raise ValueError(
                        f"Refusing to overwrite already-packed/verified triage run '{triage_id}' "
                        f"(status={ex_status_norm or 'PACKED'}) for run '{rid}'."
                    ) from exc
                if not isinstance(stored_assets_raw, list) or not isinstance(stored_findings_raw, list):
                    raise ValueError(
                        f"Refusing to overwrite already-packed/verified triage run '{triage_id}' "
                        f"(status={ex_status_norm or 'PACKED'}) for run '{rid}'."
                    )
                stored_assets = {str(x).strip() for x in stored_assets_raw if str(x or "").strip()}
                stored_findings = {str(x).strip() for x in stored_findings_raw if str(x or "").strip()}
                incoming_assets = {str(x).strip() for x in target_asset_ids if str(x or "").strip()}
                incoming_findings = {str(x).strip() for x in target_finding_ids if str(x or "").strip()}
                if incoming_assets != stored_assets or incoming_findings != stored_findings:
                    raise ValueError(
                        f"Refusing to mutate scope of already-packed/verified triage run '{triage_id}' "
                        f"for run '{rid}'."
                    )
                raise ValueError(
                    f"Refusing to overwrite already-packed/verified triage run '{triage_id}' "
                    f"(status={ex_status_norm or 'PACKED'}) for run '{rid}'."
                )

        conn.execute(
            """
            INSERT INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, 0, ?)
            ON CONFLICT (run_id, triage_id) DO UPDATE SET
                handoff_id = COALESCE(EXCLUDED.handoff_id, triage_runs.handoff_id),
                updated_at_utc = EXCLUDED.updated_at_utc,
                schema_version = EXCLUDED.schema_version,
                status = CASE
                    WHEN UPPER(TRIM(COALESCE(triage_runs.status, ''))) IN ('PACKED', 'VERIFIED')
                      OR COALESCE(TRIM(triage_runs.manifest_sha256), '') != ''
                    THEN triage_runs.status
                    ELSE EXCLUDED.status
                END,
                verdict = CASE
                    WHEN UPPER(TRIM(COALESCE(triage_runs.status, ''))) IN ('PACKED', 'VERIFIED')
                      OR COALESCE(TRIM(triage_runs.manifest_sha256), '') != ''
                    THEN triage_runs.verdict
                    ELSE NULL
                END,
                selector_json = EXCLUDED.selector_json,
                target_asset_ids_json = CASE
                    WHEN UPPER(TRIM(COALESCE(triage_runs.status, ''))) IN ('PACKED', 'VERIFIED')
                      OR COALESCE(TRIM(triage_runs.manifest_sha256), '') != ''
                    THEN triage_runs.target_asset_ids_json
                    ELSE EXCLUDED.target_asset_ids_json
                END,
                target_finding_ids_json = CASE
                    WHEN UPPER(TRIM(COALESCE(triage_runs.status, ''))) IN ('PACKED', 'VERIFIED')
                      OR COALESCE(TRIM(triage_runs.manifest_sha256), '') != ''
                    THEN triage_runs.target_finding_ids_json
                    ELSE EXCLUDED.target_finding_ids_json
                END,
                playbook_ids_json = EXCLUDED.playbook_ids_json,
                routing_trace_json = EXCLUDED.routing_trace_json,
                plan_sha256 = EXCLUDED.plan_sha256,
                plan_json = EXCLUDED.plan_json,
                bundle_path = COALESCE(EXCLUDED.bundle_path, triage_runs.bundle_path),
                metadata_json = EXCLUDED.metadata_json
            """,
            [
                triage_id,
                rid,
                handoff_id,
                created_at_utc,
                updated_at_utc,
                schema_version,
                status,
                verdict,
                selector_json,
                target_aids_json,
                target_fids_json,
                playbook_ids_json,
                routing_trace_json,
                plan_sha256,
                plan_json,
                bundle_path_str,
                metadata_json,
            ],
        )

    saved = get_triage_run(db, triage_id=triage_id, run_id=rid)
    if saved is None:
        raise RuntimeError(f"Failed to reload persisted triage run '{triage_id}' for run '{rid}'.")
    return saved


def _normalize_triage_digest_hex(value: Any) -> str:
    s = str(value or "").strip().lower()
    if s.startswith("sha256:"):
        s = s[7:].strip()
    if len(s) == 64 and all(ch in "0123456789abcdef" for ch in s):
        return s
    return ""


def update_triage_run_evidence(
    db: Any,
    *,
    run_id: str,
    triage_id: str,
    manifest: Dict[str, Any],
    status: str = "PACKED",
    bundle_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Atomically record a packed/verified TriageEvidenceManifest@1.0 onto an existing `triage_runs` row."""
    if not isinstance(manifest, dict):
        raise ValueError(f"Expected dict manifest payload, got {type(manifest).__name__}.")

    rid = str(run_id or "").strip()
    tid = str(triage_id or "").strip()
    norm_status = str(status or "").strip().upper()
    if not rid or "\x00" in rid:
        raise ValueError("update_triage_run_evidence requires a non-empty 'run_id'.")
    if not tid or "\x00" in tid:
        raise ValueError("update_triage_run_evidence requires a non-empty 'triage_id'.")
    if not norm_status or "\x00" in norm_status:
        raise ValueError("update_triage_run_evidence requires a non-empty 'status'.")
    if norm_status not in ("PACKED", "VERIFIED"):
        raise ValueError(
            f"update_triage_run_evidence status must be 'PACKED' or 'VERIFIED', got {status!r}."
        )

    manifest_tid = _safe_optional_str(manifest.get("triage_id"))
    if manifest_tid is not None and manifest_tid != tid:
        raise ValueError(
            f"Evidence manifest triage_id '{manifest_tid}' does not match target triage_id '{tid}'."
        )
    manifest_rid = _safe_optional_str(manifest.get("run_id"))
    if manifest_rid is not None and manifest_rid != rid:
        raise ValueError(
            f"Evidence manifest run_id '{manifest_rid}' does not match target run_id '{rid}'."
        )

    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
    verdict = _safe_optional_str(analysis.get("verdict")) or _safe_optional_str(manifest.get("verdict"))
    hits = analysis.get("hits") if isinstance(analysis.get("hits"), list) else []
    ioc_hit_count = len(hits)

    manifest_json = _strict_json_dumps(manifest, sort_keys=True)
    integrity_obj = manifest.get("integrity") if isinstance(manifest.get("integrity"), dict) else {}
    manifest_sha256 = (
        _safe_optional_str(integrity_obj.get("payload_sha256"))
        or hashlib.sha256(manifest_json.encode("utf-8")).hexdigest()
    )
    updated_at_utc = _utc_now_z()
    bundle_path_str = str(bundle_path) if bundle_path is not None else None

    manifest_scope = manifest.get("scope") if isinstance(manifest.get("scope"), dict) else {}
    manifest_assets = {
        str(x).strip()
        for x in (manifest_scope.get("asset_ids") or [])
        if str(x or "").strip()
    }
    manifest_findings = {
        str(x).strip()
        for x in (manifest_scope.get("finding_ids") or [])
        if str(x or "").strip()
    }

    ensure_v21_schema(db)
    with _db_transaction(db) as conn:
        exists_row = conn.execute(
            """
            SELECT
                target_asset_ids_json,
                target_finding_ids_json,
                status,
                verdict,
                manifest_sha256,
                manifest_json
            FROM triage_runs
            WHERE run_id = ? AND triage_id = ?
            LIMIT 1
            """,
            [rid, tid],
        ).fetchone()
        if exists_row is None:
            raise ValueError(f"Triage run '{tid}' for run '{rid}' does not exist.")
        try:
            stored_assets_raw = json.loads(exists_row[0]) if exists_row[0] else []
            stored_findings_raw = json.loads(exists_row[1]) if exists_row[1] else []
        except Exception as exc:
            raise ValueError(
                f"Stored scope metadata for triage run '{tid}' (run '{rid}') is malformed."
            ) from exc
        stored_assets = {
            str(x).strip() for x in (stored_assets_raw or []) if str(x or "").strip()
        }
        stored_findings = {
            str(x).strip() for x in (stored_findings_raw or []) if str(x or "").strip()
        }
        if manifest_assets != stored_assets or manifest_findings != stored_findings:
            raise ValueError(
                f"Triage evidence manifest scope for '{tid}' (run '{rid}') does not match stored triage_runs target scope."
            )

        existing_status = str(exists_row[2] or "").strip().upper()
        existing_verdict = _safe_optional_str(exists_row[3])
        existing_manifest_sha256 = _safe_optional_str(exists_row[4])
        existing_manifest_json = exists_row[5]

        if existing_status == "VERIFIED":
            if norm_status != "VERIFIED":
                raise ValueError(
                    f"Refusing to downgrade VERIFIED triage run '{tid}' (run '{rid}') to status '{norm_status}'."
                )
            stored_sha_norm = _normalize_triage_digest_hex(existing_manifest_sha256)
            incoming_sha_norm = _normalize_triage_digest_hex(manifest_sha256)
            if (
                not stored_sha_norm
                or not incoming_sha_norm
                or not hmac.compare_digest(stored_sha_norm, incoming_sha_norm)
            ):
                raise ValueError(
                    f"Refusing to mutate manifest_sha256 of VERIFIED triage run '{tid}' (run '{rid}')."
                )
            if (existing_verdict or "") != (verdict or ""):
                raise ValueError(
                    f"Refusing to mutate verdict of VERIFIED triage run '{tid}' (run '{rid}') "
                    f"from {existing_verdict!r} to {verdict!r}."
                )
            existing_manifest_obj: Dict[str, Any] = {}
            if existing_manifest_json:
                try:
                    parsed_existing = json.loads(existing_manifest_json)
                except Exception as exc:
                    raise ValueError(
                        f"Stored manifest_json for VERIFIED triage run '{tid}' (run '{rid}') is malformed."
                    ) from exc
                if isinstance(parsed_existing, dict):
                    existing_manifest_obj = parsed_existing
            if existing_manifest_obj:
                existing_body_sha = hashlib.sha256(
                    _strict_json_dumps(
                        {k: v for k, v in existing_manifest_obj.items() if k != "integrity"},
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()
                incoming_body_sha = hashlib.sha256(
                    _strict_json_dumps(
                        {k: v for k, v in manifest.items() if k != "integrity"},
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()
                if not hmac.compare_digest(existing_body_sha, incoming_body_sha):
                    raise ValueError(
                        f"Refusing to mutate manifest body of VERIFIED triage run '{tid}' (run '{rid}')."
                    )
            existing_integrity = (
                existing_manifest_obj.get("integrity")
                if isinstance(existing_manifest_obj.get("integrity"), dict)
                else {}
            )
            existing_sums_sha = _normalize_triage_digest_hex(
                existing_integrity.get("sha256sums_sha256")
            )
            if existing_sums_sha:
                incoming_sums_sha = _normalize_triage_digest_hex(
                    integrity_obj.get("sha256sums_sha256")
                )
                if not incoming_sums_sha or not hmac.compare_digest(
                    existing_sums_sha, incoming_sums_sha
                ):
                    raise ValueError(
                        f"Refusing to mutate SHA256SUMS digest of VERIFIED triage run '{tid}' (run '{rid}')."
                    )
            existing_sig_alg = str(existing_integrity.get("signature_alg") or "").strip().lower()
            incoming_sig_alg = str(integrity_obj.get("signature_alg") or "").strip().lower()
            if existing_sig_alg == "hmac-sha256":
                if incoming_sig_alg != "hmac-sha256":
                    raise ValueError(
                        f"Refusing to downgrade HMAC-signed VERIFIED triage run '{tid}' (run '{rid}') to an unsigned manifest."
                    )
                existing_mac = _normalize_triage_digest_hex(existing_integrity.get("hmac_sha256"))
                incoming_mac = _normalize_triage_digest_hex(integrity_obj.get("hmac_sha256"))
                if (
                    not existing_mac
                    or not incoming_mac
                    or not hmac.compare_digest(existing_mac, incoming_mac)
                ):
                    raise ValueError(
                        f"Refusing to mutate HMAC signature of VERIFIED triage run '{tid}' (run '{rid}')."
                    )
        conn.execute(
            """
            UPDATE triage_runs
            SET
                updated_at_utc = ?,
                status = ?,
                verdict = ?,
                manifest_sha256 = ?,
                manifest_json = ?,
                bundle_path = COALESCE(?, bundle_path),
                ioc_hit_count = ?
            WHERE run_id = ? AND triage_id = ?
            """,
            [
                updated_at_utc,
                norm_status,
                verdict,
                manifest_sha256,
                manifest_json,
                bundle_path_str,
                ioc_hit_count,
                rid,
                tid,
            ],
        )

    updated = get_triage_run(db, triage_id=tid, run_id=rid)
    if updated is None:
        raise RuntimeError(f"Failed to reload updated triage run '{tid}' for run '{rid}'.")
    return updated


def get_triage_run(
    db: Any,
    *,
    triage_id: str,
    run_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch a stored BOD 26-04 forensic triage run by ID (returning None on pre-v2.2 RO DBs)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "triage_runs"):
        return None
    tid = str(triage_id or "").strip()
    if not tid:
        return None
    if run_id is not None:
        cursor = conn.execute(
            """
            SELECT
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            FROM triage_runs
            WHERE triage_id = ? AND run_id = ?
            ORDER BY updated_at_utc DESC, created_at_utc DESC
            LIMIT 1
            """,
            [tid, str(run_id)],
        )
    else:
        cursor = conn.execute(
            """
            SELECT
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            FROM triage_runs
            WHERE triage_id = ?
            ORDER BY updated_at_utc DESC, created_at_utc DESC, run_id DESC
            LIMIT 1
            """,
            [tid],
        )
    row = cursor.fetchone()
    if row is None:
        return None
    cols = [d[0] for d in cursor.description]
    return _decode_triage_run_row(cols, row)


def list_triage_runs(
    db: Any,
    *,
    run_id: Optional[str] = None,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    """List recorded BOD 26-04 forensic triage runs newest-first (returning [] on pre-v2.2 RO DBs)."""
    conn = _get_conn(db)
    if not _table_exists(conn, "triage_runs"):
        return []
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError(f"limit must be an integer, got {limit!r}.")
    bounded_limit = max(1, min(int(limit), 10_000))
    if run_id is not None:
        cursor = conn.execute(
            """
            SELECT
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            FROM triage_runs
            WHERE run_id = ?
            ORDER BY created_at_utc DESC, triage_id ASC
            LIMIT ?
            """,
            [str(run_id), bounded_limit],
        )
    else:
        cursor = conn.execute(
            """
            SELECT
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            FROM triage_runs
            ORDER BY created_at_utc DESC, triage_id ASC
            LIMIT ?
            """,
            [bounded_limit],
        )
    cols = [d[0] for d in cursor.description]
    return [_decode_triage_run_row(cols, r) for r in cursor.fetchall()]


def get_run_summary_counts(db: Any, run_id: str) -> Dict[str, Any]:
    """Return aggregate counts and breakdown buckets for a run."""
    conn = _get_conn(db)
    rid = str(run_id)
    snap_cols = _table_columns(conn, "enrichment_snapshots")
    has_pre_kev = "pre_kev_flag" in snap_cols

    asset_row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_assets,
            SUM(CASE WHEN inventory_status = 'matched' THEN 1 ELSE 0 END) AS matched_assets,
            SUM(CASE WHEN inventory_status = 'unmatched_shadow' THEN 1 ELSE 0 END) AS shadow_assets
        FROM assets WHERE run_id = ?
        """,
        [rid],
    ).fetchone()

    pre_kev_findings = 0
    if has_pre_kev:
        pk_row = conn.execute(
            """
            SELECT COUNT(DISTINCT f.finding_id)
            FROM findings f
            LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id
              AND UPPER(e.cve_id) = COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve))
            LEFT JOIN (
                SELECT DISTINCT fc.finding_id
                FROM finding_cves fc
                JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
                WHERE fc.run_id = ? AND COALESCE(es.pre_kev_flag, FALSE)
            ) fc_pre_kev ON fc_pre_kev.finding_id = f.finding_id
            WHERE f.run_id = ? AND (COALESCE(e.pre_kev_flag, FALSE) OR (fc_pre_kev.finding_id IS NOT NULL))
            """,
            [rid, rid],
        ).fetchone()
        pre_kev_findings = int(pk_row[0] or 0) if pk_row else 0

    remediation_action_count = 0
    if _table_exists(conn, "remediation_actions"):
        ra_row = conn.execute(
            "SELECT COUNT(*) FROM remediation_actions WHERE run_id = ?",
            [rid],
        ).fetchone()
        remediation_action_count = int(ra_row[0] or 0) if ra_row else 0

    vex_statement_count = 0
    if _table_exists(conn, "vex_statements"):
        vx_row = conn.execute(
            "SELECT COUNT(*) FROM vex_statements WHERE run_id = ?",
            [rid],
        ).fetchone()
        vex_statement_count = int(vx_row[0] or 0) if vx_row else 0

    vulncheck_kev_findings = 0
    if "in_vulncheck_kev" in snap_cols:
        vc_row = conn.execute(
            """
            SELECT COUNT(DISTINCT f.finding_id)
            FROM findings f
            LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id
              AND UPPER(e.cve_id) = COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve))
            LEFT JOIN (
                SELECT DISTINCT fc.finding_id
                FROM finding_cves fc
                JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
                WHERE fc.run_id = ? AND COALESCE(es.in_vulncheck_kev, FALSE)
            ) fc_vc ON fc_vc.finding_id = f.finding_id
            WHERE f.run_id = ? AND (COALESCE(e.in_vulncheck_kev, FALSE) OR (fc_vc.finding_id IS NOT NULL))
            """,
            [rid, rid],
        ).fetchone()
        vulncheck_kev_findings = int(vc_row[0] or 0) if vc_row else 0

    euvd_exploited_findings = 0
    if "euvd_exploited" in snap_cols:
        euvd_row = conn.execute(
            """
            SELECT COUNT(DISTINCT f.finding_id)
            FROM findings f
            LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
            LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id
              AND UPPER(e.cve_id) = COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve))
            LEFT JOIN (
                SELECT DISTINCT fc.finding_id
                FROM finding_cves fc
                JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id)
                WHERE fc.run_id = ? AND COALESCE(es.euvd_exploited, FALSE)
            ) fc_euvd ON fc_euvd.finding_id = f.finding_id
            WHERE f.run_id = ? AND (COALESCE(e.euvd_exploited, FALSE) OR (fc_euvd.finding_id IS NOT NULL))
            """,
            [rid, rid],
        ).fetchone()
        euvd_exploited_findings = int(euvd_row[0] or 0) if euvd_row else 0

    vex_conflict_override_findings = 0
    td_cols = _table_columns(conn, "triage_decisions")
    if "vex_status" in td_cols:
        vc_ov_row = conn.execute(
            "SELECT COUNT(*) FROM triage_decisions WHERE run_id = ? AND LOWER(COALESCE(vex_status, '')) = 'conflict_override'",
            [rid],
        ).fetchone()
        vex_conflict_override_findings = int(vc_ov_row[0] or 0) if vc_ov_row else 0

    finding_row = conn.execute(
        _KEV_CTES_SQL
        + """
        SELECT
            COUNT(*) AS total_findings,
            SUM(CASE WHEN f.scoring_track = 'cve_threat' THEN 1 ELSE 0 END) AS cve_findings,
            SUM(CASE WHEN f.scoring_track = 'exposure_weakness' THEN 1 ELSE 0 END) AS exposure_findings,
            SUM(CASE WHEN f.is_deduplicated THEN 1 ELSE 0 END) AS deduplicated_findings,
            SUM(
                CASE
                    WHEN (
                        (e_kev.cve_u IS NOT NULL)
                        OR (fc_kev.finding_id IS NOT NULL)
                        OR (s_kev.finding_id IS NOT NULL)
                    ) THEN 1
                    ELSE 0
                END
            ) AS kev_findings
        FROM findings f
        LEFT JOIN e_kev ON e_kev.cve_u = UPPER(f.primary_cve)
        LEFT JOIN fc_kev ON fc_kev.finding_id = f.finding_id
        LEFT JOIN s_kev ON s_kev.finding_id = f.finding_id
        WHERE f.run_id = ?
        """,
        [rid, rid, rid, rid],
    ).fetchone()

    by_priority_tier: Dict[str, int] = {}
    by_sla_bucket: Dict[str, int] = {}
    by_decision_status: Dict[str, int] = {}
    for g_tier, g_sla, g_stat, p_tier, sla_b, d_stat, cnt in conn.execute(
        """
        SELECT
            GROUPING(priority_tier),
            GROUPING(sla_bucket),
            GROUPING(decision_status),
            priority_tier,
            sla_bucket,
            decision_status,
            COUNT(*)
        FROM triage_decisions
        WHERE run_id = ?
        GROUP BY GROUPING SETS ((priority_tier), (sla_bucket), (decision_status))
        """,
        [rid],
    ).fetchall():
        c = int(cnt)
        if g_tier == 0 and p_tier is not None:
            by_priority_tier[str(p_tier)] = c
        elif g_sla == 0 and sla_b is not None:
            by_sla_bucket[str(sla_b)] = c
        elif g_stat == 0 and d_stat is not None:
            by_decision_status[str(d_stat)] = c

    by_risk_band: Dict[str, int] = {}
    for k, cnt in conn.execute(
        "SELECT risk_band, COUNT(*) FROM scores WHERE run_id = ? GROUP BY risk_band",
        [rid],
    ).fetchall():
        if k is not None:
            by_risk_band[str(k)] = int(cnt)

    by_severity: Dict[str, int] = {}
    by_scoring_track: Dict[str, int] = {}
    for g_sev, g_trk, sev, trk, cnt in conn.execute(
        """
        SELECT
            GROUPING(scanner_severity),
            GROUPING(scoring_track),
            scanner_severity,
            scoring_track,
            COUNT(*)
        FROM findings
        WHERE run_id = ?
        GROUP BY GROUPING SETS ((scanner_severity), (scoring_track))
        """,
        [rid],
    ).fetchall():
        c = int(cnt)
        if g_sev == 0 and sev is not None:
            by_severity[str(sev)] = c
        elif g_trk == 0 and trk is not None:
            by_scoring_track[str(trk)] = c

    return {
        "run_id": rid,
        "total_assets": int(asset_row[0] or 0),
        "matched_assets": int(asset_row[1] or 0),
        "shadow_assets": int(asset_row[2] or 0),
        "total_findings": int(finding_row[0] or 0),
        "cve_findings": int(finding_row[1] or 0),
        "exposure_findings": int(finding_row[2] or 0),
        "deduplicated_findings": int(finding_row[3] or 0),
        "kev_findings": int(finding_row[4] or 0),
        "pre_kev_findings": pre_kev_findings,
        "vulncheck_kev_findings": vulncheck_kev_findings,
        "euvd_exploited_findings": euvd_exploited_findings,
        "remediation_action_count": remediation_action_count,
        "vex_statement_count": vex_statement_count,
        "vex_not_affected_findings": int(by_decision_status.get("vex_not_affected", 0)),
        "vex_conflict_override_findings": vex_conflict_override_findings,
        "by_priority_tier": by_priority_tier,
        "by_sla_bucket": by_sla_bucket,
        "by_decision_status": by_decision_status,
        "by_risk_band": by_risk_band,
        "by_severity": by_severity,
        "by_scoring_track": by_scoring_track,
    }


def get_shadow_assets(db: Any, run_id: str) -> List[Dict[str, Any]]:
    """Return all unmatched shadow assets for a run with finding counts and max operational score."""
    conn = _get_conn(db)
    rid = str(run_id)
    cursor = conn.execute(
        _KEV_CTES_SQL
        + """
        SELECT
            a.run_id, a.asset_id, a.canonical_key, a.hostname, a.ip_address,
            a.target_uri, a.image_or_repo, a.os, a.declared_criticality,
            a.derived_criticality, a.internet_facing, a.owner, a.env_tags_json,
            a.inventory_status, a.open_ports_json,
            COUNT(f.finding_id) AS finding_count,
            MAX(s.operational_score) AS max_operational_score,
            SUM(
                CASE
                    WHEN (
                        (e_kev.cve_u IS NOT NULL)
                        OR (fc_kev.finding_id IS NOT NULL)
                        OR (s_kev.finding_id IS NOT NULL)
                    ) THEN 1
                    ELSE 0
                END
            ) AS kev_count
        FROM assets a
        LEFT JOIN findings f ON f.run_id = a.run_id AND f.asset_id = a.asset_id
        LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id
        LEFT JOIN e_kev ON e_kev.cve_u = UPPER(f.primary_cve)
        LEFT JOIN fc_kev ON fc_kev.finding_id = f.finding_id
        LEFT JOIN s_kev ON s_kev.finding_id = f.finding_id
        WHERE a.run_id = ? AND a.inventory_status = 'unmatched_shadow'
        GROUP BY
            a.run_id, a.asset_id, a.canonical_key, a.hostname, a.ip_address,
            a.target_uri, a.image_or_repo, a.os, a.declared_criticality,
            a.derived_criticality, a.internet_facing, a.owner, a.env_tags_json,
            a.inventory_status, a.open_ports_json
        ORDER BY max_operational_score DESC NULLS LAST, finding_count DESC, a.asset_id ASC
        """,
        [rid, rid, rid, rid],
    )
    cols = [d[0] for d in cursor.description]
    out: List[Dict[str, Any]] = []
    for raw in cursor.fetchall():
        item = dict(zip(cols, raw))
        item["env_tags"] = _json_loads_safe(item.pop("env_tags_json", None), {})
        item["open_ports"] = _json_loads_safe(item.pop("open_ports_json", None), [])
        item["finding_count"] = int(item.get("finding_count") or 0)
        item["kev_count"] = int(item.get("kev_count") or 0)
        out.append(item)
    return out


def list_runs(db: Any) -> List[Dict[str, Any]]:
    """List recorded runs ordered newest-first with asset and finding counts."""
    conn = _get_conn(db)
    run_cols = _table_columns(conn, "runs")
    vex_sha_sql = "r.vex_sha256" if "vex_sha256" in run_cols else "NULL AS vex_sha256"
    cursor = conn.execute(
        f"""
        SELECT
            r.run_id, r.created_at_utc, r.vpp_version, r.profile,
            r.config_sha256, r.assets_sha256, r.decisions_sha256,
            {vex_sha_sql},
            r.intel_metadata_json, r.manifest_digest, r.input_files_json,
            r.baseline_run_id,
            COALESCE(ac.cnt, 0) AS asset_count,
            COALESCE(fc.cnt, 0) AS finding_count
        FROM runs r
        LEFT JOIN (SELECT run_id, COUNT(*) AS cnt FROM assets GROUP BY run_id) ac ON ac.run_id = r.run_id
        LEFT JOIN (SELECT run_id, COUNT(*) AS cnt FROM findings GROUP BY run_id) fc ON fc.run_id = r.run_id
        ORDER BY r.created_at_utc DESC, r.run_id ASC
        """
    )
    cols = [d[0] for d in cursor.description]
    out: List[Dict[str, Any]] = []
    for raw in cursor.fetchall():
        item = dict(zip(cols, raw))
        item["intel_metadata"] = _json_loads_safe(item.pop("intel_metadata_json", None), {})
        item["input_files"] = _json_loads_safe(item.pop("input_files_json", None), [])
        item["asset_count"] = int(item.get("asset_count") or 0)
        item["finding_count"] = int(item.get("finding_count") or 0)
        out.append(item)
    return out
