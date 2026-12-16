# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import math
import os
import platform
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Optional, Union

import duckdb

from vulnparse_pin import __version__
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops, open_for_write_non_pfh
from vulnparse_pin.utils.schema_validate import validate_runmanifest_schema


_HASH_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming hash chunks

VOLATILE_PATHS = {
    "generated_at_utc",
    "pass_summaries.started_at_utc",
    "pass_summaries.ended_at_utc",
    "decision_ledger.entries.ts",
}


def _sha256_bytes(payload: bytes) -> str:
    return f"sha256:{sha256(payload).hexdigest()}"


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _open_regular_readonly_fd(path: Path, *, allow_symlinks: bool = False, label: str = "file") -> int:
    """Open an existing regular file read-only, rejecting symlinks (when forbidden), FIFOs, dirs, and devices."""
    flags = os.O_RDONLY
    if not allow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular {label}: {path}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _file_sha256(path: Optional[Union[Path, str]], *, allow_symlinks: bool = False) -> Optional[str]:
    if path is None:
        return None
    p = Path(path)
    try:
        fd = _open_regular_readonly_fd(p, allow_symlinks=allow_symlinks, label="artifact")
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None
    except OSError:
        return None
    digest = sha256()
    with os.fdopen(fd, "rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _get_conn(db: Any) -> duckdb.DuckDBPyConnection:
    if isinstance(db, duckdb.DuckDBPyConnection):
        return db
    conn = getattr(db, "conn", None)
    if conn is not None:
        return conn
    raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}")


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not permitted: {token!r}")


def _safe_finite_float(val: Any, default: Optional[float] = None) -> Optional[float]:
    if val is None or isinstance(val, bool) or val == "":
        return default
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(num):
        return default
    return num


def _sanitize_finite_json(value: Any) -> Any:
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _sanitize_finite_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_finite_json(v) for v in value]
    if isinstance(value, tuple):
        return [_sanitize_finite_json(v) for v in value]
    return value


def _json_loads_safe(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        loaded = json.loads(raw, parse_constant=_reject_non_finite_json_constant)
        return loaded if loaded is not None else default
    except Exception:
        return default


def _coerce_mapping(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    if is_dataclass(value):
        coerced = asdict(value)
        return coerced if isinstance(coerced, dict) else {}
    if hasattr(value, "__dict__"):
        return dict(getattr(value, "__dict__", {}))
    return {}


def _sequence_len(value: Any) -> int:
    if isinstance(value, (str, bytes, bytearray)):
        return 0
    try:
        return len(value)
    except TypeError:
        return 0


def _summarize_pass_metrics(pass_name: str, data: Any) -> Dict[str, Any]:
    data = _coerce_mapping(data)
    if not data:
        return {}

    name = str(pass_name or "").lower()

    if name == "scoring":
        coverage = data.get("coverage", {}) if isinstance(data.get("coverage"), dict) else {}
        scored_findings = data.get("scored_findings")
        asset_scores = data.get("asset_scores")
        asset_criticality = data.get("asset_criticality")
        whole_cve_traces = 0
        union_exploit_findings = 0
        union_kev_findings = 0
        if isinstance(scored_findings, dict):
            for rec in scored_findings.values():
                if not isinstance(rec, dict):
                    continue
                trace = rec.get("score_trace", {})
                if not isinstance(trace, dict):
                    continue
                if trace.get("aggregation_mode"):
                    whole_cve_traces += 1
                union = trace.get("union_flags", {})
                if isinstance(union, dict):
                    if bool(union.get("exploit", False)):
                        union_exploit_findings += 1
                    if bool(union.get("kev", False)):
                        union_kev_findings += 1
        metrics = {
            "total_findings": int(coverage.get("total_findings", 0) or 0),
            "scored_findings": int(
                coverage.get("scored_findings", len(scored_findings) if isinstance(scored_findings, dict) else 0) or 0
            ),
            "coverage_ratio": _safe_finite_float(coverage.get("coverage_ratio"), 0.0),
            "assets_scored": len(asset_scores) if isinstance(asset_scores, dict) else 0,
            "assets_with_criticality": len(asset_criticality) if isinstance(asset_criticality, dict) else 0,
            "highest_risk_asset": data.get("highest_risk_asset"),
            "highest_risk_asset_score": _safe_finite_float(data.get("highest_risk_asset_score")),
            "avg_scored_risk": _safe_finite_float(data.get("avg_scored_risk")),
            "avg_operational_risk": _safe_finite_float(data.get("avg_operational_risk")),
            "whole_cve_trace_findings": whole_cve_traces,
            "union_exploit_findings": union_exploit_findings,
            "union_kev_findings": union_kev_findings,
        }
        return metrics

    if name == "topn":
        assets = data.get("assets")
        findings_by_asset = data.get("findings_by_asset")
        global_top = data.get("global_top_findings")
        error_block = data.get("error") if isinstance(data.get("error"), dict) else {}
        whole_cve_reason_mentions = 0
        if isinstance(findings_by_asset, dict):
            for ranked in findings_by_asset.values():
                if not isinstance(ranked, (list, tuple)):
                    continue
                for finding in ranked:
                    if not isinstance(finding, dict):
                        continue
                    reasons = finding.get("reasons", [])
                    if not isinstance(reasons, (list, tuple)):
                        continue
                    if any("Whole-of-CVEs Aggregated" in str(reason) for reason in reasons):
                        whole_cve_reason_mentions += 1
        return {
            "rank_basis": data.get("rank_basis"),
            "status": data.get("status", "ok"),
            "error_code": error_block.get("code"),
            "k": data.get("k"),
            "decay_weights": _sequence_len(data.get("decay")),
            "ranked_assets": _sequence_len(assets),
            "assets_with_ranked_findings": len(findings_by_asset) if isinstance(findings_by_asset, dict) else 0,
            "global_top_findings": _sequence_len(global_top),
            "whole_cve_reason_mentions": whole_cve_reason_mentions,
        }

    if name == "summary":
        overview = data.get("overview", {}) if isinstance(data.get("overview"), dict) else {}
        top_risks = data.get("top_risks")
        remediation = data.get("remediation_priorities", {}) if isinstance(data.get("remediation_priorities"), dict) else {}
        aggregated_top_risks = 0
        if isinstance(top_risks, (list, tuple)):
            for item in top_risks:
                if not isinstance(item, dict):
                    continue
                if item.get("aggregated_cve_count") is not None:
                    aggregated_top_risks += 1
        return {
            "total_assets": int(overview.get("total_assets", 0) or 0),
            "total_findings": int(overview.get("total_findings", 0) or 0),
            "top_risks": _sequence_len(top_risks),
            "top_risks_with_aggregated_context": aggregated_top_risks,
            "immediate_action": int(remediation.get("immediate_action", 0) or 0),
            "high_priority": int(remediation.get("high_priority", 0) or 0),
            "medium_priority": int(remediation.get("medium_priority", 0) or 0),
        }

    if name == "aci":
        metrics = data.get("metrics", {}) if isinstance(data.get("metrics"), dict) else {}
        caps = metrics.get("capabilities_detected", {}) if isinstance(metrics.get("capabilities_detected"), dict) else {}
        chains = metrics.get("chain_candidates_detected", {}) if isinstance(metrics.get("chain_candidates_detected"), dict) else {}
        conf = metrics.get("confidence_buckets", {}) if isinstance(metrics.get("confidence_buckets"), dict) else {}
        return {
            "total_findings": int(metrics.get("total_findings", 0) or 0),
            "inferred_findings": int(metrics.get("inferred_findings", 0) or 0),
            "coverage_ratio": _safe_finite_float(metrics.get("coverage_ratio"), 0.0),
            "uplifted_findings": int(metrics.get("uplifted_findings", 0) or 0),
            "capability_types": len(caps),
            "chain_types": len(chains),
            "confidence_low": int(conf.get("low", 0) or 0),
            "confidence_medium": int(conf.get("medium", 0) or 0),
            "confidence_high": int(conf.get("high", 0) or 0),
        }

    if name == "nmap_adapter":
        asset_open_ports = data.get("asset_open_ports") if isinstance(data.get("asset_open_ports"), dict) else {}
        nse_cves_by_asset = data.get("nse_cves_by_asset") if isinstance(data.get("nse_cves_by_asset"), dict) else {}
        unmatched_asset_ids = data.get("unmatched_asset_ids") if isinstance(data.get("unmatched_asset_ids"), (list, tuple)) else []

        open_port_bindings = 0
        for ports in asset_open_ports.values():
            if isinstance(ports, (list, tuple, set)):
                open_port_bindings += len(ports)

        nse_cve_bindings = 0
        for cves in nse_cves_by_asset.values():
            if isinstance(cves, (list, tuple, set)):
                nse_cve_bindings += len(cves)

        return {
            "status": data.get("status"),
            "source_file": data.get("source_file"),
            "host_count": int(data.get("host_count", 0) or 0),
            "matched_asset_count": int(data.get("matched_asset_count", 0) or 0),
            "unmatched_asset_count": len(unmatched_asset_ids),
            "assets_with_open_ports": len(asset_open_ports),
            "assets_with_nse_cves": len(nse_cves_by_asset),
            "open_port_bindings": open_port_bindings,
            "nse_cve_bindings": nse_cve_bindings,
        }

    return {}


def _build_pass_summaries(scan_result) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    derived = getattr(scan_result, "derived", None)
    passes = getattr(derived, "passes", {}) if derived is not None else {}
    for _, pass_result in passes.items():
        meta = getattr(pass_result, "meta", None)
        if meta is None:
            continue
        summaries.append(
            {
                "name": getattr(meta, "name", "unknown"),
                "version": getattr(meta, "version", "unknown"),
                "started_at_utc": getattr(meta, "created_at_utc", None),
                "ended_at_utc": getattr(meta, "created_at_utc", None),
                "metrics": _summarize_pass_metrics(getattr(meta, "name", "unknown"), getattr(pass_result, "data", {})),
            }
        )
    return summaries


def _remove_volatile_fields(payload: Any) -> Any:
    """Return copy suitable for deterministic digesting by removing volatile timestamps."""
    if not isinstance(payload, dict):
        raise ValueError("RunManifest integrity failed: manifest must be an object.")
    try:
        data = json.loads(json.dumps(payload, allow_nan=False))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"RunManifest integrity failed: non-JSON value in manifest ({exc}).") from exc
    if not isinstance(data, dict):
        raise ValueError("RunManifest integrity failed: manifest must be an object.")

    data.pop("generated_at_utc", None)
    pass_summaries = data.get("pass_summaries")
    if pass_summaries is not None:
        if not isinstance(pass_summaries, list):
            raise ValueError("RunManifest integrity failed: pass_summaries must be a list.")
        for idx, ps in enumerate(pass_summaries):
            if not isinstance(ps, dict):
                raise ValueError(f"RunManifest integrity failed: pass_summaries[{idx}] must be an object.")
            ps.pop("started_at_utc", None)
            ps.pop("ended_at_utc", None)

    ledger = data.get("decision_ledger")
    if isinstance(ledger, dict):
        entries = ledger.get("entries")
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    entry.pop("ts", None)
    return data


def _compute_manifest_digest(payload: Dict[str, Any]) -> str:
    if not isinstance(payload, dict):
        raise ValueError("RunManifest integrity failed: manifest must be an object.")
    try:
        working = json.loads(json.dumps(payload, allow_nan=False))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"RunManifest integrity failed: non-JSON value in manifest ({exc}).") from exc
    if not isinstance(working, dict):
        raise ValueError("RunManifest integrity failed: manifest must be an object.")
    verification = working.get("verification")
    if verification is not None and not isinstance(verification, dict):
        raise ValueError("RunManifest integrity failed: verification must be an object.")
    if isinstance(verification, dict):
        verification["manifest_digest"] = None
    non_volatile = _remove_volatile_fields(working)
    return _sha256_text(_canonical_json(non_volatile))


def _is_safe_relpath(raw_rel: str) -> bool:
    s = str(raw_rel or "").strip()
    if not s or s in (".", "..") or "\\" in s or "\x00" in s:
        return False
    p = Path(s)
    if p.drive or p.root or p.is_absolute():
        return False
    return ".." not in p.parts and "." not in p.parts


def _assert_inside_base_dir(candidate: Path, base_resolved: Path, *, raw_label: str) -> None:
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise ValueError(f"Unable to resolve output path '{raw_label}': {exc}") from exc
    if not resolved.is_relative_to(base_resolved):
        raise ValueError(f"Listed output artifact escapes manifest base directory: {raw_label}")


def _build_relative_outputs(
    outputs: Dict[str, Optional[str]],
    manifest_dir: Optional[Union[Path, str]],
) -> Dict[str, str]:
    """Build portable relative paths (to `manifest_dir`) for artifacts inside the manifest directory."""
    if manifest_dir is None:
        return {}
    base_resolved = Path(manifest_dir).resolve()
    rel_map: Dict[str, str] = {}
    for key, raw_path in (outputs or {}).items():
        if not raw_path:
            continue
        candidate = Path(str(raw_path))
        if not candidate.is_absolute():
            candidate = Path(manifest_dir) / candidate
        try:
            rel = candidate.resolve().relative_to(base_resolved)
        except ValueError:
            continue
        rel_posix = rel.as_posix()
        if rel_posix and _is_safe_relpath(rel_posix):
            rel_map[str(key)] = rel_posix
    return rel_map


def _assert_raw_output_path_safe(raw_path: str) -> str:
    raw_str = str(raw_path)
    if "\x00" in raw_str:
        raise ValueError(f"Unsafe output path containing NUL byte in RunManifest: {raw_path!r}")
    raw_norm = raw_str.replace("\\", "/")
    if ".." in raw_norm.split("/"):
        raise ValueError(f"Unsafe traversal segment in RunManifest output path: {raw_path}")
    return raw_str


def _assert_rel_matches_raw_output_path(raw_str: str, rel_path: str) -> None:
    raw_posix = raw_str.replace("\\", "/").rstrip("/")
    rel_posix = Path(rel_path).as_posix().rstrip("/")
    raw_is_abs = (
        Path(raw_str).is_absolute()
        or raw_posix.startswith("/")
        or (len(raw_posix) >= 3 and raw_posix[0].isalpha() and raw_posix[1] == ":" and raw_posix[2] == "/")
    )
    if raw_is_abs:
        if not raw_posix.endswith("/" + rel_posix):
            raise ValueError(
                f"RunManifest output path '{raw_str}' is inconsistent with outputs_rel '{rel_path}'."
            )
    else:
        if Path(raw_posix).as_posix().rstrip("/") != rel_posix:
            raise ValueError(
                f"RunManifest relative output path '{raw_str}' does not match outputs_rel '{rel_path}'."
            )


def _resolve_output_artifact_path(
    raw_path: str,
    *,
    rel_path: Optional[str] = None,
    base_dir: Optional[Path] = None,
    allow_relocated: bool = True,
    allow_external: bool = False,
) -> Path:
    if base_dir is None:
        if not allow_external:
            raise ValueError(
                "RunManifest output verification requires base_dir for path confinement unless allow_external=True."
            )
        raw_str = _assert_raw_output_path_safe(raw_path)
        if rel_path is not None:
            if not _is_safe_relpath(rel_path):
                raise ValueError(f"Unsafe relative output path in RunManifest: {rel_path}")
            _assert_rel_matches_raw_output_path(raw_str, rel_path)
            return Path(rel_path)
        return Path(raw_str)

    raw_str = _assert_raw_output_path_safe(raw_path)
    base_resolved = base_dir.resolve()
    if rel_path is not None:
        if not _is_safe_relpath(rel_path):
            raise ValueError(f"Unsafe relative output path in RunManifest: {rel_path}")
        _assert_rel_matches_raw_output_path(raw_str, rel_path)
        joined = base_dir / rel_path
        _assert_inside_base_dir(joined, base_resolved, raw_label=rel_path)
        return joined

    candidate = Path(raw_str)
    if not candidate.is_absolute():
        if not _is_safe_relpath(raw_str):
            raise ValueError(f"Unsafe relative output path in RunManifest: {raw_path}")
        joined = base_dir / candidate
        _assert_inside_base_dir(joined, base_resolved, raw_label=raw_str)
        return joined

    try:
        if candidate.resolve().is_relative_to(base_resolved):
            return candidate
    except OSError:
        pass

    if allow_relocated and candidate.name and candidate.name not in (".", ".."):
        relocated = base_dir / candidate.name
        if os.path.lexists(str(relocated)):
            _assert_inside_base_dir(relocated, base_resolved, raw_label=raw_str)
            return relocated

    if allow_external:
        return candidate
    raise ValueError(f"Listed output artifact escapes manifest base directory: {raw_path}")


def _collect_output_hashes(
    outputs: Dict[str, Optional[str]],
    *,
    base_dir: Optional[Union[Path, str]] = None,
) -> Dict[str, str]:
    """Compute SHA-256 digests for regular output artifacts that exist on disk."""
    hashes: Dict[str, str] = {}
    resolved_base = Path(base_dir) if base_dir is not None else None
    for key, raw_path in (outputs or {}).items():
        if not raw_path:
            continue
        raw_str = str(raw_path)
        if "\x00" in raw_str:
            raise ValueError(f"Unsafe output path containing NUL byte for '{key}'.")
        out_path = Path(raw_str)
        if not out_path.is_absolute() and resolved_base is not None:
            out_path = resolved_base / out_path
        _check_no_symlinks_or_loops(out_path, label=f"output artifact '{key}'")
        if not out_path.is_file():
            continue
        digest = _file_sha256(out_path)
        if digest:
            hashes[str(key)] = digest
    return hashes


def _collect_input_file_hashes(input_files: List[str]) -> Dict[str, Optional[str]]:
    """Compute per-file SHA-256 digests for recorded scan inputs."""
    hashes: Dict[str, Optional[str]] = {}
    for raw_path in input_files:
        raw_str = str(raw_path)
        if "\x00" in raw_str:
            raise ValueError(f"Unsafe input file path containing NUL byte: {raw_path!r}")
        p = Path(raw_str)
        _check_no_symlinks_or_loops(p, label=f"input artifact '{raw_str}'")
        hashes[raw_str] = None if not p.is_file() else _file_sha256(p)
    return hashes


_SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _verify_ml_governance_block(ml_gov: Any) -> None:
    if not isinstance(ml_gov, dict):
        raise ValueError("RunManifest integrity failed: ml_governance must be an object.")
    ml_mode = ml_gov.get("ml_mode")
    if ml_mode not in {"off", "shadow", "active"}:
        raise ValueError(f"RunManifest integrity failed: invalid ml_governance.ml_mode '{ml_mode}'.")
    provider = ml_gov.get("provider")
    if provider not in {"auto", "core", "onnx"}:
        raise ValueError(f"RunManifest integrity failed: invalid ml_governance.provider '{provider}'.")
    model_ids = ml_gov.get("model_ids")
    if not isinstance(model_ids, list) or not all(isinstance(m, str) and m.strip() for m in model_ids):
        raise ValueError("RunManifest integrity failed: ml_governance.model_ids must be a list of non-empty strings.")
    if len(set(model_ids)) != len(model_ids):
        raise ValueError("RunManifest integrity failed: ml_governance.model_ids contains duplicates.")
    model_hashes = ml_gov.get("model_hashes")
    if not isinstance(model_hashes, dict):
        raise ValueError("RunManifest integrity failed: ml_governance.model_hashes must be an object.")
    for k, v in model_hashes.items():
        if not isinstance(k, str) or not k.strip():
            raise ValueError("RunManifest integrity failed: ml_governance.model_hashes keys must be non-empty strings.")
        if not isinstance(v, str) or not _SHA256_PREF_RE.match(v):
            raise ValueError(f"RunManifest integrity failed: invalid SHA-256 digest in ml_governance.model_hashes['{k}'].")
    if set(model_ids) != set(model_hashes.keys()):
        raise ValueError(
            "RunManifest integrity failed: ml_governance.model_ids and ml_governance.model_hashes keys mismatch."
        )
    if ml_mode == "off" and model_ids:
        raise ValueError("RunManifest integrity failed: ml_governance.model_ids must be empty when ml_mode='off'.")


def _build_ml_governance_block(*, ctx: Any = None, sources: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    if sources and isinstance(sources.get("ml_governance"), dict):
        gov = dict(sources["ml_governance"])
        _verify_ml_governance_block(gov)
        return gov

    from vulnparse_pin.ml import get_ml_status, resolve_ml_policy

    pol = resolve_ml_policy(ctx=ctx)
    if pol.mode == "off":
        return {
            "ml_mode": "off",
            "provider": pol.provider,
            "model_ids": [],
            "model_hashes": {},
        }

    status = get_ml_status(config_or_policy=pol, strict=True)
    model_ids: List[str] = []
    model_hashes: Dict[str, str] = {}
    for key in ("aci", "pre_kev"):
        info = (status.get("models") or {}).get(key) or {}
        mid = info.get("model_id")
        mhash = info.get("sha256")
        if mid and mhash:
            if mid not in model_hashes:
                model_ids.append(str(mid))
            model_hashes[str(mid)] = str(mhash)
    return {
        "ml_mode": pol.mode,
        "provider": pol.provider,
        "model_ids": model_ids,
        "model_hashes": model_hashes,
    }


def _resolve_ml_governance_from_db(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    intel_meta: Dict[str, Any],
    explicit_ml_governance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if explicit_ml_governance is not None:
        gov = dict(explicit_ml_governance)
        _verify_ml_governance_block(gov)
        return gov

    if isinstance(intel_meta.get("ml_governance"), dict):
        gov = dict(intel_meta["ml_governance"])
        _verify_ml_governance_block(gov)
        return gov

    from vulnparse_pin.ml import get_ml_status, load_signed_model, resolve_ml_policy

    pol = resolve_ml_policy()
    ml_mode = str(intel_meta.get("ml_mode") or "").strip().lower()
    provider = str(intel_meta.get("ml_provider") or pol.provider or "auto").strip().lower()
    if provider not in {"auto", "core", "onnx"}:
        provider = "auto"

    observed_ids: List[str] = []
    observed_hashes: Dict[str, str] = {}

    if intel_meta.get("pre_kev_model_id") and intel_meta.get("pre_kev_model_sha256"):
        pk_id = str(intel_meta["pre_kev_model_id"])
        pk_sha = str(intel_meta["pre_kev_model_sha256"])
        if pk_id not in observed_ids:
            observed_ids.append(pk_id)
        observed_hashes[pk_id] = pk_sha

    if intel_meta.get("aci_model_id") and intel_meta.get("aci_model_sha256"):
        aci_id = str(intel_meta["aci_model_id"])
        aci_sha = str(intel_meta["aci_model_sha256"])
        if aci_id not in observed_ids:
            observed_ids.append(aci_id)
        observed_hashes[aci_id] = aci_sha

    try:
        aci_cols = {
            str(r[1]) for r in conn.execute("PRAGMA table_info('aci_signals')").fetchall() if r and len(r) > 1
        }
        if "ml_model_id" in aci_cols:
            for (mid,) in conn.execute(
                "SELECT DISTINCT ml_model_id FROM aci_signals WHERE run_id = ? AND ml_model_id IS NOT NULL",
                [run_id],
            ).fetchall():
                if mid and str(mid) not in observed_ids:
                    observed_ids.append(str(mid))
    except Exception:
        pass

    try:
        for sc_mode, sc_mid, sc_sha in conn.execute(
            "SELECT DISTINCT json_extract_string(score_trace_json, '$.ml_aci.ml_mode'), "
            "json_extract_string(score_trace_json, '$.ml_aci.model_id'), "
            "json_extract_string(score_trace_json, '$.ml_aci.model_sha256') "
            "FROM scores WHERE run_id = ? LIMIT 10",
            [run_id],
        ).fetchall():
            if not ml_mode and sc_mode in {"off", "shadow", "active"}:
                ml_mode = str(sc_mode)
            if sc_mid:
                mid_s = str(sc_mid)
                if mid_s not in observed_ids:
                    observed_ids.append(mid_s)
                if sc_sha and mid_s not in observed_hashes and _SHA256_PREF_RE.match(str(sc_sha)):
                    observed_hashes[mid_s] = str(sc_sha)
    except Exception:
        pass

    observed_ids = list(dict.fromkeys(observed_ids))

    if ml_mode not in {"off", "shadow", "active"}:
        ml_mode = pol.mode

    if ml_mode == "off":
        return {
            "ml_mode": "off",
            "provider": provider,
            "model_ids": [],
            "model_hashes": {},
        }

    candidate_paths: List[str] = []
    for raw_p in (
        intel_meta.get("aci_model_path"),
        intel_meta.get("pre_kev_model_path"),
        pol.aci_model_path,
        pol.pre_kev_model_path,
    ):
        if raw_p and str(raw_p).strip():
            candidate_paths.append(str(raw_p).strip())

    for mid in list(observed_ids):
        if mid not in observed_hashes:
            try:
                loaded = load_signed_model(mid, provider=provider)
                observed_hashes[mid] = loaded.sha256
            except Exception:
                for cpath in candidate_paths:
                    try:
                        loaded_custom = load_signed_model(cpath, provider=provider)
                        if loaded_custom.model_id == mid:
                            observed_hashes[mid] = loaded_custom.sha256
                            break
                    except Exception:
                        continue

    if not observed_ids:
        try:
            status = get_ml_status(config_or_policy=pol, strict=False)
            for key in ("aci", "pre_kev"):
                info = (status.get("models") or {}).get(key) or {}
                if info.get("signature_valid") and info.get("model_id") and info.get("sha256"):
                    mid = str(info["model_id"])
                    if mid not in observed_hashes:
                        observed_ids.append(mid)
                    observed_hashes[mid] = str(info["sha256"])
        except Exception:
            pass

    missing_or_invalid = [
        mid
        for mid in observed_ids
        if mid not in observed_hashes or not _SHA256_PREF_RE.match(str(observed_hashes[mid]))
    ]
    if missing_or_invalid:
        raise ValueError(
            "RunManifest integrity failed: unable to resolve signed SHA-256 digest for observed ML model(s): "
            + ", ".join(missing_or_invalid)
        )

    final_ids = list(observed_ids)
    final_hashes = {mid: observed_hashes[mid] for mid in final_ids}
    return {
        "ml_mode": ml_mode,
        "provider": provider,
        "model_ids": final_ids,
        "model_hashes": final_hashes,
    }


def _normalize_optional_vex_sha256(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"RunManifest integrity failed: vex_sha256 must be a string, got {type(value).__name__}.")
    cleaned = value.strip()
    return cleaned if cleaned else None


def _resolve_vex_sha256_from_ctx_or_sources(ctx: Any, sources: Optional[Dict[str, Any]]) -> Optional[str]:
    if isinstance(sources, dict) and sources.get("vex_sha256") is not None:
        return _normalize_optional_vex_sha256(sources.get("vex_sha256"))
    services = getattr(ctx, "services", None) if ctx is not None else None
    vex_reg = getattr(ctx, "vex_registry", None) if ctx is not None else None
    if vex_reg is None and services is not None:
        vex_reg = getattr(services, "vex_registry", None)
    if vex_reg is None:
        return None
    raw_agg = getattr(vex_reg, "aggregate_sha256", None)
    if isinstance(raw_agg, str) and raw_agg.strip():
        cleaned = raw_agg.strip()
        return cleaned if cleaned.startswith("sha256:") else f"sha256:{cleaned}"
    stmts = getattr(vex_reg, "statements", None)
    if stmts:
        pairs = sorted(
            (str(getattr(s, "document_sha256", "")), str(getattr(s, "statement_id", "")))
            for s in stmts
        )
        return _sha256_text(_canonical_json(pairs))
    return None


def verify_runmanifest_integrity(manifest: Dict[str, Any]) -> None:
    if not isinstance(manifest, dict):
        raise ValueError("RunManifest integrity failed: manifest must be an object.")
    ledger = manifest.get("decision_ledger")
    if not isinstance(ledger, dict):
        raise ValueError("RunManifest integrity failed: decision_ledger must be an object.")
    entries = ledger.get("entries")
    if not isinstance(entries, list):
        raise ValueError("RunManifest integrity failed: decision_ledger.entries must be a list.")
    claimed_count = ledger.get("entry_count")
    if not isinstance(claimed_count, int) or isinstance(claimed_count, bool) or claimed_count != len(entries):
        raise ValueError(
            f"RunManifest integrity failed: entry_count ({claimed_count}) does not match entries length ({len(entries)})."
        )

    expected_prev = _sha256_text("vpp-ledger-empty-root-v1")

    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"RunManifest integrity failed: entry at index {index} is not an object.")
        seq = entry.get("seq")
        if isinstance(seq, bool) or seq != index:
            raise ValueError(f"RunManifest integrity failed: non-sequential entry seq at index {index}.")

        if entry.get("prev_hash") != expected_prev:
            raise ValueError(f"RunManifest integrity failed: prev_hash mismatch at seq {index}.")

        hash_input = {
            "seq": entry.get("seq"),
            "ts": entry.get("ts"),
            "component": entry.get("component"),
            "event_type": entry.get("event_type"),
            "subject_ref": entry.get("subject_ref"),
            "why": entry.get("why"),
            "evidence_digest": entry.get("evidence_digest"),
            "prev_hash": entry.get("prev_hash"),
        }
        expected_entry_hash = _sha256_text(_canonical_json(hash_input))
        if entry.get("entry_hash") != expected_entry_hash:
            raise ValueError(f"RunManifest integrity failed: entry_hash mismatch at seq {index}.")

        expected_prev = expected_entry_hash

    chain_root = ledger.get("chain_root")
    if chain_root != expected_prev:
        raise ValueError("RunManifest integrity failed: chain_root does not match final entry hash.")

    if "ml_governance" in manifest:
        _verify_ml_governance_block(manifest.get("ml_governance"))

    observed_vex_hashes: Dict[str, str] = {}
    for loc_label, container in (
        ("vex_sha256", manifest),
        ("inputs.vex_sha256", manifest.get("inputs") if isinstance(manifest.get("inputs"), dict) else {}),
        (
            "config_hashes.vex_sha256",
            manifest.get("config_hashes") if isinstance(manifest.get("config_hashes"), dict) else {},
        ),
    ):
        if "vex_sha256" in container and container["vex_sha256"] is not None:
            raw_v = container["vex_sha256"]
            if not isinstance(raw_v, str) or not raw_v.strip():
                raise ValueError(f"RunManifest integrity failed: {loc_label} must be a non-empty string.")
            observed_vex_hashes[loc_label] = raw_v.strip()
    if len(set(observed_vex_hashes.values())) > 1:
        raise ValueError(
            "RunManifest integrity failed: inconsistent vex_sha256 values across manifest sections: "
            + ", ".join(f"{k}={v}" for k, v in sorted(observed_vex_hashes.items()))
        )

    verification = manifest.get("verification")
    if not isinstance(verification, dict):
        raise ValueError("RunManifest integrity failed: verification must be an object.")
    claimed_digest = verification.get("manifest_digest")
    if not isinstance(claimed_digest, str) or not claimed_digest:
        raise ValueError("RunManifest integrity failed: verification.manifest_digest must be a non-empty string.")
    expected_digest = _compute_manifest_digest(manifest)
    if claimed_digest != expected_digest:
        raise ValueError("RunManifest integrity failed: manifest_digest mismatch.")


def verify_runmanifest_outputs(
    manifest: Dict[str, Any],
    *,
    base_dir: Optional[Union[Path, str]] = None,
    pfh: Optional[Any] = None,
    allow_relocated: bool = True,
    allow_external: bool = False,
) -> Dict[str, Path]:
    """Verify listed manifest output files exist on disk and match recorded SHA-256 digests."""
    if not isinstance(manifest, dict):
        raise ValueError("RunManifest validation failed: manifest must be an object.")
    raw_outputs = manifest.get("outputs")
    if raw_outputs is not None and not isinstance(raw_outputs, dict):
        raise ValueError("RunManifest validation failed: outputs must be an object.")
    outputs = raw_outputs or {}
    raw_outputs_rel = manifest.get("outputs_rel")
    if raw_outputs_rel is not None and not isinstance(raw_outputs_rel, dict):
        raise ValueError("RunManifest validation failed: outputs_rel must be an object.")
    outputs_rel = raw_outputs_rel or {}
    output_hashes = manifest.get("output_hashes") or manifest.get("outputs_sha256") or {}
    if not isinstance(output_hashes, dict):
        raise ValueError("RunManifest validation failed: output_hashes must be an object.")

    resolved_base = Path(base_dir) if base_dir is not None else None
    check_symlinks = True if pfh is None else bool(getattr(pfh, "forbid_symlinks_read", True))
    verified_paths: Dict[str, Path] = {}

    for key, raw_path in outputs.items():
        if not raw_path:
            continue
        rel_val = outputs_rel.get(key)
        if rel_val is not None:
            if not isinstance(rel_val, str) or not rel_val.strip():
                raise ValueError(f"Unsafe relative output path in RunManifest: {rel_val!r}")
            rel_arg: Optional[str] = rel_val
        else:
            rel_arg = None
        out_path = _resolve_output_artifact_path(
            str(raw_path),
            rel_path=rel_arg,
            base_dir=resolved_base,
            allow_relocated=allow_relocated,
            allow_external=allow_external,
        )
        if check_symlinks:
            _check_no_symlinks_or_loops(out_path, label=f"output artifact '{key}'")
        if pfh is not None:
            out_path = Path(pfh.ensure_readable_file(out_path, label=f"output artifact '{key}'"))
        if not out_path.exists() or not out_path.is_file():
            raise ValueError(f"Listed output artifact '{key}' is missing: {out_path}")

        expected_hash = output_hashes.get(str(key))
        if not expected_hash:
            raise ValueError(f"Missing output SHA-256 digest for listed artifact '{key}'.")
        actual_hash = _file_sha256(out_path, allow_symlinks=not check_symlinks)
        if not actual_hash or not hmac.compare_digest(str(expected_hash), str(actual_hash)):
            raise ValueError(
                f"Output artifact '{key}' digest mismatch: expected {expected_hash}, got {actual_hash}"
            )
        verified_paths[str(key)] = out_path

    for key, expected_hash in output_hashes.items():
        if not expected_hash or str(key) in verified_paths:
            continue
        raw_path = outputs.get(key)
        if not raw_path:
            raise ValueError(f"Output hash recorded for missing output key '{key}'.")

    return verified_paths


def verify_runmanifest_file(
    path: Path,
    *,
    verify_outputs: bool = False,
    pfh: Optional[Any] = None,
    allow_relocated: bool = True,
    allow_external: bool = False,
) -> Dict[str, Any]:
    p = Path(path)
    check_symlinks = True if pfh is None else bool(getattr(pfh, "forbid_symlinks_read", True))
    if check_symlinks:
        _check_no_symlinks_or_loops(p, label="RunManifest file")
    try:
        fd = _open_regular_readonly_fd(p, allow_symlinks=not check_symlinks, label="RunManifest file")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw_text = handle.read()
    except OSError as e:
        raise ValueError(f"RunManifest validation failed: unable to read '{p}': {e}") from e
    except UnicodeDecodeError as e:
        raise ValueError(f"RunManifest validation failed: invalid UTF-8 ({e}).") from e

    try:
        payload = json.loads(raw_text, parse_constant=_reject_non_finite_json_constant)
    except (json.JSONDecodeError, ValueError) as e:
        raise ValueError(f"RunManifest validation failed: invalid JSON ({e}).") from e

    if not isinstance(payload, dict):
        raise ValueError("RunManifest validation failed: top-level JSON value must be an object.")

    validate_runmanifest_schema(payload)
    verify_runmanifest_integrity(payload)
    if verify_outputs:
        verify_runmanifest_outputs(
            payload,
            base_dir=p.parent,
            pfh=pfh,
            allow_relocated=allow_relocated,
            allow_external=allow_external,
        )
    return payload


def verify_runmanifest(
    manifest_or_path: Union[Dict[str, Any], Path, str],
    *,
    verify_outputs: bool = False,
    base_dir: Optional[Union[Path, str]] = None,
    pfh: Optional[Any] = None,
    allow_relocated: bool = True,
    allow_external: bool = False,
) -> Dict[str, Any]:
    """Verify a RunManifest dict or JSON file against schema, integrity digests, and optional output files."""
    if isinstance(manifest_or_path, (Path, str)):
        return verify_runmanifest_file(
            Path(manifest_or_path),
            verify_outputs=verify_outputs,
            pfh=pfh,
            allow_relocated=allow_relocated,
            allow_external=allow_external,
        )
    if not isinstance(manifest_or_path, dict):
        raise ValueError("RunManifest validation failed: expected dict or file path.")
    validate_runmanifest_schema(manifest_or_path)
    verify_runmanifest_integrity(manifest_or_path)
    if verify_outputs:
        verify_runmanifest_outputs(
            manifest_or_path,
            base_dir=base_dir,
            pfh=pfh,
            allow_relocated=allow_relocated,
            allow_external=allow_external,
        )
    return manifest_or_path


def build_runmanifest(
    *,
    ctx,
    _args,
    scan_result,
    sources: dict,
    scanner_input: Path,
    output_paths: Optional[Dict[str, Optional[Path]]] = None,
    manifest_dir: Optional[Union[Path, str]] = None,
) -> Dict[str, Any]:
    services = getattr(ctx, "services", None)
    ledger = getattr(services, "ledger", None) if services is not None else None
    ledger_snapshot = ledger.snapshot() if ledger is not None else None

    config_dir = Path(ctx.paths.config_dir)
    config_yaml = config_dir / "config.yaml"
    scoring_json = config_dir / "scoring.json"
    topn_json = config_dir / "tn_triage.json"

    pass_summaries = _build_pass_summaries(scan_result)
    runmanifest_mode = str(getattr(services, "runmanifest_mode", "compact") or "compact").lower()
    if runmanifest_mode not in {"compact", "expanded"}:
        runmanifest_mode = "compact"

    ledger_block: Dict[str, Any]
    if ledger_snapshot is None:
        ledger_block = {
            "chain_version": "1.0",
            "entry_count": 0,
            "chain_root": _sha256_text("vpp-ledger-empty-root-v1"),
            "entries": [],
        }
    else:
        ledger_block = {
            "chain_version": ledger_snapshot.chain_version,
            "entry_count": ledger_snapshot.entry_count,
            "chain_root": ledger_snapshot.chain_root,
            "entries": [asdict(e) for e in ledger_snapshot.entries],
        }

    outputs = {
        "json": str(output_paths.get("json")) if output_paths and output_paths.get("json") else None,
        "csv": str(output_paths.get("csv")) if output_paths and output_paths.get("csv") else None,
        "executive_markdown": str(output_paths.get("md")) if output_paths and output_paths.get("md") else None,
        "technical_markdown": str(output_paths.get("md_technical")) if output_paths and output_paths.get("md_technical") else None,
    }

    manifest: Dict[str, Any] = {
        "manifest_version": "1.0",
        "runmanifest_mode": runmanifest_mode,
        "run_id": _sha256_text(f"{scanner_input}:{_utc_now_z()}"),
        "generated_at_utc": _utc_now_z(),
        "runtime": {
            "vulnparse_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "inputs": {
            "target_path": str(scanner_input),
            "target_sha256": _file_sha256(scanner_input),
        },
        "config_hashes": {
            "config_yaml_sha256": _file_sha256(config_yaml),
            "scoring_json_sha256": _file_sha256(scoring_json),
            "tn_triage_json_sha256": _file_sha256(topn_json),
        },
        "outputs": outputs,
        "outputs_rel": _build_relative_outputs(outputs, manifest_dir),
        "output_hashes": _collect_output_hashes(outputs, base_dir=manifest_dir),
        "enrichment_summary": {
            "kev_enabled": bool(sources.get("kev")),
            "epss_enabled": bool(sources.get("epss")),
            "nvd_enabled": sources.get("nvd"),
            "exploit_enabled": bool(sources.get("exploitdb")),
            "stats": _sanitize_finite_json(dict(sources.get("stats", {}))),
        },
        "pass_summaries": pass_summaries,
        "decision_ledger": ledger_block,
        "ml_governance": _build_ml_governance_block(ctx=ctx, sources=sources),
        "verification": {
            "canonicalization": "json-c14n-v1",
            "volatile_fields_excluded": sorted(VOLATILE_PATHS),
            "manifest_digest": None,
        },
    }

    eff_vex_sha = _resolve_vex_sha256_from_ctx_or_sources(ctx, sources)
    if eff_vex_sha is not None:
        manifest["vex_sha256"] = eff_vex_sha
        manifest["inputs"]["vex_sha256"] = eff_vex_sha
        manifest["config_hashes"]["vex_sha256"] = eff_vex_sha

    digest = _compute_manifest_digest(manifest)
    manifest["verification"]["manifest_digest"] = digest
    return manifest


def _db_group_counts(conn: duckdb.DuckDBPyConnection, sql: str, run_id: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for k, cnt in conn.execute(sql, [run_id]).fetchall():
        if k is not None:
            out[str(k)] = int(cnt)
    return out


def _build_db_pass_summaries(
    conn: duckdb.DuckDBPyConnection,
    run_id: str,
    profile: Optional[str],
    created_at_utc: Optional[str],
    mode: str,
) -> List[Dict[str, Any]]:
    summaries: List[Dict[str, Any]] = []

    aci_row = conn.execute(
        "SELECT COUNT(*), SUM(CASE WHEN capabilities_json != '[]' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN COALESCE(uplift_score, 0.0) > 0 THEN 1 ELSE 0 END) "
        "FROM aci_signals WHERE run_id = ?",
        [run_id],
    ).fetchone()
    if aci_row and int(aci_row[0] or 0) > 0:
        summaries.append(
            {
                "name": "ACI",
                "version": "2.0",
                "started_at_utc": created_at_utc,
                "ended_at_utc": created_at_utc,
                "metrics": {
                    "total_findings": int(aci_row[0] or 0),
                    "inferred_findings": int(aci_row[1] or 0),
                    "uplifted_findings": int(aci_row[2] or 0),
                },
            }
        )

    score_row = conn.execute(
        "SELECT COUNT(*), AVG(raw_risk_score), AVG(operational_score) FROM scores WHERE run_id = ?",
        [run_id],
    ).fetchone()
    total_findings = int((conn.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?", [run_id]).fetchone() or (0,))[0] or 0)
    if score_row and int(score_row[0] or 0) > 0:
        avg_raw = _safe_finite_float(score_row[1])
        avg_op = _safe_finite_float(score_row[2])
        sc_metrics: Dict[str, Any] = {
            "total_findings": total_findings,
            "scored_findings": int(score_row[0] or 0),
            "avg_raw_score": round(avg_raw, 4) if avg_raw is not None else None,
            "avg_operational_score": round(avg_op, 4) if avg_op is not None else None,
        }
        if mode == "expanded":
            sc_metrics["by_risk_band"] = _db_group_counts(
                conn, "SELECT risk_band, COUNT(*) FROM scores WHERE run_id = ? GROUP BY risk_band", run_id
            )
            sc_metrics["by_scoring_track"] = _db_group_counts(
                conn, "SELECT scoring_track, COUNT(*) FROM scores WHERE run_id = ? GROUP BY scoring_track", run_id
            )
        summaries.append(
            {
                "name": "Scoring",
                "version": "3.0",
                "started_at_utc": created_at_utc,
                "ended_at_utc": created_at_utc,
                "metrics": sc_metrics,
            }
        )

    triage_cnt = int((conn.execute("SELECT COUNT(*) FROM triage_decisions WHERE run_id = ?", [run_id]).fetchone() or (0,))[0] or 0)
    if triage_cnt > 0:
        by_tier = _db_group_counts(
            conn, "SELECT priority_tier, COUNT(*) FROM triage_decisions WHERE run_id = ? GROUP BY priority_tier", run_id
        )
        by_status = _db_group_counts(
            conn, "SELECT decision_status, COUNT(*) FROM triage_decisions WHERE run_id = ? GROUP BY decision_status", run_id
        )
        tr_metrics: Dict[str, Any] = {
            "profile": profile or "default",
            "triaged_findings": triage_cnt,
            "by_priority_tier": by_tier,
            "by_decision_status": by_status,
            "invalidated_decisions": int(
                by_status.get("deferred_invalidated", 0)
                + by_status.get("accepted_invalidated", 0)
                + by_status.get("mitigated_invalidated", 0)
            ),
        }
        if mode == "expanded":
            tr_metrics["by_sla_bucket"] = _db_group_counts(
                conn, "SELECT sla_bucket, COUNT(*) FROM triage_decisions WHERE run_id = ? GROUP BY sla_bucket", run_id
            )
        summaries.append(
            {
                "name": "Triage",
                "version": "2.0",
                "started_at_utc": created_at_utc,
                "ended_at_utc": created_at_utc,
                "metrics": tr_metrics,
            }
        )

    asset_row = conn.execute(
        "SELECT COUNT(*), SUM(CASE WHEN inventory_status = 'matched' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN inventory_status = 'unmatched_shadow' THEN 1 ELSE 0 END) "
        "FROM assets WHERE run_id = ?",
        [run_id],
    ).fetchone()
    kev_cnt = int(
        (
            conn.execute(
                "SELECT COUNT(*) "
                "FROM findings f "
                "LEFT JOIN scores s ON s.run_id = f.run_id AND s.finding_id = f.finding_id "
                "LEFT JOIN enrichment_snapshots e ON e.run_id = f.run_id "
                "AND UPPER(e.cve_id) = COALESCE(UPPER(NULLIF(json_extract_string(s.score_trace_json, '$.primary_cve'), '')), UPPER(f.primary_cve)) "
                "LEFT JOIN ("
                "SELECT fc.finding_id, BOOL_OR(COALESCE(es.in_kev, FALSE)) AS fc_in_kev "
                "FROM finding_cves fc "
                "JOIN enrichment_snapshots es ON es.run_id = fc.run_id AND UPPER(es.cve_id) = UPPER(fc.cve_id) "
                "WHERE fc.run_id = ? "
                "GROUP BY fc.finding_id"
                ") fc_agg ON fc_agg.finding_id = f.finding_id "
                "WHERE f.run_id = ? AND ("
                "COALESCE(e.in_kev, FALSE) "
                "OR COALESCE(fc_agg.fc_in_kev, FALSE) "
                "OR COALESCE(TRY_CAST(json_extract(s.score_trace_json, '$.in_kev') AS BOOLEAN), FALSE)"
                ")",
                [run_id, run_id],
            ).fetchone()
            or (0,)
        )[0]
        or 0
    )
    summaries.append(
        {
            "name": "Summary",
            "version": "2.0",
            "started_at_utc": created_at_utc,
            "ended_at_utc": created_at_utc,
            "metrics": {
                "total_assets": int(asset_row[0] or 0) if asset_row else 0,
                "matched_assets": int(asset_row[1] or 0) if asset_row else 0,
                "shadow_assets": int(asset_row[2] or 0) if asset_row else 0,
                "total_findings": total_findings,
                "kev_findings": kev_cnt,
            },
        }
    )
    return summaries


def _load_db_ledger_block(conn: duckdb.DuckDBPyConnection, run_id: str) -> Dict[str, Any]:
    rows = conn.execute(
        """
        SELECT seq, ts, component, event_type, subject_ref, why, evidence_digest, prev_hash, entry_hash
        FROM ledger_events
        WHERE run_id = ?
        ORDER BY seq ASC
        """,
        [run_id],
    ).fetchall()

    empty_root = _sha256_text("vpp-ledger-empty-root-v1")
    if not rows:
        return {
            "chain_version": "1.0",
            "entry_count": 0,
            "chain_root": empty_root,
            "entries": [],
        }

    entries: List[Dict[str, Any]] = []
    expected_prev = empty_root
    for seq, ts, component, event_type, subject_ref, why_raw, ev_digest, prev_hash, entry_hash in rows:
        why_obj = _json_loads_safe(why_raw, None) if isinstance(why_raw, str) else why_raw
        if not isinstance(why_obj, dict):
            why_obj = {
                "reason_code": "LEDGER_EVENT",
                "reason_text": str(why_raw or ""),
                "factor_refs": [],
            }
        else:
            why_obj = dict(why_obj)
            why_obj.setdefault("reason_code", "LEDGER_EVENT")
            why_obj.setdefault("reason_text", "")
            refs = why_obj.get("factor_refs")
            why_obj["factor_refs"] = [str(x) for x in refs] if isinstance(refs, list) else []

        raw_ev_digest = "" if ev_digest is None else str(ev_digest)
        raw_prev = "" if prev_hash is None else str(prev_hash)
        raw_entry = "" if entry_hash is None else str(entry_hash)

        entries.append(
            {
                "seq": int(seq),
                "ts": str(ts),
                "component": str(component),
                "event_type": str(event_type),
                "subject_ref": str(subject_ref),
                "why": why_obj,
                "evidence_digest": raw_ev_digest,
                "prev_hash": raw_prev,
                "entry_hash": raw_entry,
            }
        )
        expected_prev = raw_entry or expected_prev

    return {
        "chain_version": "1.0",
        "entry_count": len(entries),
        "chain_root": entries[-1]["entry_hash"] if entries else empty_root,
        "entries": entries,
    }


def build_runmanifest_from_db(
    db: Any,
    run_id: str,
    *,
    config_hashes: Optional[Dict[str, Optional[str]]] = None,
    outputs: Optional[Dict[str, Optional[str]]] = None,
    mode: str = "compact",
    manifest_dir: Optional[Union[Path, str]] = None,
    ml_governance: Optional[Dict[str, Any]] = None,
    vex_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build a schema-validated, hash-chain-verifiable RunManifest v2 directly from
    DuckDB `.vpp.db` run tables (`runs`, `ledger_events`, `enrichment_snapshots`,
    `aci_signals`, `scores`, `triage_decisions`, `findings`, `assets`).
    """
    conn = _get_conn(db)
    rid = str(run_id)
    runmanifest_mode = str(mode or "compact").strip().lower()
    if runmanifest_mode not in {"compact", "expanded"}:
        raise ValueError(f"Invalid runmanifest mode '{mode}'. Expected 'compact' or 'expanded'.")

    run_cols = {
        str(r[1]).lower()
        for r in conn.execute("PRAGMA table_info('runs')").fetchall()
        if r and len(r) > 1
    }
    vex_col_sql = "vex_sha256" if "vex_sha256" in run_cols else "NULL AS vex_sha256"
    run_row = conn.execute(
        f"""
        SELECT run_id, created_at_utc, vpp_version, profile,
               config_sha256, assets_sha256, decisions_sha256,
               intel_metadata_json, manifest_digest, input_files_json, baseline_run_id,
               {vex_col_sql}
        FROM runs
        WHERE run_id = ?
        """,
        [rid],
    ).fetchone()

    if run_row is None:
        has_assets = conn.execute("SELECT 1 FROM assets WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        has_findings = conn.execute("SELECT 1 FROM findings WHERE run_id = ? LIMIT 1", [rid]).fetchone()
        if has_assets is None and has_findings is None:
            raise ValueError(f"Run '{rid}' does not exist in database.")
        created_at_utc = _utc_now_z()
        vpp_version = __version__
        profile: Optional[str] = "default"
        db_config_sha = None
        db_assets_sha = None
        db_decisions_sha = None
        db_vex_sha = None
        intel_meta: Dict[str, Any] = {}
        input_files: List[str] = []
        baseline_run_id = None
    else:
        (
            _,
            created_at_utc,
            vpp_version,
            profile,
            db_config_sha,
            db_assets_sha,
            db_decisions_sha,
            intel_meta_raw,
            _,
            input_files_raw,
            baseline_run_id,
            db_vex_sha,
        ) = run_row
        vpp_version = vpp_version or __version__
        intel_meta = _json_loads_safe(intel_meta_raw, {})
        if not isinstance(intel_meta, dict):
            intel_meta = {}
        else:
            intel_meta = _sanitize_finite_json(intel_meta)
        raw_files = _json_loads_safe(input_files_raw, [])
        input_files = [str(f) for f in raw_files] if isinstance(raw_files, list) else []

    cfg_h = dict(config_hashes or {})
    assets_sha = cfg_h.get("assets_sha256") or cfg_h.get("assets_yaml_sha256") or db_assets_sha
    decisions_sha = cfg_h.get("decisions_sha256") or cfg_h.get("decisions_yaml_sha256") or db_decisions_sha
    eff_vex_sha = _normalize_optional_vex_sha256(
        vex_sha256 if vex_sha256 is not None else (cfg_h.get("vex_sha256") or db_vex_sha)
    )

    normalized_config_hashes: Dict[str, Optional[str]] = {
        "config_yaml_sha256": cfg_h.get("config_yaml_sha256", db_config_sha),
        "scoring_json_sha256": cfg_h.get("scoring_json_sha256"),
        "tn_triage_json_sha256": cfg_h.get("tn_triage_json_sha256"),
        "assets_sha256": assets_sha,
        "decisions_sha256": decisions_sha,
    }
    for k, v in cfg_h.items():
        if k == "vex_sha256":
            continue
        if k not in normalized_config_hashes:
            normalized_config_hashes[str(k)] = v
    if eff_vex_sha is not None:
        normalized_config_hashes["vex_sha256"] = eff_vex_sha

    out_in = dict(outputs or {})
    normalized_outputs: Dict[str, Optional[str]] = {
        "json": str(out_in["json"]) if out_in.get("json") else None,
        "csv": str(out_in["csv"]) if out_in.get("csv") else None,
        "executive_markdown": str(out_in.get("executive_markdown") or out_in.get("md"))
        if (out_in.get("executive_markdown") or out_in.get("md"))
        else None,
        "technical_markdown": str(out_in.get("technical_markdown") or out_in.get("md_technical"))
        if (out_in.get("technical_markdown") or out_in.get("md_technical"))
        else None,
    }
    for k, v in out_in.items():
        if k not in {"json", "csv", "executive_markdown", "technical_markdown", "md", "md_technical"}:
            normalized_outputs[str(k)] = str(v) if v is not None else None

    target_path_str = ", ".join(input_files) if input_files else f"duckdb://{rid}"
    input_file_hashes = _collect_input_file_hashes(input_files)
    if len(input_files) == 1:
        target_sha = input_file_hashes.get(input_files[0])
    elif len(input_files) > 1 and all(input_file_hashes.get(f) for f in input_files):
        target_sha = _sha256_text(
            _canonical_json([{"path": f, "sha256": input_file_hashes[f]} for f in input_files])
        )
    else:
        target_sha = None
    outputs_rel = _build_relative_outputs(normalized_outputs, manifest_dir)
    output_hashes = _collect_output_hashes(normalized_outputs, base_dir=manifest_dir)

    snap_stats = conn.execute(
        """
        SELECT
            COUNT(*),
            SUM(CASE WHEN COALESCE(in_kev, FALSE) THEN 1 ELSE 0 END),
            SUM(CASE WHEN epss_score IS NOT NULL THEN 1 ELSE 0 END),
            SUM(CASE WHEN COALESCE(verified_exploit, FALSE) THEN 1 ELSE 0 END),
            SUM(CASE WHEN COALESCE(heuristic_exploit_mention, FALSE) THEN 1 ELSE 0 END),
            SUM(CASE WHEN LOWER(COALESCE(cvss_provenance, '')) = 'nvd' THEN 1 ELSE 0 END),
            MAX(epss_model_version),
            MAX(epss_date)
        FROM enrichment_snapshots
        WHERE run_id = ?
        """,
        [rid],
    ).fetchone()

    total_cves = int(snap_stats[0] or 0) if snap_stats else 0
    kev_hits = int(snap_stats[1] or 0) if snap_stats else 0
    epss_hits = int(snap_stats[2] or 0) if snap_stats else 0
    ver_exp_hits = int(snap_stats[3] or 0) if snap_stats else 0
    heur_exp_hits = int(snap_stats[4] or 0) if snap_stats else 0
    nvd_hits = int(snap_stats[5] or 0) if snap_stats else 0
    if snap_stats and snap_stats[6] and "epss_model_version" not in intel_meta:
        intel_meta["epss_model_version"] = snap_stats[6]
    if snap_stats and snap_stats[7] and "epss_score_date" not in intel_meta:
        intel_meta["epss_score_date"] = snap_stats[7]

    kev_enabled = bool(intel_meta.get("kev_catalog_version") or intel_meta.get("kev_sha256") or kev_hits > 0)
    epss_enabled = bool(intel_meta.get("epss_model_version") or intel_meta.get("epss_sha256") or epss_hits > 0)
    nvd_enabled: Any = intel_meta.get("nvd_status") if intel_meta.get("nvd_status") is not None else (nvd_hits > 0)
    exploit_enabled = bool(intel_meta.get("exploit_enabled") or ver_exp_hits > 0)
    ghsa_enabled = bool(intel_meta["ghsa_enabled"]) if intel_meta.get("ghsa_enabled") is not None else None
    osv_enabled = bool(intel_meta["osv_enabled"]) if intel_meta.get("osv_enabled") is not None else None

    pass_summaries = _build_db_pass_summaries(conn, rid, profile, created_at_utc, runmanifest_mode)
    ledger_block = _load_db_ledger_block(conn, rid)

    manifest: Dict[str, Any] = {
        "manifest_version": "2.0",
        "runmanifest_mode": runmanifest_mode,
        "run_id": rid,
        "profile": profile,
        "assets_sha256": assets_sha,
        "decisions_sha256": decisions_sha,
        "generated_at_utc": _utc_now_z(),
        "runtime": {
            "vulnparse_version": str(vpp_version),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "inputs": {
            "target_path": target_path_str,
            "target_sha256": target_sha,
            "input_files": input_files,
            "input_files_sha256": input_file_hashes,
            "baseline_run_id": baseline_run_id,
        },
        "config_hashes": normalized_config_hashes,
        "outputs": normalized_outputs,
        "outputs_rel": outputs_rel,
        "output_hashes": output_hashes,
        "enrichment_summary": {
            "kev_enabled": kev_enabled,
            "epss_enabled": epss_enabled,
            "nvd_enabled": nvd_enabled,
            "exploit_enabled": exploit_enabled,
            "ghsa_enabled": ghsa_enabled,
            "osv_enabled": osv_enabled,
            "intel_metadata": intel_meta,
            "stats": {
                "snapshot_cves": total_cves,
                "kev_hits": kev_hits,
                "epss_hits": epss_hits,
                "verified_exploit_hits": ver_exp_hits,
                "heuristic_exploit_hits": heur_exp_hits,
                "nvd_cvss_hits": nvd_hits,
            },
        },
        "pass_summaries": pass_summaries,
        "decision_ledger": ledger_block,
        "ml_governance": _resolve_ml_governance_from_db(conn, rid, intel_meta, ml_governance),
        "verification": {
            "canonicalization": "json-c14n-v1",
            "volatile_fields_excluded": sorted(VOLATILE_PATHS),
            "manifest_digest": None,
        },
    }

    if eff_vex_sha is not None:
        manifest["vex_sha256"] = eff_vex_sha
        manifest["inputs"]["vex_sha256"] = eff_vex_sha

    digest = _compute_manifest_digest(manifest)
    manifest["verification"]["manifest_digest"] = digest
    validate_runmanifest_schema(manifest)
    return manifest


def write_runmanifest(ctx, manifest: Dict[str, Any], output_path: Union[Path, str]) -> None:
    validate_runmanifest_schema(manifest)
    verify_runmanifest_integrity(manifest)
    rm_text = json.dumps(manifest, indent=2, allow_nan=False) + "\n"
    out_p = Path(output_path).expanduser()

    from vulnparse_pin.core.handoff import (
        _atomic_restore_bytes,
        _cleanup_missing_dirs,
        _collect_missing_dirs,
        _safe_unlink_regular_file,
        _snapshot_existing_regular_bytes,
        regular_file_matches_snapshot_strict,
    )
    from vulnparse_pin.io.pfhandler import FilePathError
    from vulnparse_pin.storage.db import _check_no_symlinks_or_loops

    if ctx is None:
        _check_no_symlinks_or_loops(out_p, label="RunManifest output")
        missing_dirs = _collect_missing_dirs(out_p.parent)
        pre_existed, pre_bytes = _snapshot_existing_regular_bytes(out_p, allow_oversized_identity_only=False)
        pre_mode = stat.S_IMODE(os.lstat(str(out_p)).st_mode) if (pre_existed and os.name == "posix") else 0o600
        try:
            with open_for_write_non_pfh(out_p, label="RunManifest output", encoding="utf-8") as f:
                f.write(rm_text)
        except BaseException as orig_exc:
            rb_errs: List[Tuple[Exception, str]] = []
            try:
                if pre_existed and pre_bytes is not None:
                    if not regular_file_matches_snapshot_strict(out_p, pre_bytes, label="RunManifest output"):
                        _atomic_restore_bytes(out_p, pre_bytes, fmode=pre_mode, label="RunManifest output")
                elif not pre_existed and os.path.lexists(str(out_p)):
                    _safe_unlink_regular_file(out_p, label="RunManifest output")
            except Exception as file_rb_exc:
                rb_errs.append((file_rb_exc, f"file rollback failed: {file_rb_exc}"))
            if missing_dirs:
                try:
                    _cleanup_missing_dirs(missing_dirs)
                except Exception as dir_rb_exc:
                    rb_errs.append((dir_rb_exc, f"dir rollback failed: {dir_rb_exc}"))
            if rb_errs:
                if len(rb_errs) == 1 and isinstance(rb_errs[0][0], FilePathError):
                    raise rb_errs[0][0] from orig_exc
                msg = f"RunManifest write failed ({orig_exc}); rollback errors: {'; '.join(m for _, m in rb_errs)}"
                if any(isinstance(e, FilePathError) for e, _ in rb_errs):
                    raise FilePathError(msg) from orig_exc
                raise RuntimeError(msg) from orig_exc
            raise
        return

    pfh_obj = ctx if hasattr(ctx, "open_for_write") else getattr(ctx, "pfh", None)
    if pfh_obj is not None:
        from vulnparse_pin.app.output import rollback_safe_export_target

        with rollback_safe_export_target(pfh_obj, out_p, label="RunManifest Output") as target:
            with pfh_obj.open_for_write(target, mode="w", encoding="utf-8", label="RunManifest Output") as f:
                f.write(rm_text)
        return

    raise FilePathError("RunManifest writer requires a valid PermFileHandler or None context.")
