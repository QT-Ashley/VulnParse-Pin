# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""3-tier hybrid forensic triage router and deterministic TriagePlan@1.0 builder."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import inspect
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from vulnparse_pin import __version__
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.triage.playbook_loader import (
    load_builtin_playbooks,
    resolve_collector_filename,
    validate_playbook,
)
from vulnparse_pin.triage.script_compiler import (
    default_collection_workspace,
    make_safe_asset_slug,
    validate_collection_workspace,
    validate_resource_limits,
)
from vulnparse_pin.utils.prompt_sanitization import (
    UNTRUSTED_CONTENT_TRUST_TAG,
    sanitize_untrusted_text,
)


TRIAGE_PLAN_SCHEMA_VERSION = "TriagePlan@1.0"
ML_ACTIVE_CONFIDENCE_THRESHOLD = 0.65
VALID_ML_MODES: FrozenSet[str] = frozenset({"off", "shadow", "active"})

_VALID_SUPPRESSED_STATUSES: FrozenSet[str] = frozenset(
    {
        "deferred_valid",
        "accepted_valid",
        "mitigated",
        "deferred",
        "accepted",
        "vex_not_affected",
    }
)
_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d{1,6}", re.IGNORECASE)
_HANDOFF_ID_RE = re.compile(r"\Ahof_v1_[0-9a-f]{16}\Z")
_BASELINE_ARCHETYPES: FrozenSet[str] = frozenset({"windows_os_baseline", "linux_os_baseline"})

_FORTIOS_HINTS = ("fortios", "fortigate", "fortinet", "fortiproxy", "fortimanager", "sslvpnd")
_PANOS_HINTS = ("pan-os", "panos", "palo alto", "paloalto", "globalprotect", "panorama")
_IVANTI_HINTS = ("ivanti", "connect secure", "policy secure", "pulse secure", "pulsesecure", "dana-na")
_WINDOWS_HINTS = (
    "windows",
    "win32",
    "win64",
    "microsoft iis",
    "w3svc",
    "w3wp",
    "exchange server",
    "asp.net",
    "sharepoint",
    "active directory",
    "powershell",
    "msrpc",
)
_LINUX_HINTS = (
    "linux",
    "ubuntu",
    "debian",
    "rhel",
    "red hat",
    "centos",
    "rocky",
    "alma",
    "fedora",
    "alpine",
    "suse",
    "amazon linux",
    "freebsd",
    "unix",
    "runc",
    "docker",
    "containerd",
    "kubernetes",
    "openssh",
)

# Optional monkeypatchable hook for unit testing ML archetype routing overrides
_load_triage_archetype_model_hook: Optional[Any] = None


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _get_db_conn(db: Any) -> Any:
    if hasattr(db, "execute") and callable(db.execute):
        return db
    conn = getattr(db, "conn", None)
    if conn is not None and hasattr(conn, "execute") and callable(conn.execute):
        return conn
    raise TypeError(f"Expected VppDatabase or DuckDBPyConnection, got {type(db).__name__}.")


def _db_table_exists(conn: Any, table_name: str) -> bool:
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM information_schema.tables WHERE lower(table_name) = lower(?)",
            [table_name],
        ).fetchone()
        return bool(row and int(row[0]) > 0)
    except Exception:
        return False


def _db_table_columns(conn: Any, table_name: str) -> Set[str]:
    try:
        rows = conn.execute(
            "SELECT lower(column_name) FROM information_schema.columns WHERE lower(table_name) = lower(?)",
            [table_name],
        ).fetchall()
        return {str(r[0]) for r in rows if r and r[0]}
    except Exception:
        return set()


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    txt = str(raw).strip()
    if not txt:
        return default
    try:
        parsed = json.loads(txt)
        return parsed if parsed is not None else default
    except Exception:
        return default


def _merge_audit(target: Dict[str, int], delta: Dict[str, int]) -> None:
    for k, v in delta.items():
        target[k] = target.get(k, 0) + int(v)


def _extract_ssvc_flags(assumed_state_raw: Any) -> Tuple[Optional[bool], Optional[bool], Optional[str]]:
    """
    Extract ``(publicly_exposed, automatable, technical_impact)`` from
    ``triage_decisions.assumed_state_json`` across canonical and compact layouts.
    """
    data = _safe_json_loads(assumed_state_raw, {})
    if not isinstance(data, dict):
        return None, None, None

    ssvc_blk = data.get("ssvc_inputs")
    if not isinstance(ssvc_blk, dict):
        ssvc_blk = data.get("ssvc")
    if not isinstance(ssvc_blk, dict):
        ssvc_blk = data

    pub: Optional[bool] = None
    if isinstance(ssvc_blk.get("publicly_exposed"), bool):
        pub = ssvc_blk["publicly_exposed"]

    auto: Optional[bool] = None
    raw_auto = ssvc_blk.get("automatable")
    if isinstance(raw_auto, bool):
        auto = raw_auto
    elif isinstance(raw_auto, str):
        low = raw_auto.strip().lower()
        if low in ("true", "yes", "1"):
            auto = True
        elif low in ("false", "no", "0"):
            auto = False

    impact: Optional[str] = None
    raw_imp = ssvc_blk.get("technical_impact")
    if isinstance(raw_imp, str) and raw_imp.strip():
        impact = raw_imp.strip().lower()

    ssvc_path = str(data.get("ssvc_path") or "")
    if auto is None and ssvc_path:
        low_path = ssvc_path.lower()
        if "auto=true" in low_path:
            auto = True
        elif "auto=false" in low_path:
            auto = False
    if impact is None and ssvc_path:
        low_path = ssvc_path.lower()
        if "impact=total" in low_path:
            impact = "total"
        elif "impact=partial" in low_path:
            impact = "partial"

    return pub, auto, impact


def _resolve_handoff_filters(
    conn: Any,
    run_id: str,
    handoff_id_or_payload: Any,
    *,
    allow_handoff_file_fallback: bool = True,
    pfh: Optional[PermFileHandler] = None,
) -> Tuple[Set[str], Set[str], Optional[str]]:
    """
    Resolve target finding_ids and asset_ids from a validated RemediationHandoff@1.0
    dict, JSON file path (when ``allow_handoff_file_fallback=True``), or DuckDB
    ``remediation_handoffs`` record.
    """
    payload: Optional[Dict[str, Any]] = None
    resolved_id: Optional[str] = None

    if isinstance(handoff_id_or_payload, dict):
        payload = handoff_id_or_payload
        try:
            from vulnparse_pin.core.handoff import verify_handoff_integrity

            verify_handoff_integrity(payload)
        except ImportError:
            if payload.get("schema_version") != "RemediationHandoff@1.0":
                raise ValueError("Invalid RemediationHandoff payload schema_version.")
    elif isinstance(handoff_id_or_payload, Path):
        if not allow_handoff_file_fallback:
            raise ValueError(
                "Filesystem handoff loading is disabled (allow_handoff_file_fallback=False); "
                "provide a database handoff_id (hof_v1_<16-hex>)."
            )
        from vulnparse_pin.core.handoff import load_handoff_file

        payload = load_handoff_file(handoff_id_or_payload, pfh=pfh)
    elif isinstance(handoff_id_or_payload, str):
        raw_ref = handoff_id_or_payload.strip()
        if not raw_ref or "\x00" in raw_ref:
            raise ValueError("handoff reference must be a non-empty string without NUL bytes.")

        if not allow_handoff_file_fallback and not _HANDOFF_ID_RE.fullmatch(raw_ref):
            raise ValueError(
                f"Invalid remediation handoff_id {raw_ref!r}: expected 'hof_v1_<16-hex>' "
                "when file fallback is disabled."
            )

        if _db_table_exists(conn, "remediation_handoffs"):
            row = conn.execute(
                "SELECT handoff_id, handoff_json, target_finding_ids_json, target_asset_ids_json "
                "FROM remediation_handoffs WHERE run_id = ? AND handoff_id = ? LIMIT 1",
                [run_id, raw_ref],
            ).fetchone()
            if row is not None:
                resolved_id = str(row[0])
                raw_json = row[1]
                if raw_json:
                    loaded = _safe_json_loads(raw_json, None)
                    if isinstance(loaded, dict):
                        payload = loaded
                        try:
                            from vulnparse_pin.core.handoff import verify_handoff_integrity

                            verify_handoff_integrity(payload)
                        except ImportError:
                            pass
                if payload is None:
                    fids = {str(x) for x in _safe_json_loads(row[2], []) if x}
                    aids = {str(x) for x in _safe_json_loads(row[3], []) if x}
                    return fids, aids, resolved_id

        if payload is None:
            if not allow_handoff_file_fallback:
                raise ValueError(
                    f"Remediation handoff '{raw_ref}' not found in workspace run '{run_id}'."
                )
            candidate = Path(raw_ref).expanduser()
            if candidate.exists() or raw_ref.lower().endswith(".json"):
                from vulnparse_pin.core.handoff import load_handoff_file

                payload = load_handoff_file(candidate, pfh=pfh)
            else:
                raise ValueError(
                    f"Remediation handoff '{raw_ref}' not found in workspace run '{run_id}' or on disk."
                )
    else:
        raise ValueError(
            f"Unsupported handoff_id_or_payload type: {type(handoff_id_or_payload).__name__}."
        )

    if not isinstance(payload, dict):
        raise ValueError("Resolved remediation handoff payload must be a JSON object.")

    resolved_id = str(payload.get("handoff_id") or resolved_id or "") or None
    vc = payload.get("verification_contract") if isinstance(payload.get("verification_contract"), dict) else {}
    fids = {str(x) for x in (vc.get("expected_closed_finding_ids") or []) if str(x).strip()}
    aids = {str(x) for x in (vc.get("touched_asset_ids") or []) if str(x).strip()}
    for act in payload.get("actions") or []:
        if isinstance(act, dict):
            for fid in act.get("finding_ids") or []:
                if str(fid).strip():
                    fids.add(str(fid).strip())
            for aid in act.get("asset_ids") or []:
                if str(aid).strip():
                    aids.add(str(aid).strip())

    if not fids and not aids:
        raise ValueError("Remediation handoff resolved to zero target findings and zero target assets.")
    return fids, aids, resolved_id


def _load_run_metadata(conn: Any, run_id: str) -> Dict[str, Any]:
    if _db_table_exists(conn, "runs"):
        row = conn.execute(
            "SELECT vpp_version, profile, manifest_digest FROM runs WHERE run_id = ? LIMIT 1",
            [run_id],
        ).fetchone()
        if row is not None:
            return {
                "vpp_version": str(row[0] or __version__),
                "profile": str(row[1] or "default"),
                "manifest_digest": str(row[2]) if row[2] else None,
            }
    return {
        "vpp_version": __version__,
        "profile": "default",
        "manifest_digest": None,
    }


def _detect_target_platform(
    *,
    asset_os: str,
    hostname: str,
    canonical_key: str,
    target_uri: str,
    image_or_repo: str,
    findings: Sequence[Dict[str, Any]],
    playbooks: Dict[str, Dict[str, Any]],
) -> Tuple[str, str]:
    """
    Deterministically identify target platform (``fortios``, ``panos``, ``ivanti``,
    ``windows``, or ``linux``) and return ``(platform, detection_basis)``.
    """
    group_cves: Set[str] = set()
    finding_text_parts: List[str] = []
    ports: Set[int] = set()
    for f in findings:
        for c in f.get("cves") or []:
            group_cves.add(str(c).upper())
        for field in ("title", "description", "service_name", "location_uri"):
            val = str(f.get(field) or "").strip()
            if val:
                finding_text_parts.append(val)
        p = f.get("affected_port")
        if isinstance(p, int) and not isinstance(p, bool) and p > 0:
            ports.add(p)

    cve_plat_votes: Dict[str, int] = {}
    for pb in playbooks.values():
        pb_cves = {c.upper() for c in (pb.get("match_criteria", {}).get("cves") or [])}
        overlap = len(group_cves & pb_cves)
        if overlap > 0:
            plat = pb["target_platform"]
            cve_plat_votes[plat] = cve_plat_votes.get(plat, 0) + overlap
    for ap_plat in ("fortios", "panos", "ivanti"):
        if cve_plat_votes.get(ap_plat, 0) > 0:
            return ap_plat, f"exact_cve_platform:{ap_plat}"

    asset_blob = " ".join(
        str(x or "") for x in (asset_os, hostname, canonical_key, target_uri, image_or_repo)
    ).lower()
    full_blob = (asset_blob + " " + " ".join(finding_text_parts)).lower()

    if any(tok in full_blob for tok in _FORTIOS_HINTS):
        return "fortios", "vendor_token:fortios"
    if any(tok in full_blob for tok in _PANOS_HINTS):
        return "panos", "vendor_token:panos"
    if any(tok in full_blob for tok in _IVANTI_HINTS):
        return "ivanti", "vendor_token:ivanti"

    os_low = str(asset_os or "").lower()
    if any(tok in os_low for tok in ("windows", "win32", "win64")):
        return "windows", "asset_os:windows"
    if any(tok in os_low for tok in _LINUX_HINTS):
        return "linux", "asset_os:linux"

    if cve_plat_votes.get("windows", 0) > cve_plat_votes.get("linux", 0):
        return "windows", "exact_cve_platform:windows"
    if cve_plat_votes.get("linux", 0) > cve_plat_votes.get("windows", 0):
        return "linux", "exact_cve_platform:linux"

    win_hits = sum(1 for tok in _WINDOWS_HINTS if tok in full_blob)
    lin_hits = sum(1 for tok in _LINUX_HINTS if tok in full_blob)
    if 3389 in ports or 445 in ports or 5985 in ports:
        win_hits += 1
    if 22 in ports or 2375 in ports or 6443 in ports:
        lin_hits += 1
    if win_hits > lin_hits:
        return "windows", "heuristic_tokens:windows"
    if lin_hits > 0:
        return "linux", "heuristic_tokens:linux"
    return "linux", "default_fallback:linux"


def _invoke_ml_archetype_model(
    *,
    findings: Sequence[Dict[str, Any]],
    asset_os: str,
    target_platform: str,
) -> Optional[Dict[str, Any]]:
    """
    Lazily load and evaluate ``vulnparse_pin.ml.triage_archetype.TriageArchetypeModel``.
    Returns a normalized dict with ``archetype_id``, ``confidence``, ``probabilities``,
    ``attributions``, ``model_id``, and ``model_sha256``, or ``None`` if unavailable.
    """
    model: Any = None
    if callable(_load_triage_archetype_model_hook):
        model = _load_triage_archetype_model_hook()
    else:
        try:
            from vulnparse_pin.ml.triage_archetype import TriageArchetypeModel

            model = TriageArchetypeModel.load()
        except Exception:
            return None

    if model is None:
        return None

    titles = [str(f.get("title") or "") for f in findings if f.get("title")]
    descs = [str(f.get("description") or "") for f in findings if f.get("description")]
    pouts = [str(f.get("plugin_output") or "") for f in findings if f.get("plugin_output")]
    services = sorted({str(f.get("service_name") or "") for f in findings if f.get("service_name")})
    cves = sorted({str(c).upper() for f in findings for c in (f.get("cves") or [])})
    cwes = sorted({str(c).upper() for f in findings for c in (f.get("cwes") or [])})
    aci_caps = sorted({str(c).lower() for f in findings for c in (f.get("aci_capabilities") or [])})
    ports = sorted(
        {
            int(f["affected_port"])
            for f in findings
            if isinstance(f.get("affected_port"), int)
            and not isinstance(f.get("affected_port"), bool)
            and int(f["affected_port"]) > 0
        }
    )

    predict_fn = (
        getattr(model, "predict_archetype", None)
        or getattr(model, "predict_finding", None)
        or getattr(model, "predict", None)
    )
    if not callable(predict_fn):
        return None

    candidate_kwargs: Dict[str, Any] = {
        "title": " ; ".join(titles[:10]),
        "description": " ".join(descs[:5]),
        "plugin_output": " ".join(pouts[:5]),
        "service_name": " ".join(services[:10]),
        "os_hint": asset_os or target_platform,
        "os": asset_os or target_platform,
        "target_platform": target_platform,
        "cves": tuple(cves),
        "cwes": tuple(cwes),
        "aci_capabilities": tuple(aci_caps),
        "affected_port": ports[0] if ports else None,
        "top_k": 5,
    }
    try:
        sig = inspect.signature(predict_fn)
        accepts_varkw = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        call_kwargs = (
            candidate_kwargs
            if accepts_varkw
            else {k: v for k, v in candidate_kwargs.items() if k in sig.parameters}
        )
        raw_pred = predict_fn(**call_kwargs)
    except Exception:
        return None

    if raw_pred is None:
        return None

    def _get_attr(obj: Any, *names: str, default: Any = None) -> Any:
        for nm in names:
            if isinstance(obj, dict) and nm in obj:
                return obj[nm]
            if hasattr(obj, nm):
                return getattr(obj, nm)
        return default

    probs_raw = _get_attr(raw_pred, "probabilities", "scores", default={})
    probs: Dict[str, float] = {}
    if isinstance(probs_raw, dict):
        for k, v in probs_raw.items():
            try:
                fv = float(v)
                if math.isfinite(fv):
                    probs[str(k)] = round(fv, 6)
            except (TypeError, ValueError):
                continue

    archetype_id = _get_attr(
        raw_pred, "archetype", "archetype_id", "predicted_archetype", "label", default=None
    )
    if not archetype_id and probs:
        archetype_id = max(probs.keys(), key=lambda k: (probs[k], k))
    if not archetype_id:
        return None

    raw_conf = _get_attr(raw_pred, "confidence", "probability", default=None)
    if raw_conf is None:
        raw_conf = probs.get(str(archetype_id), max(probs.values(), default=0.0))
    try:
        confidence = float(raw_conf)
        if not math.isfinite(confidence):
            confidence = 0.0
    except (TypeError, ValueError):
        confidence = 0.0

    raw_attrs = _get_attr(raw_pred, "attributions", "top_attributions", default=[])
    attributions: List[Dict[str, Any]] = []
    if isinstance(raw_attrs, (list, tuple)):
        for item in raw_attrs[:8]:
            if isinstance(item, dict):
                attributions.append(
                    {
                        "feature": str(item.get("feature") or ""),
                        "contribution": round(float(item.get("contribution") or 0.0), 6),
                        "direction": str(item.get("direction") or "positive"),
                    }
                )

    return {
        "archetype_id": str(archetype_id),
        "confidence": round(max(0.0, min(1.0, confidence)), 6),
        "probabilities": probs,
        "attributions": attributions,
        "model_id": str(_get_attr(raw_pred, "model_id", default="triage_archetype_v1_core")),
        "model_sha256": str(_get_attr(raw_pred, "model_sha256", default="")),
    }


def _select_playbook_3tier(
    *,
    target_platform: str,
    platform_basis: str,
    asset_os: str,
    hostname: str,
    findings: Sequence[Dict[str, Any]],
    playbooks: Dict[str, Dict[str, Any]],
    custom_playbook_ids: Set[str],
    ml_mode: str,
) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    """
    3-tier hybrid playbook router:
      Tier 1: Exact CVE match OR explicit vendor appliance platform match.
      Tier 2: Calibrated ML (`TriageArchetypeModel`, active if conf >= 0.65) + CWE/ACI heuristics.
      Tier 3: Universal OS baseline fallback (`windows_os_baseline` / `linux_os_baseline`).
    """
    group_cves: Set[str] = {str(c).upper() for f in findings for c in (f.get("cves") or [])}
    group_cwes: Set[str] = {str(c).upper() for f in findings for c in (f.get("cwes") or [])}
    group_aci: Set[str] = {str(c).lower() for f in findings for c in (f.get("aci_capabilities") or [])}
    group_ports: Set[int] = {
        int(f["affected_port"])
        for f in findings
        if isinstance(f.get("affected_port"), int)
        and not isinstance(f.get("affected_port"), bool)
        and int(f["affected_port"]) > 0
    }
    combined_text = " ".join(
        str(x or "")
        for x in [
            asset_os,
            hostname,
            *(f.get("title") for f in findings),
            *(f.get("description") for f in findings),
            *(f.get("service_name") for f in findings),
            *(f.get("location_uri") for f in findings),
        ]
    ).lower()

    trace: Dict[str, Any] = {
        "platform_detection": platform_basis,
        "ml_mode": ml_mode,
        "matched_cves": [],
        "matched_cwes": [],
        "matched_aci_capabilities": [],
        "matched_tokens": [],
        "ml_prediction": None,
        "ml_shadow_only": ml_mode == "shadow",
    }

    # --- TIER 1A: Exact CVE Match ---
    cve_candidates: List[Tuple[int, int, int, str, List[str]]] = []
    for pid, pb in playbooks.items():
        pb_cves = {c.upper() for c in (pb["match_criteria"].get("cves") or [])}
        overlap = sorted(group_cves & pb_cves)
        if overlap:
            plat_exact = 1 if pb["target_platform"] == target_platform else 0
            is_custom = 1 if pid in custom_playbook_ids else 0
            cve_candidates.append((len(overlap), plat_exact, is_custom, pid, overlap))
    if cve_candidates:
        cve_candidates.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3]))
        _, _, _, best_pid, matched_cves = cve_candidates[0]
        trace["matched_cves"] = matched_cves
        trace["reason"] = f"Tier 1 exact CVE match ({', '.join(matched_cves)}) -> {best_pid}"
        return playbooks[best_pid], "tier_1_exact_cve", trace

    # --- TIER 1B: Explicit Vendor Appliance Match ---
    if target_platform in ("fortios", "panos", "ivanti"):
        ap_candidates = [
            (1 if pid in custom_playbook_ids else 0, pid)
            for pid, pb in playbooks.items()
            if pb["target_platform"] == target_platform
        ]
        if ap_candidates:
            ap_candidates.sort(key=lambda item: (-item[0], item[1]))
            best_pid = ap_candidates[0][1]
            trace["reason"] = f"Tier 1 vendor edge appliance platform ({target_platform}) -> {best_pid}"
            return playbooks[best_pid], "tier_1_vendor_appliance", trace

    archetype_map: Dict[str, str] = {}
    for pid in sorted(playbooks.keys(), key=lambda k: (0 if k in custom_playbook_ids else 1, k)):
        aid = playbooks[pid]["archetype_id"]
        if aid not in archetype_map:
            archetype_map[aid] = pid

    # --- TIER 2A: Calibrated Distilled ML Evaluation (shadow or active) ---
    if ml_mode in ("shadow", "active"):
        ml_pred = _invoke_ml_archetype_model(
            findings=findings,
            asset_os=asset_os,
            target_platform=target_platform,
        )
        if ml_pred is not None:
            trace["ml_prediction"] = ml_pred
            pred_arch = ml_pred["archetype_id"]
            pred_pid = archetype_map.get(pred_arch)
            trace["ml_candidate_playbook"] = pred_pid
            if (
                ml_mode == "active"
                and pred_pid is not None
                and float(ml_pred["confidence"]) >= ML_ACTIVE_CONFIDENCE_THRESHOLD
            ):
                cand_pb = playbooks[pred_pid]
                if cand_pb["target_platform"] == target_platform:
                    trace["reason"] = (
                        f"Tier 2 calibrated ML archetype '{pred_arch}' "
                        f"(confidence={ml_pred['confidence']:.3f} >= {ML_ACTIVE_CONFIDENCE_THRESHOLD}) -> {pred_pid}"
                    )
                    return cand_pb, "tier_2_ml", trace

    # --- TIER 2B: Deterministic CWE + ACI@3.0 + Vendor/Product Token Heuristic ---
    heuristic_candidates: List[Tuple[int, int, str, List[str], List[str], List[str]]] = []
    for pid, pb in playbooks.items():
        if pb["target_platform"] != target_platform:
            continue
        if pb["archetype_id"] in _BASELINE_ARCHETYPES:
            continue
        mc = pb["match_criteria"]
        m_tokens = sorted(
            tok for tok in (mc.get("vendor_product_tokens") or []) if tok.lower() in combined_text
        )
        m_cwes = sorted(group_cwes & {c.upper() for c in (mc.get("cwes") or [])})
        m_aci = sorted(group_aci & {c.lower() for c in (mc.get("aci_capabilities") or [])})
        port_hit = 1 if (group_ports & set(mc.get("ports") or [])) else 0
        score = (len(m_tokens) * 2) + len(m_cwes) + len(m_aci) + port_hit
        if score >= 2 and (m_tokens or (m_cwes and m_aci)):
            is_custom = 1 if pid in custom_playbook_ids else 0
            heuristic_candidates.append((score, is_custom, pid, m_tokens, m_cwes, m_aci))

    if heuristic_candidates:
        heuristic_candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
        score, _, best_pid, m_tokens, m_cwes, m_aci = heuristic_candidates[0]
        trace["matched_tokens"] = m_tokens
        trace["matched_cwes"] = m_cwes
        trace["matched_aci_capabilities"] = m_aci
        trace["heuristic_score"] = score
        trace["reason"] = (
            f"Tier 2 deterministic CWE/ACI/token match (score={score}) -> {best_pid}"
        )
        return playbooks[best_pid], "tier_2_cwe_aci", trace

    # --- TIER 3: Universal OS Baseline Fallback ---
    fallback_id = "windows_os_baseline" if target_platform == "windows" else "linux_os_baseline"
    if fallback_id not in playbooks:
        for pid in sorted(playbooks.keys()):
            if playbooks[pid]["target_platform"] == target_platform:
                fallback_id = pid
                break
        else:
            fallback_id = sorted(playbooks.keys())[0]
    trace["reason"] = f"Tier 3 OS baseline fallback ({target_platform}) -> {fallback_id}"
    return playbooks[fallback_id], "tier_3_baseline", trace


def _fetch_run_findings_for_triage(conn: Any, run_id: str) -> List[Dict[str, Any]]:
    """Fetch joined finding, asset, triage_decision, enrichment, and ACI rows from DuckDB."""
    if not _db_table_exists(conn, "triage_decisions") or not _db_table_exists(conn, "findings"):
        return []

    has_assets = _db_table_exists(conn, "assets")
    has_enrich = _db_table_exists(conn, "enrichment_snapshots")
    has_aci = _db_table_exists(conn, "aci_signals")
    has_fc = _db_table_exists(conn, "finding_cves")

    td_cols = _db_table_columns(conn, "triage_decisions")
    f_cols = _db_table_columns(conn, "findings")
    a_cols = _db_table_columns(conn, "assets") if has_assets else set()
    e_cols = _db_table_columns(conn, "enrichment_snapshots") if has_enrich else set()
    aci_cols = _db_table_columns(conn, "aci_signals") if has_aci else set()

    def _col(alias: str, col: str, cols: Set[str], fallback: str = "NULL") -> str:
        return f"{alias}.{col}" if col in cols else fallback

    sql = f"""
        SELECT
            td.finding_id,
            td.asset_id,
            {_col('td', 'priority_tier', td_cols)} AS priority_tier,
            {_col('td', 'ssvc_action', td_cols)} AS ssvc_action,
            {_col('td', 'sla_bucket', td_cols)} AS sla_bucket,
            {_col('td', 'sla_days', td_cols)} AS sla_days,
            {_col('td', 'decision_status', td_cols, "'active'")} AS decision_status,
            {_col('td', 'assumed_state_json', td_cols)} AS assumed_state_json,
            {_col('td', 'rationale_summary', td_cols)} AS rationale_summary,
            {_col('f', 'primary_cve', f_cols)} AS primary_cve,
            {_col('f', 'cves_json', f_cols)} AS cves_json,
            {_col('f', 'cwes_json', f_cols)} AS cwes_json,
            {_col('f', 'title', f_cols)} AS title,
            {_col('f', 'description', f_cols)} AS description,
            {_col('f', 'affected_port', f_cols)} AS affected_port,
            {_col('f', 'protocol', f_cols)} AS protocol,
            {_col('f', 'service_name', f_cols)} AS service_name,
            {_col('f', 'location_uri', f_cols)} AS location_uri,
            {_col('a', 'hostname', a_cols)} AS hostname,
            {_col('a', 'ip_address', a_cols)} AS ip_address,
            {_col('a', 'canonical_key', a_cols)} AS canonical_key,
            {_col('a', 'target_uri', a_cols)} AS target_uri,
            {_col('a', 'image_or_repo', a_cols)} AS image_or_repo,
            {_col('a', 'os', a_cols)} AS asset_os,
            {_col('a', 'internet_facing', a_cols, 'FALSE')} AS internet_facing,
            {_col('e', 'in_kev', e_cols, 'FALSE')} AS in_kev,
            {_col('e', 'epss_score', e_cols)} AS epss_score,
            {_col('e', 'cvss_score', e_cols)} AS cvss_score,
            {_col('aci', 'capabilities_json', aci_cols)} AS aci_capabilities_json,
            {_col('f', 'plugin_output', f_cols)} AS plugin_output
        FROM triage_decisions td
        INNER JOIN findings f
            ON f.run_id = td.run_id AND f.finding_id = td.finding_id
        {"LEFT JOIN assets a ON a.run_id = td.run_id AND a.asset_id = td.asset_id" if has_assets else ""}
        {"LEFT JOIN enrichment_snapshots e ON e.run_id = td.run_id AND upper(e.cve_id) = upper(f.primary_cve)" if has_enrich else ""}
        {"LEFT JOIN aci_signals aci ON aci.run_id = td.run_id AND aci.finding_id = td.finding_id" if has_aci else ""}
        WHERE td.run_id = ?
        ORDER BY td.asset_id ASC, td.finding_id ASC
    """
    rows = conn.execute(sql, [run_id]).fetchall()

    extra_cves_by_fid: Dict[str, Set[str]] = {}
    if has_fc and rows:
        fc_rows = conn.execute(
            "SELECT finding_id, cve_id FROM finding_cves WHERE run_id = ?",
            [run_id],
        ).fetchall()
        for fid, cve in fc_rows:
            s = str(cve or "").strip().upper()
            if fid and s and _CVE_RE.fullmatch(s):
                extra_cves_by_fid.setdefault(str(fid), set()).add(s)

    kev_cves: Set[str] = set()
    if has_enrich and "in_kev" in e_cols:
        kev_rows = conn.execute(
            "SELECT cve_id FROM enrichment_snapshots WHERE run_id = ? AND in_kev = TRUE",
            [run_id],
        ).fetchall()
        for kr in kev_rows:
            if kr and kr[0]:
                kev_cves.add(str(kr[0]).strip().upper())

    records: List[Dict[str, Any]] = []
    for r in rows:
        fid = str(r[0])
        aid = str(r[1])
        cve_set: Set[str] = set(extra_cves_by_fid.get(fid, set()))
        pcve = str(r[9] or "").strip().upper()
        if pcve and _CVE_RE.fullmatch(pcve):
            cve_set.add(pcve)
        for c in _safe_json_loads(r[10], []):
            cs = str(c or "").strip().upper()
            if cs and _CVE_RE.fullmatch(cs):
                cve_set.add(cs)

        cwe_set: Set[str] = set()
        for cw in _safe_json_loads(r[11], []):
            for m in _CWE_RE.findall(str(cw or "")):
                cwe_set.add(m.upper())

        aci_caps = [
            str(x).strip().lower()
            for x in _safe_json_loads(r[28], [])
            if isinstance(x, str) and x.strip()
        ]
        pub_ssvc, auto_ssvc, impact_ssvc = _extract_ssvc_flags(r[7])
        internet_facing = bool(r[24]) or bool(pub_ssvc is True)
        in_kev = bool(r[25]) or bool(cve_set & kev_cves)

        records.append(
            {
                "finding_id": fid,
                "asset_id": aid,
                "priority_tier": str(r[2] or "").strip() or None,
                "ssvc_action": str(r[3] or "").strip() or None,
                "sla_bucket": str(r[4] or "").strip(),
                "sla_days": int(r[5]) if r[5] is not None and not isinstance(r[5], bool) else None,
                "decision_status": str(r[6] or "active").strip().lower(),
                "ssvc_automatable": auto_ssvc,
                "ssvc_technical_impact": impact_ssvc,
                "rationale_summary": str(r[8] or ""),
                "primary_cve": pcve or (sorted(cve_set)[0] if cve_set else None),
                "cves": sorted(cve_set),
                "cwes": sorted(cwe_set),
                "title": str(r[12] or ""),
                "description": str(r[13] or ""),
                "affected_port": int(r[14]) if r[14] is not None and not isinstance(r[14], bool) else None,
                "protocol": str(r[15] or "").strip() or None,
                "service_name": str(r[16] or ""),
                "location_uri": str(r[17] or ""),
                "hostname": str(r[18] or ""),
                "ip_address": str(r[19] or ""),
                "canonical_key": str(r[20] or ""),
                "target_uri": str(r[21] or ""),
                "image_or_repo": str(r[22] or ""),
                "asset_os": str(r[23] or ""),
                "internet_facing": internet_facing,
                "in_kev": in_kev,
                "epss_score": float(r[26]) if r[26] is not None else None,
                "cvss_score": float(r[27]) if r[27] is not None else None,
                "aci_capabilities": sorted(set(aci_caps)),
                "plugin_output": str(r[29] or ""),
            }
        )
    return records


def build_triage_plan(
    db: Any,
    *,
    run_id: str,
    strict_4factor: bool = False,
    include_14day: bool = False,
    cves: Optional[Sequence[str]] = None,
    asset_ids: Optional[Sequence[str]] = None,
    handoff_id_or_payload: Optional[Any] = None,
    allow_handoff_file_fallback: bool = True,
    pfh: Optional[PermFileHandler] = None,
    custom_playbooks: Optional[Dict[str, Dict[str, Any]]] = None,
    collection_workspace: Optional[str] = None,
    min_free_mb: int = 512,
    max_artifact_mb: int = 64,
    max_bundle_mb: int = 256,
    ml_mode: str = "active",
) -> Dict[str, Any]:
    """
    Build a deterministic, sanitized, 3-tier routed ``TriagePlan@1.0`` from a
    VulnParse-Pin DuckDB workspace run.
    """
    rid = str(run_id or "").strip()
    if not rid or "\x00" in rid:
        raise ValueError("run_id must be a non-empty string without NUL bytes.")

    ml_mode_norm = str(ml_mode or "active").strip().lower()
    if ml_mode_norm not in VALID_ML_MODES:
        raise ValueError(
            f"Unsupported ml_mode {ml_mode!r}; expected one of {sorted(VALID_ML_MODES)}."
        )

    mf, ma, mb = validate_resource_limits(min_free_mb, max_artifact_mb, max_bundle_mb)

    validated_ws: Optional[str] = None
    if collection_workspace is not None:
        ws_str = str(collection_workspace)
        if re.match(r"\A[A-Za-z]:\\", ws_str):
            validated_ws = validate_collection_workspace(ws_str, platform="windows")
        else:
            validated_ws = validate_collection_workspace(ws_str, platform="linux")

    playbooks = load_builtin_playbooks()
    custom_ids: Set[str] = set()
    if custom_playbooks:
        if not isinstance(custom_playbooks, dict):
            raise ValueError("custom_playbooks must be a mapping of playbook_id -> playbook dict.")
        for key, pb in custom_playbooks.items():
            validated_pb = validate_playbook(pb, source=str(key))
            pid = validated_pb["playbook_id"]
            playbooks[pid] = validated_pb
            custom_ids.add(pid)

    cve_filter: Set[str] = set()
    if cves is not None:
        for raw_c in cves:
            cs = str(raw_c or "").strip().upper()
            if not cs or not _CVE_RE.fullmatch(cs):
                raise ValueError(f"Invalid CVE filter value: {raw_c!r}")
            cve_filter.add(cs)

    asset_filter: Set[str] = set()
    if asset_ids is not None:
        for raw_a in asset_ids:
            as_str = str(raw_a or "").strip()
            if not as_str or "\x00" in as_str:
                raise ValueError(f"Invalid asset filter value: {raw_a!r}")
            asset_filter.add(as_str)

    conn = _get_db_conn(db)
    handoff_fids: Set[str] = set()
    handoff_aids: Set[str] = set()
    resolved_handoff_id: Optional[str] = None
    if handoff_id_or_payload is not None:
        handoff_fids, handoff_aids, resolved_handoff_id = _resolve_handoff_filters(
            conn,
            rid,
            handoff_id_or_payload,
            allow_handoff_file_fallback=allow_handoff_file_fallback,
            pfh=pfh,
        )

    all_rows = _fetch_run_findings_for_triage(conn, rid)
    explicit_waiver_override = bool(cve_filter or asset_filter or resolved_handoff_id or handoff_fids)

    matched: List[Dict[str, Any]] = []
    for row in all_rows:
        status = row["decision_status"]
        if status in _VALID_SUPPRESSED_STATUSES and not explicit_waiver_override:
            continue

        if handoff_fids or handoff_aids:
            in_hf = (row["finding_id"] in handoff_fids) if handoff_fids else True
            in_ha = (row["asset_id"] in handoff_aids) if handoff_aids else True
            if not (in_hf and in_ha):
                continue

        if cve_filter:
            if not (set(row["cves"]) & cve_filter):
                continue

        if asset_filter:
            candidates = {row["asset_id"], row["hostname"], row["canonical_key"]}
            if not (candidates & asset_filter):
                continue

        if not cve_filter and not (handoff_fids or handoff_aids):
            sla_low = row["sla_bucket"].lower()
            is_3day = sla_low.startswith("3-day")
            is_14day = sla_low.startswith("14-day")
            if include_14day:
                if not (is_3day or is_14day):
                    continue
            else:
                if not is_3day:
                    continue

        if strict_4factor:
            if not (
                row["in_kev"] is True
                and row["internet_facing"] is True
                and row["ssvc_automatable"] is True
                and row["ssvc_technical_impact"] == "total"
            ):
                continue

        matched.append(row)

    by_asset: Dict[str, List[Dict[str, Any]]] = {}
    for row in matched:
        by_asset.setdefault(row["asset_id"], []).append(row)

    sanitization_audit: Dict[str, int] = {
        "stripped_ansi_sequences": 0,
        "stripped_bidi_or_format_chars": 0,
        "stripped_control_chars": 0,
        "escaped_fences": 0,
        "truncated_fields": 0,
        "flagged_injection_markers": 0,
    }

    def _clean(val: Any, max_chars: int = 1024) -> str:
        txt, delta = sanitize_untrusted_text(str(val or ""), max_chars=max_chars)
        _merge_audit(sanitization_audit, delta)
        return txt

    grouped_targets: Dict[Tuple[str, str], Tuple[List[Dict[str, Any]], str]] = {}
    for aid in sorted(by_asset.keys()):
        rows_for_asset = by_asset[aid]
        sample = rows_for_asset[0]
        plat, basis = _detect_target_platform(
            asset_os=sample["asset_os"],
            hostname=sample["hostname"],
            canonical_key=sample["canonical_key"],
            target_uri=sample["target_uri"],
            image_or_repo=sample["image_or_repo"],
            findings=rows_for_asset,
            playbooks=playbooks,
        )
        grouped_targets[(aid, plat)] = (rows_for_asset, basis)

    targets_out: List[Dict[str, Any]] = []
    routing_trace_by_asset: Dict[str, Dict[str, Any]] = {}
    all_target_asset_ids: List[str] = []
    all_target_finding_ids: Set[str] = set()
    all_target_cves: Set[str] = set()
    all_playbook_ids: Set[str] = set()

    for (aid, plat) in sorted(grouped_targets.keys()):
        rows_group, basis = grouped_targets[(aid, plat)]
        sample = rows_group[0]
        pb, routing_tier, routing_trace = _select_playbook_3tier(
            target_platform=plat,
            platform_basis=basis,
            asset_os=sample["asset_os"],
            hostname=sample["hostname"],
            findings=rows_group,
            playbooks=playbooks,
            custom_playbook_ids=custom_ids,
            ml_mode=ml_mode_norm,
        )
        effective_platform = pb["target_platform"]
        slug = make_safe_asset_slug(aid)

        if validated_ws is not None and pb["execution_mode"] == "host_script":
            validate_collection_workspace(validated_ws, platform=effective_platform)

        sanitized_findings: List[Dict[str, Any]] = []
        target_cves: Set[str] = set()
        target_cwes: Set[str] = set()
        target_aci: Set[str] = set()
        for f in sorted(rows_group, key=lambda x: x["finding_id"]):
            target_cves.update(f["cves"])
            target_cwes.update(f["cwes"])
            target_aci.update(f["aci_capabilities"])
            all_target_finding_ids.add(f["finding_id"])
            sanitized_findings.append(
                {
                    "finding_id": f["finding_id"],
                    "primary_cve": f["primary_cve"],
                    "cves": list(f["cves"]),
                    "cwes": list(f["cwes"]),
                    "title": _clean(f["title"], max_chars=512),
                    "sla_bucket": _clean(f["sla_bucket"], max_chars=128),
                    "priority_tier": f["priority_tier"],
                    "ssvc_action": f["ssvc_action"],
                    "decision_status": f["decision_status"],
                    "in_kev": bool(f["in_kev"]),
                    "internet_facing": bool(f["internet_facing"]),
                    "ssvc_automatable": f["ssvc_automatable"],
                    "ssvc_technical_impact": f["ssvc_technical_impact"],
                    "affected_port": f["affected_port"],
                    "service_name": _clean(f["service_name"], max_chars=128),
                    "location_uri": _clean(f["location_uri"], max_chars=512),
                    "aci_capabilities": list(f["aci_capabilities"]),
                    "rationale_summary": _clean(f["rationale_summary"], max_chars=1024),
                }
            )

        step2_specs = pb["step_2_preserve_and_collect"]
        required_artifacts = [resolve_collector_filename(a) for a in step2_specs if a["required"]]
        all_expected_artifacts = [resolve_collector_filename(a) for a in step2_specs]

        all_target_asset_ids.append(aid)
        all_target_cves.update(target_cves)
        all_playbook_ids.add(pb["playbook_id"])
        routing_trace_by_asset[aid] = {
            "playbook_id": pb["playbook_id"],
            "archetype_id": pb["archetype_id"],
            "routing_tier": routing_tier,
            **routing_trace,
        }

        targets_out.append(
            {
                "asset_id": aid,
                "safe_asset_slug": slug,
                "hostname": _clean(sample["hostname"], max_chars=256),
                "ip_address": _clean(sample["ip_address"], max_chars=64),
                "os": _clean(sample["asset_os"], max_chars=256),
                "internet_facing": bool(sample["internet_facing"]),
                "target_platform": effective_platform,
                "playbook_id": pb["playbook_id"],
                "playbook_title": pb["title"],
                "archetype_id": pb["archetype_id"],
                "execution_mode": pb["execution_mode"],
                "routing_tier": routing_tier,
                "routing_trace": routing_trace,
                "cves": sorted(target_cves),
                "cwes": sorted(target_cwes),
                "aci_capabilities": sorted(target_aci),
                "finding_ids": [f["finding_id"] for f in sanitized_findings],
                "finding_count": len(sanitized_findings),
                "findings": sanitized_findings,
                "expected_artifacts": all_expected_artifacts,
                "required_artifacts": required_artifacts,
            }
        )

    run_meta = _load_run_metadata(conn, rid)
    sorted_asset_ids = sorted(set(all_target_asset_ids))
    sorted_finding_ids = sorted(all_target_finding_ids)
    sorted_cves = sorted(all_target_cves)
    sorted_playbooks = sorted(all_playbook_ids)

    plan_body: Dict[str, Any] = {
        "schema_version": TRIAGE_PLAN_SCHEMA_VERSION,
        "run_id": rid,
        "handoff_id": resolved_handoff_id,
        "vpp_version": run_meta["vpp_version"],
        "profile": run_meta["profile"],
        "manifest_digest": run_meta["manifest_digest"],
        "status": "PLANNED" if targets_out else "no_matching_findings",
        "content_trust": UNTRUSTED_CONTENT_TRUST_TAG,
        "sanitization_audit": sanitization_audit,
        "ml_mode": ml_mode_norm,
        "selector": {
            "strict_4factor": bool(strict_4factor),
            "include_14day": bool(include_14day),
            "cves": sorted(cve_filter),
            "asset_ids": sorted(asset_filter),
            "handoff_id": resolved_handoff_id,
        },
        "scope": {
            "asset_ids": sorted_asset_ids,
            "finding_ids": sorted_finding_ids,
            "cves": sorted_cves,
            "playbook_ids": sorted_playbooks,
            "routing_trace": routing_trace_by_asset,
        },
        "target_asset_ids": sorted_asset_ids,
        "target_finding_ids": sorted_finding_ids,
        "playbook_ids": sorted_playbooks,
        "routing_trace": routing_trace_by_asset,
        "limits": {
            "collection_workspace": validated_ws,
            "min_free_mb": mf,
            "max_artifact_mb": ma,
            "max_bundle_mb": mb,
        },
        "summary": {
            "target_count": len(targets_out),
            "finding_count": sum(t["finding_count"] for t in targets_out),
            "host_script_targets": sum(1 for t in targets_out if t["execution_mode"] == "host_script"),
            "appliance_manual_targets": sum(
                1 for t in targets_out if t["execution_mode"] == "appliance_manual"
            ),
            "unique_cves": sorted_cves,
        },
        "targets": targets_out,
    }

    canonical_bytes = _canonical_json_bytes(plan_body)
    digest_hex = hashlib.sha256(canonical_bytes).hexdigest()
    triage_id = f"trg_v1_{digest_hex[:16]}"
    plan_sha256 = f"sha256:{digest_hex}"

    sealed_plan: Dict[str, Any] = {
        "schema_version": plan_body["schema_version"],
        "triage_id": triage_id,
        "plan_sha256": plan_sha256,
        "created_at_utc": _utc_now_z(),
        **{k: v for k, v in plan_body.items() if k != "schema_version"},
    }
    for tgt in sealed_plan["targets"]:
        if tgt["execution_mode"] == "host_script":
            tgt["default_workspace"] = (
                validated_ws
                if validated_ws is not None
                else default_collection_workspace(
                    tgt["target_platform"], triage_id, tgt["safe_asset_slug"]
                )
            )
    return sealed_plan


__all__ = [
    "ML_ACTIVE_CONFIDENCE_THRESHOLD",
    "TRIAGE_PLAN_SCHEMA_VERSION",
    "VALID_ML_MODES",
    "build_triage_plan",
]
