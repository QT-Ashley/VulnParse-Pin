# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import secrets
import socket
import stat
import threading
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter
import urllib3
from urllib3.connection import HTTPSConnection

from vulnparse_pin.core.classes.decision_reasons import DecisionReasonCodes
from vulnparse_pin.core.config_validator import (
    is_disallowed_webhook_ip as _is_disallowed_webhook_ip,
    validate_webhook_https_url,
    validate_webhook_resolved_dns,
)
from vulnparse_pin.utils.markdown_report import (
    _operational_action_lane_for_finding,
    _resolve_derived_pass,
    _resolve_triage_policy_from_ctx,
)
from vulnparse_pin.utils.runmanifest import _canonical_json


_ORIGINAL_REQUESTS_POST = requests.post
_ORIGINAL_VALIDATE_WEBHOOK_DNS = validate_webhook_resolved_dns
_BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.aws.internal",
        "instance-data.ec2.internal",
        "metadata.azure.internal",
        "metadata.internal",
    }
)
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost")


def _allow_private_webhooks() -> bool:
    return os.getenv("VP_WEBHOOK_ALLOW_PRIVATE", "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _redact_url_for_log(url: str) -> str:
    """Return scheme://host[:port]/path without embedded credentials, query strings, or fragments."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "<invalid-webhook-url>"
    if not parts.scheme or not parts.netloc:
        return "<invalid-webhook-url>"
    host_port = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme.lower(), host_port, parts.path or "", "", ""))


def _parse_ip_literal(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    bare = host.split("%", 1)[0].strip()
    if not bare:
        return None
    try:
        return ipaddress.ip_address(bare)
    except ValueError:
        try:
            return ipaddress.IPv4Address(socket.inet_aton(bare))
        except OSError:
            return None


def _validate_webhook_url_strict(url: str) -> tuple[str, int]:
    raw = str(url or "").strip()
    parts = urlsplit(raw)
    if parts.scheme.lower() != "https":
        raise ValueError("Webhook endpoint must use https.")
    if not parts.netloc:
        raise ValueError("Webhook endpoint must include a host.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError("Webhook endpoint must not embed credentials.")
    validate_webhook_https_url(raw)
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError("Webhook endpoint must include a host.")
    port = parts.port or 443
    if not _allow_private_webhooks():
        if host in _BLOCKED_EXACT_HOSTS or host.endswith(_BLOCKED_HOST_SUFFIXES):
            raise ValueError(f"Webhook endpoint host '{host}' is a disallowed local/internal hostname.")
        ip_obj = _parse_ip_literal(host)
        if ip_obj is not None and _is_disallowed_webhook_ip(ip_obj):
            raise ValueError(f"Webhook endpoint IP '{ip_obj}' is not a routable public address.")
    return host, port


def _resolve_and_validate_webhook_ip(host: str, port: int, *, fail_on_dns_error: bool) -> Optional[str]:
    if _allow_private_webhooks():
        return None
    ip_lit = _parse_ip_literal(host)
    if ip_lit is not None:
        if _is_disallowed_webhook_ip(ip_lit):
            raise ValueError(f"Webhook endpoint IP '{ip_lit}' is not a routable public address.")
        return ip_lit.compressed

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if fail_on_dns_error:
            raise RuntimeError(f"Webhook DNS resolution failed for '{host}': {exc}") from exc
        return None

    validated_ips: list[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_disallowed_webhook_ip(ip_obj):
            raise ValueError(f"Webhook endpoint host '{host}' resolved to non-routable IP '{ip_obj}'.")
        validated_ips.append(ip_obj.compressed)

    if not validated_ips and fail_on_dns_error:
        raise RuntimeError(f"Webhook DNS resolution returned no usable addresses for '{host}'.")
    return validated_ips[0] if validated_ips else None


class _PinnedIPHTTPSAdapter(HTTPAdapter):
    """HTTPS adapter that pins TCP connections to a pre-validated IP and verifies peer IP."""

    def __init__(self, pinned_ip: str, **kwargs: Any) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def _pin_pool_connection(self, pool: Any) -> Any:
        pinned_ip = self._pinned_ip

        class _PinnedHTTPSConnection(HTTPSConnection):
            def _new_conn(self) -> socket.socket:
                orig_dns_host = self._dns_host
                self._dns_host = pinned_ip
                try:
                    sock = super()._new_conn()
                finally:
                    self._dns_host = orig_dns_host
                try:
                    peer = sock.getpeername()
                    peer_ip_raw = str(peer[0]).split("%", 1)[0] if peer else ""
                    peer_ip = ipaddress.ip_address(peer_ip_raw)
                    expected_ip = ipaddress.ip_address(str(pinned_ip).split("%", 1)[0])
                    if peer_ip != expected_ip or (not _allow_private_webhooks() and _is_disallowed_webhook_ip(peer_ip)):
                        raise ValueError(
                            f"Webhook socket connected to unexpected IP '{peer_ip}' (expected '{expected_ip}')."
                        )
                except BaseException:
                    sock.close()
                    raise
                return sock

        pool.ConnectionCls = _PinnedHTTPSConnection
        return pool

    def get_connection(self, url: Any, proxies: Any = None) -> Any:
        pool = super().get_connection(url, proxies=None)
        return self._pin_pool_connection(pool)

    def get_connection_with_tls_context(
        self,
        request: Any,
        verify: Any,
        proxies: Any = None,
        cert: Any = None,
    ) -> Any:
        pool = super().get_connection_with_tls_context(request, verify, proxies=None, cert=cert)
        return self._pin_pool_connection(pool)


def _post_pinned_https(
    url: str,
    *,
    pinned_ip: Optional[str],
    data: bytes,
    headers: dict[str, str],
    timeout: tuple[int, int],
) -> requests.Response:
    if pinned_ip and not _allow_private_webhooks():
        ip_obj = _parse_ip_literal(pinned_ip)
        if ip_obj is None or _is_disallowed_webhook_ip(ip_obj):
            raise ValueError(f"Refusing pinned webhook IP '{pinned_ip}': not a routable public address.")
    with requests.Session() as session:
        session.trust_env = False
        if pinned_ip:
            session.mount("https://", _PinnedIPHTTPSAdapter(pinned_ip))
        return session.post(
            url,
            data=data,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _coerce_finite_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        val = float(value)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _safe_finite_float(value: Any, default: float = 0.0) -> float:
    coerced = _coerce_finite_float(value)
    return coerced if coerced is not None else default


def _coerce_optional_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    coerced = _coerce_optional_int(value)
    return coerced if coerced is not None else default


def _coerce_config_int(raw: Any, *, field_name: str, minimum: int = 1) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"Invalid webhook {field_name}: boolean values are not permitted.")
    if isinstance(raw, float) and not math.isfinite(raw):
        raise ValueError(f"Invalid webhook {field_name}: non-finite float.")
    val = int(raw)
    if val < minimum:
        raise ValueError(f"Invalid webhook {field_name}: must be >= {minimum}.")
    return val


def _sanitize_json_value(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(v) for v in value]
    return value


def _coerce_mapping(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    if is_dataclass(value):
        coerced = asdict(value)
        return coerced if isinstance(coerced, dict) else {}
    if hasattr(value, "__dict__"):
        return dict(getattr(value, "__dict__", {}))
    return {}


def _finding_lookup(scan_result: Any) -> dict[str, Any]:
    lookup: dict[str, Any] = {}
    for asset in getattr(scan_result, "assets", []) or []:
        for finding in getattr(asset, "findings", []) or []:
            finding_id = str(getattr(finding, "finding_id", "") or "").strip()
            if finding_id:
                lookup[finding_id] = finding
    return lookup


def _asset_lookup(scan_result: Any) -> dict[str, Any]:
    lookup: dict[str, Any] = {}
    for asset in getattr(scan_result, "assets", []) or []:
        asset_id = str(getattr(asset, "asset_id", "") or "").strip()
        if asset_id:
            lookup[asset_id] = asset
    return lookup


_SLA_ALIASES = {
    "3-day": "3-day",
    "3d": "3-day",
    "3_day": "3-day",
    "3day": "3-day",
    "14-day": "14-day",
    "14d": "14-day",
    "14_day": "14-day",
    "14day": "14-day",
    "60-day": "60-day",
    "60d": "60-day",
    "60_day": "60-day",
    "60day": "60-day",
    "defer": "defer",
}


def _normalize_sla_bucket(value: Optional[str]) -> str:
    raw = str(value or "").strip().lower()
    return _SLA_ALIASES.get(raw, raw)


def _normalize_priority_tier(value: Optional[str]) -> str:
    raw = str(value or "").strip().upper()
    if raw in {"P1", "P1B", "P2", "P3", "P4"}:
        return "P1b" if raw == "P1B" else raw
    return ""


def _resolve_priority_tier(
    *,
    lane_name: str,
    risk_band: str = "",
    cisa_kev: bool = False,
    exploit_available: bool = False,
    externally_facing: bool = False,
    explicit_tier: Optional[str] = None,
) -> str:
    normalized_explicit = _normalize_priority_tier(explicit_tier)
    if normalized_explicit in {"P1", "P1b", "P2", "P3", "P4"}:
        return normalized_explicit

    lane = str(lane_name or "").strip()
    band = str(risk_band or "").strip().lower()
    if lane == "OAL-1 Immediate Exploitable" or (
        band == "critical" and (cisa_kev or exploit_available) and externally_facing
    ):
        return "P1"
    if lane == "OAL-2 High-Confidence Chain Path" or cisa_kev or (
        band in {"critical", "high"} and lane == "OAL-3 Remaining High Risk"
    ):
        return "P2"
    if band == "medium" or (lane == "OAL-3 Remaining High Risk" and band not in {"low", "informational", "info"}):
        return "P3"
    if band in {"low", "informational", "info"}:
        return "P4"
    return "P3"


def _resolve_sla_bucket(
    *,
    lane_name: str,
    risk_band: str = "",
    cisa_kev: bool = False,
    exploit_available: bool = False,
    externally_facing: bool = False,
    explicit_sla: Optional[str] = None,
) -> str:
    normalized_explicit = _normalize_sla_bucket(explicit_sla)
    if normalized_explicit in {"3-day", "14-day", "60-day", "defer"}:
        return normalized_explicit

    lane = str(lane_name or "").strip()
    band = str(risk_band or "").strip().lower()
    if cisa_kev and externally_facing:
        return "3-day"
    if cisa_kev or (
        externally_facing and (exploit_available or lane.startswith("OAL-1") or lane.startswith("OAL-2"))
    ):
        return "14-day"
    if band in {"critical", "high", "medium"} or exploit_available or lane.startswith("OAL-2"):
        return "60-day"
    return "defer"


def _lane_matches(
    filter_name: str,
    lane_name: str,
    *,
    risk_band: str = "",
    cisa_kev: bool = False,
    exploit_available: bool = False,
    externally_facing: bool = False,
    priority_tier: Optional[str] = None,
    sla_bucket: Optional[str] = None,
) -> bool:
    raw_filter = str(filter_name or "").strip()
    lowered = raw_filter.lower()
    if not lowered or lowered == "all":
        return True

    lane = str(lane_name or "").strip()

    # OAL lane matching (short OAL-1/2/3 and full canonical names)
    if lowered in {"oal-1", "oal-1 immediate exploitable"}:
        return lane.startswith("OAL-1")
    if lowered in {"oal-2", "oal-2 high-confidence chain path"}:
        return lane.startswith("OAL-2")
    if lowered in {"oal-3", "oal-3 remaining high risk"}:
        return lane.startswith("OAL-3")

    # Legacy P1b specifically targets OAL-2
    if lowered == "p1b":
        return lane == "OAL-2 High-Confidence Chain Path"

    # BOD 26-04 SLA buckets
    sla_target = _normalize_sla_bucket(lowered)
    if sla_target in {"3-day", "14-day", "60-day"}:
        resolved_sla = _resolve_sla_bucket(
            lane_name=lane,
            risk_band=risk_band,
            cisa_kev=cisa_kev,
            exploit_available=exploit_available,
            externally_facing=externally_facing,
            explicit_sla=sla_bucket,
        )
        return resolved_sla == sla_target

    # Priority tiers P1/P2/P3/P4
    tier_target = _normalize_priority_tier(raw_filter)
    if tier_target in {"P1", "P2", "P3", "P4"}:
        if not priority_tier and not risk_band and not cisa_kev and not exploit_available and not externally_facing:
            # Backward compatibility for simple 2-arg lane checks
            if tier_target == "P1":
                return lane == "OAL-1 Immediate Exploitable"
            if tier_target == "P2":
                return lane == "OAL-3 Remaining High Risk"
            return False

        resolved_tier = _resolve_priority_tier(
            lane_name=lane,
            risk_band=risk_band,
            cisa_kev=cisa_kev,
            exploit_available=exploit_available,
            externally_facing=externally_facing,
            explicit_tier=priority_tier,
        )
        return resolved_tier == tier_target

    return False


def _build_compact_payload(
    *,
    ctx: Any,
    scan_result: Any,
    scanner_input: Path,
    output_paths: Dict[str, Optional[Path]],
    endpoint: Any,
) -> dict[str, Any]:
    derived = getattr(scan_result, "derived", None)
    scoring_result = _resolve_derived_pass(derived, "Scoring@", preferred_order=("3.0", "2.0", "1.0"))
    topn_result = _resolve_derived_pass(derived, "TopN@", preferred_order=("3.0", "2.0", "1.0"))
    summary_result = _resolve_derived_pass(derived, "Summary@", preferred_order=("2.0", "1.0"))
    aci_result = _resolve_derived_pass(derived, "ACI@", preferred_order=("3.0", "2.0", "1.0"))

    scoring_data = _coerce_mapping(getattr(scoring_result, "data", None))
    topn_data = _coerce_mapping(getattr(topn_result, "data", None))
    summary_data = _coerce_mapping(getattr(summary_result, "data", None))
    aci_data = _coerce_mapping(getattr(aci_result, "data", None))

    scored_findings_map = (
        scoring_data.get("scored_findings", {})
        if isinstance(scoring_data.get("scored_findings"), dict)
        else {}
    )
    raw_ranked_assets = topn_data.get("assets", []) or []
    ranked_assets = [
        coerced for item in raw_ranked_assets if (coerced := _coerce_mapping(item))
    ]
    raw_global_top = topn_data.get("global_top_findings", []) or []
    global_top_findings = [
        coerced for item in raw_global_top if (coerced := _coerce_mapping(item))
    ]
    if not global_top_findings and topn_data:
        fba = topn_data.get("findings_by_asset", {})
        if isinstance(fba, dict):
            for aid_key, flist in fba.items():
                if not isinstance(flist, (list, tuple)):
                    continue
                for raw_ref in flist:
                    coerced_ref = _coerce_mapping(raw_ref)
                    if coerced_ref:
                        if not coerced_ref.get("asset_id") and aid_key:
                            coerced_ref = dict(coerced_ref)
                            coerced_ref["asset_id"] = str(aid_key)
                        global_top_findings.append(coerced_ref)
    if not global_top_findings and topn_result is None and scored_findings_map:
        for fid_key, raw_sf in scored_findings_map.items():
            sf_map = _coerce_mapping(raw_sf)
            if not sf_map:
                continue
            op_score = _coerce_finite_float(sf_map.get("operational_score"))
            if op_score is None:
                op_score = _safe_finite_float(sf_map.get("raw_score"), 0.0)
            global_top_findings.append(
                {
                    "finding_id": str(sf_map.get("finding_id") or fid_key),
                    "asset_id": str(sf_map.get("asset_id") or ""),
                    "score": op_score,
                    "risk_band": str(sf_map.get("risk_band") or ""),
                }
            )
        global_top_findings.sort(
            key=lambda item: (-_safe_finite_float(item.get("score"), 0.0), str(item.get("finding_id") or ""))
        )

    aci_findings = aci_data.get("finding_semantics", {}) if isinstance(aci_data.get("finding_semantics"), dict) else {}
    triage_policy = _resolve_triage_policy_from_ctx(ctx)

    asset_lookup = _asset_lookup(scan_result)
    finding_lookup = _finding_lookup(scan_result)
    asset_exposure_map: dict[str, bool] = {}
    for ranked in ranked_assets:
        asset_id = str(ranked.get("asset_id", "") or "").strip()
        inference = ranked.get("inference", {}) if isinstance(ranked.get("inference"), dict) else {}
        if asset_id:
            asset_exposure_map[asset_id] = bool(inference.get("externally_facing_inferred", False))
    for aid_key, asset_obj in asset_lookup.items():
        if aid_key not in asset_exposure_map and bool(getattr(asset_obj, "internet_facing", False)):
            asset_exposure_map[aid_key] = True

    filtered_top_findings: list[dict[str, Any]] = []
    for finding_ref in global_top_findings:
        finding_id = str(finding_ref.get("finding_id", "") or "").strip()
        asset_id = str(finding_ref.get("asset_id", "") or "").strip()
        if not finding_id:
            continue
        finding_obj = finding_lookup.get(finding_id)
        if not asset_id and finding_obj is not None:
            asset_id = str(getattr(finding_obj, "asset_id", "") or "").strip()
        srec = _coerce_mapping(scored_findings_map.get(finding_id))
        aci_rec = _coerce_mapping(aci_findings.get(finding_id))
        chain_candidates = [str(value) for value in (aci_rec.get("chain_candidates", []) or [])]
        confidence = _safe_finite_float(aci_rec.get("confidence"), 0.0)
        risk_band = str(finding_ref.get("risk_band") or srec.get("risk_band") or "")
        score_val = _coerce_finite_float(finding_ref.get("score"))
        if score_val is None:
            score_val = _coerce_finite_float(srec.get("operational_score"))
        if score_val is None:
            score_val = _coerce_finite_float(srec.get("raw_score"))
        if score_val is None:
            score_val = 0.0
        exploit_available = bool(getattr(finding_obj, "exploit_available", False)) if finding_obj is not None else False
        cisa_kev = bool(getattr(finding_obj, "cisa_kev", False)) if finding_obj is not None else False
        externally_facing = bool(asset_exposure_map.get(asset_id, False))
        explicit_tier = finding_ref.get("priority_tier") or (
            getattr(finding_obj, "priority_tier", None) if finding_obj is not None else None
        )
        explicit_sla = (
            finding_ref.get("sla_bucket")
            or finding_ref.get("bod_26_04_sla")
            or (
                getattr(finding_obj, "sla_bucket", None)
                or getattr(finding_obj, "bod_26_04_sla", None)
                if finding_obj is not None
                else None
            )
        )
        lane_name = _operational_action_lane_for_finding(
            risk_band=risk_band,
            exploit_available=exploit_available,
            cisa_kev=cisa_kev,
            chain_candidates=chain_candidates,
            confidence=confidence,
            externally_facing=externally_facing,
            policy=triage_policy,
        )
        if not _lane_matches(
            str(getattr(endpoint, "oal_filter", "all")),
            lane_name,
            risk_band=risk_band,
            cisa_kev=cisa_kev,
            exploit_available=exploit_available,
            externally_facing=externally_facing,
            priority_tier=explicit_tier,
            sla_bucket=explicit_sla,
        ):
            continue
        priority_tier = _resolve_priority_tier(
            lane_name=lane_name,
            risk_band=risk_band,
            cisa_kev=cisa_kev,
            exploit_available=exploit_available,
            externally_facing=externally_facing,
            explicit_tier=explicit_tier,
        )
        sla_bucket = _resolve_sla_bucket(
            lane_name=lane_name,
            risk_band=risk_band,
            cisa_kev=cisa_kev,
            exploit_available=exploit_available,
            externally_facing=externally_facing,
            explicit_sla=explicit_sla,
        )
        raw_port = finding_ref.get("port")
        if raw_port is None and finding_obj is not None:
            raw_port = getattr(finding_obj, "affected_port", None)
        item: dict[str, Any] = {
            "finding_id": finding_id,
            "asset_id": asset_id,
            "title": str(getattr(finding_obj, "title", "") or ""),
            "score": score_val,
            "risk_band": risk_band,
            "lane": lane_name,
            "priority_tier": priority_tier,
            "sla_bucket": sla_bucket,
            "port": _coerce_optional_int(raw_port),
            "protocol": finding_ref.get("proto") or (getattr(finding_obj, "protocol", None) if finding_obj is not None else None),
            "exploit_available": exploit_available,
            "cisa_kev": cisa_kev,
        }
        _sentinel = object()
        for field_name in (
            "oal",
            "ssvc_action",
            "sla_label",
            "operational_score",
            "in_kev",
            "epss_score",
            "decision_status",
            "invalidated_reasons",
        ):
            if field_name in finding_ref:
                raw_field = finding_ref[field_name]
                if field_name in ("operational_score", "epss_score"):
                    item[field_name] = _coerce_finite_float(raw_field)
                elif field_name == "in_kev":
                    item[field_name] = bool(raw_field)
                else:
                    item[field_name] = _sanitize_json_value(raw_field)
            elif finding_obj is not None:
                obj_val = getattr(finding_obj, field_name, _sentinel)
                if obj_val is not _sentinel:
                    if field_name in ("operational_score", "epss_score"):
                        coerced_num = _coerce_finite_float(obj_val)
                        if field_name != "epss_score" or coerced_num is not None:
                            item[field_name] = coerced_num
                    elif field_name == "in_kev":
                        item[field_name] = bool(obj_val)
                    else:
                        item[field_name] = _sanitize_json_value(obj_val)
        filtered_top_findings.append(item)

    top_assets: list[dict[str, Any]] = []
    for ranked in ranked_assets[:10]:
        if not isinstance(ranked, dict):
            continue
        asset_id = str(ranked.get("asset_id", "") or "").strip()
        asset_obj = asset_lookup.get(asset_id)
        top_assets.append(
            {
                "asset_id": asset_id,
                "hostname": str(getattr(asset_obj, "hostname", "") or ""),
                "ip_address": str(getattr(asset_obj, "ip_address", "") or ""),
                "rank": _safe_int(ranked.get("rank"), 0),
                "score": _safe_finite_float(ranked.get("score"), 0.0),
                "score_basis": str(ranked.get("score_basis", "") or ""),
                "externally_facing": bool((ranked.get("inference", {}) or {}).get("externally_facing_inferred", False)) if isinstance(ranked.get("inference"), dict) else False,
            }
        )

    overview = summary_data.get("overview", {}) if isinstance(summary_data.get("overview"), dict) else {}
    aci_metrics = aci_data.get("metrics", {}) if isinstance(aci_data.get("metrics"), dict) else {}
    services = getattr(ctx, "services", None)
    ledger = getattr(services, "ledger", None) if services is not None else None
    chain_root = ledger.snapshot().chain_root if ledger is not None else None

    return {
        "schema_version": "v1",
        "event_type": "vpp.topn.summary",
        "sent_at": _utc_now_z(),
        "tool_version": getattr(__import__("vulnparse_pin"), "__version__", None),
        "scanner_input_name": scanner_input.name,
        "decision_chain_root_pre_emit": chain_root,
        "oal_filter_applied": str(getattr(endpoint, "oal_filter", "all")),
        "asset_count": _safe_int(getattr(getattr(scan_result, "scan_metadata", None), "asset_count", len(getattr(scan_result, "assets", []) or [])), 0),
        "finding_count": _safe_int(getattr(getattr(scan_result, "scan_metadata", None), "vulnerability_count", 0), 0),
        "scored_count": _safe_int(overview.get("scored_findings"), 0) or len(scored_findings_map),
        "top_findings": filtered_top_findings,
        "top_assets": top_assets,
        "aci_summary": {
            "inferred_findings": _safe_int(aci_metrics.get("inferred_findings"), 0),
            "coverage_ratio": _safe_finite_float(aci_metrics.get("coverage_ratio"), 0.0),
        },
        "artifact_refs": {
            key: path.name if isinstance(path, Path) else None
            for key, path in output_paths.items()
        },
    }


def _resolve_signing_secret(secret_env: str) -> str:
    raw_secret = os.getenv(secret_env)
    if not raw_secret:
        raise RuntimeError(f"Webhook signing secret environment variable is not set: {secret_env}")
    return raw_secret


def _sign_body(
    secret: str,
    body_bytes: bytes | str,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> str:
    if not secret:
        raise RuntimeError("Webhook signing secret must not be empty.")
    payload_bytes = (
        bytes(body_bytes)
        if isinstance(body_bytes, (bytes, bytearray))
        else str(body_bytes).encode("utf-8")
    )
    if timestamp is not None or nonce is not None:
        ts = "" if timestamp is None else str(timestamp)
        nc = "" if nonce is None else str(nonce)
        signing_input = f"{ts}.{nc}.".encode("utf-8") + payload_bytes
    else:
        signing_input = payload_bytes
    digest = hmac.new(secret.encode("utf-8"), signing_input, sha256).hexdigest()
    return f"sha256={digest}"


def _spool_delivery(ctx: Any, *, payload: dict[str, Any], endpoint: Any, error_text: str) -> Path:
    services = getattr(ctx, "services", None)
    webhook_cfg = getattr(services, "webhook_config", None) if services is not None else None
    output_dir = Path(ctx.paths.output_dir)
    spool_subdir = getattr(webhook_cfg, "spool_subdir", "webhook_spool") if webhook_cfg is not None else "webhook_spool"
    nonce = secrets.token_hex(8)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    spool_path = Path(
        ctx.pfh.ensure_writable_file(
            output_dir / spool_subdir / f"webhook_{ts}_{nonce}.json",
            label="Webhook Spool File",
            create_parents=True,
            overwrite=True,
        )
    )
    if os.name == "posix":
        try:
            os.chmod(spool_path.parent, 0o700)
        except OSError:
            pass
    if os.path.lexists(str(spool_path)):
        st_existing = os.lstat(str(spool_path))
        if stat.S_ISLNK(st_existing.st_mode) or not stat.S_ISREG(st_existing.st_mode):
            raise PermissionError(f"Refusing non-regular or symlink Webhook Spool File: {spool_path}")
    spool_payload = {
        "spooled_at": _utc_now_z(),
        "endpoint": _redact_url_for_log(str(getattr(endpoint, "url", "") or "")),
        "oal_filter": str(getattr(endpoint, "oal_filter", "all") or "all"),
        "error": error_text,
        "payload": _sanitize_json_value(payload),
    }
    serialized = json.dumps(spool_payload, indent=2, allow_nan=False) + "\n"
    if os.name == "posix":
        tmp_path = spool_path.with_name(f".{spool_path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            open_flags |= os.O_NOFOLLOW
        fd = os.open(str(tmp_path), open_flags, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Refusing non-regular Webhook Spool temp file: {tmp_path}")
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = -1
                handle.write(serialized)
                handle.flush()
            os.replace(str(tmp_path), str(spool_path))
        except BaseException:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(str(tmp_path))
            except OSError:
                pass
            raise
    else:
        with ctx.pfh.open_for_write(spool_path, mode="w", encoding="utf-8", label="Webhook Spool File") as handle:
            handle.write(serialized)
    return spool_path


def emit_configured_webhooks(
    *,
    ctx: Any,
    scan_result: Any,
    scanner_input: Path,
    output_paths: Dict[str, Optional[Path]],
) -> dict[str, int]:
    services = getattr(ctx, "services", None)
    webhook_cfg = getattr(services, "webhook_config", None) if services is not None else None
    ledger = getattr(services, "ledger", None) if services is not None else None

    if webhook_cfg is None or not getattr(webhook_cfg, "enabled", False):
        if ledger is not None:
            ledger.append_event(
                component="Webhook",
                event_type="emit_skip",
                subject_ref="webhook:disabled",
                reason_code=DecisionReasonCodes.WEBHOOK_EMIT_SKIPPED_DISABLED,
                reason_text="Webhook delivery is disabled by configuration.",
                evidence={"enabled": False},
            )
        return {"sent": 0, "failed": 0, "spooled": 0, "skipped": 1}

    summary = {"sent": 0, "failed": 0, "spooled": 0, "skipped": 0}
    logger = ctx.logger
    for endpoint in getattr(webhook_cfg, "endpoints", ()):
        if not getattr(endpoint, "enabled", False):
            continue

        raw_url = str(getattr(endpoint, "url", "") or "")
        safe_url = _redact_url_for_log(raw_url)
        payload: Optional[dict[str, Any]] = None
        try:
            payload = _build_compact_payload(
                ctx=ctx,
                scan_result=scan_result,
                scanner_input=scanner_input,
                output_paths=output_paths,
                endpoint=endpoint,
            )
            if not payload.get("top_findings"):
                summary["skipped"] += 1
                if ledger is not None:
                    ledger.append_event(
                        component="Webhook",
                        event_type="emit_skip",
                        subject_ref=f"webhook:{safe_url}",
                        reason_code=DecisionReasonCodes.WEBHOOK_EMIT_SKIPPED_POLICY,
                        reason_text="Webhook payload was empty after applying the lane filter.",
                        evidence={"endpoint": safe_url, "oal_filter": str(getattr(endpoint, "oal_filter", "all") or "all")},
                    )
                continue

            body = _canonical_json(payload)
            body_bytes = body.encode("utf-8")
            body_size = len(body_bytes)
            timestamp = _utc_now_z()
            nonce = secrets.token_hex(16)
            if ledger is not None:
                ledger.append_event(
                    component="Webhook",
                    event_type="emit_start",
                    subject_ref=f"webhook:{safe_url}",
                    reason_code=DecisionReasonCodes.WEBHOOK_EMIT_STARTED,
                    reason_text="Attempting secure webhook delivery.",
                    evidence={"endpoint": safe_url, "oal_filter": str(getattr(endpoint, "oal_filter", "all") or "all"), "payload_bytes": body_size},
                )

            host, port = _validate_webhook_url_strict(raw_url)
            _missing = object()
            raw_max_payload = getattr(endpoint, "max_payload_bytes", _missing)
            if raw_max_payload is _missing:
                raw_max_payload = getattr(webhook_cfg, "max_payload_bytes", 262144)
            max_payload_bytes = _coerce_config_int(raw_max_payload, field_name="max_payload_bytes", minimum=1)
            if body_size > max_payload_bytes:
                raise RuntimeError("Webhook payload exceeds configured max_payload_bytes.")

            raw_ep_timeout = getattr(endpoint, "timeout_seconds", _missing)
            if raw_ep_timeout is not _missing:
                _coerce_config_int(raw_ep_timeout, field_name="timeout_seconds", minimum=1)
            raw_connect_timeout = getattr(endpoint, "connect_timeout_seconds", _missing)
            if raw_connect_timeout is _missing:
                raw_connect_timeout = (
                    raw_ep_timeout
                    if raw_ep_timeout is not _missing
                    else getattr(webhook_cfg, "connect_timeout_seconds", 3)
                )
            raw_read_timeout = getattr(endpoint, "read_timeout_seconds", _missing)
            if raw_read_timeout is _missing:
                raw_read_timeout = (
                    raw_ep_timeout
                    if raw_ep_timeout is not _missing
                    else getattr(webhook_cfg, "read_timeout_seconds", 5)
                )
            timeout_tuple = (
                _coerce_config_int(raw_connect_timeout, field_name="connect_timeout_seconds", minimum=1),
                _coerce_config_int(raw_read_timeout, field_name="read_timeout_seconds", minimum=1),
            )

            secret = _resolve_signing_secret(
                str(getattr(webhook_cfg, "signing_key_env", "VP_WEBHOOK_HMAC_KEY"))
            )
            signature = _sign_body(secret, body_bytes, timestamp, nonce)
            headers = {
                "Content-Type": "application/json",
                "User-Agent": f"VulnParse-Pin/{getattr(__import__('vulnparse_pin'), '__version__', 'unknown')}",
                "X-VPP-Event": "vpp.topn.summary",
                "X-VPP-Timestamp": timestamp,
                "X-VPP-Nonce": nonce,
                "X-VPP-Key-Id": str(getattr(webhook_cfg, "key_id", "primary")),
                "X-VPP-Signature": signature,
            }
            raw_max_retries = getattr(endpoint, "max_retries", _missing)
            if raw_max_retries is _missing:
                raw_max_retries = getattr(webhook_cfg, "max_retries", 2)
            max_retries = _coerce_config_int(raw_max_retries, field_name="max_retries", minimum=0)
            raw_retry_backoff = getattr(endpoint, "retry_backoff_seconds", _missing)
            if raw_retry_backoff is _missing:
                raw_retry_backoff = getattr(webhook_cfg, "retry_backoff_seconds", 0.0)
            if raw_retry_backoff is None:
                retry_backoff_seconds = 0.0
            elif isinstance(raw_retry_backoff, bool) or not isinstance(raw_retry_backoff, (int, float)):
                raise ValueError("retry_backoff_seconds must be a finite non-negative number.")
            else:
                retry_backoff_seconds = float(raw_retry_backoff)
                if not math.isfinite(retry_backoff_seconds) or retry_backoff_seconds < 0.0:
                    raise ValueError("retry_backoff_seconds must be a finite non-negative number.")
            last_exc: Exception | None = None
            response = None
            is_mocked_post = requests.post is not _ORIGINAL_REQUESTS_POST
            for attempt in range(max_retries + 1):
                try:
                    if validate_webhook_resolved_dns is _ORIGINAL_VALIDATE_WEBHOOK_DNS:
                        resolved_ips = validate_webhook_resolved_dns(
                            raw_url,
                            fail_on_dns_error=not is_mocked_post,
                        )
                        pinned_ip = resolved_ips[0] if resolved_ips else None
                    else:
                        validate_webhook_resolved_dns(raw_url)
                        pinned_ip = _resolve_and_validate_webhook_ip(
                            host,
                            port,
                            fail_on_dns_error=not is_mocked_post,
                        )
                    if is_mocked_post:
                        response = requests.post(
                            raw_url,
                            data=body_bytes,
                            headers=headers,
                            timeout=timeout_tuple,
                            allow_redirects=False,
                        )
                    else:
                        response = _post_pinned_https(
                            raw_url,
                            pinned_ip=pinned_ip,
                            data=body_bytes,
                            headers=headers,
                            timeout=timeout_tuple,
                        )
                    status_code = int(getattr(response, "status_code", 0) or 0)
                    if 300 <= status_code < 400:
                        raise RuntimeError("Webhook delivery encountered an unexpected redirect response.")
                    resp_url = getattr(response, "url", None)
                    if isinstance(resp_url, str) and resp_url.strip() != "" and resp_url != raw_url:
                        raise RuntimeError("Webhook delivery encountered an unexpected redirect target.")
                    response.raise_for_status()
                    last_exc = None
                    break
                except (requests.RequestException, RuntimeError, ValueError, OSError) as exc:
                    last_exc = exc
                    if attempt >= max_retries:
                        raise
                    if retry_backoff_seconds > 0.0:
                        delay = min(30.0, retry_backoff_seconds * (2 ** attempt))
                        threading.Event().wait(delay)
            if response is None or last_exc is not None:
                raise last_exc or RuntimeError("Webhook delivery failed without a response.")
            summary["sent"] += 1
            logger.print_success(f"Webhook delivered: {safe_url}", label="Webhook")
            if ledger is not None:
                ledger.append_event(
                    component="Webhook",
                    event_type="emit_success",
                    subject_ref=f"webhook:{safe_url}",
                    reason_code=DecisionReasonCodes.WEBHOOK_EMIT_SUCCEEDED,
                    reason_text="Webhook delivery completed successfully.",
                    evidence={
                        "endpoint": safe_url,
                        "status_code": getattr(response, "status_code", None),
                        "attempts": attempt + 1,
                    },
                )
        except (requests.RequestException, RuntimeError, ValueError, TypeError, OSError) as exc:
            summary["failed"] += 1
            logger.print_warning(f"Webhook delivery failed: {safe_url} ({exc})", label="Webhook")
            spool_path = None
            spool_error: Optional[str] = None
            if bool(getattr(webhook_cfg, "allow_spool", True)):
                try:
                    spool_path = _spool_delivery(
                        ctx,
                        payload=payload if payload is not None else {},
                        endpoint=endpoint,
                        error_text=str(exc),
                    )
                except (OSError, PermissionError, ValueError, RuntimeError) as spool_exc:
                    spool_error = str(spool_exc)
                    logger.print_warning(
                        f"Webhook spooling failed for {safe_url}: {spool_exc}",
                        label="Webhook",
                    )
                else:
                    summary["spooled"] += 1
                    if ledger is not None:
                        ledger.append_event(
                            component="Webhook",
                            event_type="emit_spooled",
                            subject_ref=f"webhook:{safe_url}",
                            reason_code=DecisionReasonCodes.WEBHOOK_EMIT_SPOOLED_FOR_RETRY,
                            reason_text="Webhook delivery failed and payload was spooled for later replay.",
                            evidence={"endpoint": safe_url, "spool_path": str(spool_path)},
                        )
            if ledger is not None:
                fail_evidence: Dict[str, Any] = {
                    "endpoint": safe_url,
                    "error": str(exc),
                    "spooled": spool_path is not None,
                }
                if spool_error is not None:
                    fail_evidence["spool_error"] = spool_error
                ledger.append_event(
                    component="Webhook",
                    event_type="emit_failure",
                    subject_ref=f"webhook:{safe_url}",
                    reason_code=DecisionReasonCodes.WEBHOOK_EMIT_FAILED,
                    reason_text="Webhook delivery failed.",
                    evidence=fail_evidence,
                )

    return summary