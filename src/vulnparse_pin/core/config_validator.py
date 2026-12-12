# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from importlib import resources
import ipaddress
import json
import math
import os
import socket
from typing import Any, Dict, List, TYPE_CHECKING
from urllib.parse import urlsplit

from jsonschema import validators
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError

from vulnparse_pin.core.config_source import RawConfigPayloads

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext

SUPPORTED_CONFIG_VERSIONS = ("v1", "v2")

DEFAULT_SIGNAL_RELIABILITY_WEIGHTS: Dict[str, float] = {
    "active_dast": 1.0,
    "credentialed_host": 1.0,
    "sca_container": 0.90,
    "uncredentialed_banner": 0.85,
    "cloud_cspm": 0.85,
    "static_sast": 0.55,
    "network_probe": 0.80,
}

DEFAULT_EPSS_BREAKPOINTS: list[list[float]] = [
    [0.0, 0.0],
    [0.04, 1.8],
    [0.10, 3.0],
    [0.50, 4.2],
    [1.0, 5.0],
]

_EXPOSURE_TRACK_BONUS_FIELDS = frozenset(
    {
        "aci_high_impact_bonus",
        "aci_exposure_bonus",
        "aci_chain_bonus",
        "cwe_high_impact_bonus",
        "exposure_bonus",
    }
)
_EXPOSURE_TRACK_ALLOWED_FIELDS = frozenset(
    {"severity_base", "aci_high_impact_caps", *_EXPOSURE_TRACK_BONUS_FIELDS}
)


def _project_explicit_signal_reliability(sig_rel: dict, *, label: str) -> Dict[str, Any]:
    """Preserve only explicitly provided signal_reliability keys without injecting defaults."""
    unknown_keys = sorted(set(sig_rel.keys()) - {"enabled", "weights"})
    if unknown_keys:
        raise RuntimeError(
            f"{label} signal_reliability contains unsupported key(s): {', '.join(unknown_keys)}."
        )
    projected: Dict[str, Any] = {}
    if "enabled" in sig_rel and sig_rel["enabled"] is not None:
        if not isinstance(sig_rel["enabled"], bool):
            raise RuntimeError(
                f"{label} signal_reliability.enabled must be a boolean (got {sig_rel['enabled']!r})."
            )
        projected["enabled"] = sig_rel["enabled"]
    if "weights" in sig_rel and sig_rel["weights"] is not None:
        if not isinstance(sig_rel["weights"], dict):
            raise RuntimeError(f"{label} signal_reliability.weights must be an object.")
        weights_out: Dict[str, float] = {}
        for k, v in sig_rel["weights"].items():
            w = ConfigValidator._coerce_finite_float(
                v, field_path=f"signal_reliability.weights.{k}"
            )
            if w < 0.0 or w > 2.0:
                raise RuntimeError(
                    f"{label} signal_reliability.weights.{k} must be between 0.0 and 2.0 (got {w!r})."
                )
            weights_out[str(k).strip().lower()] = w
        projected["weights"] = weights_out
    return projected


def normalize_triage_profile(raw_profile: Any) -> str:
    """Normalize profile aliases into canonical v2 profile keys ('default' or 'bod-26-04')."""
    if raw_profile is None:
        return "default"
    token = str(raw_profile).strip().lower()
    if not token or token in ("default", "legacy_oal", "oal"):
        return "default"
    if token in ("bod_26_04", "bod-26-04", "ssvc"):
        return "bod-26-04"
    raise RuntimeError(f"Unsupported triage profile: {raw_profile}")


def _project_global_v1_to_v2(global_cfg: dict) -> dict:
    """Auto-project a validated v1 (or unversioned legacy) global config dict to v2."""
    out = deepcopy(global_cfg)
    out["version"] = "v2"

    raw_profile = out.get("profile")
    canon_profile = normalize_triage_profile(raw_profile)
    if not raw_profile:
        out["profile"] = "default"

    sig_rel = out.get("signal_reliability")
    if isinstance(sig_rel, dict):
        out["signal_reliability"] = _project_explicit_signal_reliability(
            sig_rel, label="Global config"
        )
    elif sig_rel is not None:
        raise RuntimeError("Global config signal_reliability must be an object.")

    enrich_cfg = out.get("enrichment")
    if isinstance(enrich_cfg, dict) and "signal_reliability" in enrich_cfg:
        enr_sig_rel = enrich_cfg.get("signal_reliability")
        if isinstance(enr_sig_rel, dict):
            enrich_cfg["signal_reliability"] = _project_explicit_signal_reliability(
                enr_sig_rel, label="Global config enrichment"
            )
        elif enr_sig_rel is not None:
            raise RuntimeError("Global config enrichment.signal_reliability must be an object.")

    triage = out.get("triage")
    if not isinstance(triage, dict):
        out["triage"] = {
            "default_profile": "bod_26_04" if canon_profile == "bod-26-04" else "default",
            "static_sast_p1_cap": True,
        }
    else:
        out["triage"] = {
            "default_profile": triage.get(
                "default_profile",
                "bod_26_04" if canon_profile == "bod-26-04" else "default",
            ),
            "static_sast_p1_cap": bool(triage.get("static_sast_p1_cap", True)),
        }

    feed_cache = out.setdefault("feed_cache", {})
    if isinstance(feed_cache, dict):
        feeds = feed_cache.setdefault("feeds", {})
        if isinstance(feeds, dict) and "osv" not in feeds:
            feeds["osv"] = {"enabled": True, "ttl_hours": 24}

    ml_raw = out.get("ml")
    if not isinstance(ml_raw, dict):
        out["ml"] = {
            "mode": "shadow",
            "max_aci_uplift": 1.25,
            "pre_kev_threshold": 0.65,
            "top_k_attributions": 5,
            "aci_model_path": None,
            "pre_kev_model_path": None,
            "provider": "auto",
        }
    else:
        out["ml"] = {
            "mode": str(ml_raw.get("mode") or "shadow"),
            "max_aci_uplift": float(ml_raw.get("max_aci_uplift", 1.25)),
            "pre_kev_threshold": float(ml_raw.get("pre_kev_threshold", 0.65)),
            "top_k_attributions": int(ml_raw.get("top_k_attributions", 5)),
            "aci_model_path": ml_raw.get("aci_model_path"),
            "pre_kev_model_path": ml_raw.get("pre_kev_model_path"),
            "provider": str(ml_raw.get("provider") or "auto"),
        }

    return out


def _project_scoring_v1_to_v2(scoring_cfg: dict) -> dict:
    """Auto-project a validated v1 scoring config dict to v2 defaults while preserving user overrides."""
    out = deepcopy(scoring_cfg)
    was_v1 = str(out.get("version") or "v1") == "v1"
    out["version"] = "v2"

    epss = out.setdefault("epss", {})
    if isinstance(epss, dict):
        if "breakpoints" not in epss:
            epss["breakpoints"] = deepcopy(DEFAULT_EPSS_BREAKPOINTS)
        epss.setdefault("use_percentile", True)
        epss.setdefault("high_cutoff", 0.10)
        epss.setdefault("medium_cutoff", 0.04)
        epss.setdefault("percentile_high_cutoff", 0.95)
        epss.setdefault("percentile_medium_cutoff", 0.90)

    evp = out.setdefault("evidence_points", {})
    if isinstance(evp, dict):
        if was_v1:
            evp.setdefault("verified_exploit", float(evp.get("exploit", 2.0)))
        else:
            evp.setdefault("verified_exploit", 2.0)
        evp.setdefault("verified_exploit_with_kev", 0.5)
        evp.setdefault("heuristic_exploit", 0.0)

    sig_rel = out.get("signal_reliability")
    if isinstance(sig_rel, dict):
        out["signal_reliability"] = _project_explicit_signal_reliability(
            sig_rel, label="Scoring config"
        )

    return out


@dataclass(frozen=True)
class ConfigValidationResult:
    """
    Represents validation results with normalized payloads and metadata.
    """
    ok: bool
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    normalized: RawConfigPayloads
    source_version: str = "v2"


class ConfigValidator:
    """
    Config validator: handles schema validation and version policy enforcement.
    """

    @staticmethod
    def validate(ctx: "RunContext", payloads: RawConfigPayloads) -> ConfigValidationResult:
        """
        Validate config payloads against schema and version policy.
        Accepts both v1 (auto-projected with structured warning) and v2 configs.
        Raises RuntimeError on validation failures or unsupported versions.
        """
        ConfigValidator._validate_schema(payloads.global_config, "config.schema.json", label="Global config")
        ConfigValidator._validate_schema(payloads.scoring_config, "scoring.schema.json", label="Scoring config")
        ConfigValidator._validate_schema(payloads.topn_config, "topN.schema.json", label="TopN config")
        ConfigValidator._validate_finite_numbers(payloads.global_config, path="global_config")
        ConfigValidator._validate_finite_numbers(payloads.scoring_config, path="scoring_config")
        ConfigValidator._validate_finite_numbers(payloads.topn_config, path="topn_config")
        ConfigValidator._validate_webhook_config(payloads.global_config)
        ConfigValidator._validate_ml_config(payloads.global_config)
        ConfigValidator._validate_scoring_semantics(payloads.scoring_config)

        warnings: list[str] = []
        global_version = payloads.global_config.get("version")
        if global_version is None:
            msg = (
                "Global config version is missing; treating as legacy v1 and auto-projecting to v2. "
                "Add 'version: v2' to silence this warning."
            )
            warnings.append(msg)
            ctx.logger.print_warning(msg, label="Global Config")
            source_version = "v1"
        elif str(global_version) == "v1":
            msg = (
                "Global config uses legacy version 'v1'; auto-projecting to v2 defaults. "
                "Update to 'version: v2' to silence this warning."
            )
            warnings.append(msg)
            ctx.logger.print_warning(msg, label="Global Config")
            source_version = "v1"
        elif str(global_version) == "v2":
            source_version = "v2"
        else:
            raise RuntimeError(f"Unsupported global config version: {global_version}")

        scoring_version = payloads.scoring_config.get("version")
        if scoring_version is not None and str(scoring_version) not in SUPPORTED_CONFIG_VERSIONS:
            raise RuntimeError(f"Unsupported scoring config version: {scoring_version}")
        if str(scoring_version) == "v1" and source_version == "v2":
            msg = (
                "Scoring config uses legacy version 'v1'; auto-projecting to v2 defaults. "
                "Update to 'version: v2' to silence this warning."
            )
            warnings.append(msg)
            ctx.logger.print_warning(msg, label="Scoring Config")

        normalized_global = _project_global_v1_to_v2(payloads.global_config)
        normalized_scoring = _project_scoring_v1_to_v2(payloads.scoring_config)
        normalized_topn = deepcopy(payloads.topn_config)
        if "version" not in normalized_topn:
            normalized_topn["version"] = "v2"

        normalized = RawConfigPayloads(
            global_config=normalized_global,
            scoring_config=normalized_scoring,
            topn_config=normalized_topn,
        )

        return ConfigValidationResult(
            ok=True,
            warnings=tuple(warnings),
            errors=(),
            normalized=normalized,
            source_version=source_version,
        )

    @staticmethod
    def _coerce_finite_float(value: Any, *, field_path: str) -> float:
        """Convert a config value to float, rejecting booleans and NaN/Inf values."""
        if isinstance(value, bool):
            raise RuntimeError(f"Scoring config {field_path} must be numeric, got bool ({value!r}).")
        try:
            num = float(value)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Scoring config {field_path} must be a finite number (got {value!r}).") from exc
        if not math.isfinite(num):
            raise RuntimeError(f"Scoring config {field_path} must be a finite number (got {value!r}).")
        return num

    @staticmethod
    def _validate_finite_numbers(value: Any, *, path: str = "config") -> None:
        """Recursively verify every float anywhere in a config structure is finite."""
        if isinstance(value, float) and not math.isfinite(value):
            raise RuntimeError(f"Configuration value at {path} must be a finite number (got {value!r}).")
        if isinstance(value, dict):
            for k, v in value.items():
                ConfigValidator._validate_finite_numbers(v, path=f"{path}.{k}")
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                ConfigValidator._validate_finite_numbers(item, path=f"{path}[{idx}]")

    @staticmethod
    def _validate_scoring_semantics(scoring_config: dict) -> None:
        if not isinstance(scoring_config, dict):
            raise RuntimeError("Scoring config must be a JSON object.")
        ConfigValidator._validate_finite_numbers(scoring_config, path="scoring")

        epss = scoring_config.get("epss") or {}
        if isinstance(epss, dict):
            for key in (
                "scale",
                "min",
                "max",
                "high_cutoff",
                "medium_cutoff",
                "percentile_high_cutoff",
                "percentile_medium_cutoff",
            ):
                if key in epss and epss[key] is not None:
                    ConfigValidator._coerce_finite_float(epss[key], field_path=f"epss.{key}")
            if "min" in epss and "max" in epss and epss["min"] is not None and epss["max"] is not None:
                e_min = ConfigValidator._coerce_finite_float(epss["min"], field_path="epss.min")
                e_max = ConfigValidator._coerce_finite_float(epss["max"], field_path="epss.max")
                if e_min > e_max:
                    raise RuntimeError("Scoring config epss.min must be <= epss.max.")

            breakpoints = epss.get("breakpoints")
            if breakpoints is not None:
                if not isinstance(breakpoints, list) or len(breakpoints) < 2:
                    raise RuntimeError("Scoring config epss.breakpoints must contain at least 2 points.")
                prev_x = -1.0
                prev_y = -1.0
                for idx, pair in enumerate(breakpoints):
                    if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                        raise RuntimeError(f"Scoring config epss.breakpoints[{idx}] must be [probability, points].")
                    x = ConfigValidator._coerce_finite_float(pair[0], field_path=f"epss.breakpoints[{idx}][0]")
                    y = ConfigValidator._coerce_finite_float(pair[1], field_path=f"epss.breakpoints[{idx}][1]")
                    if x < 0.0 or x > 1.0:
                        raise RuntimeError(f"Scoring config epss.breakpoints[{idx}] probability must be in [0, 1].")
                    if x < prev_x:
                        raise RuntimeError("Scoring config epss.breakpoints probabilities must be non-decreasing.")
                    if y < prev_y:
                        raise RuntimeError("Scoring config epss.breakpoints points must be monotonically non-decreasing.")
                    prev_x, prev_y = x, y

        bands = scoring_config.get("bands") or {}
        if isinstance(bands, dict):
            for k, val in bands.items():
                if val is not None:
                    bval = ConfigValidator._coerce_finite_float(val, field_path=f"bands.{k}")
                    if bval < 0.0:
                        raise RuntimeError(f"Scoring config bands.{k} must be >= 0.")
            if all(k in bands for k in ("critical", "high", "medium", "low")):
                c = ConfigValidator._coerce_finite_float(bands["critical"], field_path="bands.critical")
                h = ConfigValidator._coerce_finite_float(bands["high"], field_path="bands.high")
                m = ConfigValidator._coerce_finite_float(bands["medium"], field_path="bands.medium")
                low = ConfigValidator._coerce_finite_float(bands["low"], field_path="bands.low")
                if not (c > h > m > low >= 0.0):
                    raise RuntimeError("Scoring config bands must satisfy critical > high > medium > low >= 0.")

        ceiling = scoring_config.get("risk_ceiling") or {}
        if isinstance(ceiling, dict):
            max_raw = ConfigValidator._coerce_finite_float(
                ceiling.get("max_raw_risk", 16.0), field_path="risk_ceiling.max_raw_risk"
            )
            max_op = ConfigValidator._coerce_finite_float(
                ceiling.get("max_operational_risk", 10.0), field_path="risk_ceiling.max_operational_risk"
            )
            if max_raw <= 0.0 or max_op <= 0.0:
                raise RuntimeError("Scoring config risk_ceiling values must be > 0.")

        for section_name in (
            "evidence_points",
            "weights",
            "aggregation",
            "signal_reliability",
            "exposure_track",
            "cvss_provenance_weights",
        ):
            section = scoring_config.get(section_name)
            if section is not None:
                if not isinstance(section, dict):
                    raise RuntimeError(
                        f"Scoring config {section_name} must be an object (got {type(section).__name__})."
                    )
                ConfigValidator._validate_numeric_mapping(section, field_prefix=section_name)

    @staticmethod
    def _require_strict_non_negative_number(val: Any, *, field_path: str) -> float:
        """Require a real finite non-negative int/float, rejecting bool, str, NaN, and Inf."""
        if isinstance(val, bool):
            raise RuntimeError(f"Scoring config {field_path} must be numeric, got bool ({val!r}).")
        if isinstance(val, (str, bytes)) or not isinstance(val, (int, float)):
            raise RuntimeError(
                f"Scoring config {field_path} must be numeric, got {type(val).__name__} ({val!r})."
            )
        num = float(val)
        if not math.isfinite(num):
            raise RuntimeError(f"Scoring config {field_path} must be a finite number (got {val!r}).")
        if num < 0.0:
            raise RuntimeError(f"Scoring config {field_path} must be >= 0 (got {val!r}).")
        return num

    @staticmethod
    def _validate_numeric_mapping(mapping: dict, *, field_prefix: str) -> None:
        for k, val in mapping.items():
            full_key = f"{field_prefix}.{k}"
            if field_prefix == "exposure_track":
                if isinstance(val, float) and not math.isfinite(val):
                    raise RuntimeError(f"Scoring config {full_key} must be a finite number (got {val!r}).")
                if k not in _EXPOSURE_TRACK_ALLOWED_FIELDS:
                    raise RuntimeError(
                        f"Scoring config {full_key} is not a supported exposure_track property."
                    )
                if k == "severity_base":
                    if not isinstance(val, dict):
                        raise RuntimeError(
                            f"Scoring config {full_key} must be an object (got {type(val).__name__})."
                        )
                    for sk, sv in val.items():
                        ConfigValidator._require_strict_non_negative_number(
                            sv, field_path=f"{full_key}.{sk}"
                        )
                elif k == "aci_high_impact_caps":
                    if isinstance(val, (str, bytes)) or not isinstance(val, (list, tuple)):
                        raise RuntimeError(
                            f"Scoring config {full_key} must be a list of strings (got {type(val).__name__})."
                        )
                    for idx, item in enumerate(val):
                        if not isinstance(item, str) or not item.strip():
                            raise RuntimeError(
                                f"Scoring config {full_key}[{idx}] must be a non-empty string (got {item!r})."
                            )
                else:
                    ConfigValidator._require_strict_non_negative_number(val, field_path=full_key)
                continue
            if field_prefix == "exposure_track.severity_base":
                ConfigValidator._require_strict_non_negative_number(val, field_path=full_key)
                continue
            if isinstance(val, dict):
                ConfigValidator._validate_numeric_mapping(val, field_prefix=full_key)
            elif isinstance(val, list):
                for idx, item in enumerate(val):
                    if isinstance(item, float) and not math.isfinite(item):
                        raise RuntimeError(f"Scoring config {full_key}[{idx}] must be finite (got {item!r}).")
                    elif isinstance(item, dict):
                        ConfigValidator._validate_numeric_mapping(item, field_prefix=f"{full_key}[{idx}]")
            elif isinstance(val, float) and not math.isfinite(val):
                raise RuntimeError(f"Scoring config {full_key} must be finite (got {val!r}).")
            elif isinstance(val, bool) and (
                full_key in {
                    "aggregation.finding_cve_decay",
                    "evidence_points.kev",
                    "evidence_points.exploit",
                    "evidence_points.verified_exploit",
                    "evidence_points.verified_exploit_with_kev",
                    "evidence_points.heuristic_exploit",
                }
                or full_key.startswith(("weights.", "signal_reliability.weights.", "cvss_provenance_weights."))
            ):
                raise RuntimeError(f"Scoring config {full_key} must be numeric, got bool ({val!r}).")

    @staticmethod
    def _load_schema(schema_filename: str) -> dict:
        """
        Load schema from package resources.
        """
        schema_path = resources.files("vulnparse_pin.core.schemas").joinpath(schema_filename)
        with schema_path.open("r", encoding="utf-8") as handle:
            return json.load(handle)

    @staticmethod
    def _validate_schema(payload: dict, schema_filename: str, *, label: str) -> None:
        """
        Validate payload against loaded schema.
        Raises RuntimeError on validation failure.
        """
        schema = ConfigValidator._load_schema(schema_filename)
        validator_cls = validators.validator_for(schema)
        validator_cls.check_schema(schema)
        validator = validator_cls(schema)

        try:
            validator.validate(payload)
        except JsonSchemaValidationError as exc:
            path = "/".join(str(part) for part in exc.path) if exc.path else "<root>"
            raise RuntimeError(f"{label} schema validation failed at {path}: {exc.message}") from exc

    @staticmethod
    def _validate_webhook_config(global_config: dict) -> None:
        webhook_cfg = global_config.get("webhook")
        if webhook_cfg is None:
            return
        if not isinstance(webhook_cfg, dict):
            raise RuntimeError("Global config webhook section must be an object.")

        endpoints = webhook_cfg.get("endpoints", [])
        if not isinstance(endpoints, list):
            raise RuntimeError("Global config webhook endpoints must be a list.")

        enabled = bool(webhook_cfg.get("enabled", False))
        if enabled and not any(bool(endpoint.get("enabled", False)) for endpoint in endpoints if isinstance(endpoint, dict)):
            raise RuntimeError("Webhook config is enabled but no enabled endpoints are configured.")

        connect_timeout = int(webhook_cfg.get("connect_timeout_seconds", 0))
        read_timeout = int(webhook_cfg.get("read_timeout_seconds", 0))
        total_timeout = int(webhook_cfg.get("timeout_seconds", 0))
        if total_timeout < max(connect_timeout, read_timeout):
            raise RuntimeError("Webhook timeout_seconds must be >= connect_timeout_seconds and read_timeout_seconds.")

        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                raise RuntimeError("Webhook endpoints must contain only objects.")
            url = str(endpoint.get("url", "")).strip()
            try:
                validate_webhook_https_url(url)
            except ValueError as exc:
                raise RuntimeError(f"Invalid webhook endpoint URL '{url}': {exc}") from exc

    @staticmethod
    def _validate_ml_config(global_config: dict) -> None:
        ml_cfg = global_config.get("ml")
        if ml_cfg is None:
            return
        if not isinstance(ml_cfg, dict):
            raise RuntimeError("Global config ml section must be an object.")
        if "mode" in ml_cfg and str(ml_cfg["mode"]) not in {"off", "shadow", "active"}:
            raise RuntimeError("ML config mode must be one of: off, shadow, active.")
        if "provider" in ml_cfg and str(ml_cfg["provider"]) not in {"auto", "core", "onnx"}:
            raise RuntimeError("ML config provider must be one of: auto, core, onnx.")
        if "max_aci_uplift" in ml_cfg:
            uplift = ConfigValidator._coerce_finite_float(
                ml_cfg["max_aci_uplift"], field_path="ml.max_aci_uplift"
            )
            if uplift < 0.0 or uplift > 2.5:
                raise RuntimeError("ML config max_aci_uplift must be in [0.0, 2.5].")
        if "pre_kev_threshold" in ml_cfg:
            thresh = ConfigValidator._coerce_finite_float(
                ml_cfg["pre_kev_threshold"], field_path="ml.pre_kev_threshold"
            )
            if thresh < 0.05 or thresh > 0.99:
                raise RuntimeError("ML config pre_kev_threshold must be in [0.05, 0.99].")
        if "top_k_attributions" in ml_cfg:
            raw_k = ml_cfg["top_k_attributions"]
            if isinstance(raw_k, bool) or not isinstance(raw_k, int) or raw_k < 1 or raw_k > 20:
                raise RuntimeError("ML config top_k_attributions must be an integer in [1, 20].")
        for key in ("aci_model_path", "pre_kev_model_path"):
            path_val = ml_cfg.get(key)
            if path_val is not None:
                if not isinstance(path_val, str) or not path_val.strip() or "\x00" in path_val:
                    raise RuntimeError(f"ML config {key} must be a non-empty valid path without NUL bytes.")


_BLOCKED_WEBHOOK_HOST_SUFFIXES = (".local", ".localhost")
_BLOCKED_WEBHOOK_EXACT_HOSTS = frozenset(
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


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")


def _allow_private_webhooks() -> bool:
    return os.getenv("VP_WEBHOOK_ALLOW_PRIVATE", "").strip().lower() in {"1", "true", "yes", "y", "on"}


def is_disallowed_webhook_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if IP is loopback, private, link-local, CGNAT, NAT64, 6to4/Teredo-private, or non-global."""
    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or not ip_obj.is_global
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in _CGNAT_NETWORK
    if ip_obj.ipv4_mapped is not None and is_disallowed_webhook_ip(ip_obj.ipv4_mapped):
        return True
    if ip_obj.sixtofour is not None and is_disallowed_webhook_ip(ip_obj.sixtofour):
        return True
    if ip_obj.teredo is not None:
        for t_ip in ip_obj.teredo:
            if is_disallowed_webhook_ip(t_ip):
                return True
    if ip_obj in _NAT64_NETWORK or ip_obj in _NAT64_LOCAL_NETWORK:
        return True
    return False


_is_disallowed_ip = is_disallowed_webhook_ip


def validate_webhook_https_url(value: str) -> str:
    """Validate that a webhook URL uses HTTPS, has no embedded creds, and avoids SSRF host targets."""
    url = str(value or "").strip()
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise ValueError("Webhook endpoint must use https.")
    if not parts.netloc:
        raise ValueError("Webhook endpoint must include a host.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("Webhook endpoint must not embed credentials.")
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError("Webhook endpoint must include a host.")
    if not _allow_private_webhooks():
        if host in _BLOCKED_WEBHOOK_EXACT_HOSTS or host.endswith(_BLOCKED_WEBHOOK_HOST_SUFFIXES):
            raise ValueError(f"Webhook endpoint host '{host}' is a disallowed local/internal hostname.")
        bare_host = host.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(bare_host)
        except ValueError:
            ip_obj = None
            try:
                ip_obj = ipaddress.IPv4Address(socket.inet_aton(bare_host))
            except OSError:
                ip_obj = None
        if ip_obj is not None and is_disallowed_webhook_ip(ip_obj):
            raise ValueError(f"Webhook endpoint IP '{ip_obj}' is not a routable public address.")
    return url


def validate_webhook_resolved_dns(url: str, *, fail_on_dns_error: bool = True) -> List[str]:
    """Resolve webhook hostname once and reject loopback, private, link-local, or non-routable IPs."""
    if _allow_private_webhooks():
        return []
    parts = urlsplit(str(url or "").strip())
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError("Webhook endpoint must include a host.")
    bare_host = host.split("%", 1)[0]
    for parser in (ipaddress.ip_address, lambda h: ipaddress.IPv4Address(socket.inet_aton(h))):
        try:
            ip_lit = parser(bare_host)
        except (ValueError, OSError):
            ip_lit = None
        if ip_lit is not None:
            if is_disallowed_webhook_ip(ip_lit):
                raise ValueError(f"Webhook endpoint IP '{ip_lit}' is not a routable public address.")
            return [ip_lit.compressed]

    port = parts.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if fail_on_dns_error:
            raise RuntimeError(f"Webhook DNS resolution failed for '{host}': {exc}") from exc
        return []

    validated_ips: List[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if is_disallowed_webhook_ip(ip_obj):
            raise ValueError(f"Webhook endpoint host '{host}' resolved to non-routable IP '{ip_obj}'.")
        validated_ips.append(ip_obj.compressed)

    if not validated_ips and fail_on_dns_error:
        raise RuntimeError(f"Webhook DNS resolution returned no usable addresses for '{host}'.")
    return validated_ips
