# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Explainable offline-first ML package for VulnParse-Pin v2.1."""

from __future__ import annotations

from copy import deepcopy
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from vulnparse_pin.core.config_projector import MLPolicyV2, RuntimeConfigBundle, VppConfigV2, _build_ml_policy_v2
from vulnparse_pin.ml.aci_model import ACI_ML_LABELS, ACIModel, OFFENSIVE_ACI_LABELS
from vulnparse_pin.ml.calibration import evaluate_calibration, fit_platt_scaler, sigmoid
from vulnparse_pin.ml.distilled import (
    DistilledLinearModel,
    extract_sparse_features,
    train_sparse_multilabel_model,
)
from vulnparse_pin.ml.pre_kev import PRE_KEV_LABELS, PreKEVModel, compute_epss_velocity
from vulnparse_pin.ml.registry import (
    BUILTIN_MODEL_CLI_ALIASES,
    MAX_MODEL_ARTIFACT_BYTES,
    MODEL_HMAC_ENV,
    VALID_PROVIDERS,
    LoadedModelArtifact,
    ModelIntegrityError,
    discover_signed_models_in_dir,
    is_builtin_model_alias,
    load_signed_model,
    write_signed_model_artifact,
)

VALID_ML_MODES = frozenset({"off", "shadow", "active"})


def _extract_ml_mapping(config_or_policy: Any) -> Optional[Mapping[str, Any]]:
    if config_or_policy is None:
        return None
    if isinstance(config_or_policy, MLPolicyV2):
        return {
            "mode": config_or_policy.mode,
            "max_aci_uplift": config_or_policy.max_aci_uplift,
            "pre_kev_threshold": config_or_policy.pre_kev_threshold,
            "top_k_attributions": config_or_policy.top_k_attributions,
            "aci_model_path": config_or_policy.aci_model_path,
            "pre_kev_model_path": config_or_policy.pre_kev_model_path,
            "provider": config_or_policy.provider,
        }
    if isinstance(config_or_policy, RuntimeConfigBundle):
        if config_or_policy.ml_policy is not None:
            return _extract_ml_mapping(config_or_policy.ml_policy)
        if isinstance(config_or_policy.global_config, Mapping):
            return _extract_ml_mapping(config_or_policy.global_config)
        return None
    if isinstance(config_or_policy, VppConfigV2):
        return _extract_ml_mapping(config_or_policy.ml)
    if isinstance(config_or_policy, Mapping):
        if "ml" in config_or_policy and isinstance(config_or_policy.get("ml"), Mapping):
            return config_or_policy["ml"]
        if any(
            k in config_or_policy
            for k in (
                "mode",
                "provider",
                "max_aci_uplift",
                "pre_kev_threshold",
                "top_k_attributions",
                "aci_model_path",
                "pre_kev_model_path",
            )
        ):
            return config_or_policy
        return {}
    return None


def resolve_ml_policy(
    config_or_policy: Any = None,
    *,
    ctx: Any = None,
    cli_mode: Optional[str] = None,
    cli_provider: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> MLPolicyV2:
    """
    Resolve effective typed MLPolicyV2 with strict fail-closed validation.
    Precedence: CLI override > VP_ML_MODE / VP_ML_PROVIDER env > explicit config/ctx > defaults.
    """
    base_cfg: Dict[str, Any] = {}
    if ctx is not None:
        services = getattr(ctx, "services", None)
        svc_ml = getattr(ctx, "ml_policy", None) or (getattr(services, "ml_policy", None) if services else None)
        if svc_ml is not None:
            extracted = _extract_ml_mapping(svc_ml)
            if extracted:
                base_cfg.update(extracted)
        elif services is not None and isinstance(getattr(services, "global_config", None), Mapping):
            extracted = _extract_ml_mapping(services.global_config)
            if extracted:
                base_cfg.update(extracted)

    if config_or_policy is not None:
        extracted = _extract_ml_mapping(config_or_policy)
        if extracted is not None:
            base_cfg.update(extracted)

    raw_mode = base_cfg.get("mode", "shadow")
    if raw_mode is not None:
        norm_cfg_mode = str(raw_mode).strip().lower()
        if norm_cfg_mode not in VALID_ML_MODES:
            raise ValueError(f"Invalid ML mode '{raw_mode}'. Expected one of {sorted(VALID_ML_MODES)}.")
        base_cfg["mode"] = norm_cfg_mode

    raw_prov = base_cfg.get("provider", "auto")
    if raw_prov is not None:
        norm_cfg_prov = str(raw_prov).strip().lower()
        if norm_cfg_prov not in VALID_PROVIDERS:
            raise ValueError(f"Invalid ML provider '{raw_prov}'. Expected one of {sorted(VALID_PROVIDERS)}.")
        base_cfg["provider"] = norm_cfg_prov

    env_map = os.environ if env is None else env
    env_mode = env_map.get("VP_ML_MODE")
    if env_mode is not None and str(env_mode).strip():
        norm_env_mode = str(env_mode).strip().lower()
        if norm_env_mode not in VALID_ML_MODES:
            raise ValueError(f"Invalid VP_ML_MODE '{env_mode}'. Expected one of {sorted(VALID_ML_MODES)}.")
        base_cfg["mode"] = norm_env_mode

    env_prov = env_map.get("VP_ML_PROVIDER")
    if env_prov is not None and str(env_prov).strip():
        norm_env_prov = str(env_prov).strip().lower()
        if norm_env_prov not in VALID_PROVIDERS:
            raise ValueError(f"Invalid VP_ML_PROVIDER '{env_prov}'. Expected one of {sorted(VALID_PROVIDERS)}.")
        base_cfg["provider"] = norm_env_prov

    if cli_mode is not None:
        norm_cli_mode = str(cli_mode).strip().lower()
        if norm_cli_mode not in VALID_ML_MODES:
            raise ValueError(f"Invalid CLI ML mode '{cli_mode}'. Expected one of {sorted(VALID_ML_MODES)}.")
        base_cfg["mode"] = norm_cli_mode

    if cli_provider is not None:
        norm_cli_prov = str(cli_provider).strip().lower()
        if norm_cli_prov not in VALID_PROVIDERS:
            raise ValueError(f"Invalid CLI ML provider '{cli_provider}'. Expected one of {sorted(VALID_PROVIDERS)}.")
        base_cfg["provider"] = norm_cli_prov

    return _build_ml_policy_v2({"ml": base_cfg})


def resolve_effective_ml_mode(
    config_or_policy: Any = None,
    *,
    ctx: Any = None,
    cli_mode: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Resolve effective ML governance mode (`off`, `shadow`, or `active`)."""
    if isinstance(config_or_policy, str) and cli_mode is None:
        norm = config_or_policy.strip().lower()
        if norm not in VALID_ML_MODES:
            raise ValueError(f"Invalid ML mode '{config_or_policy}'. Expected one of {sorted(VALID_ML_MODES)}.")
        return norm
    return resolve_ml_policy(config_or_policy, ctx=ctx, cli_mode=cli_mode, env=env).mode


def _package_available(mod_name: str) -> bool:
    try:
        __import__(mod_name)
        return True
    except ImportError:
        return False


def get_ml_status(
    *,
    config_or_policy: Any = None,
    ctx: Any = None,
    provider: Optional[str] = None,
    aci_model_path: Optional[Union[str, Path]] = None,
    pre_kev_model_path: Optional[Union[str, Path]] = None,
    strict: bool = False,
) -> Dict[str, Any]:
    """Inspect ML governance mode, runtime dependencies, and signed model integrity."""
    pol = resolve_ml_policy(config_or_policy, ctx=ctx, cli_provider=provider)
    eff_aci_path = aci_model_path if aci_model_path is not None else (pol.aci_model_path or "aci_v3_core")
    eff_pk_path = pre_kev_model_path if pre_kev_model_path is not None else (pol.pre_kev_model_path or "pre_kev_v1_core")

    models_info: Dict[str, Dict[str, Any]] = {}
    eff_providers: List[str] = []
    for key, target, task in (
        ("aci", eff_aci_path, "aci_capabilities"),
        ("pre_kev", eff_pk_path, "pre_kev_breakout"),
    ):
        try:
            loaded = load_signed_model(target, provider=pol.provider, expected_task=task)
            eff_providers.append(loaded.provider)
            models_info[key] = {
                "model_id": loaded.model_id,
                "version": loaded.version,
                "task": loaded.task,
                "path": str(loaded.path),
                "sha256": loaded.sha256,
                "size_bytes": loaded.size_bytes,
                "signature_valid": True,
                "signature_mode": loaded.signature_mode,
                "provider": loaded.provider,
            }
        except Exception as exc:
            if strict:
                raise
            models_info[key] = {
                "model_id": str(target),
                "path": str(target),
                "signature_valid": False,
                "error": str(exc),
            }

    return {
        "ml_mode": pol.mode,
        "enabled": pol.mode != "off",
        "provider_configured": pol.provider,
        "provider_effective": eff_providers[0] if eff_providers else "core",
        "max_aci_uplift": pol.max_aci_uplift,
        "pre_kev_threshold": pol.pre_kev_threshold,
        "top_k_attributions": pol.top_k_attributions,
        "onnxruntime_available": _package_available("onnxruntime"),
        "sklearn_available": _package_available("sklearn"),
        "hmac_required": bool(os.getenv(MODEL_HMAC_ENV)),
        "models": models_info,
    }


def evaluate_ml_corpus(
    corpus: Sequence[Mapping[str, Any]],
    *,
    model: str = "aci",
    model_path: Optional[Union[str, Path]] = None,
    provider: str = "auto",
    top_k: int = 5,
) -> Dict[str, Any]:
    """
    Evaluate a labeled corpus against a signed ACI@3.0 or Pre-KEV model,
    returning PR-AUC, ROC-AUC, Brier score, and ECE.
    """
    if not corpus:
        raise ValueError("Evaluation corpus must be non-empty.")

    norm_model = str(model or "aci").strip().lower()
    if norm_model in {"aci", "aci_v3", "aci_v3_core", "aci@3.0"}:
        aci_m = ACIModel.load(model_path or "aci_v3_core", provider=provider)
        y_true_map: Dict[str, List[int]] = {lbl: [] for lbl in aci_m.engine.labels}
        y_prob_map: Dict[str, List[float]] = {lbl: [] for lbl in aci_m.engine.labels}
        for rec in corpus:
            pred = aci_m.predict_finding(
                title=str(rec.get("title") or ""),
                description=str(rec.get("description") or ""),
                plugin_output=str(rec.get("plugin_output") or ""),
                tags=tuple(rec.get("tags") or ()),
                cwes=tuple(rec.get("cwes") or ()),
                scanner_sigs=tuple(rec.get("scanner_sigs") or ()),
                references=tuple(rec.get("references") or ()),
                affected_port=rec.get("affected_port"),
                has_exploit=bool(rec.get("has_exploit", False)),
                in_kev=bool(rec.get("in_kev", False)),
                top_k=top_k,
            )
            lbls = rec.get("labels") or {}
            for lbl in aci_m.engine.labels:
                raw_y = lbls.get(lbl, False)
                if isinstance(raw_y, float) and not math.isfinite(raw_y):
                    raise ValueError(f"Non-finite label value for '{lbl}': {raw_y!r}")
                y_true_map[lbl].append(1 if bool(raw_y) else 0)
                prob = float(pred.capabilities.get(lbl, 0.0))
                if not math.isfinite(prob):
                    raise ValueError(f"Non-finite predicted probability for '{lbl}': {prob!r}")
                y_prob_map[lbl].append(prob)

        per_label = {
            lbl: evaluate_calibration(y_true_map[lbl], y_prob_map[lbl])
            for lbl in aci_m.engine.labels
        }
        macro_roc = round(sum(m["roc_auc"] for m in per_label.values()) / float(len(per_label)), 6)
        macro_pr = round(sum(m["pr_auc"] for m in per_label.values()) / float(len(per_label)), 6)
        macro_brier = round(sum(m["brier_score"] for m in per_label.values()) / float(len(per_label)), 6)
        macro_ece = round(sum(m["ece"] for m in per_label.values()) / float(len(per_label)), 6)
        return {
            "model_id": aci_m.artifact.model_id,
            "model_sha256": aci_m.artifact.sha256,
            "task": aci_m.artifact.task,
            "sample_count": len(corpus),
            "macro_roc_auc": macro_roc,
            "macro_pr_auc": macro_pr,
            "macro_brier_score": macro_brier,
            "macro_ece": macro_ece,
            "per_label": per_label,
        }

    if norm_model in {"pre_kev", "pre-kev", "pre_kev_v1", "pre_kev_v1_core", "pre_kev@1.0"}:
        pk_m = PreKEVModel.load(model_path or "pre_kev_v1_core", provider=provider)
        y_true: List[int] = []
        y_prob: List[float] = []
        for rec in corpus:
            hist = rec.get("history") or ()
            vel = compute_epss_velocity(
                hist,
                current_score=rec.get("epss_score"),
                current_percentile=rec.get("epss_percentile"),
                current_date=rec.get("epss_date"),
            )
            pred = pk_m.predict_cve(
                velocity=vel,
                in_kev=bool(rec.get("in_kev", False)),
                cvss_score=rec.get("cvss_score"),
                verified_exploit=bool(rec.get("verified_exploit", False)),
                heuristic_exploit=bool(rec.get("heuristic_exploit", False)),
                has_advisory=bool(rec.get("has_advisory", False)),
                cwes=tuple(rec.get("cwes") or ()),
                text=str(rec.get("text") or ""),
                top_k=top_k,
            )
            lbls = rec.get("labels") or {}
            target = lbls.get("pre_kev") if isinstance(lbls, Mapping) else rec.get("label")
            if isinstance(target, float) and not math.isfinite(target):
                raise ValueError(f"Non-finite label value for 'pre_kev': {target!r}")
            y_true.append(1 if bool(target) else 0)
            prob = float(pred.pre_kev_score or 0.0)
            if not math.isfinite(prob):
                raise ValueError(f"Non-finite predicted probability for 'pre_kev': {prob!r}")
            y_prob.append(prob)

        metrics = evaluate_calibration(y_true, y_prob)
        return {
            "model_id": pk_m.artifact.model_id,
            "model_sha256": pk_m.artifact.sha256,
            "task": pk_m.artifact.task,
            **metrics,
        }

    raise ValueError(f"Unknown model identifier '{model}'. Expected 'aci' or 'pre_kev'.")


def calibrate_ml_model(
    model_id_or_path: Union[str, Path],
    validation_corpus: Sequence[Mapping[str, Any]],
    *,
    output_path: Optional[Union[str, Path]] = None,
    hmac_key: Optional[Union[str, bytes]] = None,
    provider: str = "auto",
) -> Dict[str, Any]:
    """
    Fit Platt scaling parameters on a held-out validation corpus for an existing signed model,
    returning updated payload + calibration metrics (and optionally writing a signed artifact).
    """
    if not validation_corpus:
        raise ValueError("validation_corpus must be non-empty.")

    artifact = load_signed_model(model_id_or_path, provider=provider, hmac_key=hmac_key)
    engine = DistilledLinearModel(artifact)
    updated_payload = deepcopy(artifact.payload)
    metrics_by_label: Dict[str, Any] = {}

    for lbl in engine.labels:
        raw_bias = updated_payload["models"][lbl].get("bias", 0.0)
        if isinstance(raw_bias, bool):
            raise ValueError(f"Invalid boolean bias for label '{lbl}'.")
        spec_bias = float(raw_bias)
        if not math.isfinite(spec_bias):
            raise ValueError(f"Non-finite bias for label '{lbl}': {raw_bias!r}")
        weights: Dict[str, float] = {}
        for k, v in (updated_payload["models"][lbl].get("weights") or {}).items():
            if isinstance(v, bool):
                raise ValueError(f"Invalid boolean weight for '{lbl}.{k}'.")
            wv = float(v)
            if not math.isfinite(wv):
                raise ValueError(f"Non-finite weight for '{lbl}.{k}': {v!r}")
            weights[str(k)] = wv
        raw_logits: List[float] = []
        y_true: List[int] = []
        for rec in validation_corpus:
            if "features" in rec and isinstance(rec["features"], Mapping):
                feats: Dict[str, float] = {}
                for k, v in rec["features"].items():
                    if isinstance(v, bool):
                        raise ValueError(f"Invalid boolean feature value for '{k}'.")
                    fv = float(v)
                    if not math.isfinite(fv):
                        raise ValueError(f"Non-finite feature value for '{k}': {v!r}")
                    feats[str(k)] = fv
            else:
                num_feats = rec.get("numeric_features")
                if isinstance(num_feats, Mapping):
                    for nk, nv in num_feats.items():
                        if nv is None:
                            continue
                        if isinstance(nv, bool):
                            raise ValueError(f"Invalid boolean numeric feature '{nk}'.")
                        nfv = float(nv)
                        if not math.isfinite(nfv):
                            raise ValueError(f"Non-finite numeric feature '{nk}': {nv!r}")
                feats = extract_sparse_features(
                    str(rec.get("text") or ""),
                    numeric_features=num_feats
                    if isinstance(num_feats, Mapping)
                    else None,
                    structured_tokens=tuple(rec.get("structured_tokens") or ()),
                )
            z = spec_bias
            for fname, fval in feats.items():
                if not math.isfinite(fval):
                    raise ValueError(f"Non-finite feature value for '{fname}': {fval!r}")
                w_val = weights.get(fname)
                if w_val is not None:
                    z += w_val * fval
            if not math.isfinite(z):
                raise ValueError(f"Non-finite raw logit for label '{lbl}': {z!r}")
            raw_logits.append(z)
            lbls = rec.get("labels") or {}
            y_val = lbls.get(lbl) if isinstance(lbls, Mapping) else rec.get("label")
            if isinstance(y_val, float) and not math.isfinite(y_val):
                raise ValueError(f"Non-finite label value for '{lbl}': {y_val!r}")
            y_true.append(1 if bool(y_val) else 0)

        a, b = fit_platt_scaler(raw_logits, y_true, from_probs=False)
        cal_probs = [sigmoid(a * z + b) for z in raw_logits]
        if not all(math.isfinite(p) for p in cal_probs):
            raise ValueError(f"Non-finite calibrated probability for label '{lbl}'.")
        updated_payload["models"][lbl]["platt"] = {"a": a, "b": b}
        metrics_by_label[lbl] = evaluate_calibration(y_true, cal_probs)

    written_path: Optional[str] = None
    if output_path is not None:
        written = write_signed_model_artifact(output_path, updated_payload, hmac_key=hmac_key)
        written_path = str(written)

    return {
        "model_id": artifact.model_id,
        "task": artifact.task,
        "output_path": written_path,
        "metrics_by_label": metrics_by_label,
        "payload": updated_payload,
    }


def train_ml_model(
    records: Sequence[Mapping[str, Any]],
    *,
    task: str = "pre_kev_breakout",
    model_id: Optional[str] = None,
    labels: Optional[Sequence[str]] = None,
    version: str = "1.0",
    l2_reg: float = 0.005,
    max_iter: int = 300,
    max_features_per_label: int = 500,
    backend: str = "auto",
    output_path: Optional[Union[str, Path]] = None,
    hmac_key: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """
    Train a calibrated sparse L2-logistic + Platt model (pure-Python or optional scikit-learn)
    and optionally write + sign the artifact.
    """
    resolved_labels = tuple(labels) if labels else (
        ACI_ML_LABELS if task == "aci_capabilities" else PRE_KEV_LABELS
    )
    resolved_id = model_id or ("aci_v3_custom" if task == "aci_capabilities" else "pre_kev_v1_custom")
    payload, summary = train_sparse_multilabel_model(
        records,
        model_id=resolved_id,
        task=task,
        labels=resolved_labels,
        version=version,
        l2_reg=l2_reg,
        max_iter=max_iter,
        max_features_per_label=max_features_per_label,
        backend=backend,
    )

    written_path: Optional[str] = None
    if output_path is not None:
        written = write_signed_model_artifact(output_path, payload, hmac_key=hmac_key)
        written_path = str(written)

    return {
        **summary,
        "output_path": written_path,
        "payload": payload,
    }


__all__ = [
    "ACI_ML_LABELS",
    "OFFENSIVE_ACI_LABELS",
    "PRE_KEV_LABELS",
    "VALID_ML_MODES",
    "VALID_PROVIDERS",
    "BUILTIN_MODEL_CLI_ALIASES",
    "MAX_MODEL_ARTIFACT_BYTES",
    "MODEL_HMAC_ENV",
    "LoadedModelArtifact",
    "ModelIntegrityError",
    "DistilledLinearModel",
    "ACIModel",
    "PreKEVModel",
    "compute_epss_velocity",
    "extract_sparse_features",
    "discover_signed_models_in_dir",
    "is_builtin_model_alias",
    "load_signed_model",
    "write_signed_model_artifact",
    "resolve_ml_policy",
    "resolve_effective_ml_mode",
    "get_ml_status",
    "evaluate_ml_corpus",
    "calibrate_ml_model",
    "train_ml_model",
]
