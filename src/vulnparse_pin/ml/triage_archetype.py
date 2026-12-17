# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Signed distilled ML classifier for BOD 26-04 forensic triage playbook archetypes."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from vulnparse_pin.ml.calibration import _require_finite_float, evaluate_calibration
from vulnparse_pin.ml.distilled import DistilledLinearModel, _coerce_binary_label
from vulnparse_pin.ml.registry import LoadedModelArtifact, load_signed_model

TRIAGE_ARCHETYPE_LABELS: Tuple[str, ...] = (
    "windows_iis_web_rce",
    "linux_service_container_privesc",
    "edge_appliance_fortios",
    "edge_appliance_panos",
    "edge_appliance_ivanti",
    "windows_os_baseline",
    "linux_os_baseline",
)

_WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443, 4443, 10443})
_WIN_ADMIN_PORTS = frozenset({88, 135, 139, 389, 445, 636, 3389, 5985, 5986})
_LINUX_MGMT_PORTS = frozenset({22, 2375, 2376, 6443, 10250})
_VPN_SSL_PORTS = frozenset({443, 541, 4443, 8443, 9090, 10443})
_NOTABLE_PORTS = _WEB_PORTS | _WIN_ADMIN_PORTS | _LINUX_MGMT_PORTS | _VPN_SSL_PORTS | frozenset({25, 53})

_RCE_CAPS = frozenset({"remote_execution", "command_execution", "deserialization"})
_CTRL_STRIP_RE = re.compile(r"[\x00-\x1f\x7f]+")
_NON_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True)
class TriageArchetypePrediction:
    """Calibrated forensic triage archetype prediction and top-K signed attributions."""

    archetype: str
    confidence: float
    probabilities: Dict[str, float]
    attributions: List[Dict[str, Any]]
    model_id: str
    model_sha256: str
    provider: str


def _clean_structured_token(raw: Any) -> str:
    """Normalize a structured feature token and strip colons so tag: namespace cannot be spoofed."""
    text = _CTRL_STRIP_RE.sub(" ", str(raw or "")).strip().lower()
    if not text:
        return ""
    slug = _NON_SLUG_RE.sub("_", text.replace(":", "_")).strip("_")
    return slug[:64]


def _clean_prose_part(raw: Any) -> str:
    text = _CTRL_STRIP_RE.sub(" ", str(raw or "")).strip()
    if not text:
        return ""
    return text.replace(":", " ")


def build_triage_archetype_text_and_features(
    *,
    title: str = "",
    description: str = "",
    plugin_output: str = "",
    service_name: str = "",
    os_hint: str = "",
    cves: Sequence[str] = (),
    cwes: Sequence[str] = (),
    aci_capabilities: Sequence[str] = (),
    tags: Sequence[str] = (),
    affected_port: Optional[int] = None,
) -> Tuple[str, Dict[str, float], Tuple[str, ...]]:
    """Construct canonical text, numeric primitives, and structured tokens for triage archetype routing."""
    text_parts = [
        cleaned
        for cleaned in (
            _clean_prose_part(title),
            _clean_prose_part(description),
            _clean_prose_part(plugin_output),
            _clean_prose_part(service_name),
            _clean_prose_part(os_hint),
        )
        if cleaned
    ]
    combined_text = "\n".join(text_parts)

    structured: List[str] = []

    svc_tok = _clean_structured_token(service_name)
    if svc_tok:
        structured.append(f"svc_{svc_tok}")

    os_tok = _clean_structured_token(os_hint)
    if os_tok:
        structured.append(f"os_{os_tok}")

    clean_cves: List[str] = []
    for cve in cves:
        tok = _clean_structured_token(cve)
        if tok:
            clean_cves.append(tok)
            structured.append(tok)

    for cwe in cwes:
        tok = _clean_structured_token(cwe)
        if tok:
            structured.append(tok)

    norm_caps: List[str] = []
    for cap in aci_capabilities:
        tok = _clean_structured_token(cap)
        if tok:
            norm_caps.append(tok)
            structured.append(f"cap_{tok}")

    for tag in tags:
        tok = _clean_structured_token(tag)
        if tok:
            structured.append(tok)

    valid_port: Optional[int] = None
    if isinstance(affected_port, int) and not isinstance(affected_port, bool):
        if 1 <= affected_port <= 65535:
            valid_port = affected_port
            if valid_port in _NOTABLE_PORTS:
                structured.append(f"port_{valid_port}")

    numeric: Dict[str, float] = {}
    if valid_port is not None:
        if valid_port in _WEB_PORTS:
            numeric["web_port"] = 1.0
        if valid_port in _WIN_ADMIN_PORTS:
            numeric["win_admin_port"] = 1.0
        if valid_port in _LINUX_MGMT_PORTS:
            numeric["linux_mgmt_port"] = 1.0
        if valid_port in _VPN_SSL_PORTS:
            numeric["vpn_ssl_port"] = 1.0
    if clean_cves:
        numeric["has_cve"] = 1.0
    cap_set = set(norm_caps)
    if cap_set & _RCE_CAPS:
        numeric["has_aci_rce"] = 1.0
    if "privilege_escalation" in cap_set:
        numeric["has_aci_privesc"] = 1.0
    if "auth_bypass" in cap_set:
        numeric["has_aci_auth_bypass"] = 1.0

    return combined_text, numeric, tuple(dict.fromkeys(structured))


class TriageArchetypeModel:
    """Runtime wrapper around signed `triage_archetype_v1_core` model artifact."""

    def __init__(self, artifact: LoadedModelArtifact) -> None:
        self.artifact = artifact
        self.engine = DistilledLinearModel(artifact)

    @classmethod
    def load(
        cls,
        model_id_or_path: Optional[Union[str, Path]] = None,
        *,
        provider: str = "auto",
        hmac_key: Optional[Union[str, bytes]] = None,
    ) -> "TriageArchetypeModel":
        target: Union[str, Path] = (
            model_id_or_path if model_id_or_path else "triage_archetype_v1_core"
        )
        artifact = load_signed_model(
            target,
            provider=provider,
            hmac_key=hmac_key,
            expected_task="triage_archetype",
        )
        return cls(artifact)

    def predict_archetype(
        self,
        *,
        title: str = "",
        description: str = "",
        plugin_output: str = "",
        service_name: str = "",
        os_hint: str = "",
        cves: Sequence[str] = (),
        cwes: Sequence[str] = (),
        aci_capabilities: Sequence[str] = (),
        tags: Sequence[str] = (),
        affected_port: Optional[int] = None,
        top_k: int = 5,
    ) -> TriageArchetypePrediction:
        """Predict the best-matching forensic triage archetype and calibrated probabilities."""
        text, numeric, structured = build_triage_archetype_text_and_features(
            title=title,
            description=description,
            plugin_output=plugin_output,
            service_name=service_name,
            os_hint=os_hint,
            cves=cves,
            cwes=cwes,
            aci_capabilities=aci_capabilities,
            tags=tags,
            affected_port=affected_port,
        )
        sig_canonical = json.dumps(
            {
                "text": text,
                "numeric": sorted((str(k), float(v)) for k, v in numeric.items()),
                "structured": list(structured),
            },
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        sig_key = hashlib.sha256(sig_canonical.encode("utf-8")).hexdigest()
        k_lim = max(1, int(top_k))
        probs, attr_by_label = self.engine.predict_signature(
            sig_key,
            text=text,
            numeric_features=numeric,
            structured_tokens=structured,
            top_k=k_lim,
            include_attributions=True,
        )

        best_archetype = min(
            self.engine.labels,
            key=lambda lbl: (-float(probs.get(lbl, 0.0)), lbl),
        )
        confidence = round(float(probs.get(best_archetype, 0.0)), 6)
        rounded_probs: Dict[str, float] = {
            lbl: round(float(probs.get(lbl, 0.0)), 4) for lbl in self.engine.labels
        }

        raw_attrs = list(attr_by_label.get(best_archetype, ()))
        if not raw_attrs:
            merged: Dict[str, Dict[str, Any]] = {}
            for lbl in self.engine.labels:
                for item in attr_by_label.get(lbl, ()):
                    fname = str(item["feature"])
                    cur = merged.get(fname)
                    if cur is None or abs(float(item["contribution"])) > abs(float(cur["contribution"])):
                        merged[fname] = item
            raw_attrs = sorted(
                merged.values(),
                key=lambda item: (-abs(float(item["contribution"])), str(item["feature"])),
            )

        top_attributions: List[Dict[str, Any]] = [
            {
                "feature": str(item["feature"]),
                "contribution": round(float(item["contribution"]), 6),
                "direction": str(item["direction"]),
            }
            for item in raw_attrs[:k_lim]
        ]

        return TriageArchetypePrediction(
            archetype=best_archetype,
            confidence=confidence,
            probabilities=rounded_probs,
            attributions=top_attributions,
            model_id=self.artifact.model_id,
            model_sha256=self.artifact.sha256,
            provider=self.artifact.provider,
        )


def _resolve_record_archetype_labels(
    rec: Mapping[str, Any],
    labels: Sequence[str],
) -> Tuple[Optional[str], Dict[str, int]]:
    raw_lbls = rec.get("labels")
    raw_arch = rec.get("archetype")
    if raw_lbls is not None and not isinstance(raw_lbls, Mapping):
        raise ValueError(f"Record 'labels' must be a mapping, got {type(raw_lbls).__name__}.")
    lbl_map: Dict[str, int] = {}
    if isinstance(raw_lbls, Mapping):
        for lbl in labels:
            lbl_map[str(lbl)] = _coerce_binary_label(raw_lbls.get(lbl, False), label_name=str(lbl))
        positives = [lbl for lbl, val in lbl_map.items() if val == 1]
        expected_arch = str(raw_arch).strip() if isinstance(raw_arch, str) and raw_arch.strip() else (
            positives[0] if positives else None
        )
        return expected_arch, lbl_map

    if isinstance(raw_arch, str) and raw_arch.strip():
        arch_clean = raw_arch.strip()
        for lbl in labels:
            lbl_map[str(lbl)] = 1 if str(lbl) == arch_clean else 0
        return arch_clean, lbl_map

    raise ValueError("Triage archetype record requires 'labels' mapping or 'archetype' string.")


def evaluate_triage_archetype_corpus(
    corpus: Sequence[Mapping[str, Any]],
    *,
    model_path: Optional[Union[str, Path]] = None,
    provider: str = "auto",
    top_k: int = 5,
) -> Dict[str, Any]:
    """Evaluate a labeled corpus against a signed `triage_archetype` model."""
    if not corpus:
        raise ValueError("Evaluation corpus must be non-empty.")

    model = TriageArchetypeModel.load(model_path or "triage_archetype_v1_core", provider=provider)
    y_true_map: Dict[str, List[int]] = {lbl: [] for lbl in model.engine.labels}
    y_prob_map: Dict[str, List[float]] = {lbl: [] for lbl in model.engine.labels}
    correct = 0
    scored_with_target = 0

    for rec in corpus:
        pred = model.predict_archetype(
            title=str(rec.get("title") or ""),
            description=str(rec.get("description") or ""),
            plugin_output=str(rec.get("plugin_output") or ""),
            service_name=str(rec.get("service_name") or ""),
            os_hint=str(rec.get("os_hint") or ""),
            cves=tuple(rec.get("cves") or ()),
            cwes=tuple(rec.get("cwes") or ()),
            aci_capabilities=tuple(rec.get("aci_capabilities") or ()),
            tags=tuple(rec.get("tags") or ()),
            affected_port=rec.get("affected_port"),
            top_k=top_k,
        )
        expected_arch, lbl_map = _resolve_record_archetype_labels(rec, model.engine.labels)
        if expected_arch is not None:
            scored_with_target += 1
            if pred.archetype == expected_arch:
                correct += 1
        for lbl in model.engine.labels:
            y_true_map[lbl].append(lbl_map[lbl])
            prob = _require_finite_float(
                pred.probabilities.get(lbl, 0.0),
                name=f"pred.probabilities[{lbl!r}]",
            )
            y_prob_map[lbl].append(prob)

    per_label = {
        lbl: evaluate_calibration(y_true_map[lbl], y_prob_map[lbl])
        for lbl in model.engine.labels
    }
    n_lbl = float(len(per_label))
    macro_roc = round(sum(m["roc_auc"] for m in per_label.values()) / n_lbl, 6)
    macro_pr = round(sum(m["pr_auc"] for m in per_label.values()) / n_lbl, 6)
    macro_brier = round(sum(m["brier_score"] for m in per_label.values()) / n_lbl, 6)
    macro_ece = round(sum(m["ece"] for m in per_label.values()) / n_lbl, 6)
    accuracy = round(float(correct) / float(scored_with_target), 6) if scored_with_target > 0 else 0.0

    return {
        "model_id": model.artifact.model_id,
        "model_sha256": model.artifact.sha256,
        "task": model.artifact.task,
        "sample_count": len(corpus),
        "accuracy": accuracy,
        "macro_roc_auc": macro_roc,
        "macro_pr_auc": macro_pr,
        "macro_brier_score": macro_brier,
        "macro_ece": macro_ece,
        "per_label": per_label,
    }


__all__ = [
    "TRIAGE_ARCHETYPE_LABELS",
    "TriageArchetypeModel",
    "TriageArchetypePrediction",
    "build_triage_archetype_text_and_features",
    "evaluate_triage_archetype_corpus",
]
