# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""ACI@3.0 distilled ML capability inference evaluator."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from vulnparse_pin.ml.distilled import DistilledLinearModel
from vulnparse_pin.ml.registry import LoadedModelArtifact, load_signed_model

ACI_ML_LABELS: Tuple[str, ...] = (
    "remote_execution",
    "command_execution",
    "auth_bypass",
    "sql_injection",
    "privilege_escalation",
    "initial_access",
    "deserialization",
    "ssrf",
    "negated_false_positive",
)

OFFENSIVE_ACI_LABELS: Tuple[str, ...] = (
    "remote_execution",
    "command_execution",
    "auth_bypass",
    "sql_injection",
    "privilege_escalation",
    "initial_access",
    "deserialization",
    "ssrf",
)

_REMOTE_PORTS = frozenset({
    20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 3389, 5900, 8080, 8443
})


@dataclass(frozen=True)
class ACIMLPrediction:
    """Calibrated ACI@3.0 multi-label prediction and top-K signed attributions."""

    capabilities: Dict[str, float]
    attributions: List[Dict[str, Any]]
    confidence: float
    model_id: str
    model_sha256: str
    provider: str
    offensive_confidence: float = 0.0


def build_aci_text_and_features(
    *,
    title: str = "",
    description: str = "",
    plugin_output: str = "",
    tags: Sequence[str] = (),
    cwes: Sequence[str] = (),
    scanner_sigs: Sequence[str] = (),
    references: Sequence[str] = (),
    affected_port: Optional[int] = None,
    has_exploit: bool = False,
    in_kev: bool = False,
) -> Tuple[str, Dict[str, float], Tuple[str, ...]]:
    """Construct canonical text, numeric primitives, and structured tokens for ACI@3.0."""
    text_parts = [
        str(part).strip()
        for part in (title, description, plugin_output, *scanner_sigs, *references)
        if part and str(part).strip()
    ]
    combined_text = "\n".join(text_parts)

    structured: List[str] = []
    for tag in tags:
        clean = str(tag or "").strip().lower()
        if clean:
            structured.append(clean)
    for cwe in cwes:
        clean = str(cwe or "").strip().lower()
        if clean:
            structured.append(clean)

    numeric: Dict[str, float] = {}
    if has_exploit:
        numeric["has_exploit"] = 1.0
    if in_kev:
        numeric["in_kev"] = 1.0
    if isinstance(affected_port, int) and not isinstance(affected_port, bool) and affected_port in _REMOTE_PORTS:
        numeric["remote_port"] = 1.0

    return combined_text, numeric, tuple(dict.fromkeys(structured))


class ACIModel:
    """Runtime wrapper around signed `aci_v3_core` model artifact."""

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
    ) -> "ACIModel":
        target: Union[str, Path] = model_id_or_path if model_id_or_path else "aci_v3_core"
        artifact = load_signed_model(
            target,
            provider=provider,
            hmac_key=hmac_key,
            expected_task="aci_capabilities",
        )
        return cls(artifact)

    def predict_finding(
        self,
        *,
        title: str = "",
        description: str = "",
        plugin_output: str = "",
        tags: Sequence[str] = (),
        cwes: Sequence[str] = (),
        scanner_sigs: Sequence[str] = (),
        references: Sequence[str] = (),
        affected_port: Optional[int] = None,
        has_exploit: bool = False,
        in_kev: bool = False,
        top_k: int = 5,
    ) -> ACIMLPrediction:
        """Predict calibrated capability probabilities and top-K signed attributions."""
        text, numeric, structured = build_aci_text_and_features(
            title=title,
            description=description,
            plugin_output=plugin_output,
            tags=tags,
            cwes=cwes,
            scanner_sigs=scanner_sigs,
            references=references,
            affected_port=affected_port,
            has_exploit=has_exploit,
            in_kev=in_kev,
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
        probs, attr_by_label = self.engine.predict_signature(
            sig_key,
            text=text,
            numeric_features=numeric,
            structured_tokens=structured,
            top_k=top_k,
            include_attributions=True,
        )

        # Aggregate top-K attributions from active positive labels (or top-scoring label)
        active_labels = [lbl for lbl in self.engine.labels if probs.get(lbl, 0.0) >= 0.5]
        if not active_labels:
            top_lbl = max(self.engine.labels, key=lambda l: (probs.get(l, 0.0), l))
            active_labels = [top_lbl]

        merged_by_feature: Dict[str, Dict[str, Any]] = {}
        for lbl in active_labels:
            for item in attr_by_label.get(lbl, ()):
                fname = str(item["feature"])
                cur = merged_by_feature.get(fname)
                if cur is None or abs(float(item["contribution"])) > abs(float(cur["contribution"])):
                    merged_by_feature[fname] = {
                        "feature": fname,
                        "contribution": round(float(item["contribution"]), 6),
                        "direction": str(item["direction"]),
                    }

        top_attributions = [
            dict(item)
            for item in sorted(
                merged_by_feature.values(),
                key=lambda item: (-abs(float(item["contribution"])), str(item["feature"])),
            )[: max(1, int(top_k))]
        ]

        rounded_probs = {lbl: round(float(probs.get(lbl, 0.0)), 4) for lbl in self.engine.labels}
        confidence = round(max(probs.values(), default=0.0), 6)
        offensive_confidence = round(
            max((probs.get(lbl, 0.0) for lbl in OFFENSIVE_ACI_LABELS), default=0.0),
            6,
        )

        return ACIMLPrediction(
            capabilities=rounded_probs,
            attributions=top_attributions,
            confidence=confidence,
            model_id=self.artifact.model_id,
            model_sha256=self.artifact.sha256,
            provider=self.artifact.provider,
            offensive_confidence=offensive_confidence,
        )
