# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Adversarial regression gate tests for Round 2 Phase 1 ML core, registry, calibration, and config projection."""

from __future__ import annotations

from copy import deepcopy
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vulnparse_pin.core.config_projector import (
    MLPolicyV2,
    SignalReliabilityPolicy,
    _build_aci_policy_v2,
    _build_ml_policy_v2,
    _build_signal_reliability,
    build_scoring_policy_v2,
)
from vulnparse_pin.ml import (
    ACI_ML_LABELS,
    ACIModel,
    DistilledLinearModel,
    LoadedModelArtifact,
    MODEL_HMAC_ENV,
    ModelIntegrityError,
    OFFENSIVE_ACI_LABELS,
    PreKEVModel,
    calibrate_ml_model,
    compute_epss_velocity,
    evaluate_ml_corpus,
    extract_sparse_features,
    is_builtin_model_alias,
    load_signed_model,
    resolve_ml_policy,
    train_sparse_multilabel_model,
    write_signed_model_artifact,
)
from vulnparse_pin.ml.aci_model import ACIMLPrediction
from vulnparse_pin.ml.calibration import compute_roc_auc
from vulnparse_pin.ml.distilled import extract_text_only_features_fast


def _write_raw_signed_json(
    target: Path,
    raw_bytes: bytes,
    *,
    hmac_key: bytes | None = None,
) -> Path:
    target.write_bytes(raw_bytes)
    if os.name != "nt":
        os.chmod(target, 0o600)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    mode = "sha256"
    sig = digest
    if hmac_key is not None:
        import hmac

        mode = "hmac-sha256"
        sig = hmac.new(hmac_key, digest.encode("utf-8"), hashlib.sha256).hexdigest()
    sig_payload = {
        "schema": 1,
        "model_id": "test",
        "version": "1.0.0",
        "mode": mode,
        "digest": digest,
        "signature": sig,
    }
    sig_path = Path(f"{target}.sig.json")
    sig_path.write_text(json.dumps(sig_payload, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(sig_path, 0o600)
    return sig_path


# ---------------------------------------------------------------------------
# R2B-001: ONNX loader enforces primary onnx_sha256 unconditionally + in-memory bytes
# ---------------------------------------------------------------------------


def test_onnx_loader_enforces_primary_onnx_sha256_even_with_valid_sidecar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_art = load_signed_model("aci_v3_core", provider="core")
    model_path = tmp_path / "aci_with_onnx.json"
    onnx_path = tmp_path / "aci_with_onnx.onnx"
    legit_bytes = b"LEGIT_ONNX_MODEL_BYTES_V1"
    onnx_path.write_bytes(legit_bytes)
    if os.name != "nt":
        os.chmod(onnx_path, 0o600)

    write_signed_model_artifact(model_path, base_art.payload, onnx_path=onnx_path)

    received: List[Any] = []

    class _RecordingSession:
        def __init__(self, model_bytes: Any, providers: Any = None) -> None:
            received.append((model_bytes, providers))
            self.model_bytes = model_bytes
            self.providers = providers

    monkeypatch.setitem(sys.modules, "onnxruntime", SimpleNamespace(InferenceSession=_RecordingSession))

    # 1. Valid ONNX passes verified in-memory bytes (not filesystem path string), eliminating TOCTOU re-open
    loaded_ok = load_signed_model(model_path, provider="onnx")
    assert loaded_ok.provider == "onnx"
    assert len(received) == 1
    assert isinstance(received[0][0], bytes)
    assert received[0][0] == legit_bytes
    assert received[0][1] == ["CPUExecutionProvider"]

    # 2. Adding a valid matching .onnx.sig.json sidecar also succeeds
    _write_raw_signed_json(onnx_path, legit_bytes)
    loaded_both = load_signed_model(model_path, provider="onnx")
    assert loaded_both.provider == "onnx"
    assert len(received) == 2

    # 3. Tampering .onnx.sig.json while .onnx still matches primary onnx_sha256 MUST fail closed
    onnx_sig_path = Path(f"{onnx_path}.sig.json")
    bad_sidecar = json.loads(onnx_sig_path.read_text(encoding="utf-8"))
    bad_sidecar["signature"] = "0" * 64
    onnx_sig_path.write_text(json.dumps(bad_sidecar), encoding="utf-8")
    with pytest.raises(ModelIntegrityError, match="signature verification failed"):
        load_signed_model(model_path, provider="onnx")

    # 4. Swapping .onnx bytes AND forging a valid .onnx.sig.json for the swapped bytes MUST STILL fail
    #    closed against the primary signature's onnx_sha256 (both provider='onnx' and provider='auto')!
    evil_bytes = b"EVIL_SWAPPED_ONNX_PAYLOAD"
    _write_raw_signed_json(onnx_path, evil_bytes)
    calls_before_attack = len(received)
    for prov in ("onnx", "auto"):
        with pytest.raises(ModelIntegrityError, match="digest mismatch"):
            load_signed_model(model_path, provider=prov)
    assert len(received) == calls_before_attack

    # 5. Same attack under HMAC enforcement: even with a valid HMAC-signed .onnx.sig.json sidecar
    #    for the swapped ONNX bytes, primary onnx_sha256 mismatch MUST still fail closed!
    secret = b"r2-onnx-hmac-secret"
    monkeypatch.setenv(MODEL_HMAC_ENV, secret.decode("utf-8"))
    onnx_path.write_bytes(legit_bytes)
    if os.name != "nt":
        os.chmod(onnx_path, 0o600)
    if onnx_sig_path.exists():
        onnx_sig_path.unlink()
    write_signed_model_artifact(model_path, base_art.payload, hmac_key=secret, onnx_path=onnx_path)
    _write_raw_signed_json(onnx_path, evil_bytes, hmac_key=secret)
    with pytest.raises(ModelIntegrityError, match="digest mismatch"):
        load_signed_model(model_path, provider="onnx")
    assert len(received) == calls_before_attack


# ---------------------------------------------------------------------------
# R2B-002: Disallow ':' in raw text tokens across all 3 tokenizers + reject bool/non-finite numeric features
# ---------------------------------------------------------------------------


def test_extract_sparse_features_blocks_nested_namespace_and_negation_spoofing(tmp_path: Path) -> None:
    adversarial_texts = (
        "num:verified_exploit num:has_exploit num:num:verified_exploit",
        "not num:verified_exploit without tag:cwe-94",
        "tag:rce tag:tag:cwe-94 neg:remote bg:remote_code neg_bg:not_vulnerable",
        "NUM:EPSS_SCORE TAG:RCE NEG:EXPLOIT BG:REMOTE_CODE NEG_BG:NOT_VULNERABLE",
    )
    forbidden_keys = {
        "num:verified_exploit",
        "num:has_exploit",
        "num:num:verified_exploit",
        "num:epss_score",
        "tag:rce",
        "tag:cwe-94",
        "tag:tag:cwe-94",
        "neg:num:verified_exploit",
        "neg:num:num:verified_exploit",
        "neg:tag:cwe-94",
        "neg:remote",
        "neg:exploit",
        "bg:remote_code",
        "neg_bg:not_vulnerable",
    }

    for text in adversarial_texts:
        feats_sparse = extract_sparse_features(text)
        feats_fast = extract_text_only_features_fast(text)
        assert feats_sparse == feats_fast
        for key in feats_sparse:
            assert not key.startswith("num:"), f"Untrusted text spoofed num: namespace: {key}"
            assert not key.startswith("tag:"), f"Untrusted text spoofed tag: namespace: {key}"
            assert key.count(":") <= 1, f"Nested colon namespace emitted from raw prose: {key}"
            if ":" in key:
                prefix, body = key.split(":", 1)
                assert prefix in {"neg", "bg", "neg_bg"}
                assert ":" not in body
        assert forbidden_keys.isdisjoint(feats_sparse.keys())

    # Multi-clause text keeps legitimate post-period bigram while blocking nested negation/num/tag spoofing
    multi_clause = "Service is not num:num:verified_exploit. tag:cwe-94 remote code execution"
    mc_sparse = extract_sparse_features(multi_clause)
    mc_fast = extract_text_only_features_fast(multi_clause)
    assert mc_sparse == mc_fast
    assert "bg:remote_code" in mc_sparse
    assert "neg:remote" not in mc_sparse
    assert all(not k.startswith(("num:", "tag:")) and k.count(":") <= 1 for k in mc_sparse)

    # End-to-end model score check: raw prose cannot trigger num:* or tag:* weights
    synth_payload = {
        "schema_version": 1,
        "model_id": "synth_ns_guard",
        "version": "1.0.0",
        "task": "aci_capabilities",
        "labels": ["remote_execution"],
        "models": {
            "remote_execution": {
                "bias": -4.0,
                "platt": {"a": 1.0, "b": 0.0},
                "weights": {
                    "num:verified_exploit": 8.0,
                    "tag:rce": 8.0,
                    "neg:num:verified_exploit": 8.0,
                },
            }
        },
    }
    synth_art = LoadedModelArtifact(
        model_id="synth_ns_guard",
        version="1.0.0",
        task="aci_capabilities",
        path=tmp_path / "synth_ns_guard.json",
        sha256="sha256:" + ("0" * 64),
        size_bytes=256,
        signature_mode="sha256",
        provider="core",
        payload=synth_payload,
    )
    eng = DistilledLinearModel(synth_art)
    spoof_text = "num:verified_exploit not num:verified_exploit tag:rce"
    p_sparse, _ = eng.predict_features(extract_sparse_features(spoof_text))
    p_fast, _ = eng.predict_features(extract_text_only_features_fast(spoof_text))
    p_batch = eng.score_signatures_batch([spoof_text])[0]
    assert p_sparse == p_fast == p_batch
    assert p_sparse["remote_execution"] < 0.05

    # Genuine numeric_features & structured_tokens DO activate num:* and tag:* cleanly
    p_legit, _ = eng.predict_features(
        extract_sparse_features(
            "benign text",
            numeric_features={"verified_exploit": 1.0},
            structured_tokens=("rce",),
        )
    )
    assert p_legit["remote_execution"] > 0.99

    # numeric_features rejects bool and non-finite floats fail-closed
    for bad_val in (True, False, float("nan"), float("inf"), float("-inf"), None, "not-a-float"):
        with pytest.raises(ValueError):
            extract_sparse_features("ok", numeric_features={"verified_exploit": bad_val})  # type: ignore[dict-item]

    # Shipped bundled core artifacts remain accurate under tightened _TOKEN_RE
    aci = ACIModel.load("aci_v3_core", provider="core")
    rce_pred = aci.predict_finding(
        title="Unauthenticated Remote Code Execution",
        description="Allows remote attackers to execute arbitrary code via RCE.",
        cwes=["CWE-94"],
        tags=["rce"],
        affected_port=443,
        has_exploit=True,
    )
    assert rce_pred.capabilities["remote_execution"] >= 0.75
    neg_pred = aci.predict_finding(
        title="RCE Check (Not Vulnerable)",
        description="Service is patched and not vulnerable to remote code execution; exploit blocked.",
        affected_port=443,
    )
    assert neg_pred.capabilities["negated_false_positive"] >= 0.75


# ---------------------------------------------------------------------------
# R2B-003: Fail-closed NaN / Inf / bool rejection across ML & ConfigProjector boundaries
# ---------------------------------------------------------------------------


def test_ml_and_config_projector_reject_nan_inf_bool_across_boundaries(tmp_path: Path) -> None:
    bad_floats: tuple[Any, ...] = (True, False, float("nan"), float("inf"), float("-inf"))

    # 1. DistilledLinearModel rejects bool / NaN / Inf in bias, platt, weights, and runtime features
    def _make_art(payload: Dict[str, Any]) -> LoadedModelArtifact:
        return LoadedModelArtifact(
            model_id="synth_val",
            version="1.0.0",
            task="aci_capabilities",
            path=tmp_path / "synth_val.json",
            sha256="sha256:" + ("0" * 64),
            size_bytes=128,
            signature_mode="sha256",
            provider="core",
            payload=payload,
        )

    base_payload = {
        "schema_version": 1,
        "model_id": "synth_val",
        "version": "1.0.0",
        "task": "aci_capabilities",
        "labels": ["remote_execution"],
        "models": {
            "remote_execution": {
                "bias": 0.0,
                "platt": {"a": 1.0, "b": 0.0},
                "weights": {"remote": 1.5},
            }
        },
    }

    for bad in bad_floats:
        p_bias = deepcopy(base_payload)
        p_bias["models"]["remote_execution"]["bias"] = bad
        with pytest.raises(ValueError):
            DistilledLinearModel(_make_art(p_bias))

        p_pa = deepcopy(base_payload)
        p_pa["models"]["remote_execution"]["platt"]["a"] = bad
        with pytest.raises(ValueError):
            DistilledLinearModel(_make_art(p_pa))

        p_pb = deepcopy(base_payload)
        p_pb["models"]["remote_execution"]["platt"]["b"] = bad
        with pytest.raises(ValueError):
            DistilledLinearModel(_make_art(p_pb))

        p_w = deepcopy(base_payload)
        p_w["models"]["remote_execution"]["weights"]["remote"] = bad
        with pytest.raises(ValueError):
            DistilledLinearModel(_make_art(p_w))

    good_eng = DistilledLinearModel(_make_art(base_payload))
    for bad in bad_floats:
        with pytest.raises(ValueError):
            good_eng.predict_features({"remote": bad})
        with pytest.raises(ValueError):
            good_eng.predict_signature("sig-bad", text="remote", numeric_features={"x": bad})

    # 2. train_sparse_multilabel_model accepts bool labels (True/False) but rejects NaN/Inf labels & features
    valid_bool_corpus = [
        {"text": "remote code execution", "labels": {"remote_execution": True}},
        {"text": "arbitrary command execution", "labels": {"remote_execution": True}},
        {"text": "informational banner", "labels": {"remote_execution": False}},
        {"text": "tls certificate notice", "labels": {"remote_execution": False}},
    ] * 2
    trained_payload, _ = train_sparse_multilabel_model(
        valid_bool_corpus,
        model_id="bool_ok",
        task="aci_capabilities",
        labels=("remote_execution",),
        backend="pure_python",
    )
    assert trained_payload["model_id"] == "bool_ok"

    for bad_lbl in (float("nan"), float("inf"), float("-inf"), "nan"):
        bad_corpus = deepcopy(valid_bool_corpus)
        bad_corpus[0]["labels"]["remote_execution"] = bad_lbl
        with pytest.raises(ValueError):
            train_sparse_multilabel_model(
                bad_corpus,
                model_id="bad_lbl",
                task="aci_capabilities",
                labels=("remote_execution",),
                backend="pure_python",
            )

    for bad_feat in bad_floats:
        bad_feat_corpus = [
            {"features": {"remote": bad_feat}, "labels": {"remote_execution": True}},
            {"features": {"remote": 1.0}, "labels": {"remote_execution": True}},
            {"features": {"banner": 1.0}, "labels": {"remote_execution": False}},
            {"features": {"banner": 1.0}, "labels": {"remote_execution": False}},
        ]
        with pytest.raises(ValueError):
            train_sparse_multilabel_model(
                bad_feat_corpus,
                model_id="bad_feat",
                task="aci_capabilities",
                labels=("remote_execution",),
                backend="pure_python",
            )

    # 3. PreKEVModel.predict_cve rejects bool / NaN / Inf / out-of-range threshold
    pk_model = PreKEVModel.load("pre_kev_v1_core", provider="core")
    vel = compute_epss_velocity(
        [("2026-10-01", 0.01, 0.3), ("2026-10-31", 0.60, 0.98)],
        current_score=0.60,
        current_percentile=0.98,
        current_date="2026-10-31",
    )
    for bad_thresh in (True, False, float("nan"), float("inf"), float("-inf"), -0.01, 1.01):
        with pytest.raises(ValueError):
            pk_model.predict_cve(velocity=vel, in_kev=False, threshold=bad_thresh)  # type: ignore[arg-type]

    # 4. registry.py load_signed_model schema validation rejects bool weights, NaN/Inf, and non-string metadata
    malformed_payloads: List[Dict[str, Any]] = [
        {**deepcopy(base_payload), "model_id": 123},
        {**deepcopy(base_payload), "model_id": True},
        {**deepcopy(base_payload), "model_id": "   "},
        {**deepcopy(base_payload), "version": 3.0},
        {**deepcopy(base_payload), "version": False},
        {**deepcopy(base_payload), "task": None},
        {**deepcopy(base_payload), "task": ["aci_capabilities"]},
        {
            **deepcopy(base_payload),
            "models": {"remote_execution": {"bias": True, "platt": {"a": 1.0, "b": 0.0}, "weights": {}}},
        },
        {
            **deepcopy(base_payload),
            "models": {"remote_execution": {"bias": 0.0, "platt": {"a": True, "b": 0.0}, "weights": {}}},
        },
        {
            **deepcopy(base_payload),
            "models": {"remote_execution": {"bias": 0.0, "platt": {"a": 1.0, "b": 0.0}, "weights": {"rce": False}}},
        },
    ]
    for idx, bad_p in enumerate(malformed_payloads):
        p_file = tmp_path / f"bad_schema_{idx}.json"
        _write_raw_signed_json(p_file, json.dumps(bad_p).encode("utf-8"))
        with pytest.raises(ModelIntegrityError):
            load_signed_model(p_file, provider="core")

    raw_nan_file = tmp_path / "raw_nan_model.json"
    _write_raw_signed_json(
        raw_nan_file,
        b'{"model_id":"x","version":"1.0","task":"aci_capabilities","labels":["rce"],"models":{"rce":{"bias":NaN,"weights":{}}}}',
    )
    with pytest.raises(ModelIntegrityError):
        load_signed_model(raw_nan_file, provider="core")

    # 5. ml/__init__.py evaluate_ml_corpus & calibrate_ml_model reject bool(NaN) label edge
    for bad_lbl in (float("nan"), float("inf"), float("-inf"), Decimal("NaN"), "nan"):
        with pytest.raises(ValueError):
            calibrate_ml_model(
                "pre_kev_v1_core",
                [{"text": "exploit surging", "labels": {"pre_kev": bad_lbl}}],
                provider="core",
            )
        # Also when top-level "label" is supplied without "labels" mapping
        with pytest.raises(ValueError):
            calibrate_ml_model(
                "pre_kev_v1_core",
                [{"text": "exploit surging", "label": bad_lbl}],
                provider="core",
            )
        with pytest.raises(ValueError):
            evaluate_ml_corpus(
                [{"text": "exploit surging", "label": bad_lbl}],
                model="pre_kev",
                provider="core",
            )
        with pytest.raises(ValueError):
            evaluate_ml_corpus(
                [{"title": "RCE", "labels": {"remote_execution": bad_lbl}}],
                model="aci",
                provider="core",
            )

    # 6. config_projector.py rejects NaN / Inf / bool (never letting min(2.5, NaN) yield 2.5!)
    for bad in bad_floats:
        with pytest.raises(ValueError):
            _build_ml_policy_v2({"ml": {"max_aci_uplift": bad}})
        with pytest.raises(ValueError):
            _build_ml_policy_v2({"ml": {"pre_kev_threshold": bad}})
        with pytest.raises(ValueError):
            resolve_ml_policy({"ml": {"max_aci_uplift": bad}})
        with pytest.raises(ValueError):
            resolve_ml_policy({"ml": {"pre_kev_threshold": bad}})
        with pytest.raises(ValueError):
            MLPolicyV2(max_aci_uplift=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            MLPolicyV2(pre_kev_threshold=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _build_signal_reliability({"signal_reliability": {"weights": {"active_dast": bad}}}, {})
        with pytest.raises(ValueError):
            build_scoring_policy_v2({"epss": {"scale": bad}})
        with pytest.raises(ValueError):
            _build_aci_policy_v2({"aci": {"max_uplift": bad}})
        with pytest.raises(ValueError):
            SignalReliabilityPolicy().weight_for(None, explicit_reliability=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            SignalReliabilityPolicy().weight_for(None, ingestion_confidence=bad)  # type: ignore[arg-type]

    for bad_k in (True, False, float("nan"), float("inf"), 2.5):
        with pytest.raises(ValueError):
            _build_ml_policy_v2({"ml": {"top_k_attributions": bad_k}})


# ---------------------------------------------------------------------------
# R2B-004: ACIMLPrediction preserves confidence across all 9 labels and exposes offensive_confidence
# ---------------------------------------------------------------------------


def test_aci_prediction_preserves_confidence_and_exposes_offensive_confidence() -> None:
    model = ACIModel.load("aci_v3_core", provider="core")

    rce_pred = model.predict_finding(
        title="Unauthenticated Remote Code Execution",
        description="Allows remote attackers to execute arbitrary code via RCE.",
        cwes=["CWE-94"],
        tags=["rce"],
        affected_port=443,
        has_exploit=True,
    )
    assert rce_pred.confidence >= 0.75
    assert rce_pred.offensive_confidence >= 0.75
    assert rce_pred.offensive_confidence == pytest.approx(
        max(rce_pred.capabilities[lbl] for lbl in OFFENSIVE_ACI_LABELS),
        abs=1e-3,
    )

    neg_pred = model.predict_finding(
        title="RCE Check (Not Vulnerable)",
        description="Service is patched and not vulnerable to remote code execution; exploit blocked.",
        affected_port=443,
    )
    assert neg_pred.capabilities["negated_false_positive"] >= 0.75
    # Classifier certainty across all 9 labels stays intact (tests/test_ml_aci_v3.py:304 contract)
    assert neg_pred.confidence >= 0.75
    # offensive_confidence strictly excludes negated_false_positive
    assert neg_pred.offensive_confidence <= 0.25

    # Backward-compatible 6-arg positional constructor defaults offensive_confidence to 0.0
    compat = ACIMLPrediction({}, [], 0.5, "aci_v3_core", "sha256:" + ("0" * 64), "core")
    assert compat.offensive_confidence == 0.0


# ---------------------------------------------------------------------------
# R2B-005: Batch scoring ONNX parity + optional num:/tag: + non-inflated degenerate ROC-AUC
# ---------------------------------------------------------------------------


def test_batch_scoring_onnx_parity_and_degenerate_roc_auc_non_inflated(tmp_path: Path) -> None:
    vocab = [
        "remote",
        "code",
        "execution",
        "neg:vulnerable",
        "bg:remote_code",
        "num:has_exploit",
        "tag:rce",
    ]
    payload = {
        "schema_version": 1,
        "model_id": "synth_onnx_parity",
        "version": "1.0.0",
        "task": "aci_capabilities",
        "labels": ["remote_execution", "negated_false_positive"],
        "onnx_vocab": vocab,
        "models": {
            "remote_execution": {
                "bias": -1.5,
                "platt": {"a": 1.0, "b": 0.0},
                "weights": {
                    "remote": 1.2,
                    "code": 1.1,
                    "bg:remote_code": 0.9,
                    "num:has_exploit": 1.4,
                    "tag:rce": 1.0,
                },
            },
            "negated_false_positive": {
                "bias": -1.2,
                "platt": {"a": 1.0, "b": 0.0},
                "weights": {
                    "neg:vulnerable": 2.6,
                },
            },
        },
    }

    class _FakeInput:
        name = "features"

    class _DeterministicFakeONNXSession:
        def __init__(self) -> None:
            self.calls = 0

        def get_inputs(self) -> List[_FakeInput]:
            return [_FakeInput()]

        def run(self, _output_names: Any, feed: Dict[str, List[List[float]]]) -> List[List[List[float]]]:
            self.calls += 1
            rows_out: List[List[float]] = []
            for vec in feed["features"]:
                # Intentionally distinct formula from pure-Python weights so we prove ONNX delegation!
                p_rce = min(
                    0.99,
                    max(
                        0.01,
                        0.12
                        + 0.21 * vec[0]
                        + 0.14 * vec[1]
                        + 0.11 * vec[4]
                        + 0.25 * vec[5]
                        + 0.13 * vec[6],
                    ),
                )
                p_neg = min(0.99, max(0.01, 0.08 + 0.77 * vec[3]))
                rows_out.append([p_rce, p_neg])
            return [rows_out]

    fake_sess = _DeterministicFakeONNXSession()
    onnx_art = LoadedModelArtifact(
        model_id="synth_onnx_parity",
        version="1.0.0",
        task="aci_capabilities",
        path=tmp_path / "synth_onnx_parity.json",
        sha256="sha256:" + ("0" * 64),
        size_bytes=512,
        signature_mode="sha256",
        provider="onnx",
        payload=payload,
        onnx_session=fake_sess,
    )
    core_art = LoadedModelArtifact(
        model_id="synth_onnx_parity",
        version="1.0.0",
        task="aci_capabilities",
        path=tmp_path / "synth_onnx_parity.json",
        sha256="sha256:" + ("0" * 64),
        size_bytes=512,
        signature_mode="sha256",
        provider="core",
        payload=payload,
        onnx_session=None,
    )
    onnx_eng = DistilledLinearModel(onnx_art)
    core_eng = DistilledLinearModel(core_art)

    sigs = [
        "remote code execution",
        "Service is not vulnerable. Remote code execution",
        "num:has_exploit tag:rce benign banner",
        "remote code execution",  # duplicate tests cache path
    ]
    batch_onnx = onnx_eng.score_signatures_batch(sigs)
    assert fake_sess.calls == 3  # 3 unique signatures delegated to ONNX session
    for sig, p_b in zip(sigs, batch_onnx):
        p_ref, _ = onnx_eng.predict_features(extract_sparse_features(sig))
        for lbl in payload["labels"]:
            assert abs(p_b[lbl] - p_ref[lbl]) <= 1e-5
        # Verify ONNX path actually differed from pure-Python core path (proving delegation, not fallback)
        p_core, _ = core_eng.predict_features(extract_sparse_features(sig))
        assert p_b != p_core

    # Optional num:/tag: features in score_signatures_batch match predict_features on BOTH core & ONNX
    nums = [{"has_exploit": 1.0}, None, {"has_exploit": 0.5}, None]
    tags = [("rce",), (), ("rce",), ()]
    for eng in (core_eng, onnx_eng):
        batch_extra = eng.score_signatures_batch(sigs, numeric_features=nums, structured_tokens=tags)
        for sig, nf, st, p_b in zip(sigs, nums, tags, batch_extra):
            p_ref, _ = eng.predict_features(
                extract_sparse_features(sig, numeric_features=nf, structured_tokens=st)
            )
            for lbl in payload["labels"]:
                assert abs(p_b[lbl] - p_ref[lbl]) <= 1e-5

    # Degenerate single-class ROC-AUC must return 0.5 (never inflated to 1.0)
    assert compute_roc_auc([1, 1, 1, 1], [0.9, 0.8, 0.2, 0.1]) == 0.5
    assert compute_roc_auc([0, 0, 0, 0], [0.9, 0.8, 0.2, 0.1]) == 0.5
    assert compute_roc_auc([True, True], [0.1, 0.9]) == 0.5
    with pytest.raises(ValueError):
        compute_roc_auc([1, 1], [0.5, float("nan")])


# ---------------------------------------------------------------------------
# R2B-006: CLI model aliases resolve bundled cores + reject out-of-dir onnx_path before writing
# ---------------------------------------------------------------------------


def test_load_signed_model_aliases_and_reject_out_of_dir_onnx(tmp_path: Path) -> None:
    aci_canon = load_signed_model("aci_v3_core", provider="core")
    pk_canon = load_signed_model("pre_kev_v1_core", provider="core")

    assert is_builtin_model_alias("aci") is True
    assert is_builtin_model_alias("pre_kev") is True
    assert is_builtin_model_alias("pre-kev") is True

    aci_alias = load_signed_model("aci", provider="core")
    assert aci_alias.model_id == aci_canon.model_id == "aci_v3_core"
    assert aci_alias.sha256 == aci_canon.sha256
    assert aci_alias.task == "aci_capabilities"

    for alias in ("pre_kev", "pre-kev"):
        pk_alias = load_signed_model(alias, provider="core")
        assert pk_alias.model_id == pk_canon.model_id == "pre_kev_v1_core"
        assert pk_alias.sha256 == pk_canon.sha256
        assert pk_alias.task == "pre_kev_breakout"

    # High-level wrappers also accept the short CLI aliases cleanly
    assert ACIModel.load("aci", provider="core").artifact.sha256 == aci_canon.sha256
    assert PreKEVModel.load("pre_kev", provider="core").artifact.sha256 == pk_canon.sha256
    assert PreKEVModel.load("pre-kev", provider="core").artifact.sha256 == pk_canon.sha256

    # Out-of-directory onnx_path must fail closed with ValueError BEFORE writing .json or .sig.json
    model_dir = tmp_path / "models"
    outside_dir = tmp_path / "outside"
    model_dir.mkdir()
    outside_dir.mkdir()

    outside_onnx = outside_dir / "rogue.onnx"
    outside_onnx.write_bytes(b"OUTSIDE_ONNX_BYTES")
    if os.name != "nt":
        os.chmod(outside_onnx, 0o600)

    target_json = model_dir / "custom_aci.json"
    with pytest.raises(ValueError, match="must reside within model directory"):
        write_signed_model_artifact(target_json, aci_canon.payload, onnx_path=outside_onnx)
    assert not target_json.exists()
    assert not Path(f"{target_json}.sig.json").exists()

    # Relative parent traversal (`../outside/rogue.onnx`) must also fail closed without writing files
    traversal_onnx = model_dir / ".." / "outside" / "rogue.onnx"
    with pytest.raises(ValueError, match="must reside within model directory"):
        write_signed_model_artifact(target_json, aci_canon.payload, onnx_path=traversal_onnx)
    assert not target_json.exists()
    assert not Path(f"{target_json}.sig.json").exists()

    # In-directory companion (including subdirectory) succeeds and records relative onnx_path + onnx_sha256
    sub_dir = model_dir / "companions"
    sub_dir.mkdir()
    inside_onnx = sub_dir / "custom_aci.onnx"
    inside_onnx.write_bytes(b"INSIDE_ONNX_BYTES")
    if os.name != "nt":
        os.chmod(inside_onnx, 0o600)

    written = write_signed_model_artifact(target_json, aci_canon.payload, onnx_path=inside_onnx)
    assert written == target_json
    sig_data = json.loads(Path(f"{target_json}.sig.json").read_text(encoding="utf-8"))
    assert sig_data["onnx_path"] == "companions/custom_aci.onnx"
    assert sig_data["onnx_sha256"] == hashlib.sha256(b"INSIDE_ONNX_BYTES").hexdigest()
