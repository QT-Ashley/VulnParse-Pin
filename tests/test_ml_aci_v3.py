# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit & adversarial tests for ACI@3.0 ML inference, governance, and registry."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
from importlib import resources as importlib_resources
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from typing import Any, Dict

import pytest

from vulnparse_pin.core.classes.dataclass import AppPaths, Asset, Finding, RunContext, ScanMetaData, ScanResult, Services
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.core.passes.ACI.aci_pass import ACIV2Pass, ACIV3Pass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.ml import (
    ACI_ML_LABELS,
    ACIModel,
    DistilledLinearModel,
    LoadedModelArtifact,
    MAX_MODEL_ARTIFACT_BYTES,
    MODEL_HMAC_ENV,
    ModelIntegrityError,
    calibrate_ml_model,
    evaluate_ml_corpus,
    extract_sparse_features,
    load_signed_model,
    resolve_effective_ml_mode,
    train_ml_model,
    write_signed_model_artifact,
)
from vulnparse_pin.ml.distilled import extract_text_only_features_fast
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.logger import LoggerWrapper


def _make_ctx(
    tmp_path: Path,
    *,
    db: VppDatabase | None = None,
    run_id: str | None = None,
    ml_mode: str = "shadow",
    max_aci_uplift: float = 1.25,
) -> RunContext:
    logger = LoggerWrapper(log_file=str(tmp_path / "ml_aci.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    svc = Services(
        db=db,
        run_id=run_id,
        global_config={
            "ml": {
                "mode": ml_mode,
                "max_aci_uplift": max_aci_uplift,
                "pre_kev_threshold": 0.65,
                "top_k_attributions": 5,
                "provider": "auto",
            }
        },
    )
    return RunContext(paths=AppPaths.resolve(portable=True), pfh=pfh, logger=logger, services=svc, db=db, run_id=run_id)


def _seed_run(db: VppDatabase, run_id: str) -> None:
    ensure_run(db, run_id, created_at_utc="2026-11-30T00:00:00Z", vpp_version="2.1.0", profile="default")


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & Core Capabilities
# ------------------------------------------------------------------


def test_aci_v3_bundled_model_predictions_and_attributions() -> None:
    model = ACIModel.load("aci_v3_core", provider="core")
    assert model.artifact.size_bytes < 200 * 1024
    assert model.artifact.sha256.startswith("sha256:")

    rce_pred = model.predict_finding(
        title="Unauthenticated Remote Code Execution",
        description="Allows remote attackers to execute arbitrary code via RCE.",
        cwes=["CWE-94"],
        tags=["rce"],
        affected_port=443,
        has_exploit=True,
        top_k=5,
    )
    assert set(rce_pred.capabilities.keys()) == set(ACI_ML_LABELS)
    assert rce_pred.capabilities["remote_execution"] >= 0.75
    assert rce_pred.capabilities["negated_false_positive"] <= 0.25
    assert 1 <= len(rce_pred.attributions) <= 5
    for item in rce_pred.attributions:
        assert set(item.keys()) == {"feature", "contribution", "direction"}
        assert item["direction"] in {"positive", "negative"}

    neg_pred = model.predict_finding(
        title="RCE Check (Not Vulnerable)",
        description="Service is patched and not vulnerable to remote code execution; exploit blocked.",
        affected_port=443,
        top_k=5,
    )
    assert neg_pred.capabilities["negated_false_positive"] >= 0.75
    assert neg_pred.capabilities["remote_execution"] <= 0.25


def test_distilled_10k_signature_throughput_and_dedup() -> None:
    artifact = load_signed_model("aci_v3_core", provider="core")
    engine = DistilledLinearModel(artifact)

    # Verify sparse vectorizer produces negation-window & bigram markers deterministically
    feats = extract_sparse_features("Service is not vulnerable to remote code execution")
    assert "neg:vulnerable" in feats
    assert "neg:remote" in feats
    assert any(k.startswith("neg_bg:") for k in feats)

    sigs = [f"remote code execution service_{i} cve_2026_{i}" for i in range(10_000)]
    t0 = time.perf_counter()
    results = engine.score_signatures_batch(sigs)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert len(results) == 10_000
    assert results[0] == results[9_999]
    assert results[0]["remote_execution"] >= 0.75
    assert elapsed_ms < 50.0, f"10k distinct signatures took {elapsed_ms:.2f}ms (budget <50ms)"


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Train, Calibrate, ONNX Fallback)
# ------------------------------------------------------------------


def test_pure_python_train_calibrate_evaluate_and_onnx_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    corpus = [
        {
            "title": "Remote code execution RCE",
            "description": "Arbitrary remote execution over HTTP",
            "text": "Remote code execution RCE over HTTP",
            "labels": {lbl: (lbl in ("remote_execution", "initial_access")) for lbl in ACI_ML_LABELS},
        },
        {
            "title": "SQL injection query bug",
            "description": "SQLi in login form",
            "text": "SQL injection query bug SQLi",
            "labels": {lbl: (lbl == "sql_injection") for lbl in ACI_ML_LABELS},
        },
        {
            "title": "Not vulnerable to RCE",
            "description": "Patched and unaffected",
            "text": "Not vulnerable to RCE patched",
            "labels": {lbl: (lbl == "negated_false_positive") for lbl in ACI_ML_LABELS},
        },
        {
            "title": "SSH version banner",
            "description": "Informational service banner",
            "text": "SSH version banner informational",
            "labels": {lbl: False for lbl in ACI_ML_LABELS},
        },
    ] * 6

    out_path = tmp_path / "custom_aci.json"
    trained = train_ml_model(
        corpus,
        task="aci_capabilities",
        model_id="custom_aci_test",
        backend="pure_python",
        labels=("remote_execution", "initial_access", "sql_injection", "negated_false_positive"),
        output_path=out_path,
    )
    assert out_path.exists()
    assert (tmp_path / "custom_aci.json.sig.json").exists()
    assert trained["backend"] == "pure_python"

    cal_res = calibrate_ml_model(out_path, corpus, output_path=out_path)
    assert cal_res["model_id"] == "custom_aci_test"
    eval_res = evaluate_ml_corpus(corpus, model="aci", model_path=out_path, provider="auto")
    assert eval_res["macro_roc_auc"] >= 0.85

    # Simulate missing onnxruntime: provider='auto' falls back cleanly, provider='onnx' fails closed
    monkeypatch.setitem(sys.modules, "onnxruntime", None)
    loaded_auto = load_signed_model(out_path, provider="auto")
    assert loaded_auto.provider == "core"
    with pytest.raises(RuntimeError, match="onnxruntime"):
        load_signed_model(out_path, provider="onnx")

    # Simulate valid onnxruntime with signed companion .onnx
    onnx_file = tmp_path / "custom_aci.onnx"
    onnx_file.write_bytes(b"FAKE_ONNX_MODEL_BYTES")
    if os.name != "nt":
        os.chmod(onnx_file, 0o600)
    write_signed_model_artifact(out_path, trained["payload"], onnx_path=onnx_file)

    class _FakeSession:
        def __init__(self, path_str: str, providers=None):
            self.path_str = path_str
            self.providers = providers

    monkeypatch.setitem(sys.modules, "onnxruntime", SimpleNamespace(InferenceSession=_FakeSession))
    loaded_onnx = load_signed_model(out_path, provider="onnx")
    assert loaded_onnx.provider == "onnx"
    assert loaded_onnx.onnx_session.providers == ["CPUExecutionProvider"]


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (off / shadow / active + SAST/KEV/SSVC)
# ------------------------------------------------------------------


def test_aci_v3_governance_modes_shadow_parity_and_active_guardrails(tmp_path: Path) -> None:
    def _build_and_score(mode: str, profile: str = "default") -> Dict[str, Any]:
        db = VppDatabase(":memory:")
        run_id = f"run-{mode}-{profile}"
        _seed_run(db, run_id)
        db.execute(
            "INSERT INTO assets (run_id, asset_id, canonical_key, internet_facing, declared_criticality, inventory_status) VALUES "
            "(?, 'a-ext', 'host:ext', TRUE, 'high', 'matched'), "
            "(?, 'a-int', 'host:int', FALSE, 'high', 'matched')",
            [run_id, run_id],
        )
        rows = [
            # Track B active_dast RCE -> uplifted in active, untouched in shadow
            ("f-rce", "a-ext", "exposure_weakness", None, "[]", "[]", "Remote Code Execution", "Unauthenticated RCE over network", "High", 7.0, "active_dast", '["rce"]'),
            # Track B negated false positive -> NO uplift even in active mode!
            ("f-neg", "a-ext", "exposure_weakness", None, "[]", "[]", "RCE Check (Not Vulnerable)", "Service is patched and not vulnerable to RCE; false positive.", "Medium", 5.0, "active_dast", '[]'),
            # Uncorroborated internal static_sast KEV -> MUST still be capped at P2 by static_sast_p1_cap even in active mode!
            ("f-sast", "a-int", "cve_threat", "CVE-2024-9001", '["CVE-2024-9001"]', "[]", "Remote Code Execution Pattern", "Potential remote code execution sink.", "Critical", 9.8, "static_sast", '[]'),
            # KEV finding -> NEVER downgraded in active mode!
            ("f-kev", "a-ext", "cve_threat", "CVE-2024-9001", '["CVE-2024-9001"]', "[]", "KEV RCE Vulnerability", "Known exploited remote code execution", "Critical", 9.8, "credentialed_host", '["rce"]'),
        ]
        for fid, aid, trk, pcve, cves_j, cwes_j, title, desc, sev, cvss, dmode, tags_j in rows:
            db.execute(
                "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title, description, scanner_severity, scanner_cvss_score, detection_mode, tags_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [run_id, fid, aid, trk, pcve, cves_j, cwes_j, title, desc, sev, cvss, dmode, tags_j],
            )
        db.execute("INSERT INTO finding_cves VALUES (?, 'f-sast', 'CVE-2024-9001')", [run_id])
        db.execute("INSERT INTO finding_cves VALUES (?, 'f-kev', 'CVE-2024-9001')", [run_id])
        db.execute(
            "INSERT INTO enrichment_snapshots (run_id, cve_id, cvss_score, cvss_version, cvss_provenance, epss_score, epss_percentile, in_kev) "
            "VALUES (?, 'CVE-2024-9001', 9.8, '3.1', 'NVD', 0.85, 0.99, TRUE)",
            [run_id],
        )

        ctx = _make_ctx(tmp_path, db=db, run_id=run_id, ml_mode=mode, max_aci_uplift=1.25)
        ACIV2Pass().run(ctx)
        ScoringV3Pass().run(ctx)
        TriageDecisionPass(profile=profile).run(ctx)

        aci_rows = {
            r[0]: (json.loads(r[1]), json.loads(r[2]), r[3], r[4])
            for r in db.execute(
                "SELECT finding_id, ml_capabilities_json, ml_attributions_json, ml_confidence, ml_model_id FROM aci_signals WHERE run_id = ?",
                [run_id],
            ).fetchall()
        }
        score_rows = {
            r[0]: (r[1], r[2], r[3], json.loads(r[4]))
            for r in db.execute(
                "SELECT finding_id, raw_risk_score, operational_score, risk_band, score_trace_json FROM scores WHERE run_id = ?",
                [run_id],
            ).fetchall()
        }
        triage_rows = {
            r[0]: (r[1], r[2], r[3])
            for r in db.execute(
                "SELECT finding_id, priority_tier, ssvc_action, assumed_state_json FROM triage_decisions WHERE run_id = ?",
                [run_id],
            ).fetchall()
        }
        db.close()
        return {"aci": aci_rows, "scores": score_rows, "triage": triage_rows}

    res_off = _build_and_score("off")
    res_shadow = _build_and_score("shadow")
    res_active = _build_and_score("active")
    res_active_bod = _build_and_score("active", profile="bod_26_04")

    # 1. off mode disables ML evaluation
    assert res_off["aci"]["f-rce"][0] == {}
    assert res_off["aci"]["f-rce"][1] == []
    assert res_off["aci"]["f-rce"][2] is None
    assert res_off["aci"]["f-rce"][3] is None
    assert res_off["scores"]["f-rce"][3]["ml_aci"]["ml_mode"] == "off"
    assert res_off["scores"]["f-rce"][3]["ml_aci"]["applied_uplift"] == 0.0

    # 2. shadow mode writes full ML predictions/attributions and 100% preserves deterministic scores & tiers!
    for fid in ("f-rce", "f-neg", "f-sast", "f-kev"):
        assert res_shadow["aci"][fid][3] == "aci_v3_core"
        assert res_shadow["aci"][fid][2] is not None and res_shadow["aci"][fid][2] > 0.5
        assert len(res_shadow["aci"][fid][1]) >= 1
        assert res_shadow["scores"][fid][0] == res_off["scores"][fid][0]
        assert res_shadow["scores"][fid][1] == res_off["scores"][fid][1]
        assert res_shadow["scores"][fid][2] == res_off["scores"][fid][2]
        assert res_shadow["triage"][fid][0] == res_off["triage"][fid][0]
        assert res_shadow["scores"][fid][3]["ml_aci"]["applied_uplift"] == 0.0

    # 3. active mode applies bounded uplift <= max_aci_uplift on positive RCE, guards negated FP, never downgrades KEV/BOD/SAST cap
    assert res_active["scores"]["f-rce"][0] > res_shadow["scores"]["f-rce"][0]
    uplift_rce = res_active["scores"]["f-rce"][3]["ml_aci"]["applied_uplift"]
    assert 0.0 < uplift_rce <= 1.25

    # Negated FP must receive 0.0 uplift
    assert res_active["scores"]["f-neg"][3]["ml_aci"]["negated_guarded"] is True
    assert res_active["scores"]["f-neg"][3]["ml_aci"]["applied_uplift"] == 0.0
    assert res_active["scores"]["f-neg"][0] == res_shadow["scores"]["f-neg"][0]

    # static_sast_p1_cap must still hold!
    assert res_active["triage"]["f-sast"][0] != "P1"
    assert res_active["triage"]["f-sast"][0] == "P2"

    # KEV and BOD 26-04 SSVC must never be downgraded
    assert res_active["scores"]["f-kev"][0] >= res_shadow["scores"]["f-kev"][0]
    assert res_active["triage"]["f-kev"][0] == "P1"
    assert res_active_bod["triage"]["f-kev"][0] == "P1"
    assert res_active_bod["triage"]["f-kev"][1] == "Act"


# ------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (Tamper, Symlink, Size Cap, HMAC, Invalid Mode)
# ------------------------------------------------------------------


def test_registry_fail_closed_security_gates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src_art = load_signed_model("aci_v3_core", provider="core")
    model_path = tmp_path / "aci_copy.json"
    write_signed_model_artifact(model_path, src_art.payload)

    # 1. Tamper model bytes -> fail closed
    tampered = json.loads(model_path.read_text(encoding="utf-8"))
    tampered["version"] = "9.9.9-evil"
    model_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ModelIntegrityError, match="digest mismatch"):
        load_signed_model(model_path)

    # Restore valid signed artifact
    write_signed_model_artifact(model_path, src_art.payload)

    # 2. Missing signature -> fail closed
    sig_path = Path(f"{model_path}.sig.json")
    sig_path.unlink()
    with pytest.raises(FileNotFoundError):
        load_signed_model(model_path)

    # 3. Symlink model or symlink signature -> fail closed
    write_signed_model_artifact(model_path, src_art.payload)
    sym_model = tmp_path / "sym_model.json"
    sym_model.symlink_to(model_path)
    with pytest.raises(ModelIntegrityError, match="symlink"):
        load_signed_model(sym_model)

    sym_sig_target = tmp_path / "other.json"
    sym_sig_target.write_bytes(sig_path.read_bytes())
    sig_path.unlink()
    sig_path.symlink_to(sym_sig_target)
    with pytest.raises(ModelIntegrityError, match="symlink"):
        load_signed_model(model_path)

    # 4. World-writable model -> fail closed
    sig_path.unlink()
    write_signed_model_artifact(model_path, src_art.payload)
    if os.name != "nt":
        os.chmod(model_path, 0o666)
        with pytest.raises(ModelIntegrityError, match="world-writable"):
            load_signed_model(model_path)
        os.chmod(model_path, 0o600)

    # 5. >= 2 MB size cap -> fail closed
    oversized_path = tmp_path / "oversized.json"
    oversized_bytes = b'{"model_id":"big","task":"aci_capabilities","labels":["rce"],"models":{},"pad":"' + (
        b"A" * MAX_MODEL_ARTIFACT_BYTES
    ) + b'"}'
    oversized_path.write_bytes(oversized_bytes)
    if os.name != "nt":
        os.chmod(oversized_path, 0o600)
    with pytest.raises(ModelIntegrityError, match="maximum size cap"):
        load_signed_model(oversized_path)

    # 6. VP_MODEL_HMAC_KEY requires hmac-sha256 (sha256-only rejected!)
    monkeypatch.setenv(MODEL_HMAC_ENV, "super-secret-model-key")
    with pytest.raises(ModelIntegrityError, match="hmac-sha256"):
        load_signed_model(model_path)

    # Signed with HMAC key -> succeeds; wrong HMAC key -> fails closed
    hmac_path = tmp_path / "aci_hmac.json"
    write_signed_model_artifact(hmac_path, src_art.payload)
    loaded_hmac = load_signed_model(hmac_path)
    assert loaded_hmac.signature_mode == "hmac-sha256"

    monkeypatch.setenv(MODEL_HMAC_ENV, "wrong-secret-key")
    with pytest.raises(ModelIntegrityError, match="signature verification failed"):
        load_signed_model(hmac_path)

    # 7. Invalid ml_mode fails closed
    with pytest.raises(ValueError, match="Invalid ML mode"):
        resolve_effective_ml_mode("permissive-bypass")


def test_distilled_clause_boundary_cache_key_bigram_and_thread_safety(tmp_path: Path) -> None:
    artifact = load_signed_model("aci_v3_core", provider="core")
    engine = DistilledLinearModel(artifact)

    # 1. Clause boundary parity on multi-sentence negation ("Not vulnerable. Remote code execution")
    sent = "Not vulnerable. Remote code execution"
    feats_sparse = extract_sparse_features(sent)
    feats_fast = extract_text_only_features_fast(sent)
    assert feats_sparse == feats_fast
    assert "remote" in feats_fast and "neg:remote" not in feats_fast

    probs_ref, _ = engine.predict_features(feats_sparse, top_k=5, include_attributions=True)
    probs_sig, attrs_sig = engine.predict_signature(sent, text=sent, top_k=5, include_attributions=True)
    probs_batch = engine.score_signatures_batch([sent])[0]
    assert probs_batch == probs_ref
    assert probs_sig == probs_ref
    assert probs_batch["remote_execution"] >= 0.70

    # 2. _prob_cache from score_signatures_batch(include_attributions=False) must NOT poison predict_signature(include_attributions=True) or different top_k
    p_cold, a_cold_k5 = engine.predict_signature(sent, text=sent, top_k=5, include_attributions=True)
    p_cold_k1, a_cold_k1 = engine.predict_signature(sent, text=sent, top_k=1, include_attributions=True)
    assert p_cold == probs_ref and p_cold_k1 == probs_ref
    assert len(a_cold_k5["remote_execution"]) >= 2
    assert len(a_cold_k1["remote_execution"]) == 1

    # 3. Underscored bigram deduplication ("foo_bar baz" vs "foo bar_baz" produces bg:foo_bar_baz once!)
    synth_payload = {
        "schema_version": 1,
        "model_id": "synth_bg_test",
        "version": "1.0.0",
        "task": "aci_capabilities",
        "labels": ["remote_execution"],
        "models": {
            "remote_execution": {
                "bias": 0.0,
                "platt_a": 1.0,
                "platt_b": 0.0,
                "weights": {"bg:foo_bar_baz": 2.0},
            }
        },
    }
    synth_art = LoadedModelArtifact(
        model_id="synth_bg_test",
        version="1.0.0",
        task="aci_capabilities",
        path=tmp_path / "synth.json",
        sha256="sha256:" + ("0" * 64),
        size_bytes=128,
        signature_mode="sha256",
        provider="core",
        payload=synth_payload,
    )
    synth_eng = DistilledLinearModel(synth_art)
    # Two occurrences producing "bg:foo_bar_baz" via different underscore splits must NOT double-count!
    dup_bg_text = "foo_bar baz foo bar_baz"
    expected_probs, _ = synth_eng.predict_features(extract_sparse_features(dup_bg_text))
    batch_probs = synth_eng.score_signatures_batch([dup_bg_text])[0]
    assert batch_probs == expected_probs

    # 4. Concurrent threads mutating caches must remain deterministic and race-free
    samples = [f"Remote code execution service_{i}" for i in range(250)]

    def _worker(idx: int) -> Dict[str, float]:
        if idx % 2 == 0:
            return engine.score_signatures_batch(samples)[idx % len(samples)]
        return engine.predict_signature(samples[idx % len(samples)], text=samples[idx % len(samples)], top_k=3)[0]

    with ThreadPoolExecutor(max_workers=8) as pool:
        outs = list(pool.map(_worker, range(64)))
    assert len(outs) == 64
    assert all(o["remote_execution"] >= 0.70 for o in outs)


def test_registry_atomic_write_and_zipped_resource_lifetime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src_art = load_signed_model("aci_v3_core", provider="core")

    # 1. Invalid onnx_path must fail BEFORE writing target JSON or .sig.json
    unpaired_target = tmp_path / "should_not_exist.json"
    with pytest.raises(FileNotFoundError):
        write_signed_model_artifact(unpaired_target, src_art.payload, onnx_path=tmp_path / "missing.onnx")
    assert not unpaired_target.exists()
    assert not Path(f"{unpaired_target}.sig.json").exists()

    # 2. Simulate zipped wheel where os.path.lexists(str(ref)) is False and resources.as_file creates temp files kept open until load finishes
    staged_dir = tmp_path / "wheel_extract"
    staged_dir.mkdir(parents=True, exist_ok=True)
    orig_lexists = os.path.lexists
    exited_before_open = {"model_exited": False}

    @contextlib.contextmanager
    def _fake_as_file(ref_obj):
        name = Path(str(ref_obj)).name
        src_file = src_art.path.parent / name
        dst_file = staged_dir / name
        dst_file.write_bytes(src_file.read_bytes())
        if os.name != "nt":
            os.chmod(dst_file, 0o600)
        try:
            yield dst_file
        finally:
            if name.endswith(".json") and not name.endswith(".sig.json"):
                exited_before_open["model_exited"] = True
            if dst_file.exists():
                dst_file.unlink()

    def _fake_lexists(p: str) -> bool:
        if "vulnparse_pin" in p and "resources/models" in p and p.endswith("aci_v3_core.json"):
            return False
        return orig_lexists(p)

    monkeypatch.setattr(os.path, "lexists", _fake_lexists)
    monkeypatch.setattr(importlib_resources, "as_file", _fake_as_file)
    loaded_zip = load_signed_model("aci_v3_core", provider="core")
    assert loaded_zip.model_id == "aci_v3_core"
    assert loaded_zip.sha256 == src_art.sha256
    assert exited_before_open["model_exited"] is True
    assert not (staged_dir / "aci_v3_core.json").exists()
