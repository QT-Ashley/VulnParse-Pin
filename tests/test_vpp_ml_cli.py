# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit & adversarial tests for ML API surface, RunManifest ml_governance sealing, and CLI scan/verify integration."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from vulnparse_pin.main import main as cli_main
from vulnparse_pin.core.classes.dataclass import AppPaths, RunContext, Services
from vulnparse_pin.core.passes.ACI.aci_pass import ACIV3Pass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.ml import (
    ACI_ML_LABELS,
    calibrate_ml_model,
    evaluate_ml_corpus,
    get_ml_status,
    load_signed_model,
    resolve_effective_ml_mode,
    train_ml_model,
    write_signed_model_artifact,
)
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.runmanifest import (
    _compute_manifest_digest,
    build_runmanifest,
    build_runmanifest_from_db,
    verify_runmanifest,
    verify_runmanifest_integrity,
)
from vulnparse_pin.utils.schema_validate import validate_runmanifest_schema


def _write_minimal_sarif(path: Path) -> None:
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TestScanner",
                        "rules": [
                            {
                                "id": "rule-rce-01",
                                "shortDescription": {"text": "Remote Code Execution"},
                                "properties": {"tags": ["security", "rce", "CWE-94"], "security-severity": "9.8"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "rule-rce-01",
                        "level": "error",
                        "message": {
                            "text": "Unauthenticated remote code execution via unsafe deserialization on web-01."
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/handler.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    path.write_text(json.dumps(sarif), encoding="utf-8")


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & Public ML Package Exports
# ------------------------------------------------------------------


def test_ml_package_exports_status_and_mode_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    assert resolve_effective_ml_mode() == "shadow"
    assert resolve_effective_ml_mode({"ml": {"mode": "active"}}) == "active"
    assert resolve_effective_ml_mode({"ml": {"mode": "off"}}) == "off"

    monkeypatch.setenv("VP_ML_MODE", "active")
    assert resolve_effective_ml_mode({"ml": {"mode": "shadow"}}) == "active"
    monkeypatch.delenv("VP_ML_MODE", raising=False)

    status = get_ml_status()
    assert status["ml_mode"] == "shadow"
    assert status["enabled"] is True
    assert status["provider_effective"] in {"core", "onnx"}
    assert status["models"]["aci"]["signature_valid"] is True
    assert status["models"]["pre_kev"]["signature_valid"] is True
    assert status["models"]["aci"]["size_bytes"] < 200 * 1024
    assert status["models"]["pre_kev"]["size_bytes"] < 200 * 1024


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Benchmark Scorecard & Training CLI)
# ------------------------------------------------------------------


def test_benchmark_scorecard_and_reproducible_training(tmp_path: Path) -> None:
    from benchmarks.ml.train_models import _make_aci_corpus, _make_pre_kev_corpus

    scorecard_path = Path(__file__).resolve().parents[1] / "benchmarks" / "ml" / "scorecard.json"
    assert scorecard_path.is_file()
    scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
    assert scorecard["models"]["aci_v3_core"]["macro_roc_auc"] >= 0.90
    assert scorecard["models"]["aci_v3_core"]["macro_pr_auc"] >= 0.90
    assert scorecard["models"]["aci_v3_core"]["macro_ece"] <= 0.10
    assert scorecard["models"]["pre_kev_v1_core"]["roc_auc"] >= 0.90
    assert scorecard["models"]["pre_kev_v1_core"]["pr_auc"] >= 0.90

    aci_eval = _make_aci_corpus(seed=20262, count=85)
    pk_eval = _make_pre_kev_corpus(seed=20264, count=80)
    res_aci = evaluate_ml_corpus(aci_eval, model="aci", provider="core")
    res_pk = evaluate_ml_corpus(pk_eval, model="pre_kev", provider="core")
    assert res_aci["macro_roc_auc"] >= 0.90
    assert res_pk["roc_auc"] >= 0.90

    # Pure-Python training + calibration works standalone without sklearn
    out_pk = tmp_path / "pk_local.json"
    trained = train_ml_model(pk_eval, task="pre_kev_breakout", backend="pure_python", output_path=out_pk)
    assert out_pk.is_file()
    assert trained["train_samples"] > 0
    cal = calibrate_ml_model(out_pk, pk_eval, output_path=out_pk)
    assert cal["metrics_by_label"]["pre_kev"]["roc_auc"] >= 0.85


# ------------------------------------------------------------------
# Pillar 3: Cross-Component CLI Scan + RunManifest ml_governance Sealing
# ------------------------------------------------------------------


def test_cli_scan_and_verify_with_ml_governance_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    _write_minimal_sarif(sarif_path)
    db_path = tmp_path / "vpp.db"
    rm_path = tmp_path / "runmanifest.json"
    out_json = tmp_path / "out.json"

    rc = cli_main(
        [
            "scan",
            "--portable",
            "--offline",
            "--no-kev",
            "--no-epss",
            "--no-nvd",
            "--no-exploit",
            "--db",
            str(db_path),
            "--output",
            str(out_json),
            "--output-runmanifest",
            str(rm_path),
            str(sarif_path),
        ]
    )
    assert rc == 0
    assert rm_path.is_file()

    manifest = json.loads(rm_path.read_text(encoding="utf-8"))
    validate_runmanifest_schema(manifest)
    assert "ml_governance" in manifest
    gov = manifest["ml_governance"]
    assert gov["ml_mode"] == "shadow"
    assert gov["provider"] in {"auto", "core", "onnx"}
    assert "aci_v3_core" in gov["model_ids"]
    assert gov["model_hashes"]["aci_v3_core"].startswith("sha256:")

    # Verify CLI `vpp verify` succeeds
    assert cli_main(["verify", "--portable", str(rm_path)]) == 0

    # Verify CLI `--ml-mode active` propagates cleanly to scoring & RunManifest
    rm_active_path = tmp_path / "runmanifest_active.json"
    out_active_json = tmp_path / "out_active.json"
    rc_active = cli_main(
        [
            "scan",
            "--portable",
            "--offline",
            "--no-kev",
            "--no-epss",
            "--no-nvd",
            "--no-exploit",
            "--ml-mode",
            "active",
            "--db",
            str(db_path),
            "--output",
            str(out_active_json),
            "--output-runmanifest",
            str(rm_active_path),
            str(sarif_path),
        ]
    )
    assert rc_active == 0
    manifest_active = json.loads(rm_active_path.read_text(encoding="utf-8"))
    validate_runmanifest_schema(manifest_active)
    assert manifest_active["ml_governance"]["ml_mode"] == "active"
    assert cli_main(["verify", "--portable", str(rm_active_path)]) == 0

    # Verify CLI `--ml-mode off` propagates cleanly and leaves model_ids empty
    rm_off_path = tmp_path / "runmanifest_off.json"
    out_off_json = tmp_path / "out_off.json"
    rc_off = cli_main(
        [
            "scan",
            "--portable",
            "--offline",
            "--no-kev",
            "--no-epss",
            "--no-nvd",
            "--no-exploit",
            "--ml-mode",
            "off",
            "--db",
            str(db_path),
            "--output",
            str(out_off_json),
            "--output-runmanifest",
            str(rm_off_path),
            str(sarif_path),
        ]
    )
    assert rc_off == 0
    manifest_off = json.loads(rm_off_path.read_text(encoding="utf-8"))
    validate_runmanifest_schema(manifest_off)
    assert manifest_off["ml_governance"]["ml_mode"] == "off"
    assert manifest_off["ml_governance"]["model_ids"] == []
    assert cli_main(["verify", "--portable", str(rm_off_path)]) == 0


# ------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (RunManifest ml_governance Tampering)
# ------------------------------------------------------------------


def test_runmanifest_ml_governance_tamper_detection() -> None:
    db = VppDatabase(":memory:")
    ensure_run(db, "rm-ml-test", created_at_utc="2026-11-30T00:00:00Z")
    manifest = build_runmanifest_from_db(db, "rm-ml-test")
    verify_runmanifest(manifest)

    # 1. Tamper model_hashes without updating manifest_digest -> digest mismatch
    t1 = deepcopy(manifest)
    first_id = t1["ml_governance"]["model_ids"][0]
    t1["ml_governance"]["model_hashes"][first_id] = "sha256:" + ("f" * 64)
    with pytest.raises(ValueError, match="manifest_digest mismatch"):
        verify_runmanifest_integrity(t1)

    # 2. Tamper model_ids / model_hashes mismatch even with recomputed digest -> consistency error!
    t2 = deepcopy(manifest)
    t2["ml_governance"]["model_ids"].append("rogue_model")
    t2["verification"]["manifest_digest"] = _compute_manifest_digest(t2)
    with pytest.raises(ValueError, match="keys mismatch"):
        verify_runmanifest_integrity(t2)

    # 3. ml_mode='off' with non-empty model_ids -> consistency error!
    t3 = deepcopy(manifest)
    t3["ml_governance"]["ml_mode"] = "off"
    t3["verification"]["manifest_digest"] = _compute_manifest_digest(t3)
    with pytest.raises(ValueError, match="must be empty when ml_mode='off'"):
        verify_runmanifest_integrity(t3)

    # 4. Invalid sha256 format -> consistency error!
    t4 = deepcopy(manifest)
    t4["ml_governance"]["model_hashes"][first_id] = "md5:deadbeef"
    t4["verification"]["manifest_digest"] = _compute_manifest_digest(t4)
    with pytest.raises(ValueError, match="invalid SHA-256 digest"):
        verify_runmanifest_integrity(t4)

    # 5. Direct build_runmanifest also seals ml_governance cleanly
    manifest_v1 = build_runmanifest(
        ctx=type("C", (), {"paths": type("P", (), {"config_dir": "."})(), "services": None})(),
        _args=None,
        scan_result=None,
        sources={"kev": False, "epss": False, "nvd": False, "exploitdb": False, "stats": {}},
        scanner_input=Path("nonexistent.xml"),
    )
    assert "ml_governance" in manifest_v1
    verify_runmanifest_integrity(manifest_v1)
    db.close()


def test_runmanifest_seals_custom_aci_model_and_fails_closed_on_unresolved(tmp_path: Path) -> None:
    base_art = load_signed_model("aci_v3_core", provider="core")
    custom_payload = deepcopy(base_art.payload)
    custom_payload["model_id"] = "custom_signed_aci_v9"
    custom_path = tmp_path / "custom_signed_aci_v9.json"
    write_signed_model_artifact(custom_path, custom_payload)
    custom_art = load_signed_model(custom_path, provider="core")

    db = VppDatabase(":memory:")
    ensure_run(db, "r-custom-ml")
    db.execute(
        "INSERT INTO assets (run_id, asset_id, canonical_key, internet_facing, declared_criticality, inventory_status) "
        "VALUES ('r-custom-ml', 'a1', 'host:a1', TRUE, 'high', 'matched')"
    )
    db.execute(
        "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, cwes_json, title, description, scanner_severity, scanner_cvss_score, detection_mode, tags_json) "
        "VALUES ('r-custom-ml', 'f1', 'a1', 'exposure_weakness', '[\"CWE-94\"]', 'Remote code execution', 'Allows unauthenticated remote code execution', 'High', 7.5, 'active_dast', '[\"rce\"]')"
    )

    logger = LoggerWrapper(log_file=str(tmp_path / "custom_ml.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    ctx = RunContext(
        logger=logger,
        paths=AppPaths(
            portable=True,
            base_dir=tmp_path,
            config_dir=tmp_path / "cfg",
            data_dir=tmp_path / "data",
            cache_dir=tmp_path / "cache",
            log_dir=tmp_path / "logs",
            output_dir=tmp_path / "out",
            nvd_dir=tmp_path / "cache" / "nvd",
            nvd_feeds_dir=tmp_path / "cache" / "nvd_feeds",
            kev_dir=tmp_path / "cache" / "kev",
            epss_dir=tmp_path / "cache" / "epss",
            exploitdb_dir=tmp_path / "cache" / "exploitdb",
        ),
        pfh=pfh,
        services=Services(
            db=db,
            run_id="r-custom-ml",
            global_config={
                "ml": {
                    "mode": "shadow",
                    "provider": "core",
                    "aci_model_path": str(custom_path),
                }
            },
        ),
    )

    ACIV3Pass().run(ctx)
    ScoringV3Pass().run(ctx)

    manifest = build_runmanifest_from_db(db, "r-custom-ml")
    verify_runmanifest_integrity(manifest)
    gov = manifest["ml_governance"]
    assert "custom_signed_aci_v9" in gov["model_ids"]
    assert gov["model_hashes"]["custom_signed_aci_v9"] == custom_art.sha256

    # Fail-closed check: rogue unverified model_id in aci_signals without digest must NOT be silently dropped
    db.execute(
        "INSERT INTO aci_signals (run_id, finding_id, asset_id, ml_capabilities_json, ml_attributions_json, ml_confidence, ml_model_id) "
        "VALUES ('r-custom-ml', 'f-rogue', 'a1', '{}', '[]', 0.5, 'rogue_unverified_model')"
    )
    with pytest.raises(ValueError, match="rogue_unverified_model"):
        build_runmanifest_from_db(db, "r-custom-ml")
    db.close()
