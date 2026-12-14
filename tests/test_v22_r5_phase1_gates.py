# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""SSDLC Round 5 Phase 1 Adversarial Gate Tests (`R5-01` .. `R5-06`)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vulnparse_pin.cli import args as cli_args
from vulnparse_pin.cli import commands as cli_commands
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.cli.subcommands import (
    assets_simulate_cmd,
    defer_cmd,
    diff_assumptions,
    diff_cmd,
    ml_cmd,
    surfaces_cmd,
)
from vulnparse_pin.core.assets_context import DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import AppPaths, RunContext, Services
from vulnparse_pin.core.diff_engine import DiffEngine, _evaluate_assumed_state_predicates
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.core.passes.Summary.summary_pass import SummaryPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.core.vex import VexRegistry, load_vex_files
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.ml.aci_model import ACIModel
from vulnparse_pin.ml.distilled import DistilledLinearModel
from vulnparse_pin.ml.pre_kev import EPSSVelocityMetrics, PreKEVModel
from vulnparse_pin.ml.registry import (
    MODEL_HMAC_ENV,
    ModelIntegrityError,
    _read_verified_regular_bytes,
    load_signed_model,
    write_signed_model_artifact,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.ui.app import DeferralModal
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    OccConflictError,
    VppGuiApp,
)
from vulnparse_pin.utils.logger import LoggerWrapper


def _make_ctx(
    tmp_path: Path,
    db: VppDatabase,
    run_id: str,
    *,
    profile: str = "bod-26-04",
    registry: DecisionsRegistry | None = None,
    vex_registry: VexRegistry | None = None,
) -> RunContext:
    logger = LoggerWrapper(log_file=str(tmp_path / f"{run_id}.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    svc = Services(db=db, run_id=run_id, decisions_registry=registry)
    ctx = RunContext(
        paths=AppPaths.resolve(portable=True),
        pfh=pfh,
        logger=logger,
        services=svc,
        db=db,
        run_id=run_id,
        decisions_registry=registry,
    )
    object.__setattr__(ctx, "profile", profile)
    if vex_registry is not None:
        object.__setattr__(ctx, "vex_registry", vex_registry)
    return ctx


# ---------------------------------------------------------------------------
# R5-01: ML Registry ONNX HMAC manifest binding + fstat TOCTOU checks
# ---------------------------------------------------------------------------


def test_r5_01_ml_registry_onnx_hmac_binding_and_fd_toctou(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_aci = load_signed_model("aci_v3_core", provider="core")
    base_pre = load_signed_model("pre_kev_v1_core", provider="core")

    key_bytes = b"r5-01-onnx-hmac-binding-key"
    monkeypatch.setenv(MODEL_HMAC_ENV, key_bytes.decode("utf-8"))

    calls: List[Any] = []

    class _DummySession:
        def __init__(self, model_bytes: Any, providers: Any = None) -> None:
            calls.append((model_bytes, providers))

    monkeypatch.setitem(sys.modules, "onnxruntime", SimpleNamespace(InferenceSession=_DummySession))

    # 1. Valid HMAC-bound ONNX companion loads cleanly and writes onnx_signature
    model_a = tmp_path / "aci_a.json"
    onnx_a = tmp_path / "aci_a.onnx"
    onnx_a.write_bytes(b"ONNX_MODEL_A_BYTES")
    if os.name != "nt":
        os.chmod(onnx_a, 0o600)
    write_signed_model_artifact(model_a, base_aci.payload, hmac_key=key_bytes, onnx_path=onnx_a)
    sig_a_path = Path(f"{model_a}.sig.json")
    sig_a = json.loads(sig_a_path.read_text(encoding="utf-8"))
    assert isinstance(sig_a.get("onnx_signature"), str) and len(sig_a["onnx_signature"]) == 64

    loaded = load_signed_model(model_a, provider="onnx", hmac_key=key_bytes)
    assert loaded.provider == "onnx"
    assert loaded.onnx_sha256 == "sha256:" + hashlib.sha256(b"ONNX_MODEL_A_BYTES").hexdigest()
    assert len(calls) == 1

    # 2. Forging sig_payload["onnx_sha256"] to match tampered .onnx MUST fail closed (both onnx & auto)
    evil_bytes = b"TAMPERED_ONNX_PAYLOAD"
    onnx_a.write_bytes(evil_bytes)
    forged_sig = dict(sig_a)
    forged_sig["onnx_sha256"] = hashlib.sha256(evil_bytes).hexdigest()
    sig_a_path.write_text(json.dumps(forged_sig), encoding="utf-8")
    for prov in ("onnx", "auto"):
        with pytest.raises(ModelIntegrityError, match="ONNX manifest HMAC"):
            load_signed_model(model_a, provider=prov, hmac_key=key_bytes)
    assert len(calls) == 1

    # 3. Stripping onnx_signature while leaving onnx_path/onnx_sha256 MUST fail closed
    stripped_sig = {k: v for k, v in forged_sig.items() if k != "onnx_signature"}
    sig_a_path.write_text(json.dumps(stripped_sig), encoding="utf-8")
    for prov in ("onnx", "auto"):
        with pytest.raises(ModelIntegrityError, match="ONNX manifest HMAC"):
            load_signed_model(model_a, provider=prov, hmac_key=key_bytes)
    assert len(calls) == 1

    # 4. Cross-model replay: pairing model A JSON with model B's valid ONNX + onnx_signature MUST fail closed
    model_b = tmp_path / "pre_b.json"
    onnx_b = tmp_path / "pre_b.onnx"
    onnx_b.write_bytes(b"ONNX_MODEL_B_BYTES")
    if os.name != "nt":
        os.chmod(onnx_b, 0o600)
    write_signed_model_artifact(model_b, base_pre.payload, hmac_key=key_bytes, onnx_path=onnx_b)
    sig_b = json.loads(Path(f"{model_b}.sig.json").read_text(encoding="utf-8"))

    replayed = dict(sig_a)
    replayed["onnx_path"] = sig_b["onnx_path"]
    replayed["onnx_sha256"] = sig_b["onnx_sha256"]
    replayed["onnx_signature"] = sig_b["onnx_signature"]
    sig_a_path.write_text(json.dumps(replayed), encoding="utf-8")
    for prov in ("onnx", "auto"):
        with pytest.raises(ModelIntegrityError, match="ONNX manifest HMAC"):
            load_signed_model(model_a, provider=prov, hmac_key=key_bytes)
    assert len(calls) == 1

    # 5. fstat TOCTOU checks: inode swap and post-open S_IWOTH must fail closed
    probe = tmp_path / "probe.json"
    probe.write_text("{}", encoding="utf-8")
    if os.name != "nt":
        os.chmod(probe, 0o600)

    real_fstat = os.fstat

    def _swapped_inode_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        vals = list(st)
        vals[1] = st.st_ino + 999999  # st_ino mismatch
        return os.stat_result(vals)

    monkeypatch.setattr(os, "fstat", _swapped_inode_fstat)
    with pytest.raises(ModelIntegrityError, match="replaced|TOCTOU|inode|changed"):
        _read_verified_regular_bytes(probe, max_bytes=1024 * 1024, label="probe")

    if os.name != "nt":
        def _world_writable_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            vals = list(st)
            vals[0] = st.st_mode | stat.S_IWOTH
            return os.stat_result(vals)

        monkeypatch.setattr(os, "fstat", _world_writable_fstat)
        with pytest.raises(ModelIntegrityError, match="world-writable"):
            _read_verified_regular_bytes(probe, max_bytes=1024 * 1024, label="probe")


# ---------------------------------------------------------------------------
# R5-02: Mitigated waiver invalidation parity across Triage, VEX, Remediation, Summary, Diff
# ---------------------------------------------------------------------------


def test_r5_02_mitigated_invalidated_vex_remediation_diff_parity(tmp_path: Path) -> None:
    db = VppDatabase(":memory:")
    run_id = "run-mit-inv"
    db.execute(
        "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
        [run_id, "2026-11-24T00:00:00Z", "2.2.0", "bod-26-04"],
    )
    db.execute(
        "INSERT INTO assets (run_id, asset_id, canonical_key, hostname, ip_address, internet_facing, declared_criticality, inventory_status) "
        "VALUES (?, 'a1', 'host:a1', 'app.internal', '10.10.0.5', FALSE, 'high', 'matched')",
        [run_id],
    )
    db.execute(
        "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, title, description, solution, detection_mode, package_purl) "
        "VALUES (?, 'f-mit', 'a1', 'cve_threat', 'CVE-2024-8801', '[\"CVE-2024-8801\"]', 'OpenSSL RCE', 'Remote vuln', 'Upgrade openssl to 3.2.2', 'credentialed_host', 'pkg:deb/debian/openssl@3.0.0')",
        [run_id],
    )
    db.execute("INSERT INTO finding_cves VALUES (?, 'f-mit', 'CVE-2024-8801')", [run_id])
    db.execute(
        "INSERT INTO enrichment_snapshots (run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance, epss_score, epss_percentile, in_kev, verified_exploit) "
        "VALUES (?, 'CVE-2024-8801', 9.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '3.1', 'NVD', 0.45, 0.97, TRUE, TRUE)",
        [run_id],
    )

    registry = DecisionsRegistry.from_dict(
        {
            "version": "v2",
            "decisions": [
                {
                    "id": "DEC-MIT-EXPIRED",
                    "asset_id": "a1",
                    "cve_or_rule_id": "CVE-2024-8801",
                    "status": "mitigated",
                    "rationale": "Temporary WAF rule before KEV listing",
                    "expires_at": "2025-01-01",
                    "assumptions": {"in_kev": False},
                }
            ],
        }
    )
    vex_path = tmp_path / "mit_inv.openvex.json"
    vex_path.write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "@id": "https://example.test/vex/mit-inv",
                "author": "vendor@example.test",
                "timestamp": "2026-11-01T00:00:00Z",
                "statements": [
                    {
                        "vulnerability": {"name": "CVE-2024-8801"},
                        "products": [{"@id": "pkg:deb/debian/openssl@3.0.0"}],
                        "status": "not_affected",
                        "justification": "vulnerable_code_not_in_execute_path",
                        "impact_statement": "Feature disabled at compile time.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    vex_reg = load_vex_files([vex_path])

    ctx = _make_ctx(tmp_path, db=db, run_id=run_id, profile="bod-26-04", registry=registry, vex_registry=vex_reg)
    derived = run_v2_duckdb_pipeline(
        ctx,
        profile="bod-26-04",
        decisions_registry=registry,
        vex_registry=vex_reg,
        now_utc="2026-11-24T00:00:00Z",
    )

    row = db.execute(
        "SELECT decision_status, vex_status, assumed_state_json FROM triage_decisions WHERE run_id = ? AND finding_id = 'f-mit'",
        [run_id],
    ).fetchone()
    assert row is not None
    assert row[0] == "mitigated_invalidated"
    # VEX must NOT be skipped when mitigation is invalidated -> KEV triggers conflict_override
    assert row[1] == "conflict_override"
    assumed = json.loads(row[2])
    assert "expired" in assumed["violated_predicates"]
    assert "kev_flipped" in assumed["violated_predicates"]

    # RemediationPass must surface the invalidated-mitigation finding as active work
    rem_count = db.execute(
        "SELECT COUNT(*) FROM remediation_action_findings WHERE run_id = ? AND finding_id = 'f-mit'",
        [run_id],
    ).fetchone()[0]
    assert rem_count >= 1
    assert derived["Summary@2.0"].data["remediation_priorities"]["invalidated_decisions"] == 1
    db.close()


# ---------------------------------------------------------------------------
# R5-03: Unknown exposure (internet_facing=None) fails closed across Scoring, Triage, Decisions, Diff
# ---------------------------------------------------------------------------


def test_r5_03_shadow_asset_unknown_exposure_fails_closed(tmp_path: Path) -> None:
    # 1. Direct DecisionsRegistry.evaluate & DiffEngine predicate checks fail closed with exposure_unknown
    for expected_facing in (False, True):
        reg = DecisionsRegistry.from_dict(
            {
                "version": "v2",
                "decisions": [
                    {
                        "id": f"DEC-SHADOW-{expected_facing}",
                        "asset_pattern": "*",
                        "cve_or_rule_id": "CVE-2024-7777",
                        "status": "deferred",
                        "rationale": "Pinned exposure assumption",
                        "expires_at": "2028-01-01",
                        "assumptions": {"internet_facing": expected_facing},
                    }
                ],
            }
        )
        ev = reg.evaluate(
            {"asset_id": "a-shadow", "hostname": "rogue.local", "internet_facing": None},
            {"primary_cve": "CVE-2024-7777", "internet_facing": None},
            now_utc="2026-11-24T00:00:00Z",
        )
        assert ev.matched is True
        assert ev.status == "invalidated"
        assert "exposure_unknown" in ev.violated_predicates

        violated, reasons = _evaluate_assumed_state_predicates(
            {"internet_facing": expected_facing},
            target_in_kev=False,
            target_epss=0.01,
            target_epss_pct=0.20,
            target_facing=None,
            target_cvss=5.0,
            now_dt=datetime(2026, 11, 24, tzinfo=timezone.utc),
        )
        assert "exposure_unknown" in violated
        assert any("exposure_unknown" in r for r in reasons)

    # 2. Full ScoringV3Pass -> TriageDecisionPass pipeline preserves None in score_trace and invalidates shadow waiver
    db = VppDatabase(":memory:")
    run_id = "run-shadow-none"
    db.execute(
        "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
        [run_id, "2026-11-24T00:00:00Z", "2.2.0", "bod-26-04"],
    )
    db.execute(
        "INSERT INTO assets (run_id, asset_id, canonical_key, hostname, ip_address, internet_facing, declared_criticality, inventory_status) "
        "VALUES (?, 'a-shadow', 'host:shadow', 'shadow-host.local', '198.51.100.77', NULL, 'medium', 'unmatched_shadow')",
        [run_id],
    )
    db.execute(
        "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, title, detection_mode) "
        "VALUES (?, 'f-shadow', 'a-shadow', 'cve_threat', 'CVE-2024-7777', '[\"CVE-2024-7777\"]', 'Shadow Vuln', 'credentialed_host')",
        [run_id],
    )
    db.execute("INSERT INTO finding_cves VALUES (?, 'f-shadow', 'CVE-2024-7777')", [run_id])
    db.execute(
        "INSERT INTO enrichment_snapshots (run_id, cve_id, cvss_score, cvss_provenance, epss_score, epss_percentile, in_kev) "
        "VALUES (?, 'CVE-2024-7777', 5.5, 'NVD', 0.01, 0.30, FALSE)",
        [run_id],
    )
    reg_false = DecisionsRegistry.from_dict(
        {
            "version": "v2",
            "decisions": [
                {
                    "id": "DEC-ASSUME-INT",
                    "asset_pattern": "*",
                    "cve_or_rule_id": "CVE-2024-7777",
                    "status": "deferred",
                    "rationale": "Assumed internal only",
                    "expires_at": "2028-01-01",
                    "assumptions": {"internet_facing": False},
                }
            ],
        }
    )
    ctx = _make_ctx(tmp_path, db=db, run_id=run_id, profile="bod-26-04", registry=reg_false)
    run_v2_duckdb_pipeline(ctx, profile="bod-26-04", decisions_registry=reg_false, now_utc="2026-11-24T00:00:00Z")

    trace_raw = db.execute("SELECT score_trace_json FROM scores WHERE run_id = ? AND finding_id = 'f-shadow'", [run_id]).fetchone()[0]
    trace = json.loads(trace_raw)
    assert trace.get("internet_facing") is None

    td_row = db.execute(
        "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = ? AND finding_id = 'f-shadow'",
        [run_id],
    ).fetchone()
    assert td_row[0] == "deferred_invalidated"
    assert "exposure_unknown" in json.loads(td_row[1])["violated_predicates"]

    # 3. TUI DeferralModal._smart_default_assumptions must not inject internet_facing=False when unknown
    smart = DeferralModal._smart_default_assumptions(
        SimpleNamespace(_finding={"internet_facing": None, "score_trace": {"internet_facing": None}, "in_kev": False})
    )
    assert "internet_facing" not in smart
    db.close()


# ---------------------------------------------------------------------------
# R5-04: DistilledLinearModel cache isolation, delimiter collision immunity, deep-copy safety
# ---------------------------------------------------------------------------


def test_r5_04_distilled_cache_isolation_and_immutability() -> None:
    aci_model = ACIModel.load("aci_v3_core", provider="core")
    engine = aci_model.engine

    # 1. Identical signature_key with distinct text / numeric_features / structured_tokens MUST NOT collide
    p1, a1 = engine.predict_signature(
        "shared-key",
        text="remote code execution unauthenticated exploit",
        numeric_features={"has_exploit": 1.0, "remote_port": 1.0},
        structured_tokens=("cwe-94",),
        top_k=3,
        include_attributions=True,
    )
    p2, a2 = engine.predict_signature(
        "shared-key",
        text="documentation typo benign informational notice",
        numeric_features={},
        structured_tokens=(),
        top_k=3,
        include_attributions=True,
    )
    assert p1 != p2

    # 2. predict_signature with custom numeric/structured features MUST NOT pollute _prob_cache['shared-key']
    assert "shared-key" not in engine._prob_cache
    batch_res = engine.score_signatures_batch(["shared-key"], top_k=3)
    assert batch_res[0] != p1

    # 3. Mutating returned probs & attributions MUST NOT poison internal caches
    p1_orig = dict(p1)
    p1["remote_execution"] = -999.0
    if a1:
        first_label = next(iter(a1))
        if a1[first_label]:
            a1[first_label][0]["feature"] = "POISONED"

    p1_again, a1_again = engine.predict_signature(
        "shared-key",
        text="remote code execution unauthenticated exploit",
        numeric_features={"has_exploit": 1.0, "remote_port": 1.0},
        structured_tokens=("cwe-94",),
        top_k=3,
        include_attributions=True,
    )
    assert p1_again["remote_execution"] == p1_orig["remote_execution"]
    if a1_again:
        first_label = next(iter(a1_again))
        if a1_again[first_label]:
            assert a1_again[first_label][0]["feature"] != "POISONED"

    # 4. PreKEVModel attribution mutation immutability + delimiter spoofing isolation
    pre_model = PreKEVModel.load("pre_kev_v1_core", provider="core")
    vel = EPSSVelocityMetrics(
        epss_score=0.5,
        epss_percentile=0.95,
        epss_delta_7d=0.2,
        epss_delta_30d=0.4,
        epss_slope=0.05,
        observation_count=10,
        latest_date="2026-11-24",
    )
    pred_a = pre_model.predict_cve(
        velocity=vel,
        in_kev=False,
        cvss_score=9.8,
        verified_exploit=True,
        heuristic_exploit=True,
        text="remote|code|execution,exploit",
    )
    if pred_a.attributions:
        orig_feat = pred_a.attributions[0].get("feature")
        pred_a.attributions[0]["feature"] = "MUTATED_BY_CALLER"
        pred_b = pre_model.predict_cve(
            velocity=vel,
            in_kev=False,
            cvss_score=9.8,
            verified_exploit=True,
            heuristic_exploit=True,
            text="remote|code|execution,exploit",
        )
        assert pred_b.attributions[0].get("feature") == orig_feat


# ---------------------------------------------------------------------------
# R5-05: Empty / whitespace / None / NUL CLI path rejection (zero CWD mutation)
# ---------------------------------------------------------------------------


def test_r5_05_empty_whitespace_nul_cli_paths_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)

    # 1. argparse parser rejects empty/whitespace/NUL paths with SystemExit(2)
    for bad in ("", "   ", "bad\x00path"):
        with pytest.raises(SystemExit) as exc_info:
            cli_args.get_args(
                [
                    "defer",
                    "--decisions",
                    bad,
                    "--asset",
                    "*",
                    "--id",
                    "CVE-2024-0001",
                    "--owner",
                    "secops@example.test",
                    "--status",
                    "deferred",
                    "--rationale",
                    "test",
                ]
            )
        assert exc_info.value.code == 2

    # 2. Direct run_defer_command invocation rejects None / "" / "   " / NUL fail-closed with exit_code=2
    for bad in (None, "", "   ", "bad\x00path"):
        ns = SimpleNamespace(
            db=None,
            run_id=None,
            decisions=bad,
            assets=None,
            decision_id=None,
            asset_id=None,
            asset_pattern="*",
            cve_or_rule_id="CVE-2024-0001",
            status="deferred",
            rationale="test rationale",
            owner="secops@example.test",
            expires_at=None,
            in_kev=None,
            max_epss=None,
            max_epss_percentile=None,
            internet_facing=None,
            max_cvss=None,
            output_fragment=None,
            fragment_dir=None,
            expected_sha256=None,
            portable=False,
            config=None,
            log_file=None,
            log_level="ERROR",
            debug_path_policy=False,
        )
        with pytest.raises(VppError) as exc:
            defer_cmd.run_defer_command(ns)
        assert exc.value.exit_code == 2

    assert not (tmp_path / ".vpp.lock").exists()
    assert list(tmp_path.glob("*.yaml")) == []
    assert list(tmp_path.glob("*.yml")) == []

    # 3. Direct helper validation rejects whitespace & NUL across sibling subcommands
    for mod in (surfaces_cmd, diff_cmd, assets_simulate_cmd, ml_cmd):
        val_fn = getattr(mod, "_validate_cli_path")
        for bad in ("", "   ", "\t\n", "a\x00b"):
            with pytest.raises(VppError) as exc:
                val_fn(bad, "--test-flag")
            assert exc.value.exit_code == 2


# ---------------------------------------------------------------------------
# R5-06: Uncreated *.d overlay authorization without pre-OCC disk mutation
# ---------------------------------------------------------------------------


def test_r5_06_uncreated_dot_d_overlay_authorization_and_occ(tmp_path: Path) -> None:
    db_path = tmp_path / "gui_r5.vpp.db"
    with VppDatabase(db_path) as db:
        db.execute(
            "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES ('run-1', '2026-11-24T00:00:00Z', '2.2.0', 'bod-26-04')"
        )
        db.execute(
            "INSERT INTO assets (run_id, asset_id, canonical_key, hostname, ip_address, internet_facing, inventory_status) "
            "VALUES ('run-1', 'aid_shadow', 'host:shadow', 'rogue-01.local', '10.99.0.5', NULL, 'unmatched_shadow')"
        )
        db.execute(
            "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, title, detection_mode) "
            "VALUES ('run-1', 'f1', 'aid_shadow', 'cve_threat', 'CVE-2024-5001', '[\"CVE-2024-5001\"]', 'Test', 'credentialed_host')"
        )
        db.execute("INSERT INTO finding_cves VALUES ('run-1', 'f1', 'CVE-2024-5001')")
        db.execute(
            "INSERT INTO enrichment_snapshots (run_id, cve_id, cvss_score, cvss_provenance, epss_score, epss_percentile, in_kev) "
            "VALUES ('run-1', 'CVE-2024-5001', 6.5, 'NVD', 0.02, 0.5, FALSE)"
        )

    uncreated_dec_dir = tmp_path / "decisions.d"
    uncreated_assets_dir = tmp_path / "assets.d"
    assert not uncreated_dec_dir.exists()
    assert not uncreated_assets_dir.exists()

    cfg = GuiServerConfig(
        db_path=db_path,
        decisions_path=uncreated_dec_dir,
        assets_path=uncreated_assets_dir,
        allow_write=True,
        workspace_root=tmp_path,
        portable=True,
    )

    app = VppGuiApp(cfg)

    # 1. Pre-OCC mismatch on uncreated decisions.d / assets.d MUST fail with OccConflictError AND NOT create dirs on disk
    stale_sha = "a" * 64
    with pytest.raises(OccConflictError):
        app._handle_propose_deferral(
            {
                "run_id": "run-1",
                "asset_pattern": "*rogue-01.local*",
                "cve_or_rule_id": "CVE-2024-5001",
                "status": "deferred",
                "rationale": "Scheduled patch",
                "owner": "secops@example.test",
                "expires_at": "2028-06-01",
                "assumptions": {"in_kev": False},
                "expected_decisions_sha256": stale_sha,
            },
        )
    assert not uncreated_dec_dir.exists()

    with pytest.raises(OccConflictError):
        app._handle_promote_shadow_asset(
            {
                "run_id": "run-1",
                "asset_id": "aid_shadow",
                "criticality": "high",
                "internet_facing": False,
                "owner": "secops@example.test",
                "expected_assets_sha256": stale_sha,
            },
        )
    assert not uncreated_assets_dir.exists()

    # 2. Without stale OCC token, both uncreated *.d overlay dirs authorize and persist cleanly
    dec_res = app._handle_propose_deferral(
        {
            "run_id": "run-1",
            "asset_pattern": "*rogue-01.local*",
            "cve_or_rule_id": "CVE-2024-5001",
            "status": "deferred",
            "rationale": "Scheduled patch window",
            "owner": "secops@example.test",
            "expires_at": "2028-06-01",
            "assumptions": {"in_kev": False},
        },
    )
    assert uncreated_dec_dir.is_dir()
    assert dec_res.get("decision", {}).get("cve_or_rule_id") == "CVE-2024-5001"

    asset_res = app._handle_promote_shadow_asset(
        {
            "run_id": "run-1",
            "asset_id": "aid_shadow",
            "criticality": "high",
            "internet_facing": False,
            "owner": "secops@example.test",
        },
    )
    assert uncreated_assets_dir.is_dir()
    assert asset_res.get("rule", {}).get("owner") == "secops@example.test"

    # 3. Existing regular file named evil.d must be routed as regular file (never misclassified as overlay dir)
    evil_file = tmp_path / "evil.d"
    evil_file.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    assert surfaces_cmd._is_overlay_dir_root(evil_file) is False
    assert surfaces_cmd._is_overlay_dir_root(tmp_path / "fresh_overlay.d") is True
