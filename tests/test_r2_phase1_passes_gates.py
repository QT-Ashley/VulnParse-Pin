# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 2 Phase 1.4 adversarial gate tests for Scoring, Triage, and Remediation passes.

Covers findings R2B-004, R2B-010, R2B-011, and R2B-012.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Optional

import pytest

from vulnparse_pin.core.assets_context import DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import (
    AppPaths,
    Asset,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
)
from vulnparse_pin.core.classes.pass_classes import DerivedPassResult, PassMeta
from vulnparse_pin.core.classes.scoring_pol import ScoringPolicyV1
from vulnparse_pin.core.passes.Remediation.remediation_pass import (
    RemediationPass,
    _safe_float as rem_safe_float,
    _safe_int as rem_safe_int,
)
from vulnparse_pin.core.passes.Scoring.scoringPass import (
    ScoringPass,
    ScoringV3Pass,
    _epss_v5_points,
    _score_components_from_policy,
)
from vulnparse_pin.core.passes.Triage.triage_pass import (
    TriageDecisionPass,
    _compute_ssvc_inputs,
    _norm_float,
    _norm_prob,
)
from vulnparse_pin.core.passes.types import ACIFindingSemantic
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.storage.db import VppDatabase


def _make_ctx(
    tmp_path: Path,
    *,
    db: Optional[VppDatabase] = None,
    run_id: Optional[str] = None,
    profile: Optional[str] = None,
    registry: Optional[DecisionsRegistry] = None,
    global_config: Optional[Dict[str, Any]] = None,
) -> RunContext:
    logger = SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        error=lambda *a, **k: None,
        print_info=lambda *a, **k: None,
        print_success=lambda *a, **k: None,
        print_warning=lambda *a, **k: None,
    )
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
        decisions_registry=registry,
        global_config=global_config or {},
    )
    ctx = RunContext(
        paths=AppPaths.resolve(portable=True),
        pfh=pfh,
        logger=logger,
        services=svc,
        db=db,
        run_id=run_id,
        decisions_registry=registry,
    )
    if profile is not None:
        object.__setattr__(ctx, "profile", profile)
    return ctx


def _make_scan(asset: Asset) -> ScanResult:
    return ScanResult(
        scan_metadata=ScanMetaData(
            source="nuclei",
            scan_date=datetime(2026, 12, 8, 0, 0, 0, tzinfo=timezone.utc),
            asset_count=1,
            vulnerability_count=len(asset.findings),
            source_file="in-memory.json",
        ),
        assets=[asset],
    )


def _zero_max_raw_policy(max_raw_risk: float = 0.0) -> ScoringPolicyV1:
    return ScoringPolicyV1(
        epss_scale=5.0,
        epss_min=0.0,
        epss_max=1.0,
        kev_evd=4.5,
        exploit_evd=2.0,
        band_critical=12.8,
        band_high=9.6,
        band_medium=6.4,
        band_low=3.2,
        asset_aggregation="max",
        w_epss_high=1.2,
        w_epss_medium=1.0,
        w_kev=1.0,
        w_exploit=1.0,
        max_raw_risk=max_raw_risk,
        max_op_risk=10.0,
    )


def test_scoring_rejects_nan_ml_caps_and_excludes_negated_false_positive_from_uplift(
    tmp_path: Path,
) -> None:
    """R2B-004: Reject bool/NaN/Inf ML capability probabilities and exclude negated_false_positive."""
    ml_pol = SimpleNamespace(mode="active", max_aci_uplift=1.25)

    # 1. Non-finite (NaN, Inf, -Inf) and bool values in ml_capabilities JSON must be rejected.
    uplift_bad, payload_bad = ScoringV3Pass._evaluate_ml_aci_overlay(
        ml_pol,
        ml_caps_json=(
            '{"remote_execution": NaN, "sql_injection": Infinity, '
            '"auth_bypass": -Infinity, "ssrf": true, "command_execution": false}'
        ),
        ml_attr_json="[]",
        ml_confidence=None,
        ml_model_id="aci_v3_core",
    )
    assert uplift_bad == 0.0
    assert payload_bad["applied_uplift"] == 0.0
    assert payload_bad["ml_capabilities"] == {}
    assert payload_bad["ml_confidence"] is None

    # 2. Mixed valid + invalid entries retain only finite non-bool entries.
    uplift_mixed, payload_mixed = ScoringV3Pass._evaluate_ml_aci_overlay(
        ml_pol,
        ml_caps_json='{"remote_execution": 0.90, "sql_injection": NaN, "auth_bypass": true, "ssrf": Infinity}',
        ml_attr_json="[]",
        ml_confidence=None,
        ml_model_id="aci_v3_core",
    )
    assert payload_mixed["ml_capabilities"] == {"remote_execution": pytest.approx(0.90)}
    assert 0.0 < uplift_mixed <= 1.25
    assert payload_mixed["ml_confidence"] == pytest.approx(0.90)

    # 3. Corrupted negated_false_positive (NaN/bool/Inf) must fail closed on uplift.
    for bad_neg in ("NaN", "Infinity", "-Infinity", "true", "false"):
        uplift_corrupt, payload_corrupt = ScoringV3Pass._evaluate_ml_aci_overlay(
            ml_pol,
            ml_caps_json=f'{{"negated_false_positive": {bad_neg}, "remote_execution": 0.95}}',
            ml_attr_json="[]",
            ml_confidence=None,
            ml_model_id="aci_v3_core",
        )
        assert uplift_corrupt == 0.0
        assert payload_corrupt["applied_uplift"] == 0.0
        assert payload_corrupt["negated_guarded"] is True
        assert "negated_false_positive" not in payload_corrupt["ml_capabilities"]

    # 4. High negated_false_positive must never yield uplift or inflate fallback confidence.
    uplift_neg, payload_neg = ScoringV3Pass._evaluate_ml_aci_overlay(
        ml_pol,
        ml_caps_json='{"negated_false_positive": 0.99, "remote_execution": 0.05}',
        ml_attr_json="[]",
        ml_confidence=None,
        ml_model_id="aci_v3_core",
    )
    assert uplift_neg == 0.0
    assert payload_neg["applied_uplift"] == 0.0
    assert payload_neg["negated_guarded"] is True
    assert payload_neg["ml_confidence"] == pytest.approx(0.05)

    # 5. Only negated_false_positive with None / NaN / bool ml_confidence excludes negated prob.
    for bad_conf in (None, float("nan"), float("inf"), True, False):
        uplift_only_neg, payload_only_neg = ScoringV3Pass._evaluate_ml_aci_overlay(
            ml_pol,
            ml_caps_json='{"negated_false_positive": 0.99}',
            ml_attr_json="[]",
            ml_confidence=bad_conf,  # type: ignore[arg-type]
            ml_model_id="aci_v3_core",
        )
        assert uplift_only_neg == 0.0
        assert payload_only_neg["negated_guarded"] is True
        assert payload_only_neg["ml_confidence"] == pytest.approx(0.0)

    # 6. End-to-end ScanResult run with derived ACI@3.0 ML capabilities guarantees strict JSON
    #    (no NaN/Inf leakage) and zero uplift for negated / NaN capability payloads.
    f_neg = Finding(
        finding_id="f-neg-ml",
        vuln_id="VULN-NEG-ML",
        title="Not vulnerable to RCE",
        description="Patched service; false positive.",
        severity="Medium",
        cves=[],
        cvss_score=5.0,
        asset_id="asset-ml",
    )
    f_nan = Finding(
        finding_id="f-nan-ml",
        vuln_id="VULN-NAN-ML",
        title="Malformed ML capabilities",
        description="Check NaN/Inf/bool rejection.",
        severity="Medium",
        cves=[],
        cvss_score=5.0,
        asset_id="asset-ml",
    )
    asset = Asset(
        hostname="ml-host.local",
        ip_address="10.0.0.5",
        findings=[f_neg, f_nan],
        asset_id="asset-ml",
    )
    scan = _make_scan(asset)
    aci_meta = PassMeta(name="ACI", version="3.0", created_at_utc="2026-12-08T00:00:00Z")
    scan.derived = scan.derived.put(
        DerivedPassResult(
            meta=aci_meta,
            data={
                "finding_semantics": {
                    "f-neg-ml": {
                        "capabilities": [],
                        "chain_candidates": [],
                        "ml_capabilities": {"negated_false_positive": 0.99, "remote_execution": 0.05},
                        "ml_confidence": None,
                        "ml_model_id": "aci_v3_core",
                    },
                    "f-nan-ml": {
                        "capabilities": [],
                        "chain_candidates": [],
                        "ml_capabilities_json": '{"remote_execution": NaN, "sql_injection": Infinity, "ssrf": true}',
                        "ml_confidence": float("nan"),
                        "ml_model_id": "aci_v3_core",
                    },
                }
            },
        )
    )
    ctx = _make_ctx(
        tmp_path,
        global_config={"ml": {"mode": "active", "provider": "core", "max_aci_uplift": 1.25}},
    )
    res = ScoringV3Pass().run(ctx, scan)
    sf_neg = res.data["scored_findings"]["f-neg-ml"]
    sf_nan = res.data["scored_findings"]["f-nan-ml"]
    assert sf_neg["score_trace"]["ml_aci"]["applied_uplift"] == 0.0
    assert sf_neg["score_trace"]["ml_aci"]["ml_confidence"] == pytest.approx(0.05)
    assert sf_nan["score_trace"]["ml_aci"]["applied_uplift"] == 0.0
    assert sf_nan["score_trace"]["ml_aci"]["ml_capabilities"] == {}
    assert sf_nan["score_trace"]["ml_aci"]["ml_confidence"] is None
    # Ensure strict JSON serialization (no NaN/Inf leaked into trace)
    json.dumps(sf_neg["score_trace"], allow_nan=False)
    json.dumps(sf_nan["score_trace"], allow_nan=False)


def test_triage_ssvc_strips_aci_evidence_prefixes_and_rejects_bool_probs(tmp_path: Path) -> None:
    """R2B-010: Strip signal:/capability:/chain: prefixes, support ACI@3.0, reject bool/non-finite."""
    # 1. _norm_prob and _norm_float reject bool and non-finite floats.
    for bad in (True, False, float("nan"), float("inf"), float("-inf"), "NaN", "Infinity"):
        assert _norm_prob(bad) == 0.0
        assert _norm_float(bad) == 0.0
    assert _norm_float(True, default=0.70) == pytest.approx(0.70)
    assert _norm_float(float("nan"), default=0.70) == pytest.approx(0.70)
    assert _norm_prob(0.25) == pytest.approx(0.25)
    assert _norm_prob(95.0) == pytest.approx(0.95)

    # 2. _compute_ssvc_inputs strips signal:, capability:, and chain: prefixes.
    for prefixed_tok in ("signal:rce", "signal:default-login", "SIGNAL:Default-Login", "chain:rce"):
        ssvc = _compute_ssvc_inputs(
            internet_facing=True,
            in_kev=False,
            verified_exploit=False,
            epss=0.0,
            epss_pct=0.0,
            scoring_track="exposure_weakness",
            signal_reliability=0.95,
            cvss_vector=None,
            cvss_version=None,
            aci_capabilities=(),
            matched_tokens=(prefixed_tok,),
        )
        assert ssvc["exploitation"] == "active", f"Failed for {prefixed_tok}"
        assert ssvc["automatable"] is True, f"Failed for {prefixed_tok}"

    ssvc_cap = _compute_ssvc_inputs(
        internet_facing=True,
        in_kev=False,
        verified_exploit=False,
        epss=0.0,
        epss_pct=0.0,
        scoring_track="exposure_weakness",
        signal_reliability=0.95,
        cvss_vector=None,
        cvss_version=None,
        aci_capabilities=(),
        matched_tokens=("capability:remote_execution",),
    )
    assert ssvc_cap["exploitation"] == "active"
    assert ssvc_cap["automatable"] is True
    assert ssvc_cap["technical_impact"] == "total"

    # 3. ScanResult mode reads ACI@3.0 finding_semantics (including ACIFindingSemantic objects),
    #    strips signal: prefixes, and rejects bool epss/cvss without masking DecisionsRegistry fail-close.
    f_dast = Finding(
        finding_id="f-dast-prefix",
        vuln_id="VULN-DAST-PREFIX",
        title="Admin Panel Default Credentials",
        description="Exposed admin login",
        severity="High",
        cves=[],
        cvss_score=7.5,
        asset_id="a-pub",
    )
    f_bool = Finding(
        finding_id="f-bool-prob",
        vuln_id="VULN-BOOL-PROB",
        title="Bool EPSS Guard",
        description="Malformed boolean trace fields",
        severity="Low",
        cves=["CVE-2026-1111"],
        asset_id="a-pub",
    )
    asset = Asset(
        hostname="edge.example.test",
        ip_address="203.0.113.5",
        findings=[f_dast, f_bool],
        asset_id="a-pub",
    )
    object.__setattr__(asset, "internet_facing", True)
    scan = _make_scan(asset)

    scan.derived = scan.derived.put(
        DerivedPassResult(
            meta=PassMeta(name="ACI", version="3.0", created_at_utc="2026-12-08T00:00:00Z"),
            data={
                "finding_semantics": {
                    "f-dast-prefix": ACIFindingSemantic(
                        finding_id="f-dast-prefix",
                        asset_id="a-pub",
                        confidence=0.85,
                        confidence_factors=("signal:default-login",),
                        capabilities=(),
                        chain_candidates=(),
                        cwe_ids=(),
                        evidence=("signal:default-login", "signal:rce"),
                        exploit_boost_applied=0.0,
                        rank_uplift=0.5,
                    )
                }
            },
        )
    )
    scan.derived = scan.derived.put(
        DerivedPassResult(
            meta=PassMeta(name="Scoring", version="3.0", created_at_utc="2026-12-08T00:00:00Z"),
            data={
                "scored_findings": {
                    "f-dast-prefix": {
                        "operational_score": 7.5,
                        "score_trace": {
                            "scoring_track": "exposure_weakness",
                            "signal_reliability": 0.95,
                            "internet_facing": True,
                        },
                    },
                    "f-bool-prob": {
                        "operational_score": 2.0,
                        "score_trace": {
                            "scoring_track": "cve_threat",
                            "primary_cve": "CVE-2026-1111",
                            "signal_reliability": 0.90,
                            "internet_facing": False,
                            "epss_score": True,
                            "epss_percentile": True,
                            "cvss_score": True,
                        },
                    },
                }
            },
        )
    )

    registry = DecisionsRegistry(
        [
            {
                "id": "dec-bool-check",
                "asset_id": "a-pub",
                "cve_or_rule_id": "CVE-2026-1111",
                "status": "deferred",
                "rationale": "Low EPSS deferral",
                "assumptions": {"max_epss": 0.5, "max_cvss": 7.0},
            }
        ]
    )
    ctx = _make_ctx(tmp_path, profile="bod-26-04", registry=registry)
    triage_res = TriageDecisionPass(profile="bod-26-04", decisions_registry=registry).run(ctx, scan)
    decisions = triage_res.data["decisions"]

    # ACI@3.0 evidence with signal: prefixes produces active exploitation -> 3-day + Forensic Triage
    assert decisions["f-dast-prefix"]["priority_tier"] == "P1"
    assert decisions["f-dast-prefix"]["ssvc_action"] == "Act"
    assert decisions["f-dast-prefix"]["sla_bucket"] == "3-day + Forensic Triage"
    assert decisions["f-dast-prefix"]["sla_days"] == 3
    assert "exp=active|auto=True" in str(decisions["f-dast-prefix"]["ssvc_path"])

    # Bool EPSS/CVSS must NOT escalate SSVC exploitation to poc AND must invalidate deferral (fail-closed)
    assert "exp=none|" in str(decisions["f-bool-prob"]["ssvc_path"])
    assert decisions["f-bool-prob"]["decision_status"] == "deferred_invalidated"
    assert "epss_invalid" in decisions["f-bool-prob"]["rationale_summary"]

    # 4. DuckDB path parity for DecisionsRegistry fail-closed on bool epss_score/cvss_score.
    db = VppDatabase(":memory:")
    run_id = "run-r2b010-bool"
    db.execute(
        "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
        [run_id, "2026-12-08T00:00:00Z", "2.1.2", "bod-26-04"],
    )
    db.execute(
        "INSERT INTO assets (run_id, asset_id, canonical_key, internet_facing, inventory_status) "
        "VALUES (?, 'a-pub', 'host:pub', FALSE, 'matched')",
        [run_id],
    )
    db.execute(
        "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title, detection_mode) "
        "VALUES (?, 'f-db-bool', 'a-pub', 'cve_threat', 'CVE-2026-1111', '[\"CVE-2026-1111\"]', '[]', 'Bool Trace', 'credentialed_host')",
        [run_id],
    )
    bad_trace = json.dumps(
        {
            "scoring_track": "cve_threat",
            "primary_cve": "CVE-2026-1111",
            "epss_score": True,
            "epss_percentile": True,
            "cvss_score": True,
            "internet_facing": False,
        }
    )
    db.execute(
        "INSERT INTO scores (run_id, finding_id, asset_id, scoring_track, raw_risk_score, operational_score, risk_band, score_trace_json) "
        "VALUES (?, 'f-db-bool', 'a-pub', 'cve_threat', 2.0, 2.0, 'Low', ?)",
        [run_id, bad_trace],
    )
    db_ctx = _make_ctx(tmp_path, db=db, run_id=run_id, profile="bod-26-04", registry=registry)
    db_triage = TriageDecisionPass(profile="bod-26-04", decisions_registry=registry).run(db_ctx)
    db_dec = db_triage.data["decisions"]["f-db-bool"]
    assert "exp=none|" in str(db_dec["ssvc_path"])
    assert db_dec["decision_status"] == "deferred_invalidated"
    assert "epss_invalid" in db_dec["rationale_summary"]
    db.close()


def test_scoring_guards_zero_max_raw_rejects_bool_epss_and_reads_derived_aci(
    tmp_path: Path,
) -> None:
    """R2B-011: Guard max_raw_risk<=0, reject bool in _epss_v5_points, read scan.derived ACI."""
    # 1. Guard max_raw_risk <= 0.0 at both _score_components_from_policy and ScoringPass._calculate_score_components.
    zero_policy = _zero_max_raw_policy(max_raw_risk=0.0)
    sp = ScoringPass(policy=zero_policy)
    pvals = sp._policy_values()

    res_fn = _score_components_from_policy({"cvss": 9.8, "kev": True}, pvals)
    assert res_fn is not None
    raw_fn, score_fn, _band_fn, _reason_fn, _trace_fn = res_fn
    assert math.isfinite(raw_fn) and raw_fn > 0.0
    assert score_fn == 0.0

    res_meth = sp._calculate_score_components(
        {"kev": True, "exploit": False, "cvss": 9.8, "epss": None}
    )
    assert res_meth is not None
    raw_m, score_m, _band_m, _reason_m, _trace_m = res_meth
    assert math.isfinite(raw_m) and raw_m > 0.0
    assert score_m == 0.0

    preview = sp._preview_cve_record({"cve_id": "CVE-2026-2222", "resolved_cvss_score": 9.8})
    assert preview is not None
    assert preview["operational_score"] == 0.0

    # Negative max_raw_risk also returns 0.0 safely.
    neg_pvals = dict(pvals, max_raw_risk=-5.0)
    res_neg = _score_components_from_policy({"cvss": 7.5}, neg_pvals)
    assert res_neg is not None
    assert res_neg[1] == 0.0

    # 2. _epss_v5_points rejects bool while preserving nan -> 0.0 and inf -> 5.0 (test_scoring_v2.py:65).
    bps = ((0.0, 0.0), (0.04, 1.8), (0.10, 3.0), (0.50, 4.2), (1.0, 5.0))
    assert _epss_v5_points(True, None, bps) == pytest.approx(0.0)
    assert _epss_v5_points(False, None, bps) == pytest.approx(0.0)
    assert _epss_v5_points(float("nan"), None, bps) == pytest.approx(0.0)
    assert _epss_v5_points(float("-inf"), None, bps) == pytest.approx(0.0)
    assert _epss_v5_points(float("inf"), None, bps) == pytest.approx(5.0)

    # 3. ScoringV3Pass._run_scan_result consumes scan.derived ACI@3.0 / ACI@2.0 / ACI@1.0
    #    finding_semantics consistently with DuckDB mode.
    for aci_version in ("3.0", "2.0", "1.0"):
        finding = Finding(
            finding_id="f-trackb-aci",
            vuln_id="VULN-TRACKB-ACI",
            title="Exposed Unauthenticated RCE Endpoint",
            description="Remote code execution endpoint",
            severity="High",
            cves=[],
            cvss_score=7.0,
            asset_id="a-aci",
        )
        object.__setattr__(finding, "detection_mode", "active_dast")
        asset = Asset(
            hostname="aci-host.test",
            ip_address="198.51.100.10",
            findings=[finding],
            asset_id="a-aci",
        )
        object.__setattr__(asset, "internet_facing", True)
        scan = _make_scan(asset)
        scan.derived = scan.derived.put(
            DerivedPassResult(
                meta=PassMeta(name="ACI", version=aci_version, created_at_utc="2026-12-08T00:00:00Z"),
                data={
                    "finding_semantics": {
                        "f-trackb-aci": {
                            "capabilities": ["remote_execution"],
                            "chain_candidates": ["initial_access_to_rce"],
                            "evidence": ["capability:remote_execution", "signal:rce"],
                        }
                    }
                },
            )
        )
        ctx_mem = _make_ctx(tmp_path, global_config={"ml": {"mode": "off"}})
        mem_res = ScoringV3Pass().run(ctx_mem, scan)
        sf_mem = mem_res.data["scored_findings"]["f-trackb-aci"]
        trace_mem = sf_mem["score_trace"]
        assert trace_mem["aci_capabilities"] == ["remote_execution"]
        assert trace_mem["aci_chains"] == ["initial_access_to_rce"]
        assert trace_mem["breakdown"]["aci_capability_bonus"] > 0.0
        assert trace_mem["breakdown"]["aci_chain_bonus"] > 0.0

        # Compare against DuckDB mode parity on ACI@3.0
        if aci_version == "3.0":
            db = VppDatabase(":memory:")
            run_id = "run-r2b011-parity"
            db.execute(
                "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
                [run_id, "2026-12-08T00:00:00Z", "2.1.2", "default"],
            )
            db.execute(
                "INSERT INTO assets (run_id, asset_id, canonical_key, internet_facing, inventory_status) "
                "VALUES (?, 'a-aci', 'host:aci', TRUE, NULL)",
                [run_id],
            )
            db.execute(
                "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, cves_json, cwes_json, title, scanner_severity, scanner_cvss_score, detection_mode) "
                "VALUES (?, 'f-trackb-aci', 'a-aci', 'exposure_weakness', '[]', '[]', 'Exposed Unauthenticated RCE Endpoint', 'High', 7.0, 'active_dast')",
                [run_id],
            )
            db.execute(
                "INSERT INTO aci_signals (run_id, finding_id, asset_id, capabilities_json, chains_json) "
                "VALUES (?, 'f-trackb-aci', 'a-aci', '[\"remote_execution\"]', '[\"initial_access_to_rce\"]')",
                [run_id],
            )
            ctx_db = _make_ctx(tmp_path, db=db, run_id=run_id, global_config={"ml": {"mode": "off"}})
            db_res = ScoringV3Pass().run(ctx_db)
            sf_db = db_res.data["scored_findings"]["f-trackb-aci"]
            assert sf_mem["raw_score"] == pytest.approx(sf_db["raw_score"])
            assert sf_mem["operational_score"] == pytest.approx(sf_db["operational_score"])
            assert sf_mem["risk_band"] == sf_db["risk_band"]
            assert trace_mem["aci_capabilities"] == sf_db["score_trace"]["aci_capabilities"]
            assert trace_mem["aci_chains"] == sf_db["score_trace"]["aci_chains"]
            db.close()


def test_remediation_safe_casts_reject_bool_and_preserve_zero_operational_score(
    tmp_path: Path,
) -> None:
    """R2B-012: Reject bool/non-finite in _safe_float/_safe_int and preserve operational_score==0.0."""
    # 1. _safe_float rejects bool and non-finite floats, returning default.
    assert rem_safe_float(True) == 0.0
    assert rem_safe_float(False) == 0.0
    assert rem_safe_float(True, default=3.5) == pytest.approx(3.5)
    assert rem_safe_float(False, default=3.5) == pytest.approx(3.5)
    assert rem_safe_float(float("nan"), default=2.25) == pytest.approx(2.25)
    assert rem_safe_float(float("inf"), default=2.25) == pytest.approx(2.25)
    assert rem_safe_float(float("-inf"), default=2.25) == pytest.approx(2.25)
    assert rem_safe_float(0.0, default=5.0) == pytest.approx(0.0)
    assert rem_safe_float(6.75, default=0.0) == pytest.approx(6.75)

    # 2. _safe_int rejects bool and non-finite floats, returning default.
    assert rem_safe_int(True) is None
    assert rem_safe_int(False) is None
    assert rem_safe_int(True, default=99) == 99
    assert rem_safe_int(False, default=99) == 99
    assert rem_safe_int(float("inf")) is None
    assert rem_safe_int(float("-inf")) is None
    assert rem_safe_int(float("nan")) is None
    assert rem_safe_int("443") == 443
    assert rem_safe_int(0) == 0

    # 3. RemediationPass._run_scan_result preserves operational_score == 0.0 (no falsy fallback to risk_score),
    #    falls back to risk_score only when operational_score is None, and rejects bool score/port.
    f_zero = Finding(
        finding_id="f-zero-op",
        vuln_id="VULN-ZERO-OP",
        title="Informational Banner",
        description="Zero operational score finding",
        severity="Informational",
        cves=[],
        solution="Upgrade nginx package to 1.26.0",
        risk_score=9.5,
        asset_id="a-rem-zero",
    )
    object.__setattr__(f_zero, "operational_score", 0.0)

    f_none = Finding(
        finding_id="f-none-op",
        vuln_id="VULN-NONE-OP",
        title="Fallback Risk Score Finding",
        description="No operational_score attribute set",
        severity="High",
        cves=[],
        solution="Upgrade openssl package to 3.0.15",
        risk_score=7.25,
        asset_id="a-rem-none",
    )

    f_bool = Finding(
        finding_id="f-bool-fields",
        vuln_id="VULN-BOOL-FIELDS",
        title="Bool Cast Guard Finding",
        description="Malformed boolean numeric fields",
        severity="Low",
        cves=[],
        solution="Disable weak cipher suite",
        risk_score=8.0,
        asset_id="a-rem-bool",
    )
    object.__setattr__(f_bool, "operational_score", True)
    object.__setattr__(f_bool, "affected_port", True)

    asset_zero = Asset(
        hostname="rem-zero.test",
        ip_address="10.1.1.1",
        findings=[f_zero],
        asset_id="a-rem-zero",
    )
    ctx = _make_ctx(tmp_path)
    res_zero = RemediationPass().run(ctx, _make_scan(asset_zero))
    assert res_zero.data["total_operational_risk"] == pytest.approx(0.0)

    asset_none = Asset(
        hostname="rem-none.test",
        ip_address="10.1.1.2",
        findings=[f_none],
        asset_id="a-rem-none",
    )
    res_none = RemediationPass().run(ctx, _make_scan(asset_none))
    assert res_none.data["total_operational_risk"] == pytest.approx(7.25)

    asset_bool = Asset(
        hostname="rem-bool.test",
        ip_address="10.1.1.3",
        findings=[f_bool],
        asset_id="a-rem-bool",
    )
    res_bool = RemediationPass().run(ctx, _make_scan(asset_bool))
    assert res_bool.data["total_operational_risk"] == pytest.approx(0.0)
    # Port must not have been coerced from True -> 1 in action metadata
    for act in res_bool.data["actions"]:
        assert ":1/" not in str(act.get("target_key", ""))
        assert "port 1" not in str(act.get("title", "")).lower()
