# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar accuracy benchmark gate tests (Layer 1 temporal backtest, Layer 2 multi-scanner corpus, adversarial leakage & symlink checks)."""

from __future__ import annotations

import ast
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Any, Dict, List

import pytest

from benchmarks.accuracy.run_accuracy_suite import (
    DEFAULT_ACCURACY_CORPUS_DIR,
    DEFAULT_SCORECARD_PATH,
    load_ground_truth_manifest,
    run_accuracy_suite,
)
from benchmarks.accuracy.temporal_backtest import (
    DEFAULT_CORPUS_DIR as DEFAULT_ML_CORPUS_DIR,
    DEFAULT_CUTOFF_YEAR,
    extract_cve_year,
    load_corpus_records,
    run_temporal_backtest,
    run_temporal_backtest_on_splits,
    strip_lookahead_features,
    validate_no_lookahead_split,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ACCURACY_DIR = REPO_ROOT / "benchmarks" / "accuracy"
TEMPORAL_SCRIPT = ACCURACY_DIR / "temporal_backtest.py"
SUITE_SCRIPT = ACCURACY_DIR / "run_accuracy_suite.py"

_FORBIDDEN_COMMENT_PATTERNS = (
    re.compile(r"#\s*noqa\b"),
    re.compile(r"#\s*type:\s*ignore\b"),
    re.compile(r"\bpytest\.skip\s*\("),
    re.compile(r"\btime\.sleep\s*\("),
)


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val!r}")


def _make_synthetic_record(
    cve_id: str,
    *,
    label: bool,
    cvss: float = 8.0,
    epss: float = 0.45,
    delta_7d: float = 0.25,
    verified_exploit: bool = True,
    text: str = "",
) -> Dict[str, Any]:
    return {
        "cve_id": cve_id,
        "cvss_score": cvss,
        "epss_score": epss,
        "epss_percentile": 0.95 if label else 0.45,
        "epss_date": "2026-11-15",
        "in_kev": False,
        "verified_exploit": verified_exploit,
        "heuristic_exploit": verified_exploit,
        "has_advisory": label,
        "cwes": ["CWE-94"] if label else ["CWE-200"],
        "text": text,
        "source": "unit_test",
        "numeric_features": {
            "cvss_norm": round(cvss / 10.0, 6),
            "epss_score": epss,
            "epss_percentile": 0.95 if label else 0.45,
            "epss_delta_7d": delta_7d,
            "epss_delta_30d": round(delta_7d * 1.4, 6),
            "epss_slope": round(delta_7d * 0.4, 6),
            "epss_log_odds_norm": 0.50 if label else 0.35,
            **({"verified_exploit": 1.0, "velocity_surge": 1.0, "high_epss": 1.0} if label else {}),
        },
        "structured_tokens": ["cwe-94"] if label else ["cwe-200"],
        "labels": {"pre_kev": label},
    }


def _build_minimal_train_split() -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for idx in range(12):
        records.append(
            _make_synthetic_record(
                f"CVE-2023-{10000 + idx}",
                label=True,
                cvss=8.5 + (idx % 3) * 0.4,
                epss=0.42 + (idx % 4) * 0.08,
                delta_7d=0.22 + (idx % 3) * 0.06,
                verified_exploit=True,
                text="Unauthenticated remote code execution exploit poc surging",
            )
        )
        records.append(
            _make_synthetic_record(
                f"CVE-2024-{20000 + idx}",
                label=False,
                cvss=5.2 + (idx % 3) * 0.6,
                epss=0.01 + (idx % 3) * 0.015,
                delta_7d=-0.03,
                verified_exploit=False,
                text="Decaying epss score patched advisory",
            )
        )
    return records


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Repository Standards
# ---------------------------------------------------------------------------


def test_temporal_backtest_cli_help_and_strict_execution(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(TEMPORAL_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--cutoff-year" in help_proc.stdout
    assert "--json-out" in help_proc.stdout
    assert "--strict" in help_proc.stdout

    out_path = tmp_path / "temporal_report.json"
    run_proc = subprocess.run(
        [
            sys.executable,
            str(TEMPORAL_SCRIPT),
            "--cutoff-year",
            str(DEFAULT_CUTOFF_YEAR),
            "--json-out",
            str(out_path),
            "--strict",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_proc.returncode == 0, f"stderr={run_proc.stderr}"
    assert out_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(out_path).st_mode) == 0o644

    report = json.loads(out_path.read_text(encoding="utf-8"), parse_constant=_reject_nan_constant)
    assert report["gates"]["passed"] is True
    assert report["temporal_split"]["cve_overlap_count"] == 0
    assert report["temporal_split"]["train_year_max"] < DEFAULT_CUTOFF_YEAR <= report["temporal_split"]["eval_year_min"]

    for model_key in ("vpp_pre_kev", "vpp_composite"):
        block = report["models"][model_key]
        assert len(block["reliability_10bin"]) == 10
        assert set(block["ranking_at_k"].keys()) == {"k_10", "k_25", "k_50", "k_100"}
        assert block["alert_volume_reduction_at_recall_80_pct"] > 0.0
        assert block["alert_volume_reduction_at_recall_90_pct"] > 0.0

    assert set(report["baselines"].keys()) == {
        "baseline_cvss_9",
        "baseline_cvss_7",
        "baseline_epss_50",
        "baseline_epss_10",
    }
    err = report["error_analysis"]
    assert isinstance(err["hardest_negatives"], list) and err["hardest_negatives"]
    assert isinstance(err["hardest_positives"], list) and err["hardest_positives"]
    assert all(isinstance(item["reason"], str) and item["reason"] for item in err["hardest_negatives"])


def test_run_accuracy_suite_cli_help_and_conflicting_flags_rejected() -> None:
    help_proc = subprocess.run(
        [sys.executable, str(SUITE_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--strict" in help_proc.stdout
    assert "--write-scorecard" in help_proc.stdout

    conflict_proc = subprocess.run(
        [sys.executable, str(SUITE_SCRIPT), "--strict", "--layer1-only"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert conflict_proc.returncode == 1
    assert "cannot be combined" in conflict_proc.stderr


def test_accuracy_files_py311_ast_mode_0644_spdx_and_clean_hygiene() -> None:
    py_files = [
        ACCURACY_DIR / "__init__.py",
        TEMPORAL_SCRIPT,
        SUITE_SCRIPT,
        Path(__file__).resolve(),
    ]
    for py_path in py_files:
        text = py_path.read_text(encoding="utf-8")
        assert text.startswith("# SPDX-License-Identifier: Apache-2.0\n"), f"Missing SPDX header in {py_path}"
        ast.parse(text, filename=str(py_path), feature_version=(3, 11))
        for pat in _FORBIDDEN_COMMENT_PATTERNS:
            assert pat.search(text) is None, f"Forbidden pattern {pat.pattern!r} found in {py_path}"
        if os.name != "nt":
            st = os.lstat(py_path)
            assert not stat.S_ISLNK(st.st_mode), f"Symlink not permitted: {py_path}"
            assert stat.S_IMODE(st.st_mode) == 0o644, f"Expected 0o644 on {py_path}, got {oct(stat.S_IMODE(st.st_mode))}"

    for fpath in sorted(ACCURACY_DIR.rglob("*")):
        if "__pycache__" in fpath.parts or fpath.is_dir():
            continue
        if os.name != "nt":
            st = os.lstat(fpath)
            assert not stat.S_ISLNK(st.st_mode), f"Symlink not permitted in accuracy corpus: {fpath}"
            assert stat.S_IMODE(st.st_mode) == 0o644, f"Expected 0o644 on {fpath}, got {oct(stat.S_IMODE(st.st_mode))}"


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ---------------------------------------------------------------------------


def test_temporal_backtest_empty_and_single_class_eval_edge_cases() -> None:
    train_recs = _build_minimal_train_split()

    # Empty eval split -> clean finite output, degenerate_eval=True, gates fail cleanly
    empty_rep = run_temporal_backtest_on_splits(train_recs, [], cutoff_year=2025)
    serialized = json.dumps(empty_rep, sort_keys=True, allow_nan=False)
    assert "NaN" not in serialized and "Infinity" not in serialized
    assert empty_rep["models"]["vpp_pre_kev"]["degenerate_eval"] is True
    assert empty_rep["models"]["vpp_pre_kev"]["ranking_at_k"]["k_10"]["k_effective"] == 0
    assert empty_rep["gates"]["passed"] is False

    # Single-class positive-only eval split
    pos_only_eval = [
        _make_synthetic_record(f"CVE-2025-{30000 + i}", label=True, cvss=9.0, epss=0.60, delta_7d=0.30)
        for i in range(4)
    ]
    pos_rep = run_temporal_backtest_on_splits(train_recs, pos_only_eval, cutoff_year=2025)
    json.dumps(pos_rep, sort_keys=True, allow_nan=False)
    assert pos_rep["models"]["vpp_pre_kev"]["degenerate_eval"] is True
    assert pos_rep["models"]["vpp_pre_kev"]["positive_count"] == 4
    assert pos_rep["models"]["vpp_pre_kev"]["negative_count"] == 0
    assert pos_rep["gates"]["passed"] is False

    # Single-class negative-only eval split
    neg_only_eval = [
        _make_synthetic_record(f"CVE-2025-{40000 + i}", label=False, cvss=5.5, epss=0.01, delta_7d=-0.02, verified_exploit=False)
        for i in range(4)
    ]
    neg_rep = run_temporal_backtest_on_splits(train_recs, neg_only_eval, cutoff_year=2025)
    json.dumps(neg_rep, sort_keys=True, allow_nan=False)
    assert neg_rep["models"]["vpp_pre_kev"]["degenerate_eval"] is True
    assert neg_rep["models"]["vpp_pre_kev"]["positive_count"] == 0
    assert neg_rep["models"]["vpp_pre_kev"]["negative_count"] == 4
    assert neg_rep["gates"]["passed"] is False


def test_temporal_backtest_k_gt_n_clamping_and_2x_determinism() -> None:
    train_recs = _build_minimal_train_split()
    tiny_eval = [
        _make_synthetic_record("CVE-2025-50001", label=True, cvss=9.1, epss=0.65, delta_7d=0.35),
        _make_synthetic_record("CVE-2025-50002", label=True, cvss=8.4, epss=0.50, delta_7d=0.25),
        _make_synthetic_record("CVE-2025-50003", label=False, cvss=7.8, epss=0.02, delta_7d=-0.03, verified_exploit=False),
        _make_synthetic_record("CVE-2025-50004", label=False, cvss=5.1, epss=0.01, delta_7d=-0.04, verified_exploit=False),
    ]
    rep_a = run_temporal_backtest_on_splits(train_recs, tiny_eval, cutoff_year=2025, k_values=(10, 25, 50, 100))
    rep_b = run_temporal_backtest_on_splits(train_recs, tiny_eval, cutoff_year=2025, k_values=(10, 25, 50, 100))
    assert rep_a == rep_b
    for k_key, k_req in (("k_10", 10), ("k_25", 25), ("k_50", 50), ("k_100", 100)):
        entry = rep_a["models"]["vpp_pre_kev"]["ranking_at_k"][k_key]
        assert entry["k_requested"] == k_req
        assert entry["k_effective"] == 4
        assert 0.0 <= entry["precision_at_k"] <= 1.0
        assert 0.0 <= entry["recall_at_k"] <= 1.0


def test_full_accuracy_suite_deterministic_2x_repeatability() -> None:
    sc1 = run_accuracy_suite()
    sc2 = run_accuracy_suite()
    assert sc1 == sc2
    raw1 = json.dumps(sc1, sort_keys=True, allow_nan=False, ensure_ascii=True)
    raw2 = json.dumps(sc2, sort_keys=True, allow_nan=False, ensure_ascii=True)
    assert raw1 == raw2


def test_optional_ocsf_and_vex_extension_auto_detection(tmp_path: Path) -> None:
    corpus_copy = tmp_path / "corpus"
    shutil.copytree(DEFAULT_ACCURACY_CORPUS_DIR, corpus_copy)

    # Reset any shipped extension fixtures in the temp copy before testing synthetic auto-detection
    ocsf_dir = corpus_copy / "ocsf"
    vex_dir = corpus_copy / "vex"
    shutil.rmtree(ocsf_dir, ignore_errors=True)
    shutil.rmtree(vex_dir, ignore_errors=True)
    ocsf_dir.mkdir(mode=0o755)
    vex_dir.mkdir(mode=0o755)
    (ocsf_dir / "finding_ocsf.json").write_text(
        json.dumps({"class_uid": 2002, "severity_id": 5, "finding_info": {"uid": "ocsf-1"}}),
        encoding="utf-8",
    )
    (vex_dir / "advisory_vex.json").write_text(
        json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}),
        encoding="utf-8",
    )

    sc_ok = run_accuracy_suite(accuracy_corpus_dir=corpus_copy, layer1_only=True)
    assert sc_ok["extensions"]["ocsf"]["status"] == "passed"
    assert sc_ok["extensions"]["ocsf"]["fixtures_checked"] == 1
    assert sc_ok["extensions"]["vex"]["status"] == "passed"
    assert sc_ok["extensions"]["vex"]["fixtures_checked"] == 1

    # Corrupt VEX fixture with non-finite NaN constant -> fails closed
    (vex_dir / "bad_vex.json").write_text('{"score": NaN}', encoding="utf-8")
    sc_bad = run_accuracy_suite(accuracy_corpus_dir=corpus_copy, layer1_only=True)
    assert sc_bad["extensions"]["vex"]["status"] == "failed"
    assert sc_bad["extensions"]["vex"]["passed"] is False
    assert sc_bad["overall_gates"]["extensions_passed"] is False


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Real End-to-End DuckDB Pipeline)
# ---------------------------------------------------------------------------


def test_run_accuracy_suite_end_to_end_strict_all_gates(tmp_path: Path) -> None:
    out_sc = tmp_path / "accuracy_scorecard.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(SUITE_SCRIPT),
            "--strict",
            "--write-scorecard",
            "--scorecard-path",
            str(out_sc),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert out_sc.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(out_sc).st_mode) == 0o644

    sc = json.loads(out_sc.read_text(encoding="utf-8"), parse_constant=_reject_nan_constant)
    assert sc["overall_gates"]["passed"] is True
    assert sc["overall_gates"]["layer1_passed"] is True
    assert sc["overall_gates"]["layer2_passed"] is True

    l2 = sc["layer2_multi_scanner_corpus"]
    assert l2["executed"] is True
    metrics = l2["summary_metrics"]

    # 1. All 8 scanner formats extracted with 0 silent drops
    assert metrics["formats_covered"] == 8
    assert metrics["extraction_completeness"] == 1.0
    assert metrics["wave2_extraction_completeness"] == 1.0
    assert l2["extraction"]["wave1_silent_drops"] == 0
    assert l2["extraction"]["wave2_silent_drops"] == 0

    # 2. Cross-scanner deduplication & 0.0% false-merge rate
    assert metrics["false_merge_rate"] == 0.0
    assert metrics["dedup_precision"] == 1.0
    assert metrics["dedup_recall"] == 1.0
    assert metrics["dedup_f1"] == 1.0
    assert l2["deduplication"]["unique_count_exact"] is True

    # 3. Authoritative CVSS provenance (NVD > CNA > GHSA > OSV > Scanner-Supplied)
    assert metrics["cvss_provenance_accuracy"] == 1.0
    provenances = {c["expected_provenance"]: c for c in l2["cvss_provenance"]["cases"]}
    assert set(provenances.keys()) == {"NVD", "CNA", "GHSA", "OSV", "Scanner-Supplied"}
    assert all(c["passed"] for c in provenances.values())

    # 4. Negation / FP resistance & Static-SAST P1-cap guardrail
    assert metrics["negation_sast_guardrail_accuracy"] == 1.0
    neg = l2["negation_and_sast_guardrails"]["negated_advisory"]
    assert neg["negated_false_positive_prob"] >= 0.50
    assert neg["negated_guarded"] is True
    assert neg["applied_uplift"] == 0.0
    assert neg["heuristic_exploit"] is False
    assert neg["priority_tier"] != "P1"

    sast = l2["negation_and_sast_guardrails"]["static_sast_p1_cap"]
    assert abs(sast["signal_reliability"] - 0.55) < 0.01
    assert sast["priority_tier"] == "P2"
    assert sast["sla_bucket"] == "60-day"
    assert sast["sast_p1_cap_triggered"] is True

    # 5. BOD 26-04 SLAs & deferral assumptions
    assert metrics["bod_26_04_sla_accuracy"] == 1.0
    assert metrics["deferral_invalidation_accuracy"] == 1.0

    # 6. Closed-loop RemediationHandoff@1.0 verification
    assert metrics["closed_loop_handoff_accuracy"] == 1.0
    hof = l2["closed_loop_handoff"]
    assert hof["actual_status"] == "VERIFIED_CLOSED"
    assert hof["remaining_findings_count"] == 0
    assert hof["new_p1_or_kev_count"] == 0
    assert hof["integrity_verified"] is True


def test_checked_in_accuracy_scorecard_schema_and_freshness() -> None:
    assert DEFAULT_SCORECARD_PATH.is_file()
    if os.name != "nt":
        st = os.lstat(DEFAULT_SCORECARD_PATH)
        assert not stat.S_ISLNK(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o644

    sc = json.loads(
        DEFAULT_SCORECARD_PATH.read_text(encoding="utf-8"),
        parse_constant=_reject_nan_constant,
    )
    assert sc["schema_version"] == 1
    assert sc["suite"] == "vpp_accuracy_benchmark_v22"
    _, expected_manifest_sha = load_ground_truth_manifest(DEFAULT_ACCURACY_CORPUS_DIR)
    assert sc["ground_truth_manifest_sha256"] == expected_manifest_sha
    assert sc["layer1_temporal_backtest"]["gates"]["passed"] is True
    assert sc["layer1_temporal_backtest"]["temporal_split"]["cve_overlap_count"] == 0
    if sc["layer2_multi_scanner_corpus"].get("executed") is True:
        assert sc["overall_gates"]["passed"] is True
        assert sc["layer2_multi_scanner_corpus"]["summary_metrics"]["false_merge_rate"] == 0.0


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (Fail-Closed Leakage, Symlinks, NaN, Traversal)
# ---------------------------------------------------------------------------


def test_adversarial_cve_overlap_and_future_leakage_fail_closed(tmp_path: Path) -> None:
    train_recs = _build_minimal_train_split()
    eval_recs = [
        _make_synthetic_record("CVE-2025-60001", label=True),
        _make_synthetic_record("CVE-2025-60002", label=False, verified_exploit=False),
    ]

    # Case A: Same CVE injected into both train and eval -> fail closed
    colliding_train = [*train_recs, _make_synthetic_record("CVE-2025-60001", label=True)]
    with pytest.raises(ValueError, match="Temporal lookahead|overlapping CVE"):
        run_temporal_backtest_on_splits(colliding_train, eval_recs, cutoff_year=2025)

    # Case B: Future CVE (year >= cutoff) injected into train without overlap -> fail closed
    future_train = [*train_recs, _make_synthetic_record("CVE-2026-99999", label=True)]
    with pytest.raises(ValueError, match="Temporal lookahead violation"):
        validate_no_lookahead_split(future_train, eval_recs, cutoff_year=2025)

    # Case C: CLI corpus files with train/eval CVE collision -> exit 1 fail-closed
    bad_corpus = tmp_path / "ml_overlap_corpus"
    bad_corpus.mkdir(mode=0o755)
    src_train = (DEFAULT_ML_CORPUS_DIR / "pre_kev_train.jsonl").read_text(encoding="utf-8")
    src_eval_lines = [
        ln for ln in (DEFAULT_ML_CORPUS_DIR / "pre_kev_eval.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    leaked_eval_line = src_eval_lines[0]
    (bad_corpus / "pre_kev_train.jsonl").write_text(src_train.rstrip("\n") + "\n" + leaked_eval_line + "\n", encoding="utf-8")
    (bad_corpus / "pre_kev_eval.jsonl").write_text("\n".join(src_eval_lines) + "\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(TEMPORAL_SCRIPT), "--corpus-dir", str(bad_corpus), "--strict"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "overlap" in proc.stderr.lower() or "leakage" in proc.stderr.lower()


def test_adversarial_in_kev_leakage_stripped_and_predictions_invariant() -> None:
    train_recs = _build_minimal_train_split()
    eval_clean = [
        _make_synthetic_record("CVE-2025-70001", label=True, cvss=8.8, epss=0.55, delta_7d=0.30),
        _make_synthetic_record("CVE-2025-70002", label=False, cvss=7.4, epss=0.02, delta_7d=-0.02, verified_exploit=False),
    ]
    eval_tainted = deepcopy(eval_clean)
    for rec in eval_tainted:
        rec["in_kev"] = True
        rec["numeric_features"]["in_kev"] = 1.0
        rec["structured_tokens"].append("in_kev")

    # Direct validator rejects unsanitized in_kev feature fail-closed
    with pytest.raises(ValueError, match="KEV leakage"):
        validate_no_lookahead_split(train_recs, eval_tainted, cutoff_year=2025)

    # Sanitizer strips all in_kev fields cleanly
    sanitized = strip_lookahead_features(eval_tainted[0])
    assert sanitized["in_kev"] is False
    assert "in_kev" not in sanitized["numeric_features"]
    assert "in_kev" not in sanitized["structured_tokens"]

    # End-to-end backtest scores must be bit-for-bit invariant when in_kev=True is injected
    rep_clean = run_temporal_backtest_on_splits(train_recs, eval_clean, cutoff_year=2025)
    rep_tainted = run_temporal_backtest_on_splits(train_recs, eval_tainted, cutoff_year=2025)
    assert rep_clean == rep_tainted


def test_adversarial_symlinked_corpus_files_rejected_fail_closed(tmp_path: Path) -> None:
    # Layer 1 symlinked JSONL split
    ml_copy = tmp_path / "ml_sym"
    shutil.copytree(DEFAULT_ML_CORPUS_DIR, ml_copy)
    target_eval = tmp_path / "outside_eval.jsonl"
    shutil.copyfile(ml_copy / "pre_kev_eval.jsonl", target_eval)
    (ml_copy / "pre_kev_eval.jsonl").unlink()
    os.symlink(target_eval, ml_copy / "pre_kev_eval.jsonl")

    with pytest.raises(ValueError, match="[Ss]ymlink"):
        load_corpus_records(ml_copy, verify_manifest=False)

    cli_proc = subprocess.run(
        [sys.executable, str(TEMPORAL_SCRIPT), "--corpus-dir", str(ml_copy)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 1
    assert "symlink" in cli_proc.stderr.lower()

    # Layer 2 symlinked scan file
    acc_copy = tmp_path / "acc_sym"
    shutil.copytree(DEFAULT_ACCURACY_CORPUS_DIR, acc_copy)
    ext_scan = tmp_path / "outside.nessus"
    shutil.copyfile(acc_copy / "nessus_gt.nessus", ext_scan)
    (acc_copy / "nessus_gt.nessus").unlink()
    os.symlink(ext_scan, acc_copy / "nessus_gt.nessus")

    with pytest.raises(ValueError, match="[Ss]ymlink"):
        load_ground_truth_manifest(acc_copy)


def test_adversarial_nan_inf_and_path_traversal_rejected_fail_closed(tmp_path: Path) -> None:
    # NaN / Inf in record features
    nan_rec = _make_synthetic_record("CVE-2025-80001", label=True)
    nan_rec["epss_score"] = float("nan")
    with pytest.raises(ValueError, match="Non-finite"):
        strip_lookahead_features(nan_rec)

    inf_rec = _make_synthetic_record("CVE-2025-80002", label=True)
    inf_rec["numeric_features"]["epss_delta_7d"] = float("inf")
    with pytest.raises(ValueError, match="Non-finite"):
        strip_lookahead_features(inf_rec)

    # NaN literal in JSONL file rejected fail-closed
    nan_corpus = tmp_path / "ml_nan"
    nan_corpus.mkdir(mode=0o755)
    good_line = json.dumps(_make_synthetic_record("CVE-2024-80001", label=True))
    bad_line = good_line.replace('"epss_score": 0.45', '"epss_score": NaN')
    (nan_corpus / "pre_kev_train.jsonl").write_text(good_line + "\n", encoding="utf-8")
    (nan_corpus / "pre_kev_eval.jsonl").write_text(bad_line + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Non-finite"):
        load_corpus_records(nan_corpus, verify_manifest=False)

    # NaN threshold rejected fail-closed
    with pytest.raises(ValueError, match="Non-finite"):
        run_temporal_backtest_on_splits(_build_minimal_train_split(), [], cutoff_year=2025, threshold=float("nan"))

    # Path traversal inside ground_truth_manifest.json rejected fail-closed
    trav_copy = tmp_path / "acc_trav"
    shutil.copytree(DEFAULT_ACCURACY_CORPUS_DIR, trav_copy)
    m_path = trav_copy / "ground_truth_manifest.json"
    m_obj = json.loads(m_path.read_text(encoding="utf-8"))
    m_obj["wave1_scans"][0]["file"] = "../escape.nessus"
    m_path.write_text(json.dumps(m_obj, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="traversal|escapes"):
        load_ground_truth_manifest(trav_copy)
