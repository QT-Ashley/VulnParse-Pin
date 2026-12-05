# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit & adversarial tests for EPSS velocity, Pre-KEV breakout detection, and DiffEngine pre-kev gate."""

from __future__ import annotations

import json
import math
from pathlib import Path
import sqlite3

import pytest

from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.core.classes.dataclass import AppPaths, RunContext, Services
from vulnparse_pin.core.diff_engine import DiffEngine, VALID_FAIL_ON_VALUES, evaluate_fail_gate, should_fail
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.ml import PreKEVModel, compute_epss_velocity
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run, upsert_enrichment_snapshots
from vulnparse_pin.utils.enricher import EPSSFeedCache
from vulnparse_pin.utils.logger import LoggerWrapper


def _make_ctx(tmp_path: Path, *, ml_mode: str = "shadow", threshold: float = 0.65) -> RunContext:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    paths = AppPaths(
        portable=True,
        base_dir=tmp_path,
        config_dir=tmp_path / "cfg",
        data_dir=tmp_path / "data",
        cache_dir=cache_dir,
        log_dir=tmp_path / "logs",
        output_dir=tmp_path / "out",
        nvd_dir=cache_dir / "nvd",
        nvd_feeds_dir=cache_dir / "nvd_feeds",
        kev_dir=cache_dir / "kev",
        epss_dir=cache_dir / "epss",
        exploitdb_dir=cache_dir / "exploitdb",
    )
    logger = LoggerWrapper(log_file=str(tmp_path / "pre_kev.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path, cache_dir],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    svc = Services(
        global_config={
            "ml": {
                "mode": ml_mode,
                "pre_kev_threshold": threshold,
                "top_k_attributions": 5,
                "provider": "auto",
            }
        }
    )
    return RunContext(paths=paths, pfh=pfh, logger=logger, services=svc)


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & EPSS Velocity Math
# ------------------------------------------------------------------


def test_epss_velocity_7d_30d_and_log_odds_slope() -> None:
    history = [
        ("2026-10-20", 0.01, 0.40),
        ("2026-11-12", 0.05, 0.72),
    ]
    vel = compute_epss_velocity(
        history,
        current_score=0.45,
        current_percentile=0.97,
        current_date="2026-11-19",
    )
    assert vel.epss_score == pytest.approx(0.45)
    assert vel.epss_delta_7d == pytest.approx(0.40, abs=1e-5)
    assert vel.epss_delta_30d == pytest.approx(0.44, abs=1e-5)
    assert vel.epss_slope is not None and vel.epss_slope > 0.10
    assert vel.observation_count == 3

    model = PreKEVModel.load("pre_kev_v1_core", provider="core")
    pred = model.predict_cve(
        velocity=vel,
        in_kev=False,
        cvss_score=9.8,
        verified_exploit=True,
        heuristic_exploit=True,
        has_advisory=True,
        cwes=["CWE-94"],
        text="Remote code execution exploit poc surging",
        threshold=0.65,
        top_k=5,
    )
    assert pred.pre_kev_score is not None and pred.pre_kev_score >= 0.65
    assert pred.pre_kev_flag is True
    assert 1 <= len(pred.pre_kev_reasons) <= 5


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Single-point, In-KEV exclusion, DuckDB Fallback)
# ------------------------------------------------------------------


def test_pre_kev_single_point_and_in_kev_exclusion() -> None:
    vel_single = compute_epss_velocity([], current_score=0.01, current_percentile=0.3, current_date="2026-11-20")
    assert vel_single.epss_delta_7d == 0.0
    assert vel_single.epss_delta_30d == 0.0
    assert vel_single.epss_slope == 0.0

    # Even with huge surge, an already-in-KEV CVE must NEVER have pre_kev_flag=True
    surge_vel = compute_epss_velocity(
        [("2026-11-01", 0.01, 0.4), ("2026-11-13", 0.10, 0.85)],
        current_score=0.75,
        current_percentile=0.99,
        current_date="2026-11-20",
    )
    model = PreKEVModel.load("pre_kev_v1_core", provider="core")
    pred_in_kev = model.predict_cve(
        velocity=surge_vel,
        in_kev=True,
        cvss_score=9.8,
        verified_exploit=True,
        threshold=0.65,
    )
    assert pred_in_kev.pre_kev_score is not None and pred_in_kev.pre_kev_score >= 0.65
    assert pred_in_kev.pre_kev_flag is False


def test_populate_enrichment_snapshots_sqlite_and_duckdb_history_fallback(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path, ml_mode="shadow", threshold=0.65)
    db = VppDatabase(":memory:")

    # Seed SQLite EPSSFeedCache history for CVE-2026-1111 (>=2 dates)
    epss_cache = EPSSFeedCache(ctx)
    epss_cache.record_snapshot([("CVE-2026-1111", 0.008, 0.35)], score_date="2026-10-20")
    epss_cache.record_snapshot([("CVE-2026-1111", 0.04, 0.70)], score_date="2026-11-13")

    # Seed prior DuckDB snapshot for CVE-2026-2222 (SQLite has <2 dates for it!)
    ensure_run(db, "run-prev", created_at_utc="2026-11-10T00:00:00Z")
    upsert_enrichment_snapshots(
        db,
        "run-prev",
        [
            {
                "cve_id": "CVE-2026-2222",
                "epss_score": 0.01,
                "epss_percentile": 0.40,
                "epss_date": "2026-11-10",
                "in_kev": False,
            }
        ],
    )

    # Target run
    run_id = "run-curr"
    ensure_run(db, run_id, created_at_utc="2026-11-20T00:00:00Z")
    db.execute("INSERT INTO assets (run_id, asset_id, canonical_key) VALUES (?, 'a1', 'host:a1')", [run_id])
    for idx, cve in enumerate(("CVE-2026-1111", "CVE-2026-2222", "CVE-2026-3333", "CVE-2026-4444")):
        fid = f"f-{idx}"
        db.execute(
            "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title) "
            "VALUES (?, ?, 'a1', 'cve_threat', ?, ?, '[\"CWE-94\"]', 'Remote code execution exploit')",
            [run_id, fid, cve, json.dumps([cve])],
        )
        db.execute("INSERT INTO finding_cves VALUES (?, ?, ?)", [run_id, fid, cve])

    sources = {
        "kev_data": {"CVE-2026-4444": {"cve_id": "CVE-2026-4444", "date_added": "2026-11-18"}},
        "epss_data": {
            "CVE-2026-1111": {"epss_score": 0.55, "epss_percentile": 0.98},
            "CVE-2026-2222": {"epss_score": 0.48, "epss_percentile": 0.96},
            "CVE-2026-3333": {"epss_score": 0.002, "epss_percentile": 0.15},
            "CVE-2026-4444": {"epss_score": 0.80, "epss_percentile": 0.99},
        },
        "exploit_data": {
            "CVE-2026-1111": [{"id": "EDB-1"}],
            "CVE-2026-2222": [{"id": "EDB-2"}],
            "CVE-2026-4444": [{"id": "EDB-4"}],
        },
        "sources": {"epss_score_date": "2026-11-20", "epss_model_version": "v2025.03.14"},
    }
    populate_enrichment_snapshots(db, run_id, ctx, sources)

    snaps = {
        r[0]: r[1:]
        for r in db.execute(
            "SELECT cve_id, epss_delta_7d, epss_delta_30d, epss_slope, pre_kev_score, pre_kev_flag, pre_kev_reasons_json "
            "FROM enrichment_snapshots WHERE run_id = ?",
            [run_id],
        ).fetchall()
    }

    # CVE-2026-1111 from SQLite history -> flagged pre_kev!
    assert snaps["CVE-2026-1111"][0] == pytest.approx(0.51, abs=1e-4)
    assert snaps["CVE-2026-1111"][1] == pytest.approx(0.542, abs=1e-4)
    assert snaps["CVE-2026-1111"][2] > 0.1
    assert snaps["CVE-2026-1111"][3] >= 0.65
    assert snaps["CVE-2026-1111"][4] is True
    assert len(json.loads(snaps["CVE-2026-1111"][5])) >= 1

    # CVE-2026-2222 from DuckDB prior snapshot fallback -> flagged pre_kev!
    assert snaps["CVE-2026-2222"][0] > 0.25
    assert snaps["CVE-2026-2222"][3] >= 0.65
    assert snaps["CVE-2026-2222"][4] is True

    # CVE-2026-3333 low flat EPSS -> NOT flagged
    assert snaps["CVE-2026-3333"][4] is False

    # CVE-2026-4444 already in KEV -> pre_kev_flag MUST be False!
    assert snaps["CVE-2026-4444"][4] is False
    db.close()


# ------------------------------------------------------------------
# Pillar 3 & 4: Cross-Component DiffEngine & Adversarial Fail Gate
# ------------------------------------------------------------------


def test_diff_engine_pre_kev_breakouts_and_fail_gate() -> None:
    assert "pre-kev" in VALID_FAIL_ON_VALUES
    db = VppDatabase(":memory:")

    ensure_run(db, "base-run", created_at_utc="2026-11-10T00:00:00Z")
    ensure_run(db, "target-run", created_at_utc="2026-11-20T00:00:00Z")

    for rid in ("base-run", "target-run"):
        db.execute("INSERT INTO assets (run_id, asset_id, canonical_key) VALUES (?, 'a1', 'host:a1')", [rid])
        db.execute(
            "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, title) "
            "VALUES (?, 'f-surge', 'a1', 'cve_threat', 'CVE-2026-5555', '[\"CVE-2026-5555\"]', 'Surging CVE')",
            [rid],
        )
        db.execute(
            "INSERT INTO triage_decisions (run_id, finding_id, asset_id, priority_tier, sla_bucket, decision_status) "
            "VALUES (?, 'f-surge', 'a1', 'P2', '60-day', 'active')",
            [rid],
        )

    upsert_enrichment_snapshots(
        db,
        "base-run",
        [
            {
                "cve_id": "CVE-2026-5555",
                "epss_score": 0.02,
                "epss_delta_7d": 0.0,
                "epss_delta_30d": 0.0,
                "epss_slope": 0.0,
                "pre_kev_score": 0.12,
                "pre_kev_flag": False,
                "pre_kev_reasons": [],
                "in_kev": False,
            }
        ],
    )
    upsert_enrichment_snapshots(
        db,
        "target-run",
        [
            {
                "cve_id": "CVE-2026-5555",
                "epss_score": 0.62,
                "epss_delta_7d": 0.45,
                "epss_delta_30d": 0.60,
                "epss_slope": 0.35,
                "pre_kev_score": 0.91,
                "pre_kev_flag": True,
                "pre_kev_reasons": ["epss_delta_7d=+0.4500 (positive, contrib=+1.800)"],
                "in_kev": False,
            }
        ],
    )

    report = DiffEngine(db).compare("base-run", "target-run", persist=True)
    assert report.new_pre_kev_count == 1
    assert report.summary.new_pre_kev_count == 1
    assert len(report.pre_kev_breakouts) == 1
    assert report.pre_kev_breakouts[0].breakout_kind == "newly_flagged"
    assert evaluate_fail_gate(report, "pre-kev") == 2
    assert should_fail(report, "pre-kev") is True
    assert evaluate_fail_gate(report, "none") == 0
    assert should_fail(report, "none") is False

    persisted_cats = {
        r[0]
        for r in db.execute(
            "SELECT category FROM diff_events WHERE base_run_id = 'base-run' AND target_run_id = 'target-run'"
        ).fetchall()
    }
    assert "pre_kev_breakouts" in persisted_cats

    # Adversarial: a CVE already flagged in_kev=True in target must NOT trigger pre-kev gate
    db.execute("UPDATE enrichment_snapshots SET in_kev = TRUE WHERE run_id = 'target-run'")
    report_kev = DiffEngine(db).compare("base-run", "target-run", persist=False)
    assert report_kev.new_pre_kev_count == 0
    assert evaluate_fail_gate(report_kev, "pre-kev") == 0
    assert should_fail(report_kev, "pre-kev") is False
    db.close()


def test_pre_kev_nan_cvss_and_legacy_sqlite_cache(tmp_path: Path) -> None:
    model = PreKEVModel.load("pre_kev_v1_core", provider="core")
    vel = compute_epss_velocity(
        [("2026-10-01", 0.01, None), ("2026-10-31", 0.65, None)],
        current_score=0.65,
        current_percentile=0.98,
        current_date="2026-10-31",
    )

    # 1. NaN and Inf CVSS must never propagate NaN into features/scores/attributions
    for bad_cvss in (float("nan"), float("inf"), float("-inf")):
        pred = model.predict_cve(
            velocity=vel,
            in_kev=False,
            cvss_score=bad_cvss,
            verified_exploit=True,
            threshold=0.65,
        )
        assert pred.pre_kev_score is not None
        assert not math.isnan(pred.pre_kev_score) and not math.isinf(pred.pre_kev_score)
        assert 0.0 <= pred.pre_kev_score <= 1.0
        for item in pred.attributions:
            assert not math.isnan(float(item["contribution"]))

    # 2. Legacy v2.0.x epss_cache.sqlite3 without epss_history table degrades cleanly to {}
    ctx = _make_ctx(tmp_path, ml_mode="shadow")
    cache = EPSSFeedCache(ctx)
    with sqlite3.connect(cache._sqlite_path) as conn:
        conn.execute("DROP TABLE IF EXISTS epss_history")
        conn.commit()
    cache._write_signature()
    hist = cache.query_history(["CVE-2026-8888"])
    assert hist == {}

    db = VppDatabase(":memory:")
    ensure_run(db, "r-legacy-epss", created_at_utc="2026-11-01T00:00:00Z")
    db.execute("INSERT INTO assets (run_id, asset_id, canonical_key) VALUES ('r-legacy-epss', 'a1', 'host:a1')")
    db.execute(
        "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title) "
        "VALUES ('r-legacy-epss', 'f1', 'a1', 'cve_threat', 'CVE-2026-8888', '[\"CVE-2026-8888\"]', '[\"CWE-94\"]', 'Legacy test')"
    )
    db.execute("INSERT INTO finding_cves VALUES ('r-legacy-epss', 'f1', 'CVE-2026-8888')")
    sources = {
        "epss_data": {"CVE-2026-8888": {"epss_score": 0.42, "epss_percentile": 0.94}},
        "sources": {"epss_score_date": "2026-11-01", "epss_model_version": "v2023.03.01"},
    }
    res = populate_enrichment_snapshots(
        db,
        "r-legacy-epss",
        ctx,
        sources,
    )
    assert res["snapshots_written"] == 1
    row = db.execute(
        "SELECT epss_delta_7d, pre_kev_score FROM enrichment_snapshots WHERE run_id = 'r-legacy-epss' AND cve_id = 'CVE-2026-8888'"
    ).fetchone()
    assert row is not None
    assert row[0] == 0.0
    assert row[1] is not None and 0.0 <= float(row[1]) <= 1.0
    db.close()
