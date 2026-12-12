# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar offline unit & adversarial tests for scale operational caveats and lifecycle harness."""

from __future__ import annotations

from dataclasses import asdict
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vulnparse_pin import __version__
from vulnparse_pin.app.output import export_v2_outputs
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import RunContext, Services
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.reporting.renderer import (
    build_simulator_snapshot,
    export_dossier_bundle,
    render_dossier_html,
    render_dossier_markdown,
)
from vulnparse_pin.storage.db import VppDatabase, copy_readonly_duckdb_snapshot
from vulnparse_pin.storage.repositories import (
    ensure_run,
    get_run_summary_counts,
    ingest_normalized_batches,
    insert_ledger_events,
    list_runs,
    query_findings_page,
    upsert_enrichment_snapshots,
    upsert_scores,
    upsert_triage_decisions,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_SCALE_PATH = REPO_ROOT / "benchmarks" / "bench_scale.py"


def _load_bench_scale_module():
    spec = importlib.util.spec_from_file_location("vpp_test_bench_scale", str(BENCH_SCALE_PATH))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vpp_test_bench_scale"] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_offline_ctx(tmp_path: Path, db: VppDatabase, run_id: str) -> RunContext:
    logger = SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        error=lambda *a, **k: None,
        print_success=lambda *a, **k: None,
        print_info=lambda *a, **k: None,
        phase=lambda *a, **k: None,
    )
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )
    ledger = LedgerService()
    ledger.append_event(
        component="Pipeline",
        event_type="SCAN_COMPLETE",
        subject_ref=f"run:{run_id}",
        reason_code="PASS_EXECUTION_COMPLETED",
        reason_text="Completed synthetic persistence test run.",
        evidence={"run_id": run_id},
    )
    svc = Services(db=db, run_id=run_id, ledger=ledger)
    return RunContext(
        paths=AppPaths.resolve(portable=True),
        pfh=pfh,
        logger=logger,
        services=svc,
        db=db,
        run_id=run_id,
    )


def _seed_large_synthetic_run(
    db: VppDatabase,
    run_id: str,
    *,
    num_prioritized: int = 1400,
    num_deprioritized: int = 1000,
    num_deferred: int = 150,
    num_invalidated: int = 50,
) -> Dict[str, int]:
    """Seed a deterministic multi-thousand finding run directly into DuckDB tables."""
    ensure_run(
        db,
        run_id,
        created_at_utc="2026-12-01T00:00:00Z",
        vpp_version=__version__,
        profile="bod-26-04",
        input_files=["scale_synthetic.nessus"],
    )

    total = num_prioritized + num_deprioritized + num_deferred + num_invalidated
    batch: List[Dict[str, Any]] = []
    for idx in range(total):
        host_idx = idx % 20
        batch.append(
            {
                "ip_address": f"10.50.0.{10 + host_idx}",
                "hostname": f"node-{host_idx:02d}.scale.test",
                "source_format": "nessus-xml",
                "scanner_sig": f"nessus:{200000 + idx}",
                "title": f"Synthetic Scale Finding {idx}",
                "description": f"Synthetic finding description {idx}",
                "solution": "Apply vendor security patch.",
                "severity": "Critical" if idx < num_prioritized + num_invalidated else "Low",
                "cves": [f"CVE-2025-{10000 + idx}"],
                "cwes": ["CWE-79"],
                "affected_port": 443,
                "protocol": "tcp",
                "service_name": "https",
                "scanner_cvss_score": 9.8 if idx < num_prioritized else 4.3,
                "detection_mode": "credentialed_host",
                "ingestion_confidence": 0.95,
            }
        )
    db.ingest_normalized_batches(run_id, [batch])

    rows = db.execute(
        "SELECT finding_id, asset_id, primary_cve FROM findings WHERE run_id = ? ORDER BY primary_cve ASC",
        [run_id],
    ).fetchall()
    assert len(rows) == total

    snaps: List[Dict[str, Any]] = []
    scores: List[Dict[str, Any]] = []
    decisions: List[Dict[str, Any]] = []
    kev_total = 0

    for idx, (fid, aid, cve_id) in enumerate(rows):
        in_kev = idx < 25
        if in_kev:
            kev_total += 1
        snaps.append(
            {
                "cve_id": cve_id,
                "cvss_score": 9.8 if idx < (num_prioritized + num_invalidated) else 4.3,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.85 if in_kev else (0.12 if idx < num_prioritized else 0.005),
                "epss_percentile": 0.99 if in_kev else (0.91 if idx < num_prioritized else 0.20),
                "in_kev": in_kev,
                "verified_exploit": in_kev,
            }
        )
        if idx < num_prioritized:
            op_score = round(9.5 - (idx * 0.001), 4)
            band = "Critical" if idx < 400 else "High"
            tier = "P1" if idx < 400 else "P2"
            sla = "3-day + Forensic Triage" if in_kev else ("14-day" if tier == "P1" else "60-day")
            ssvc = "Act" if tier == "P1" else "Attend"
            d_status = "active"
            d_id = None
            assumed = {}
        elif idx < num_prioritized + num_invalidated:
            op_score = 8.9
            band = "Critical"
            tier = "P1"
            sla = "3-day + Forensic Triage"
            ssvc = "Act"
            d_status = "deferred_invalidated"
            d_id = f"dec-inv-{idx}"
            assumed = {"violated_predicates": ["kev_flipped"], "owner": "secops"}
        elif idx < num_prioritized + num_invalidated + num_deferred:
            op_score = 5.1
            band = "Medium"
            tier = "P3"
            sla = "Fix on Upgrade"
            ssvc = "Track*"
            d_status = "deferred_valid"
            d_id = f"dec-val-{idx}"
            assumed = {"owner": "core-infra", "expires_at": "2099-01-01"}
        else:
            op_score = 2.4
            band = "Low"
            tier = "P4"
            sla = "Fix on Upgrade"
            ssvc = "Track"
            d_status = "active"
            d_id = None
            assumed = {}

        scores.append(
            {
                "finding_id": fid,
                "asset_id": aid,
                "scoring_track": "cve_threat",
                "raw_risk_score": op_score,
                "operational_score": op_score,
                "risk_band": band,
            }
        )
        decisions.append(
            {
                "finding_id": fid,
                "asset_id": aid,
                "profile": "bod-26-04",
                "priority_tier": tier,
                "sla_bucket": sla,
                "sla_days": 3 if sla.startswith("3-day") else 60,
                "ssvc_action": ssvc,
                "decision_status": d_status,
                "decision_id": d_id,
                "assumed_state": assumed,
                "rationale_summary": f"Synthetic triage decision {idx}",
            }
        )

    upsert_enrichment_snapshots(db, run_id, snaps)
    upsert_scores(db, run_id, scores)
    upsert_triage_decisions(db, run_id, decisions)
    return {
        "total": total,
        "prioritized": num_prioritized + num_invalidated,
        "invalidated": num_invalidated,
        "deferred": num_deferred,
        "deprioritized": num_deprioritized,
        "active": num_prioritized + num_invalidated + num_deprioritized,
        "kev": kev_total,
    }


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Resource Pragma Validation Diagnostics
# ---------------------------------------------------------------------------


def test_p1_vpp_database_resource_pragma_ergonomics_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spill_dir = tmp_path / "duck_spill"
    db_path = tmp_path / "pragmas.vpp.db"

    with VppDatabase(
        db_path,
        memory_limit="512MB",
        temp_directory=spill_dir,
        threads=2,
    ) as db:
        assert db.memory_limit == "512MB"
        assert db.threads == 2
        assert db.temp_directory == spill_dir
        assert spill_dir.is_dir()
        if os.name == "posix":
            assert stat.S_IMODE(spill_dir.stat().st_mode) == 0o700
        active_threads = int(db.execute("SELECT current_setting('threads')").fetchone()[0])
        assert active_threads == 2
        active_temp = str(db.execute("SELECT current_setting('temp_directory')").fetchone()[0])
        assert spill_dir.name in active_temp

    # Decimal and binary units on :memory: and read_only=True DBs
    with VppDatabase(":memory:", memory_limit="0.5GB", threads=1) as mem_db:
        assert mem_db.memory_limit == "0.5GB"
        assert mem_db.threads == 1

    with VppDatabase(db_path, read_only=True, memory_limit="256MiB", threads=2) as ro_db:
        assert ro_db.memory_limit == "256MiB"
        assert int(ro_db.execute("SELECT current_setting('threads')").fetchone()[0]) == 2

    # Environment variable defaults when kwargs are omitted, and kwarg precedence
    monkeypatch.setenv("VPP_DUCKDB_MEMORY_LIMIT", "384MB")
    monkeypatch.setenv("VPP_DUCKDB_THREADS", "3")
    with VppDatabase(db_path, read_only=True) as env_db:
        assert env_db.memory_limit == "384MB"
        assert env_db.threads == 3
    with VppDatabase(db_path, read_only=True, memory_limit="256MB", threads=1) as override_db:
        assert override_db.memory_limit == "256MB"
        assert override_db.threads == 1

    monkeypatch.delenv("VPP_DUCKDB_MEMORY_LIMIT", raising=False)
    monkeypatch.delenv("VPP_DUCKDB_THREADS", raising=False)

    # Clear ValueError diagnostics on invalid pragma inputs
    for bad_mem in ("", "   ", "0GB", "0.00GB", "-4GB", "12PB", "unlimited", 512):
        with pytest.raises(ValueError, match="memory_limit"):
            VppDatabase(":memory:", memory_limit=bad_mem)

    for bad_threads in (0, -2, 257, True, "0", "999", "two", "1.5"):
        with pytest.raises(ValueError, match="threads"):
            VppDatabase(":memory:", threads=bad_threads)

    with pytest.raises(ValueError, match="temp_directory"):
        VppDatabase(":memory:", temp_directory="   ")

    # Failing read_only open on a missing DB must NOT leave behind a newly created temp_directory
    unused_spill = tmp_path / "never_created_spill"
    with pytest.raises(FileNotFoundError):
        VppDatabase(tmp_path / "missing.vpp.db", read_only=True, temp_directory=unused_spill)
    assert not unused_spill.exists()


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Checkpoint, Large-Run Dossier, Mini Lifecycle)
# ---------------------------------------------------------------------------


def test_p2_checkpoint_compacts_wal_preserves_0600_and_noop_on_ro_and_memory(
    tmp_path: Path,
) -> None:
    # 1. :memory: DB checkpoint is a safe zero-byte no-op
    with VppDatabase(":memory:") as mem_db:
        mem_stats = mem_db.checkpoint()
        assert mem_stats == {
            "db_bytes_before": 0,
            "wal_bytes_before": 0,
            "db_bytes_after": 0,
            "wal_bytes_after": 0,
        }

    # 2. Writable file-backed DB: grow WAL, checkpoint compacts it & enforces 0o600
    db_path = tmp_path / "wal_compact.vpp.db"
    wal_path = Path(f"{db_path}.wal")
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-wal", vpp_version=__version__, profile="bod-26-04")
        batch = [
            {
                "ip_address": f"10.10.{i // 200}.{(i % 200) + 1}",
                "hostname": f"wal-host-{i % 50}.test",
                "source_format": "nessus-xml",
                "scanner_sig": f"nessus:{300000 + i}",
                "title": f"WAL Growth Finding {i}",
                "description": "X" * 256,
                "solution": "Upgrade component.",
                "severity": "High",
                "cves": [f"CVE-2026-{10000 + i}"],
                "detection_mode": "credentialed_host",
                "ingestion_confidence": 0.95,
            }
            for i in range(1500)
        ]
        db.ingest_normalized_batches("run-wal", [batch])

        # Calling checkpoint inside an open transaction must fail closed
        with db.transaction():
            with pytest.raises(RuntimeError, match="active transaction"):
                db.checkpoint()

        cp_stats = db.checkpoint()
        assert set(cp_stats.keys()) == {
            "db_bytes_before",
            "wal_bytes_before",
            "db_bytes_after",
            "wal_bytes_after",
        }
        assert cp_stats["db_bytes_after"] > 0
        assert cp_stats["wal_bytes_after"] <= cp_stats["wal_bytes_before"]
        assert cp_stats["wal_bytes_after"] <= 4096
        if os.name == "posix":
            assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
            if wal_path.exists():
                assert stat.S_IMODE(wal_path.stat().st_mode) == 0o600

    # 3. read_only=True checkpoint is a safe non-mutating no-op
    mtime_before = db_path.stat().st_mtime_ns
    with VppDatabase(db_path, read_only=True) as ro_db:
        ro_stats = ro_db.checkpoint()
        assert ro_stats["db_bytes_before"] == ro_stats["db_bytes_after"]
        assert ro_stats["wal_bytes_before"] == ro_stats["wal_bytes_after"]
        assert ro_stats["db_bytes_after"] > 0
    assert db_path.stat().st_mtime_ns == mtime_before


def test_p2_large_run_dossier_rendering_bounded_with_exact_kpis_and_truncation_notice(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "large_dossier.vpp.db"
    with VppDatabase(db_path) as db:
        counts = _seed_large_synthetic_run(
            db,
            "run-large-2600",
            num_prioritized=1400,
            num_deprioritized=1000,
            num_deferred=150,
            num_invalidated=50,
        )
        assert counts["total"] == 2600

        md_out = render_dossier_markdown(db, "run-large-2600")
        html_out = render_dossier_html(db, "run-large-2600")
        bundle = export_dossier_bundle(
            db,
            "run-large-2600",
            tmp_path / "bundle_out",
            max_prioritized=500,
            max_deprioritized=200,
        )
        bundle_md = bundle["markdown"].read_text(encoding="utf-8")
        bundle_html = bundle["html"].read_text(encoding="utf-8")

        expected_phrase = (
            "of 2600 total findings; query .vpp.db via vpp ui / vpp gui / vpp mcp for full pagination"
        )
        for doc in (md_out, html_out, bundle_md, bundle_html):
            assert "Showing top " in doc
            assert expected_phrase in doc
            assert "2600" in doc  # Exact SQL total findings KPI
            assert f"Prioritized: {counts['prioritized']}" in doc
            assert f"Deprioritized: {counts['deprioritized']}" in doc

        # Bounded output size (far smaller than unbounded 2,600 detail cards)
        assert len(md_out.encode("utf-8")) < 2_500_000
        assert len(html_out.encode("utf-8")) < 3_500_000
        # Strict offline HTML invariants preserved
        assert "<script" not in html_out.lower()
        assert "http://" not in html_out.lower()

        # Verify build_simulator_snapshot bounds large runs while preserving exact full-run KPIs
        snap = build_simulator_snapshot(db, "run-large-2600", max_findings=500)
        assert len(snap["findings"]) == 500
        assert snap["summary"]["total_findings"] == counts["active"]
        assert snap["summary"]["findings_shown"] == 500
        assert snap["summary"]["findings_truncated"] is True
        assert snap["summary"]["waived_findings"] == counts["deferred"]
        assert snap["summary"]["invalidated_findings"] == counts["invalidated"]
        assert snap["summary"]["kev_findings"] == counts["kev"]
        assert "query .vpp.db via vpp ui / vpp gui / vpp mcp for full pagination" in snap["summary"]["truncation_note"]

        # Normal-sized run must NOT emit a spurious truncation notice
        _seed_large_synthetic_run(
            db,
            "run-small-8",
            num_prioritized=4,
            num_deprioritized=2,
            num_deferred=1,
            num_invalidated=1,
        )
        small_md = render_dossier_markdown(db, "run-small-8")
        small_html = render_dossier_html(db, "run-small-8")
        assert "DISPLAY CAP NOTICE" not in small_md
        assert "DISPLAY CAP NOTICE" not in small_html


def test_p2_mini_lifecycle_scale_benchmark_end_to_end(tmp_path: Path) -> None:
    bench_mod = _load_bench_scale_module()
    json_out = tmp_path / "mini_lifecycle.json"
    rc = bench_mod.main(
        [
            "--findings",
            "500",
            "--hosts",
            "16",
            "--lifecycle",
            "--json-out",
            str(json_out),
        ]
    )
    assert rc == 0
    assert json_out.is_file()

    def _reject_nan(tok: str) -> Any:
        raise ValueError(f"Unexpected non-finite JSON token: {tok}")

    payload = json.loads(json_out.read_text(encoding="utf-8"), parse_constant=_reject_nan)
    assert payload["environment"]["lifecycle"] is True
    assert payload["environment"]["hosts"] == 16
    assert len(payload["results"]) == 1
    res = payload["results"][0]
    assert res["lifecycle"] is True
    assert res["raw_findings"] == 500
    assert res["wave1_sec"] > 0.0
    assert res["checkpoint_sec"] >= 0.0
    assert res["wal_bytes_after_checkpoint"] <= res["wal_bytes_before_checkpoint"]
    assert res["db_bytes"] > 0
    assert res["projected_findings_closed"] >= 1
    assert res["handoff_id"].startswith("hof_v1_")
    assert res["ro_query_ms"] >= 0.0
    assert res["render_sec"] >= 0.0
    assert res["dossier_md_bytes"] > 0
    assert res["dossier_html_bytes"] > 0
    assert res["diff_verify_sec"] >= 0.0
    assert res["handoff_verification_status"] == "VERIFIED_CLOSED"
    assert res["verified_closed_count"] == res["projected_findings_closed"]


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (app/output.py Checkpoint -> Concurrent RO Snapshot)
# ---------------------------------------------------------------------------


def test_p3_output_persistence_checkpoints_wal_for_concurrent_ro_snapshot_queries(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "scan_checkpoint.vpp.db"
    wal_path = Path(f"{db_path}.wal")
    rm_path = tmp_path / "out" / "runmanifest.json"
    snap_path = tmp_path / "snap" / "concurrent_ro.vpp.db"

    with VppDatabase(db_path) as db:
        run_id = "run-output-cp"
        _seed_large_synthetic_run(
            db,
            run_id,
            num_prioritized=600,
            num_deprioritized=500,
            num_deferred=50,
            num_invalidated=50,
        )
        ctx = _make_offline_ctx(tmp_path, db, run_id)
        snap_ledger = ctx.services.ledger.snapshot()
        insert_ledger_events(
            db,
            run_id,
            [asdict(e) for e in snap_ledger.entries],
            replace_existing=True,
        )

        wal_before = wal_path.stat().st_size if wal_path.exists() else 0
        args = SimpleNamespace(
            output_all=None,
            output=None,
            output_csv=None,
            output_md=None,
            output_md_technical=None,
            output_html=None,
            output_dossier=None,
            output_runmanifest=str(rm_path),
            template_dir=None,
            csv_profile="full",
            no_csv_sanitize=False,
            confirm_unsafe_csv=False,
            overlay_mode="namespace",
            pretty_print=False,
            runmanifest_mode="compact",
        )
        written = export_v2_outputs(
            ctx=ctx,
            db=db,
            run_id=run_id,
            args=args,
            config_hashes={"config_yaml_sha256": "sha256:" + "a" * 64},
        )
        assert written["runmanifest"] == rm_path.resolve()

        # Post-commit checkpoint must leave WAL tiny/zero while writable DB is still open
        wal_after = wal_path.stat().st_size if wal_path.exists() else 0
        assert wal_after <= wal_before
        assert wal_after <= 4096

        # Immediate zero-source-write RO snapshot + concurrent RO queries must succeed cleanly
        copy_readonly_duckdb_snapshot(db_path, snap_path)
        snap_wal = Path(f"{snap_path}.wal")
        assert (snap_wal.stat().st_size if snap_wal.exists() else 0) <= 4096

        with VppDatabase(snap_path, read_only=True) as ro_db:
            runs = list_runs(ro_db)
            assert [r["run_id"] for r in runs] == [run_id]
            summary = get_run_summary_counts(ro_db, run_id)
            assert summary["total_findings"] == 1200
            rows, total = query_findings_page(ro_db, run_id, priority_tier="P1", limit=50, offset=0)
            assert len(rows) == 50
            assert total >= 400


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (SQL Injection & Symlink Fail-Closed)
# ---------------------------------------------------------------------------


def test_p4_sqli_env_vars_and_symlink_temp_dir_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_db = tmp_path / "never_created.vpp.db"

    # SQL injection payloads in VPP_DUCKDB_MEMORY_LIMIT must fail closed before connect
    for sqli_mem in (
        "1GB; DROP TABLE runs;--",
        "1GB'; ATTACH '/tmp/pwn.db' AS pwn;--",
        "512MB\nSET threads=1",
        "1GB`id`",
    ):
        monkeypatch.setenv("VPP_DUCKDB_MEMORY_LIMIT", sqli_mem)
        monkeypatch.delenv("VPP_DUCKDB_THREADS", raising=False)
        with pytest.raises(ValueError, match="memory_limit"):
            VppDatabase(target_db)
        assert not target_db.exists()

    # SQL injection payloads in VPP_DUCKDB_THREADS must fail closed before connect
    monkeypatch.delenv("VPP_DUCKDB_MEMORY_LIMIT", raising=False)
    for sqli_threads in (
        "4; ATTACH '/tmp/pwn.db' AS pwn;--",
        "2; DROP TABLE runs;--",
        "4\nDROP TABLE runs",
        "1 OR 1=1",
    ):
        monkeypatch.setenv("VPP_DUCKDB_THREADS", sqli_threads)
        with pytest.raises(ValueError, match="threads"):
            VppDatabase(target_db)
        assert not target_db.exists()

    monkeypatch.delenv("VPP_DUCKDB_THREADS", raising=False)

    # SQL injection payload in temp_directory must fail closed
    evil_dir = tmp_path / "spill'; DROP TABLE runs;--"
    with pytest.raises(ValueError, match="temp_directory"):
        VppDatabase(target_db, temp_directory=evil_dir)
    assert not target_db.exists()

    # Symlinked temp_directory (leaf and ancestor) must fail closed
    real_dir = tmp_path / "real_spill"
    real_dir.mkdir(mode=0o700)
    sym_leaf = tmp_path / "sym_spill"
    sym_leaf.symlink_to(real_dir)
    with pytest.raises(ValueError, match="Refusing symlink"):
        VppDatabase(target_db, temp_directory=sym_leaf)
    assert not target_db.exists()

    with pytest.raises(ValueError, match="Refusing symlink"):
        VppDatabase(target_db, temp_directory=sym_leaf / "nested")
    assert not target_db.exists()


def test_p4_symlink_wal_before_checkpoint_fails_closed(tmp_path: Path) -> None:
    db_path = tmp_path / "wal_symlink.vpp.db"
    wal_path = Path(f"{db_path}.wal")
    decoy_target = tmp_path / "sensitive_target.txt"
    decoy_target.write_text("DO_NOT_OVERWRITE_SECRET_MARKER\n", encoding="utf-8")

    with VppDatabase(db_path) as db:
        ensure_run(db, "run-sym", vpp_version=__version__, profile="default")
        db.checkpoint()
        if wal_path.exists():
            wal_path.unlink()
        wal_path.symlink_to(decoy_target)

        with pytest.raises(ValueError, match="Refusing symlink"):
            db.checkpoint()

        # Remove symlink before __exit__ close so DuckDB cleanup does not follow attacker link
        wal_path.unlink()

    assert decoy_target.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE_SECRET_MARKER\n"
