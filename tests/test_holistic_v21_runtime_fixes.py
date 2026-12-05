# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Regression tests for holistic v2.1.0 pre-release core runtime audit remediations."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import threading
from typing import Any, Dict, List, Optional, Tuple

import pytest

from vulnparse_pin.app.runtime_helpers import build_feed_cache_policy
from vulnparse_pin.cli.args import get_args
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    DecisionsRegistry,
    locked_yaml_file as real_locked_yaml_file,
    make_deterministic_decision_id,
    upsert_decision as real_upsert_decision,
)
from vulnparse_pin.core.classes.dataclass import FeedSpec
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.mcp.server import (
    VppMcpHttpServer,
    VppMcpServer,
    create_http_server,
)
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher, _SilentFeedLogger
from vulnparse_pin.ml.registry import _read_verified_regular_bytes
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    get_finding_detail,
    get_run_summary_counts,
    query_findings_page,
    upsert_remediation_actions,
)
from vulnparse_pin.ui.app import VppApp
from vulnparse_pin.utils.feed_cache import FeedCacheManager


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _insert_asset(
    db: VppDatabase,
    run_id: str,
    asset_id: str,
    *,
    hostname: str,
    ip_address: str = "10.10.0.10",
    internet_facing: bool = True,
    inventory_status: str = "matched",
    matched_rule_id: Optional[str] = "rule-prod-web",
) -> None:
    db.execute(
        """
        INSERT INTO assets (
            run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
            image_or_repo, os, declared_criticality, derived_criticality,
            internet_facing, owner, env_tags_json, inventory_status,
            matched_rule_id, open_ports_json
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'linux', 'critical', 'critical', ?, 'secops@acme.test', '{}', ?, ?, '[443]')
        """,
        [
            run_id,
            asset_id,
            f"host={hostname}",
            hostname,
            ip_address,
            internet_facing,
            inventory_status,
            matched_rule_id,
        ],
    )


def _insert_finding(
    db: VppDatabase,
    run_id: str,
    finding_id: str,
    asset_id: str,
    *,
    primary_cve: str,
    cves: Optional[List[str]] = None,
    title: str = "Remote code execution vulnerability",
    package_purl: Optional[str] = "pkg:pypi/example-pkg@1.0.0",
    scanner_cvss: float = 8.1,
) -> None:
    all_cves = list(cves) if cves is not None else [primary_cve]
    db.execute(
        """
        INSERT INTO findings (
            run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json,
            cwes_json, ghsa_ids_json, title, description, solution, plugin_output,
            affected_port, protocol, service_name, location_uri, line_number,
            package_purl, scanner_severity, scanner_cvss_score, scanner_cvss_vector,
            detection_mode, signal_reliability, ingestion_confidence, fidelity_tier,
            source_format, references_json, tags_json, exploit_evidence,
            is_deduplicated, source_count
        ) VALUES (
            ?, ?, ?, 'cve_threat', ?, ?, '["CWE-94"]', '[]', ?, 'Detailed RCE description',
            'Upgrade package', 'output', 443, 'tcp', 'https', NULL, NULL,
            ?, 'high', ?, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'confirmed', 0.95, 0.95, 'high', 'trivy', '[]', '[]', FALSE, FALSE, 1
        )
        """,
        [
            run_id,
            finding_id,
            asset_id,
            primary_cve,
            json.dumps(all_cves),
            title,
            package_purl,
            scanner_cvss,
        ],
    )
    for cve in all_cves:
        db.execute(
            "INSERT INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
            [run_id, finding_id, cve],
        )


def _insert_snapshot(
    db: VppDatabase,
    run_id: str,
    cve_id: str,
    *,
    cvss_score: Optional[float] = 9.8,
    cvss_vector: Optional[str] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cvss_version: Optional[str] = "3.1",
    cvss_provenance: Optional[str] = "NVD",
    epss_score: Optional[float] = 0.25,
    epss_percentile: Optional[float] = 0.90,
    epss_date: Optional[str] = "2026-03-01",
    in_kev: bool = False,
    kev_date_added: Optional[str] = None,
    kev_due_date: Optional[str] = None,
    kev_ransomware: Optional[str] = None,
    verified_exploit: bool = False,
    exploit_refs_json: str = "[]",
    ghsa_ids_json: str = "[]",
    osv_ids_json: str = "[]",
    epss_delta_7d: Optional[float] = None,
    epss_delta_30d: Optional[float] = None,
    epss_slope: Optional[float] = None,
    pre_kev_score: Optional[float] = None,
    pre_kev_flag: bool = False,
    pre_kev_reasons_json: str = "[]",
) -> None:
    db.execute(
        """
        INSERT INTO enrichment_snapshots (
            run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
            epss_score, epss_percentile, epss_model_version, epss_date, in_kev,
            kev_date_added, kev_due_date, kev_ransomware, kev_required_action,
            verified_exploit, heuristic_exploit_mention, exploit_refs_json,
            ghsa_ids_json, osv_ids_json, enrichment_confidence, sources_json,
            epss_delta_7d, epss_delta_30d, epss_slope, pre_kev_score,
            pre_kev_flag, pre_kev_reasons_json
        ) VALUES (
            ?, ?, ?, ?, ?, ?,
            ?, ?, 'v2025.03.14', ?, ?,
            ?, ?, ?, NULL,
            ?, FALSE, ?,
            ?, ?, 0.9, '["nvd","epss"]',
            ?, ?, ?, ?,
            ?, ?
        )
        """,
        [
            run_id,
            cve_id,
            cvss_score,
            cvss_vector,
            cvss_version,
            cvss_provenance,
            epss_score,
            epss_percentile,
            epss_date,
            in_kev,
            kev_date_added,
            kev_due_date,
            kev_ransomware,
            verified_exploit,
            exploit_refs_json,
            ghsa_ids_json,
            osv_ids_json,
            epss_delta_7d,
            epss_delta_30d,
            epss_slope,
            pre_kev_score,
            pre_kev_flag,
            pre_kev_reasons_json,
        ],
    )


def _insert_score_and_triage(
    db: VppDatabase,
    run_id: str,
    finding_id: str,
    asset_id: str,
    *,
    primary_cve: str,
    profile: str = "bod-26-04",
    operational_score: float = 8.5,
    in_kev: bool = False,
    priority_tier: str = "P1",
    sla_bucket: str = "14-day",
    sla_days: int = 14,
    decision_status: str = "active",
    decision_id: Optional[str] = None,
    assumed_state: Optional[Dict[str, Any]] = None,
) -> None:
    trace = {
        "primary_cve": primary_cve,
        "in_kev": in_kev,
        "raw_risk_score": operational_score,
    }
    db.execute(
        """
        INSERT INTO scores (
            run_id, finding_id, asset_id, scoring_track, raw_risk_score,
            operational_score, risk_band, score_trace_json
        ) VALUES (?, ?, ?, 'cve_threat', ?, ?, 'Critical', ?)
        """,
        [run_id, finding_id, asset_id, operational_score, operational_score, json.dumps(trace)],
    )
    db.execute(
        """
        INSERT INTO triage_decisions (
            run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
            ssvc_action, sla_bucket, sla_days, decision_status, decision_id,
            assumed_state_json, rationale_summary
        ) VALUES (?, ?, ?, ?, ?, 'OAL-1', 'Act', ?, ?, ?, ?, ?, 'seeded')
        """,
        [
            run_id,
            finding_id,
            asset_id,
            profile,
            priority_tier,
            sla_bucket,
            sla_days,
            decision_status,
            decision_id,
            json.dumps(assumed_state or {}),
        ],
    )


# ------------------------------------------------------------------
# 1. A-P1-1: MCP vpp_diff_and_drift(re_enrich=True) preserves snapshots,
#    profile, Pre-KEV, stored assumptions, and loads verified offline caches
# ------------------------------------------------------------------


def test_mcp_diff_re_enrich_preserves_snapshots_profile_pre_kev_and_offline_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws_re_enrich"
    ws.mkdir(parents=True)
    db_path = ws / "workspace.vpp.db"

    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(
            db,
            "run-base",
            created_at_utc="2026-03-01T00:00:00Z",
            profile="bod-26-04",
            intel_metadata={"kev_catalog_version": "2026.03.01", "epss_model_version": "v2025.03.14"},
        )
        ensure_run(
            db,
            "run-target",
            created_at_utc="2026-03-08T00:00:00Z",
            profile="bod-26-04",
            intel_metadata={
                "kev_catalog_version": "2026.03.08",
                "epss_model_version": "v2025.03.14",
                "epss_score_date": "2026-03-08",
            },
        )
        for rid in ("run-base", "run-target"):
            _insert_asset(db, rid, "asset-1", hostname="edge-api-01")
            _insert_finding(db, rid, "f-kev", "asset-1", primary_cve="CVE-2024-11111", title="Edge RCE")
            _insert_finding(db, rid, "f-prekev", "asset-1", primary_cve="CVE-2024-22222", title="Pre-KEV Auth Bypass")
            _insert_finding(db, rid, "f-cache-kev", "asset-1", primary_cve="CVE-2024-33333", title="Offline Cache KEV")

        # Baseline: none in KEV, none Pre-KEV; f-kev was deferred assuming in_kev=False
        _insert_snapshot(db, "run-base", "CVE-2024-11111", cvss_score=9.8, epss_score=0.12, in_kev=False)
        _insert_snapshot(db, "run-base", "CVE-2024-22222", cvss_score=8.8, epss_score=0.05, in_kev=False, pre_kev_flag=False)
        _insert_snapshot(db, "run-base", "CVE-2024-33333", cvss_score=7.5, epss_score=0.10, in_kev=False)
        _insert_score_and_triage(
            db,
            "run-base",
            "f-kev",
            "asset-1",
            primary_cve="CVE-2024-11111",
            in_kev=False,
            decision_status="deferred_valid",
            decision_id="dec-stored-kev",
            assumed_state={"assumed_state": {"in_kev": False}, "expires_at": "2099-12-31"},
        )
        _insert_score_and_triage(db, "run-base", "f-prekev", "asset-1", primary_cve="CVE-2024-22222")
        _insert_score_and_triage(db, "run-base", "f-cache-kev", "asset-1", primary_cve="CVE-2024-33333")

        # Target: CVE-2024-11111 entered KEV + NVD CVSS + GHSA/OSV + verified exploit;
        #         CVE-2024-22222 has Pre-KEV breakout with EPSS velocity
        _insert_snapshot(
            db,
            "run-target",
            "CVE-2024-11111",
            cvss_score=9.8,
            cvss_provenance="NVD",
            epss_score=0.91,
            epss_percentile=0.99,
            epss_date="2026-03-08",
            in_kev=True,
            kev_date_added="2026-03-07",
            kev_due_date="2026-03-21",
            kev_ransomware="false",
            verified_exploit=True,
            exploit_refs_json='[{"exploit_id": "51001", "source": "Exploit-DB"}]',
            ghsa_ids_json='["GHSA-aaaa-bbbb-cccc"]',
            osv_ids_json='["OSV-2026-0001"]',
        )
        _insert_snapshot(
            db,
            "run-target",
            "CVE-2024-22222",
            cvss_score=8.8,
            cvss_provenance="NVD",
            epss_score=0.62,
            epss_percentile=0.97,
            epss_date="2026-03-08",
            in_kev=False,
            epss_delta_7d=0.45,
            epss_delta_30d=0.57,
            epss_slope=0.055,
            pre_kev_score=0.92,
            pre_kev_flag=True,
            pre_kev_reasons_json='["rapid_epss_velocity","cwe_auth_bypass"]',
        )
        _insert_snapshot(
            db,
            "run-target",
            "CVE-2024-33333",
            cvss_score=7.5,
            cvss_provenance="NVD",
            epss_score=0.11,
            epss_percentile=0.72,
            epss_date="2026-03-08",
            in_kev=False,
        )
        _insert_score_and_triage(
            db,
            "run-target",
            "f-kev",
            "asset-1",
            primary_cve="CVE-2024-11111",
            in_kev=True,
            decision_status="deferred_valid",
            decision_id="dec-stored-kev",
            assumed_state={"assumed_state": {"in_kev": False}, "expires_at": "2099-12-31"},
        )
        _insert_finding(db, "run-target", "f-prekev-stored", "asset-1", primary_cve="CVE-2024-44444", title="Stored Pre-KEV Velocity")
        _insert_snapshot(
            db,
            "run-target",
            "CVE-2024-44444",
            cvss_score=8.1,
            cvss_provenance="NVD",
            epss_score=0.58,
            epss_percentile=0.96,
            epss_date="2026-03-08",
            in_kev=False,
            epss_delta_7d=0.45,
            epss_delta_30d=0.57,
            epss_slope=0.055,
            pre_kev_score=0.91,
            pre_kev_flag=True,
            pre_kev_reasons_json='["rapid_epss_velocity"]',
        )
        _insert_score_and_triage(db, "run-target", "f-prekev", "asset-1", primary_cve="CVE-2024-22222")
        _insert_score_and_triage(db, "run-target", "f-cache-kev", "asset-1", primary_cve="CVE-2024-33333")
        _insert_score_and_triage(db, "run-target", "f-prekev-stored", "asset-1", primary_cve="CVE-2024-44444")

    # Capture calls to run_v2_duckdb_pipeline to verify profile + preserved snapshot state inside temp DB
    captured: Dict[str, Any] = {}
    import vulnparse_pin.core.passes as passes_mod

    orig_run_v2 = passes_mod.run_v2_duckdb_pipeline

    def _spy_run_v2(v2_ctx: Any, **kwargs: Any) -> Any:
        captured["profile"] = kwargs.get("profile")
        re_id = v2_ctx.run_id
        snap_rows = v2_ctx.db.execute(
            """
            SELECT cve_id, cvss_score, cvss_provenance, in_kev, kev_ransomware,
                   verified_exploit, ghsa_ids_json, osv_ids_json,
                   epss_delta_7d, epss_delta_30d, epss_slope,
                   pre_kev_score, pre_kev_flag, pre_kev_reasons_json
            FROM enrichment_snapshots
            WHERE run_id = ?
            """,
            [re_id],
        ).fetchall()
        captured["snaps"] = {str(r[0]): r for r in snap_rows}
        run_prof = v2_ctx.db.execute("SELECT profile FROM runs WHERE run_id = ?", [re_id]).fetchone()
        captured["cloned_profile"] = run_prof[0] if run_prof else None
        return orig_run_v2(v2_ctx, **kwargs)

    monkeypatch.setattr(passes_mod, "run_v2_duckdb_pipeline", _spy_run_v2)

    # Cold cache run: must preserve stored KEV, NVD CVSS, GHSA/OSV, Exploit-DB, Pre-KEV, profile, and stored assumptions
    cfg = McpServerConfig(db_path=db_path, allow_write=False, workspace_root=ws)
    dispatcher = McpToolDispatcher(cfg)
    res = dispatcher.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "run-base", "target_run_id": "run-target", "re_enrich": True, "fail_on": "stale-assumption"},
    )
    assert res["isError"] is False
    sc = res["structuredContent"]
    assert captured["profile"] == "bod-26-04"
    assert captured["cloned_profile"] == "bod-26-04"

    snap_kev = captured["snaps"]["CVE-2024-11111"]
    assert snap_kev[1] == pytest.approx(9.8)
    assert snap_kev[2] == "NVD"
    assert bool(snap_kev[3]) is True
    assert str(snap_kev[4]).lower() == "false"
    assert bool(snap_kev[5]) is True
    assert "GHSA-aaaa-bbbb-cccc" in str(snap_kev[6])
    assert "OSV-2026-0001" in str(snap_kev[7])

    snap_pk = captured["snaps"]["CVE-2024-22222"]
    # Baseline EPSS (0.05 on 2026-03-01) -> target EPSS (0.62 on 2026-03-08) recomputes
    # 7d delta = 0.57, logit/day slope = (logit(0.62) - logit(0.05)) / 7 ~= 0.49057, and live Pre-KEV prediction,
    # while preserving stored 30d delta (0.57) when 30d baseline history is absent.
    assert snap_pk[8] == pytest.approx(0.57)
    assert snap_pk[9] == pytest.approx(0.57)
    assert snap_pk[10] == pytest.approx(0.49057, abs=1e-4)
    assert float(snap_pk[11]) >= 0.65
    assert bool(snap_pk[12]) is True
    assert "velocity_surge" in str(snap_pk[13])

    # Without baseline EPSS history, stored 7d/30d deltas and Pre-KEV metadata are preserved verbatim
    snap_pk_stored = captured["snaps"]["CVE-2024-44444"]
    assert snap_pk_stored[8] == pytest.approx(0.45)
    assert snap_pk_stored[9] == pytest.approx(0.57)
    assert snap_pk_stored[10] == pytest.approx(0.055)
    assert snap_pk_stored[11] == pytest.approx(0.91)
    assert bool(snap_pk_stored[12]) is True
    assert "rapid_epss_velocity" in str(snap_pk_stored[13])

    assert sc["summary"]["invalidated_assumptions"] >= 1
    assert sc["summary"]["threat_intel_escalated"] >= 1
    assert sc["gate_exit_code"] == 2

    # Original DB must remain untouched (still exactly 2 runs)
    with VppDatabase(db_path, read_only=True) as db:
        orig_runs = [r[0] for r in db.execute("SELECT run_id FROM runs ORDER BY run_id").fetchall()]
    assert orig_runs == ["run-base", "run-target"]

    # Now populate a verified offline local KEV cache under isolated XDG data cache dir
    # adding CVE-2024-33333 to KEV and verify re_enrich=True picks it up strictly offline
    app_paths = AppPaths.resolve(portable=False)
    app_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    cache_pfh = PermFileHandler(
        logger=_SilentFeedLogger(),
        root_dir=app_paths.cache_dir,
        allowed_roots=[app_paths.cache_dir],
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )
    bundle = ConfigProjector.load_packaged_default_bundle()
    fc = FeedCacheManager(
        cache_dir=app_paths.cache_dir,
        pfh=cache_pfh,
        logger=_SilentFeedLogger(),
        specs={
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        },
        policy=build_feed_cache_policy(bundle.global_config),
        nvd_feeds_dir=app_paths.nvd_feeds_dir,
    )
    kev_payload = {
        "catalogVersion": "2026.03.10",
        "dateReleased": "2026-03-10",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-33333",
                "dateAdded": "2026-03-10",
                "dueDate": "2026-03-24",
                "knownRansomwareCampaignUse": "Known",
                "requiredAction": "Patch immediately",
            }
        ],
    }
    fc.write_atomic(
        "kev",
        json.dumps(kev_payload).encode("utf-8"),
        source_url="file:///offline/kev.json",
        mode="Offline-Import",
        validated=False,
        checksum_src="Local",
    )

    captured.clear()
    res_offline = dispatcher.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "run-base", "target_run_id": "run-target", "re_enrich": True},
    )
    assert res_offline["isError"] is False
    assert bool(captured["snaps"]["CVE-2024-33333"][3]) is True
    escalated_cves = {
        item.get("primary_cve")
        for item in res_offline["structuredContent"].get("threat_intel_escalated", [])
    }
    assert "CVE-2024-33333" in escalated_cves


# ------------------------------------------------------------------
# 2. A-P2-1: Inline assets.yaml waivers honored in MCP diff & deferral
# ------------------------------------------------------------------


def test_mcp_inline_assets_waivers_in_diff_and_propose_deferral(tmp_path: Path) -> None:
    ws = tmp_path / "ws_inline"
    ws.mkdir(parents=True)
    db_path = ws / "inline.vpp.db"
    assets_path = ws / "assets.yaml"
    decisions_path = ws / "decisions.yaml"

    assets_path.write_text(
        "\n".join(
            [
                "version: v2",
                "rules:",
                "  - id: web-prod",
                "    hostnames:",
                "      - web-prod-01",
                "    criticality: critical",
                "    internet_facing: true",
                "decisions:",
                "  - id: dec-inline-waiver-50001",
                "    asset_pattern: web-prod-01",
                "    cve_or_rule_id: CVE-2024-50001",
                "    status: deferred",
                "    rationale: Inline waiver from assets.yaml",
                "    owner: platform@acme.test",
                "    expires_at: '2099-12-31'",
                "    assumptions:",
                "      in_kev: false",
                "",
            ]
        ),
        encoding="utf-8",
    )

    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(db, "run-b", created_at_utc="2026-03-01T00:00:00Z", profile="default")
        ensure_run(db, "run-t", created_at_utc="2026-03-05T00:00:00Z", profile="default")
        for rid in ("run-b", "run-t"):
            _insert_asset(db, rid, "a-web", hostname="web-prod-01")
            _insert_finding(db, rid, "f-50001", "a-web", primary_cve="CVE-2024-50001", title="Inline Waived Bug")
            _insert_finding(db, rid, "f-50002", "a-web", primary_cve="CVE-2024-50002", title="MCP Deferred Bug")

        # In run-b neither CVE is in KEV; in run-t CVE-2024-50001 is still non-KEV for deferral test,
        # while we also test diff invalidation by flipping run-t CVE-2024-50001 to in_kev later.
        _insert_snapshot(db, "run-b", "CVE-2024-50001", in_kev=False, epss_score=0.08)
        _insert_snapshot(db, "run-b", "CVE-2024-50002", in_kev=False, epss_score=0.09)
        _insert_snapshot(db, "run-t", "CVE-2024-50001", in_kev=False, epss_score=0.08)
        _insert_snapshot(db, "run-t", "CVE-2024-50002", in_kev=False, epss_score=0.09)
        for rid in ("run-b", "run-t"):
            _insert_score_and_triage(
                db,
                rid,
                "f-50001",
                "a-web",
                primary_cve="CVE-2024-50001",
                profile="default",
            )
            _insert_score_and_triage(
                db,
                rid,
                "f-50002",
                "a-web",
                primary_cve="CVE-2024-50002",
                profile="default",
            )

    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=ws,
    )
    dispatcher = McpToolDispatcher(cfg)

    # Helper merges inline assets.yaml decisions even before decisions.yaml exists
    eff_before = dispatcher._load_effective_decisions_registry()
    assert eff_before is not None
    assert [e.id for e in eff_before.entries] == ["dec-inline-waiver-50001"]

    # Propose a deferral on CVE-2024-50002 -> must apply BOTH new decisions.yaml entry AND inline assets.yaml waiver!
    prop_res = dispatcher.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "run-t",
            "asset_pattern": "web-prod-01",
            "cve_or_rule_id": "CVE-2024-50002",
            "status": "deferred",
            "rationale": "Mitigated behind WAF until patch window",
            "owner": "secops@acme.test",
            "expires_at": "2099-12-31",
            "assumptions": {"in_kev": False},
        },
    )
    assert prop_res["isError"] is False

    with VppDatabase(db_path, read_only=True) as db:
        td_map = {
            str(r[0]): (str(r[1]), str(r[2] or ""))
            for r in db.execute(
                "SELECT finding_id, decision_status, decision_id FROM triage_decisions WHERE run_id = 'run-t'"
            ).fetchall()
        }
    assert td_map["f-50001"] == ("deferred_valid", "dec-inline-waiver-50001")
    assert td_map["f-50002"][0] == "deferred_valid"
    assert td_map["f-50002"][1] == make_deterministic_decision_id("CVE-2024-50002", "web-prod-01")

    # Reset f-50001 DB triage row to active/no decision_id and flip CVE-2024-50001 to in_kev=True in run-t
    # so vpp_diff_and_drift MUST pick up dec-inline-waiver-50001 strictly from assets.yaml inline decisions
    with VppDatabase(db_path, read_only=False) as db:
        db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = 'active', decision_id = NULL, assumed_state_json = '{}'
            WHERE run_id = 'run-t' AND finding_id = 'f-50001'
            """
        )
        db.execute(
            "UPDATE enrichment_snapshots SET in_kev = TRUE, kev_date_added = '2026-03-04' WHERE run_id = 'run-t' AND cve_id = 'CVE-2024-50001'"
        )

    diff_res = dispatcher.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "run-b", "target_run_id": "run-t", "re_enrich": False},
    )
    assert diff_res["isError"] is False
    inv_items = diff_res["structuredContent"]["invalidated_assumptions"]
    assert any(item.get("decision_id") == "dec-inline-waiver-50001" for item in inv_items)

    diff_re_res = dispatcher.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "run-b", "target_run_id": "run-t", "re_enrich": True},
    )
    assert diff_re_res["isError"] is False
    inv_re_items = diff_re_res["structuredContent"]["invalidated_assumptions"]
    assert any(item.get("decision_id") == "dec-inline-waiver-50001" for item in inv_re_items)


# ------------------------------------------------------------------
# 3. A-P1-2 & A-Info-1: IPv6 ::1 MCP HTTP bind & vpp mcp --port 0
# ------------------------------------------------------------------


def test_mcp_http_ipv6_loopback_and_cli_port_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A-Info-1: vpp mcp accepts --port 0 and rejects out-of-range ports
    parsed = get_args(["mcp", "--transport", "streamable-http", "--host", "::1", "--port", "0"])
    assert parsed.command == "mcp"
    assert parsed.port == 0
    assert parsed.host == "::1"

    with pytest.raises(SystemExit):
        get_args(["mcp", "--port", "-1"])
    with pytest.raises(SystemExit):
        get_args(["mcp", "--port", "65536"])

    # A-P1-2: VppMcpHttpServer sets AF_INET6 before super().__init__ for IPv6 addresses
    db_path = tmp_path / "ipv6.vpp.db"
    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(db, "r1", profile="default")

    # Verify run_mcp_command preserves port=0 rather than coercing 0 -> 8765
    from vulnparse_pin.cli.commands import run_mcp_command
    import vulnparse_pin.mcp.server as mcp_server_mod

    dispatched_http: Dict[str, Any] = {}

    def _fake_serve_http(server_cfg: Any, *, host: str, port: int, auth_token_env: Any = None) -> int:
        dispatched_http["host"] = host
        dispatched_http["port"] = port
        return 0

    monkeypatch.setattr(mcp_server_mod, "serve_http", _fake_serve_http)
    cli_args = get_args(
        ["mcp", "--db", str(db_path), "--transport", "streamable-http", "--host", "::1", "--port", "0"]
    )
    rc = run_mcp_command(cli_args)
    assert rc == 0
    assert dispatched_http == {"host": "::1", "port": 0}

    cfg = McpServerConfig(db_path=db_path, allow_write=False, workspace_root=tmp_path)

    # Probe whether this host kernel permits IPv6 loopback binding
    ipv6_bindable = False
    try:
        probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            probe.bind(("::1", 0))
            ipv6_bindable = True
        finally:
            probe.close()
    except OSError:
        ipv6_bindable = False

    if ipv6_bindable:
        http_srv = create_http_server(cfg, host="::1", port=0)
        assert http_srv.address_family == socket.AF_INET6
        assert http_srv.server_port > 0
        t = threading.Thread(target=http_srv.serve_forever, daemon=True)
        t.start()
        try:
            port = http_srv.server_port
            conn = http.client.HTTPConnection("::1", port, timeout=5)
            try:
                body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}).encode("utf-8")
                conn.request(
                    "POST",
                    "/mcp",
                    body=body,
                    headers={
                        "Host": f"[::1]:{port}",
                        "Origin": f"http://[::1]:{port}",
                        "Content-Type": "application/json",
                        "Content-Length": str(len(body)),
                    },
                )
                resp = conn.getresponse()
                raw = resp.read()
                assert resp.status == 200
                payload = json.loads(raw.decode("utf-8"))
                assert payload["id"] == 7
                assert payload["result"] == {}
            finally:
                conn.close()
        finally:
            http_srv.shutdown()
            http_srv.server_close()
            t.join(timeout=3)
    else:
        # Even without IPv6 loopback on kernel, verify AF_INET6 is configured prior to ThreadingHTTPServer.__init__
        observed_family: List[Any] = []

        class _NoBindMcpHttpServer(VppMcpHttpServer):
            def server_bind(self) -> None:
                observed_family.append(self.address_family)
                self.server_address = ("::1", 8765)
                self.server_port = 8765

            def server_activate(self) -> None:
                return None

        from vulnparse_pin.mcp.server import HttpSecurityPolicy

        policy = HttpSecurityPolicy(
            bind_host="::1",
            listen_port=0,
            allowed_hosts={"127.0.0.1", "::1", "localhost"},
            expected_token=None,
        )
        srv_stub = _NoBindMcpHttpServer(("::1", 0), VppMcpServer(cfg), policy)
        try:
            assert srv_stub.address_family == socket.AF_INET6
            assert observed_family == [socket.AF_INET6]
        finally:
            srv_stub.server_close()


# ------------------------------------------------------------------
# 4. A-P1-3: TUI _on_defer_saved deterministic ID, file lock,
#    inline assets.yaml merge, and full YAML + DuckDB rollback
# ------------------------------------------------------------------


def _snapshot_tui_db_state(db_path: Path, run_id: str) -> Dict[str, Any]:
    with VppDatabase(db_path, read_only=True) as db:
        run_row = db.execute(
            "SELECT decisions_sha256, manifest_digest FROM runs WHERE run_id = ?",
            [run_id],
        ).fetchone()
        tables = {}
        for tbl in (
            "triage_decisions",
            "remediation_actions",
            "remediation_action_findings",
            "ledger_events",
        ):
            tables[tbl] = sorted(
                db.execute(f"SELECT * FROM {tbl} WHERE run_id = ?", [run_id]).fetchall(),
                key=lambda r: tuple(str(x) for x in r),
            )
    return {"run": run_row, "tables": tables}


def test_tui_on_defer_saved_deterministic_id_lock_inline_assets_and_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws_tui"
    ws.mkdir(parents=True)
    db_path = ws / "tui.vpp.db"
    assets_path = ws / "assets.yaml"
    decisions_path = ws / "decisions.yaml"

    assets_path.write_text(
        "\n".join(
            [
                "version: v2",
                "rules:",
                "  - id: app-hosts",
                "    hostnames:",
                "      - app-host-01",
                "decisions:",
                "  - id: dec-inline-tui-60001",
                "    asset_pattern: app-host-01",
                "    cve_or_rule_id: CVE-2024-60001",
                "    status: deferred",
                "    rationale: Inline assets waiver in TUI",
                "    owner: ops@acme.test",
                "    expires_at: '2099-12-31'",
                "",
            ]
        ),
        encoding="utf-8",
    )

    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(
            db,
            "run-tui",
            created_at_utc="2026-03-01T00:00:00Z",
            profile="default",
            decisions_sha256="sha256:initial",
            manifest_digest="sha256:sealed-manifest",
        )
        _insert_asset(db, "run-tui", "a-1", hostname="app-host-01")
        _insert_finding(db, "run-tui", "f-60001", "a-1", primary_cve="CVE-2024-60001", title="Inline Waived")
        _insert_finding(db, "run-tui", "f-60002", "a-1", primary_cve="CVE-2024-60002", title="TUI Deferred")
        _insert_snapshot(db, "run-tui", "CVE-2024-60001", in_kev=False, epss_score=0.05)
        _insert_snapshot(db, "run-tui", "CVE-2024-60002", in_kev=False, epss_score=0.06)
        _insert_score_and_triage(db, "run-tui", "f-60001", "a-1", primary_cve="CVE-2024-60001", profile="default")
        _insert_score_and_triage(db, "run-tui", "f-60002", "a-1", primary_cve="CVE-2024-60002", profile="default")
        upsert_remediation_actions(
            db,
            "run-tui",
            [
                {
                    "action_id": "rem-init-1",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:pypi/example-pkg",
                    "title": "Upgrade example-pkg",
                    "summary": "Initial remediation action",
                    "finding_count": 2,
                    "asset_count": 1,
                    "kev_count": 0,
                    "p1_count": 2,
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 17.0,
                    "cumulative_risk_share": 1.0,
                    "metadata": {},
                }
            ],
            action_findings=[
                {"action_id": "rem-init-1", "finding_id": "f-60001", "is_primary_action": True},
                {"action_id": "rem-init-1", "finding_id": "f-60002", "is_primary_action": True},
            ],
        )

    import vulnparse_pin.ui.app as ui_app_mod

    # Part A: Rollback when decisions.yaml did NOT exist yet and record_deferral_db_update fails
    # (after upsert_decision + TriageDecisionPass + RemediationPass already mutated disk & DB)
    pre_new_state = _snapshot_tui_db_state(db_path, "run-tui")
    app_new_fail = VppApp(
        db_path=db_path,
        run_id="run-tui",
        assets_path=assets_path,
        decisions_path=decisions_path,
    )
    app_new_fail._reload_all = lambda: None
    statuses_new_fail: List[str] = []
    app_new_fail._set_status = lambda msg: statuses_new_fail.append(msg)

    def _boom_record(*_args: Any, **_kwargs: Any) -> int:
        raise RuntimeError("simulated ledger failure")

    with monkeypatch.context() as mp:
        mp.setattr(ui_app_mod, "record_deferral_db_update", _boom_record)
        app_new_fail._on_defer_saved(
            {
                "asset_pattern": "app-host-01",
                "cve_or_rule_id": "CVE-2024-60002",
                "status": "deferred",
                "rationale": "Should roll back completely",
                "owner": "secops@acme.test",
                "expires_at": "2099-12-31",
            }
        )

    assert any("[ERR] Failed to save deferral:" in s for s in statuses_new_fail)
    assert not decisions_path.exists()
    assert _snapshot_tui_db_state(db_path, "run-tui") == pre_new_state

    # Part B: Successful save uses locked_yaml_file + hold_lock=False + deterministic ID + inline assets.yaml merge
    lock_calls: List[Path] = []
    upsert_hold_locks: List[bool] = []

    def _spy_lock(path: Any, **kwargs: Any) -> Any:
        lock_calls.append(Path(path))
        return real_locked_yaml_file(path, **kwargs)

    def _spy_upsert(path: Any, entry: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        upsert_hold_locks.append(bool(kwargs.get("hold_lock", True)))
        return real_upsert_decision(path, entry, **kwargs)

    app_ok = VppApp(
        db_path=db_path,
        run_id="run-tui",
        assets_path=assets_path,
        decisions_path=decisions_path,
    )
    app_ok._reload_all = lambda: None
    statuses_ok: List[str] = []
    app_ok._set_status = lambda msg: statuses_ok.append(msg)

    with monkeypatch.context() as mp:
        mp.setattr(ui_app_mod, "locked_yaml_file", _spy_lock)
        mp.setattr(ui_app_mod, "upsert_decision", _spy_upsert)
        app_ok._on_defer_saved(
            {
                "asset_pattern": "app-host-01",
                "cve_or_rule_id": "CVE-2024-60002",
                "status": "deferred",
                "rationale": "Approved TUI deferral",
                "owner": "secops@acme.test",
                "expires_at": "2099-12-31",
            }
        )

    expected_id = make_deterministic_decision_id("CVE-2024-60002", "app-host-01")
    assert any(expected_id in s and "[OK]" in s for s in statuses_ok)
    assert len(lock_calls) == 1
    assert upsert_hold_locks == [False]

    reg_saved = DecisionsRegistry.from_file(decisions_path)
    assert [e.id for e in reg_saved.entries] == [expected_id]

    with VppDatabase(db_path, read_only=True) as db:
        td_after = {
            str(r[0]): (str(r[1]), str(r[2] or ""))
            for r in db.execute(
                "SELECT finding_id, decision_status, decision_id FROM triage_decisions WHERE run_id = 'run-tui'"
            ).fetchall()
        }
    assert td_after["f-60001"] == ("deferred_valid", "dec-inline-tui-60001")
    assert td_after["f-60002"] == ("deferred_valid", expected_id)

    # Part C: Rollback on PRE-EXISTING decisions.yaml when RemediationPass.run fails
    orig_yaml_bytes = decisions_path.read_bytes()
    pre_existing_state = _snapshot_tui_db_state(db_path, "run-tui")
    statuses_exist_fail: List[str] = []
    app_ok._set_status = lambda msg: statuses_exist_fail.append(msg)

    def _boom_remediation(_self: Any, _ctx: Any) -> Any:
        raise RuntimeError("simulated remediation failure")

    with monkeypatch.context() as mp:
        mp.setattr(ui_app_mod.RemediationPass, "run", _boom_remediation)
        app_ok._on_defer_saved(
            {
                "asset_pattern": "app-host-01",
                "cve_or_rule_id": "CVE-2024-60002",
                "status": "accepted",
                "rationale": "Mutated rationale that must roll back",
                "owner": "other@acme.test",
                "expires_at": "2099-12-31",
            }
        )

    assert any("[ERR] Failed to save deferral:" in s for s in statuses_exist_fail)
    assert decisions_path.read_bytes() == orig_yaml_bytes
    assert _snapshot_tui_db_state(db_path, "run-tui") == pre_existing_state


# ------------------------------------------------------------------
# 5. A-P2-2: Secondary-CVE pre_kev_flag filter & select in query_findings_page
# ------------------------------------------------------------------


def test_query_findings_page_secondary_cve_pre_kev_filter_and_select(tmp_path: Path) -> None:
    db_path = tmp_path / "secondary_prekev.vpp.db"
    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(db, "run-pk", created_at_utc="2026-03-01T00:00:00Z", profile="default")
        _insert_asset(db, "run-pk", "a-1", hostname="svc-01")
        _insert_finding(
            db,
            "run-pk",
            "f-secondary-prekev",
            "a-1",
            primary_cve="CVE-2024-70001",
            cves=["CVE-2024-70001", "CVE-2024-70002"],
            title="Multi-CVE finding with secondary Pre-KEV",
        )
        _insert_finding(
            db,
            "run-pk",
            "f-non-prekev",
            "a-1",
            primary_cve="CVE-2024-70003",
            cves=["CVE-2024-70003"],
            title="Regular non-Pre-KEV finding",
        )
        _insert_snapshot(db, "run-pk", "CVE-2024-70001", pre_kev_flag=False, pre_kev_score=0.10)
        _insert_snapshot(
            db,
            "run-pk",
            "CVE-2024-70002",
            pre_kev_flag=True,
            pre_kev_score=0.91,
            pre_kev_reasons_json='["rapid_epss_velocity"]',
        )
        _insert_snapshot(db, "run-pk", "CVE-2024-70003", pre_kev_flag=False, pre_kev_score=0.05)
        _insert_score_and_triage(db, "run-pk", "f-secondary-prekev", "a-1", primary_cve="CVE-2024-70001")
        _insert_score_and_triage(db, "run-pk", "f-non-prekev", "a-1", primary_cve="CVE-2024-70003")

        rows_true, total_true = query_findings_page(db, "run-pk", pre_kev=True)
        assert total_true == 1
        assert [r["finding_id"] for r in rows_true] == ["f-secondary-prekev"]
        assert rows_true[0]["pre_kev_flag"] is True

        rows_false, total_false = query_findings_page(db, "run-pk", pre_kev=False)
        assert total_false == 1
        assert [r["finding_id"] for r in rows_false] == ["f-non-prekev"]
        assert rows_false[0]["pre_kev_flag"] is False

        rows_all, total_all = query_findings_page(db, "run-pk")
        assert total_all == 2
        by_id = {r["finding_id"]: r for r in rows_all}
        assert by_id["f-secondary-prekev"]["pre_kev_flag"] is True
        assert by_id["f-non-prekev"]["pre_kev_flag"] is False

        summary = get_run_summary_counts(db, "run-pk")
        assert summary["pre_kev_findings"] == 1

        detail = get_finding_detail(db, "run-pk", "f-secondary-prekev")
        assert detail is not None
        assert detail["pre_kev_flag"] is True


# ------------------------------------------------------------------
# 6. A-P2-3: _read_verified_regular_bytes must not double-close fd
# ------------------------------------------------------------------


def test_ml_registry_read_verified_regular_bytes_no_double_close_on_read_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = tmp_path / "model.json"
    artifact.write_bytes(b'{"model":"ok"}')

    real_open = os.open
    real_fdopen = os.fdopen
    real_close = os.close

    opened_fds: List[int] = []
    direct_close_calls: List[int] = []

    def _spy_open(path: str, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, flags, *args, **kwargs)
        if str(path) == str(artifact):
            opened_fds.append(fd)
        return fd

    def _spy_close(fd: int) -> None:
        direct_close_calls.append(fd)
        real_close(fd)

    class _FailingReadWrapper:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> "_FailingReadWrapper":
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
            return self._inner.__exit__(exc_type, exc, tb)

        def read(self, _n: int = -1) -> bytes:
            raise OSError("simulated fh.read I/O error")

    def _failing_fdopen(fd: int, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        inner = real_fdopen(fd, mode, *args, **kwargs)
        return _FailingReadWrapper(inner)

    # Case 1: Error during fh.read() after os.fdopen() took ownership -> zero extra os.close(fd) calls!
    with monkeypatch.context() as mp:
        mp.setattr(os, "open", _spy_open)
        mp.setattr(os, "fdopen", _failing_fdopen)
        mp.setattr(os, "close", _spy_close)
        with pytest.raises(OSError, match="simulated fh.read I/O error"):
            _read_verified_regular_bytes(artifact, max_bytes=1024, label="test model")

    assert len(opened_fds) == 1
    assert opened_fds[0] not in direct_close_calls

    # Case 2: Error BEFORE os.fdopen() (e.g., os.fstat raises) -> os.close(fd) MUST be called exactly once
    opened_fds.clear()
    direct_close_calls.clear()

    def _failing_fstat(_fd: int) -> Any:
        raise OSError("simulated fstat error")

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", _spy_open)
        mp.setattr(os, "fstat", _failing_fstat)
        mp.setattr(os, "close", _spy_close)
        with pytest.raises(OSError, match="simulated fstat error"):
            _read_verified_regular_bytes(artifact, max_bytes=1024, label="test model")

    assert len(opened_fds) == 1
    assert direct_close_calls.count(opened_fds[0]) == 1


# ------------------------------------------------------------------
# 7. D-Low-1: Previously empty __init__.py markers carry SPDX header
# ------------------------------------------------------------------


def test_empty_init_markers_have_spdx_header() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    targets = [
        repo_root / "src/vulnparse_pin/core/__init__.py",
        repo_root / "src/vulnparse_pin/core/classes/__init__.py",
        repo_root / "src/vulnparse_pin/core/passes/ACI/__init__.py",
        repo_root / "src/vulnparse_pin/core/schemas/__init__.py",
        repo_root / "src/vulnparse_pin/io/__init__.py",
        repo_root / "src/vulnparse_pin/utils/__init__.py",
    ]
    for path in targets:
        text = path.read_text(encoding="utf-8")
        assert "SPDX-License-Identifier: Apache-2.0" in text, f"Missing SPDX header in {path}"
        assert "Copyright 2025-2026 Quashawn Ashley" in text, f"Missing copyright header in {path}"
