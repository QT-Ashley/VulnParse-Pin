# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar test suite for Remediation@1.0, simulate_remediation, and v2.1 reporting."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import re
from types import SimpleNamespace
from typing import Any, Dict, List, Set

import duckdb
import pytest

from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import (
    AppPaths,
    Asset,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import DerivedPassResult, PassMeta
from vulnparse_pin.core.passes import RemediationPass, run_v2_duckdb_pipeline, simulate_remediation
from vulnparse_pin.core.passes.Remediation.remediation_pass import (
    _ActiveFinding,
    _cluster_and_solve_set_cover,
    _compute_uncovered_tuple,
    _metrics_from_findings,
    _normalize_purl_base,
)
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.reporting.renderer import (
    render_dossier_html,
    render_dossier_markdown,
    render_executive_roadmap_html,
    render_executive_roadmap_markdown,
    render_remediation_json,
    render_remediation_markdown,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    get_finding_detail,
    get_remediation_for_finding,
    ingest_normalized_batches,
    query_remediation_actions,
    upsert_aci_signals,
    upsert_enrichment_snapshots,
    upsert_scores,
    upsert_triage_decisions,
)


def _make_ctx(
    tmp_path: Path,
    db: Any,
    run_id: str,
    *,
    profile: str = "bod-26-04",
    registry: DecisionsRegistry | None = None,
    ledger: LedgerService | None = None,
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
    svc = Services(db=db, run_id=run_id, decisions_registry=registry, ledger=ledger)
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
    return ctx


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _seed_v21_workspace(tmp_path: Path, *, inject_xss: bool = False) -> Dict[str, Any]:
    db_path = tmp_path / "ws_v21.vpp.db"
    db = VppDatabase(db_path)
    run_id = "run-v21-opt"
    ledger = LedgerService()

    matcher = AssetContextMatcher(
        {
            "version": "v2",
            "defaults": {"criticality": "medium", "internet_facing": False},
            "rules": [
                {
                    "id": "edge-img",
                    "asset_id": "aid_edge_img",
                    "aliases": ["ghcr.io/acme/edge-api:1.0.0", "edge-api.acme.test", "203.0.113.10"],
                    "criticality": "critical",
                    "internet_facing": True,
                    "owner": "platform-edge",
                },
                {
                    "id": "worker-img",
                    "asset_id": "aid_worker_img",
                    "aliases": ["ghcr.io/acme/worker:2.0.0", "worker.internal.test", "10.20.0.15"],
                    "criticality": "high",
                    "internet_facing": False,
                    "owner": "core-workers",
                },
                {
                    "id": "db-host",
                    "asset_id": "aid_db_host",
                    "aliases": ["10.20.1.50", "db.internal.test"],
                    "criticality": "high",
                    "internet_facing": False,
                    "owner": "core-data",
                },
            ],
        }
    )

    registry = DecisionsRegistry.from_dict(
        {
            "version": "v2",
            "decisions": [
                {
                    "id": "DEC-SUPP-1",
                    "asset_id": "aid_db_host",
                    "cve_or_rule_id": "CVE-2024-9001",
                    "status": "deferred",
                    "rationale": "Mitigated via ACL and local socket restriction.",
                    "owner": "core-data",
                    "created_at": "2026-10-01",
                    "expires_at": "2099-12-31",
                    "assumptions": {"in_kev": False, "max_epss": 0.05, "internet_facing": False},
                }
            ],
        }
    )

    ensure_run(
        db,
        run_id,
        created_at_utc="2026-11-30T00:00:00Z",
        vpp_version="2.1.0",
        profile="bod-26-04",
        intel_metadata={
            "epss_model_version": "v2026.01.01",
            "epss_score_date": "2026-11-30",
            "kev_catalog_version": "2026.11.30",
            "kev_date_released": "2026-11-30",
            "nvd_status": "local-cache",
            "ghsa_enabled": True,
            "osv_enabled": True,
        },
    )

    evil_purl = (
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        if not inject_xss
        else "pkg:maven/org.apache/evil|<script>alert(1)</script>@1.0.0"
    )
    evil_title = (
        "SQL Injection Sink"
        if not inject_xss
        else "SQLi | <script>alert(1)</script>\r\n`rm -rf /`"
    )
    evil_loc = (
        "src/api/users.py"
        if not inject_xss
        else "src/<img src=x onerror=alert(2)>/users.py"
    )

    batches = [
        [
            # F1: edge-api container + log4j (KEV)
            {
                "image_or_repo": "ghcr.io/acme/edge-api:1.0.0",
                "package_purl": evil_purl,
                "source_format": "sarif-2.1.0",
                "scanner_sig": "trivy:CVE-2021-44228",
                "title": "Log4j2 RCE on edge-api",
                "solution": "Upgrade log4j-core to 2.17.1",
                "severity": "Critical",
                "cves": ["CVE-2021-44228"],
                "cwes": ["CWE-502"],
                "location_uri": "app/lib/log4j-core-2.14.1.jar",
                "detection_mode": "sca_container",
                "ingestion_confidence": 0.95,
            },
            # F2: edge-api container + openssl (Pre-KEV!)
            {
                "image_or_repo": "ghcr.io/acme/edge-api:1.0.0",
                "package_purl": "pkg:deb/debian/openssl@1.1.1k-1?arch=amd64",
                "source_format": "sarif-2.1.0",
                "scanner_sig": "trivy:CVE-2025-8801",
                "title": "OpenSSL Pre-KEV Velocity Alert",
                "solution": "Upgrade openssl to 1.1.1w",
                "severity": "High",
                "cves": ["CVE-2025-8801"],
                "cwes": ["CWE-119"],
                "detection_mode": "sca_container",
                "ingestion_confidence": 0.92,
            },
            # F3: worker container + SAME base package log4j (different pinned version!)
            {
                "image_or_repo": "ghcr.io/acme/worker:2.0.0",
                "package_purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.15.0",
                "source_format": "sarif-2.1.0",
                "scanner_sig": "trivy:CVE-2021-45046",
                "title": "Log4j2 DoS/RCE on worker",
                "solution": "Upgrade log4j-core to 2.17.1",
                "severity": "Critical",
                "cves": ["CVE-2021-45046"],
                "cwes": ["CWE-502"],
                "detection_mode": "sca_container",
                "ingestion_confidence": 0.95,
            },
            # F4: SAST code location finding on edge-api
            {
                "hostname": "edge-api.acme.test",
                "ip_address": "203.0.113.10",
                "source_format": "sarif-2.1.0",
                "scanner_sig": "semgrep:python.lang.security.audit.sqli",
                "title": evil_title,
                "solution": "Use parameterized SQL queries",
                "severity": "High",
                "cves": [],
                "cwes": ["CWE-89"],
                "location_uri": evil_loc,
                "line_number": 42,
                "detection_mode": "static_sast",
                "ingestion_confidence": 0.90,
            },
            # F5: Network service finding on db-host (active)
            {
                "ip_address": "10.20.1.50",
                "hostname": "db.internal.test",
                "source_format": "nessus-xml",
                "scanner_sig": "nessus:90002",
                "title": "PostgreSQL Unpatched Auth Bypass",
                "solution": "Upgrade PostgreSQL to 16.4",
                "severity": "High",
                "cves": ["CVE-2024-9002"],
                "cwes": ["CWE-287"],
                "affected_port": 5432,
                "protocol": "tcp",
                "service_name": "postgresql",
                "detection_mode": "credentialed_host",
                "ingestion_confidence": 0.95,
            },
            # F6: Validly deferred finding on db-host (must be excluded from Remediation@1.0!)
            {
                "ip_address": "10.20.1.50",
                "hostname": "db.internal.test",
                "source_format": "nessus-xml",
                "scanner_sig": "nessus:90001",
                "title": "Deferred Internal TLS Cipher",
                "solution": "Disable legacy cipher suite",
                "severity": "High",
                "cves": ["CVE-2024-9001"],
                "affected_port": 5432,
                "protocol": "tcp",
                "service_name": "postgresql",
                "detection_mode": "credentialed_host",
                "ingestion_confidence": 0.95,
            },
        ]
    ]
    ingest_normalized_batches(db, run_id, batches, asset_matcher=matcher)
    upsert_enrichment_snapshots(
        db,
        run_id,
        [
            {
                "cve_id": "CVE-2021-44228",
                "cvss_score": 10.0,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.97,
                "epss_percentile": 0.99,
                "in_kev": True,
                "kev_date_added": "2021-12-10",
                "kev_due_date": "2021-12-24",
                "kev_ransomware": "Known",
                "verified_exploit": True,
                "epss_delta_7d": 0.01,
                "epss_delta_30d": 0.02,
                "epss_slope": 0.001,
                "pre_kev_score": 0.40,
                "pre_kev_flag": False,
                "pre_kev_reasons": [],
            },
            {
                "cve_id": "CVE-2025-8801",
                "cvss_score": 8.2,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.42,
                "epss_percentile": 0.96,
                "in_kev": False,
                "verified_exploit": True,
                "epss_delta_7d": 0.18,
                "epss_delta_30d": 0.31,
                "epss_slope": 0.025,
                "pre_kev_score": 0.84,
                "pre_kev_flag": True,
                "pre_kev_reasons": [
                    "rapid_epss_spike_7d (+0.18)"
                    if not inject_xss
                    else "spike|<script>alert(3)</script>"
                ],
            },
            {
                "cve_id": "CVE-2021-45046",
                "cvss_score": 9.0,
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.65,
                "epss_percentile": 0.98,
                "in_kev": True,
                "verified_exploit": True,
                "pre_kev_flag": False,
                "pre_kev_reasons": [],
            },
            {
                "cve_id": "CVE-2024-9002",
                "cvss_score": 8.0,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.08,
                "epss_percentile": 0.85,
                "in_kev": False,
                "verified_exploit": False,
                "pre_kev_flag": False,
                "pre_kev_reasons": [],
            },
            {
                "cve_id": "CVE-2024-9001",
                "cvss_score": 7.4,
                "cvss_vector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N",
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.002,
                "epss_percentile": 0.15,
                "in_kev": False,
                "verified_exploit": False,
                "pre_kev_flag": False,
                "pre_kev_reasons": [],
            },
        ],
    )

    ctx = _make_ctx(tmp_path, db, run_id, registry=registry, ledger=ledger)
    derived = run_v2_duckdb_pipeline(ctx, profile="bod-26-04", decisions_registry=registry)

    # Populate ACI@3.0 ML attributions on the SAST finding to verify v2.1 reporting
    sast_row = db.execute(
        "SELECT finding_id, asset_id FROM findings WHERE run_id = ? AND detection_mode = 'static_sast'",
        [run_id],
    ).fetchone()
    assert sast_row is not None
    upsert_aci_signals(
        db,
        run_id,
        [
            {
                "finding_id": sast_row[0],
                "asset_id": sast_row[1],
                "capabilities": ["sql_injection"],
                "chains": [],
                "matched_tokens": ["sql", "query"],
                "confidence": 0.88,
                "uplift_score": 0.45,
                "ml_capabilities": {"sql_injection": 0.93, "initial_access": 0.41},
                "ml_attributions": [
                    {
                        "feature": "cwe:CWE-89" if not inject_xss else "cwe:<script>alert(4)</script>",
                        "weight": 0.52,
                        "capability": "sql_injection",
                    },
                    {"feature": "token:sqli", "weight": 0.31, "capability": "sql_injection"},
                ],
                "ml_confidence": 0.91,
                "ml_model_id": "aci-logreg-v3.0" if not inject_xss else "aci|<script>alert(5)</script>",
            }
        ],
    )

    return {
        "db": db,
        "db_path": db_path,
        "run_id": run_id,
        "ctx": ctx,
        "ledger": ledger,
        "derived": derived,
    }


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & Functional Correctness
# ------------------------------------------------------------------


def test_p1_purl_normalization_and_four_action_types(tmp_path: Path) -> None:
    assert _normalize_purl_base("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1") == (
        "pkg:maven/org.apache.logging.log4j/log4j-core",
        "maven",
        "log4j-core",
    )
    assert _normalize_purl_base("pkg:npm/%40babel/core@7.20.0?vcs_url=git#packages/core") == (
        "pkg:npm/@babel/core",
        "npm",
        "core",
    )
    assert _normalize_purl_base("pkg:pypi/Django@4.2.1") == (
        "pkg:pypi/django",
        "pypi",
        "django",
    )
    assert _normalize_purl_base("pkg:deb/debian/openssl@1.1.1w-0+deb11u1?arch=amd64") == (
        "pkg:deb/debian/openssl",
        "deb",
        "openssl",
    )

    ws = _seed_v21_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["run_id"]
    derived = ws["derived"]

    # Pipeline ordering & DerivedPassResult contract
    pass_keys = list(derived.keys())
    assert "Triage@2.0" in pass_keys
    assert "Remediation@1.0" in pass_keys
    assert "TopN@2.0" in pass_keys
    assert pass_keys.index("Triage@2.0") < pass_keys.index("Remediation@1.0") < pass_keys.index("TopN@2.0")

    rem_res = derived["Remediation@1.0"]
    assert rem_res.meta.name == "Remediation"
    assert rem_res.meta.version == "1.0"
    assert rem_res.data["active_finding_count"] == 5  # F6 deferred_valid excluded!

    # Ledger includes Remediation events
    snap = ws["ledger"].snapshot()
    rem_events = [e for e in snap.entries if e.component == "Remediation" or e.subject_ref == "pass:Remediation@1.0"]
    assert len(rem_events) >= 2

    actions = query_remediation_actions(db, run_id)
    assert actions
    assert [a["rank"] for a in actions] == list(range(1, len(actions) + 1))
    for a in actions:
        assert re.fullmatch(r"rem_[0-9a-f]{12}", a["action_id"])

    # Verify non-double-counting & full active risk coverage
    total_active_risk = rem_res.data["total_operational_risk"]
    assert round(sum(a["operational_risk_reduced"] for a in actions), 4) == pytest.approx(total_active_risk, abs=1e-3)
    assert sum(a["finding_count"] for a in actions) == 5
    assert actions[-1]["cumulative_risk_share"] == pytest.approx(1.0, abs=1e-5)

    # All 4 action types can be produced when respective findings are primary
    action_types_present = {a["action_type"] for a in actions}
    assert "fix_code_location" in action_types_present
    assert "remediate_service" in action_types_present
    assert bool({"rebuild_image", "upgrade_package"} & action_types_present)

    # Determinism across repeated runs
    actions_again = RemediationPass().run(ws["ctx"]).data["actions"]
    assert [(a["action_id"], a["rank"], a["operational_risk_reduced"]) for a in actions_again] == [
        (a["action_id"], a["rank"], a["operational_risk_reduced"]) for a in actions
    ]


def test_p1_in_memory_scan_result_fallback_and_v21_reporting(tmp_path: Path) -> None:
    # 1. In-memory fallback when ctx.db is None
    f_pkg = Finding(
        finding_id="f-pkg-1",
        vuln_id="CVE-2021-44228",
        title="Log4j RCE",
        description="RCE",
        severity="Critical",
        cves=["CVE-2021-44228"],
        cisa_kev=True,
        risk_score=9.8,
        triage_priority="P1",
    )
    setattr(f_pkg, "package_purl", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    f_supp = Finding(
        finding_id="f-supp-1",
        vuln_id="CVE-2024-0001",
        title="Suppressed",
        description="Deferred",
        severity="High",
        cves=["CVE-2024-0001"],
        risk_score=7.5,
        triage_priority="P3",
    )
    setattr(f_supp, "decision_status", "deferred_valid")
    scan = ScanResult(
        scan_metadata=ScanMetaData(
            source="in-memory",
            scan_date=datetime(2026, 11, 30, tzinfo=timezone.utc),
            asset_count=1,
            vulnerability_count=2,
        ),
        assets=[Asset(hostname="app.test", ip_address="10.0.0.5", asset_id="aid-1", findings=[f_pkg, f_supp])],
    )
    scan = ScanResult(
        scan_metadata=scan.scan_metadata,
        assets=scan.assets,
        derived=scan.derived.put(
            DerivedPassResult(
                meta=PassMeta(name="Triage", version="2.0", created_at_utc="2026-11-30T00:00:00Z"),
                data={"decisions": {"f-pkg-1": {"priority_tier": "P1", "decision_status": "active"}, "f-supp-1": {"priority_tier": "P3", "decision_status": "deferred_valid"}}},
            )
        ),
    )
    ctx_mem = _make_ctx(tmp_path, db=None, run_id="mem-run")
    res_mem = RemediationPass().run(ctx_mem, scan)
    assert res_mem.meta.name == "Remediation"
    assert res_mem.meta.version == "1.0"
    assert res_mem.data["active_finding_count"] == 1
    assert res_mem.data["actions"][0]["action_type"] == "upgrade_package"

    # 2. v2.1 reporting sections & export formats
    ws = _seed_v21_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["run_id"]

    rem_json_str = render_remediation_json(db, run_id)
    rem_json = json.loads(rem_json_str)
    assert rem_json["schema_version"] == "remediation.v1"
    assert rem_json["run_id"] == run_id
    assert rem_json["summary"]["action_count"] == len(rem_json["actions"])
    assert rem_json["summary"]["max_cumulative_risk_share"] == pytest.approx(1.0, abs=1e-5)

    rem_md = render_remediation_markdown(db, run_id)
    assert "Top Remediation Actions (Minimum Patch Sets)" in rem_md
    assert "rem_" in rem_md

    for out in (
        render_dossier_html(db, run_id),
        render_dossier_markdown(db, run_id),
        render_executive_roadmap_html(db, run_id),
        render_executive_roadmap_markdown(db, run_id),
    ):
        assert "Minimum Patch Sets" in out
        assert "Pre-KEV Breakouts" in out
        assert "ACI@3.0 ML Feature Attributions" in out
        assert "CVE-2025-8801" in out
        assert "aci-logreg-v3.0" in out


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ------------------------------------------------------------------


def test_p2_empty_suppressed_zero_risk_and_orphan_findings(tmp_path: Path) -> None:
    db = VppDatabase(tmp_path / "edge.vpp.db")
    # 1. Empty run
    ensure_run(db, "run-empty", profile="default")
    ctx_empty = _make_ctx(tmp_path, db, "run-empty")
    res_empty = RemediationPass().run(ctx_empty)
    assert res_empty.data["action_count"] == 0
    sim_empty = simulate_remediation(db, "run-empty", ["rem_deadbeef0000"])
    assert sim_empty["before"]["finding_count"] == 0
    assert sim_empty["risk_reduction_pct"] == 0.0
    assert sim_empty["unknown_action_ids"] == ["rem_deadbeef0000"]
    assert json.loads(render_remediation_json(db, "run-empty"))["actions"] == []
    assert "No Remediation@1.0 minimum patch set actions" in render_remediation_markdown(db, "run-empty")

    # 2. Zero-risk + orphan finding + suppressed finding + invalidated deferral
    run_id = "run-edge"
    ensure_run(db, run_id, profile="default")
    ingest_normalized_batches(
        db,
        run_id,
        [
            [
                {
                    "ip_address": "10.1.1.1",
                    "source_format": "custom",
                    "scanner_sig": "custom:orphan",
                    "title": "Orphan Zero-Score Finding",
                    "severity": "Low",
                    "cves": [],
                },
                {
                    "ip_address": "10.1.1.1",
                    "source_format": "custom",
                    "scanner_sig": "custom:suppressed",
                    "title": "Accepted Risk Finding",
                    "severity": "High",
                    "cves": ["CVE-2024-1111"],
                },
                {
                    "ip_address": "10.1.1.1",
                    "source_format": "custom",
                    "scanner_sig": "custom:invalidated",
                    "title": "Invalidated Deferral Finding",
                    "severity": "High",
                    "cves": ["CVE-2024-2222"],
                },
            ]
        ],
    )
    fids = {
        r[1]: (r[0], r[2])
        for r in db.execute("SELECT finding_id, title, asset_id FROM findings WHERE run_id = ?", [run_id]).fetchall()
    }
    upsert_scores(
        db,
        run_id,
        [
            {"finding_id": fids["Orphan Zero-Score Finding"][0], "asset_id": fids["Orphan Zero-Score Finding"][1], "operational_score": 0.0, "risk_band": "Informational"},
            {"finding_id": fids["Accepted Risk Finding"][0], "asset_id": fids["Accepted Risk Finding"][1], "operational_score": 9.0, "risk_band": "Critical"},
            {"finding_id": fids["Invalidated Deferral Finding"][0], "asset_id": fids["Invalidated Deferral Finding"][1], "operational_score": 0.0, "risk_band": "Low"},
        ],
    )
    upsert_triage_decisions(
        db,
        run_id,
        [
            {"finding_id": fids["Orphan Zero-Score Finding"][0], "asset_id": fids["Orphan Zero-Score Finding"][1], "priority_tier": "P4", "decision_status": "active"},
            {"finding_id": fids["Accepted Risk Finding"][0], "asset_id": fids["Accepted Risk Finding"][1], "priority_tier": "P1", "decision_status": "accepted_valid"},
            {"finding_id": fids["Invalidated Deferral Finding"][0], "asset_id": fids["Invalidated Deferral Finding"][1], "priority_tier": "P2", "decision_status": "deferred_invalidated"},
        ],
    )

    res = RemediationPass().run(_make_ctx(tmp_path, db, run_id))
    assert res.data["active_finding_count"] == 2
    assert res.data["total_operational_risk"] == 0.0
    assert all(a["cumulative_risk_share"] == 0.0 for a in res.data["actions"])

    sim_zero = simulate_remediation(db, run_id, [a["action_id"] for a in res.data["actions"]])
    assert sim_zero["before"]["finding_count"] == 2
    assert sim_zero["after"]["finding_count"] == 0
    assert sim_zero["delta"]["finding_count"] == 2
    assert sim_zero["risk_reduction_pct"] == 0.0


def test_p2_lazy_greedy_matches_bruteforce_and_simulate_no_double_count() -> None:
    rng = random.Random(42)
    active: List[_ActiveFinding] = []
    for i in range(60):
        img = f"ghcr.io/org/svc-{i % 7}:1.0"
        purl = f"pkg:pypi/lib-{i % 11}@{i % 3}.0" if i % 2 == 0 else None
        active.append(
            _ActiveFinding(
                finding_id=f"f-{i:03d}",
                asset_id=f"a-{i % 7}",
                title=f"Finding {i}",
                solution=f"Fix {i % 5}",
                primary_cve=f"CVE-2025-{1000 + i}",
                cwes=("CWE-89",) if i % 5 == 0 else (),
                affected_port=443 if i % 4 == 0 else None,
                protocol="tcp" if i % 4 == 0 else None,
                service_name="https" if i % 4 == 0 else None,
                location_uri=f"app/mod_{i % 6}.py" if i % 5 == 0 else None,
                package_purl=purl,
                detection_mode="static_sast" if i % 5 == 0 else "sca_container",
                image_or_repo=img,
                scanner_sig=f"rule:{i % 9}",
                in_kev=(i % 13 == 0),
                pre_kev_flag=(i % 10 == 0),
                priority_tier="P1" if (i % 7 == 0) else ("P2" if i % 3 == 0 else "P3"),
                operational_score=round(rng.uniform(1.0, 9.9), 2),
                decision_status="active",
            )
        )

    actions, links, total_risk = _cluster_and_solve_set_cover(active)
    assert round(sum(a.operational_risk_reduced for a in actions), 4) == pytest.approx(total_risk, abs=1e-3)
    assert sum(a.finding_count for a in actions) == len(active)
    primary_fids = [row["finding_id"] for row in links if row["is_primary_action"]]
    assert len(primary_fids) == len(active)
    assert len(set(primary_fids)) == len(active)

    # Brute-force greedy verification on overlapping candidate sets
    by_fid = {f.finding_id: f for f in active}
    cluster_sets: Dict[str, Set[str]] = {}
    for row in links:
        cluster_sets.setdefault(row["action_id"], set()).add(row["finding_id"])

    uncovered = set(by_fid.keys())
    bf_order: List[str] = []
    remaining_ids = set(cluster_sets.keys())
    while uncovered and remaining_ids:
        best = None
        best_aid = None
        for aid in sorted(remaining_ids):
            u = cluster_sets[aid] & uncovered
            if not u:
                continue
            st, _ = _compute_uncovered_tuple(aid, u, by_fid)
            if best is None or st > best:
                best = st
                best_aid = aid
        assert best_aid is not None
        bf_order.append(best_aid)
        uncovered -= cluster_sets[best_aid]
        remaining_ids.remove(best_aid)

    assert [a.action_id for a in actions] == bf_order


def test_p2_simulate_remediation_overlapping_subset_and_dedup(tmp_path: Path) -> None:
    ws = _seed_v21_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["run_id"]
    actions = query_remediation_actions(db, run_id)
    assert len(actions) >= 2

    # Simulate first action with duplicate + unknown IDs
    first = actions[0]
    sim1 = simulate_remediation(db, run_id, [first["action_id"], first["action_id"], "rem_missing"])
    assert sim1["matched_action_ids"] == [first["action_id"]]
    assert sim1["unknown_action_ids"] == ["rem_missing"]
    assert sim1["delta"]["finding_count"] == first["finding_count"]
    assert sim1["delta"]["total_operational_risk"] == pytest.approx(first["operational_risk_reduced"], abs=1e-3)

    # Simulate all actions -> after must be 0 across all metrics, risk_reduction_pct == 100.0
    sim_all = simulate_remediation(db, run_id, [a["action_id"] for a in actions])
    assert sim_all["after"] == {
        "finding_count": 0,
        "kev_count": 0,
        "p1_count": 0,
        "p2_count": 0,
        "pre_kev_count": 0,
        "total_operational_risk": 0.0,
    }
    assert sim_all["risk_reduction_pct"] == pytest.approx(100.0, abs=1e-2)


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (v2.0.x RO Safety & Migration)
# ------------------------------------------------------------------


def test_p3_legacy_v20x_ro_safety_and_auto_migration(tmp_path: Path) -> None:
    legacy_path = tmp_path / "legacy_v20x.vpp.db"
    conn = duckdb.connect(str(legacy_path))
    # Minimal v2.0.x schema WITHOUT v2.1 pre_kev/ml columns or remediation tables
    conn.execute(
        """
        CREATE TABLE runs (
            run_id VARCHAR PRIMARY KEY, created_at_utc VARCHAR NOT NULL, vpp_version VARCHAR,
            profile VARCHAR, config_sha256 VARCHAR, assets_sha256 VARCHAR, decisions_sha256 VARCHAR,
            intel_metadata_json VARCHAR, manifest_digest VARCHAR, input_files_json VARCHAR, baseline_run_id VARCHAR
        );
        CREATE TABLE assets (
            run_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL, canonical_key VARCHAR NOT NULL,
            hostname VARCHAR, ip_address VARCHAR, target_uri VARCHAR, image_or_repo VARCHAR,
            os VARCHAR, declared_criticality VARCHAR, derived_criticality VARCHAR,
            internet_facing BOOLEAN, owner VARCHAR, env_tags_json VARCHAR, inventory_status VARCHAR,
            matched_rule_id VARCHAR, open_ports_json VARCHAR, PRIMARY KEY (run_id, asset_id)
        );
        CREATE TABLE findings (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            scoring_track VARCHAR NOT NULL, primary_cve VARCHAR, cves_json VARCHAR, cwes_json VARCHAR,
            ghsa_ids_json VARCHAR, title VARCHAR NOT NULL, description VARCHAR, solution VARCHAR,
            plugin_output VARCHAR, affected_port INTEGER, protocol VARCHAR, service_name VARCHAR,
            location_uri VARCHAR, line_number INTEGER, package_purl VARCHAR, scanner_severity VARCHAR,
            scanner_cvss_score DOUBLE, scanner_cvss_vector VARCHAR, detection_mode VARCHAR,
            signal_reliability DOUBLE, ingestion_confidence DOUBLE, fidelity_tier VARCHAR,
            source_format VARCHAR, references_json VARCHAR, tags_json VARCHAR, exploit_evidence BOOLEAN,
            is_deduplicated BOOLEAN NOT NULL DEFAULT FALSE, source_count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (run_id, finding_id)
        );
        CREATE TABLE finding_evidence (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, evidence_idx INTEGER NOT NULL,
            source_format VARCHAR, scanner_sig VARCHAR, raw_severity VARCHAR, raw_cvss DOUBLE,
            raw_location VARCHAR, evidence_excerpt VARCHAR
        );
        CREATE TABLE finding_cves (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, cve_id VARCHAR NOT NULL,
            PRIMARY KEY (run_id, finding_id, cve_id)
        );
        CREATE TABLE enrichment_snapshots (
            run_id VARCHAR NOT NULL, cve_id VARCHAR NOT NULL, cvss_score DOUBLE, cvss_vector VARCHAR,
            cvss_version VARCHAR, cvss_provenance VARCHAR, epss_score DOUBLE, epss_percentile DOUBLE,
            epss_model_version VARCHAR, epss_date VARCHAR, in_kev BOOLEAN, kev_date_added VARCHAR,
            kev_due_date VARCHAR, kev_ransomware VARCHAR, kev_required_action VARCHAR,
            verified_exploit BOOLEAN, heuristic_exploit_mention BOOLEAN, exploit_refs_json VARCHAR,
            ghsa_ids_json VARCHAR, osv_ids_json VARCHAR, enrichment_confidence DOUBLE, sources_json VARCHAR,
            PRIMARY KEY (run_id, cve_id)
        );
        CREATE TABLE aci_signals (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            capabilities_json VARCHAR, chains_json VARCHAR, matched_tokens_json VARCHAR,
            confidence DOUBLE, uplift_score DOUBLE, PRIMARY KEY (run_id, finding_id)
        );
        CREATE TABLE scores (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            scoring_track VARCHAR NOT NULL, raw_risk_score DOUBLE, operational_score DOUBLE,
            risk_band VARCHAR, score_trace_json VARCHAR, PRIMARY KEY (run_id, finding_id)
        );
        CREATE TABLE triage_decisions (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            profile VARCHAR, priority_tier VARCHAR, oal_compat VARCHAR, ssvc_action VARCHAR,
            sla_bucket VARCHAR, sla_days INTEGER, decision_status VARCHAR, decision_id VARCHAR,
            assumed_state_json VARCHAR, rationale_summary VARCHAR, PRIMARY KEY (run_id, finding_id)
        );
        """
    )
    conn.execute(
        "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES ('run-20x', '2026-10-01T00:00:00Z', '2.0.1', 'bod-26-04')"
    )
    conn.execute(
        "INSERT INTO assets (run_id, asset_id, canonical_key, hostname, internet_facing) VALUES ('run-20x', 'aid-20x', 'host=legacy.test', 'legacy.test', TRUE)"
    )
    conn.execute(
        """
        INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, title, solution, affected_port, protocol, service_name)
        VALUES ('run-20x', 'fid-20x', 'aid-20x', 'cve_threat', 'CVE-2023-1234', 'Legacy OpenSSH Bug', 'Upgrade OpenSSH', 22, 'tcp', 'ssh')
        """
    )
    conn.execute(
        "INSERT INTO enrichment_snapshots (run_id, cve_id, cvss_score, epss_score, epss_percentile, in_kev) VALUES ('run-20x', 'CVE-2023-1234', 8.5, 0.2, 0.9, TRUE)"
    )
    conn.execute(
        "INSERT INTO scores (run_id, finding_id, asset_id, scoring_track, raw_risk_score, operational_score, risk_band) VALUES ('run-20x', 'fid-20x', 'aid-20x', 'cve_threat', 8.5, 8.2, 'High')"
    )
    conn.execute(
        "INSERT INTO triage_decisions (run_id, finding_id, asset_id, profile, priority_tier, sla_bucket, decision_status) VALUES ('run-20x', 'fid-20x', 'aid-20x', 'bod-26-04', 'P1', '3-day + Forensic Triage', 'active')"
    )
    conn.close()

    before_sha = _sha256_file(legacy_path)

    # Read-only operations MUST NOT mutate or fail on v2.0.x DB
    with VppDatabase(legacy_path, read_only=True) as ro_db:
        assert query_remediation_actions(ro_db, "run-20x") == []
        assert get_remediation_for_finding(ro_db, "run-20x", "fid-20x") == []
        sim_ro = simulate_remediation(ro_db, "run-20x", ["rem_000000000000"])
        assert sim_ro["before"]["finding_count"] == 1
        assert sim_ro["before"]["kev_count"] == 1
        assert sim_ro["after"]["finding_count"] == 1
        assert sim_ro["unknown_action_ids"] == ["rem_000000000000"]

        assert "Minimum Patch Sets" not in render_dossier_html(ro_db, "run-20x")
        assert "Minimum Patch Sets" not in render_dossier_markdown(ro_db, "run-20x")
        assert "Minimum Patch Sets" not in render_executive_roadmap_html(ro_db, "run-20x")
        assert "Minimum Patch Sets" not in render_executive_roadmap_markdown(ro_db, "run-20x")
        assert json.loads(render_remediation_json(ro_db, "run-20x"))["actions"] == []
        assert "No Remediation@1.0" in render_remediation_markdown(ro_db, "run-20x")

    assert _sha256_file(legacy_path) == before_sha

    # Opening RW auto-migrates schema and RemediationPass persists cleanly
    with VppDatabase(legacy_path, read_only=False) as rw_db:
        res = RemediationPass().run(_make_ctx(tmp_path, rw_db, "run-20x"))
        assert res.data["action_count"] == 1
        detail = get_finding_detail(rw_db, "run-20x", "fid-20x")
        assert detail is not None
        assert len(detail["remediation_actions"]) == 1


# ------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests
# ------------------------------------------------------------------


def test_p4_xss_markdown_injection_ansi_and_sqli_gates(tmp_path: Path) -> None:
    ws = _seed_v21_workspace(tmp_path, inject_xss=True)
    db = ws["db"]
    run_id = ws["run_id"]

    # Inject ANSI escape sequence into action title directly to verify template + exporter stripping
    db.execute(
        "UPDATE remediation_actions SET title = title || ? WHERE run_id = ?",
        [" \x1b[31mANSI\x1b[0m | <script>alert(9)</script>\r\n`evil`", run_id],
    )

    dossier_html = render_dossier_html(db, run_id)
    roadmap_html = render_executive_roadmap_html(db, run_id)
    for html_out in (dossier_html, roadmap_html):
        assert "<script>alert(" not in html_out
        assert "<img src=x onerror=alert(2)>" not in html_out
        assert "\x1b[" not in html_out
        assert "&lt;script&gt;alert(" in html_out
        low = html_out.lower()
        assert "<script" not in low
        assert "<link" not in low
        assert "@import" not in low
        assert not re.search(r"(?:src|href)\s*=\s*['\"]?https?://", low)

    for md_out in (
        render_dossier_markdown(db, run_id),
        render_executive_roadmap_markdown(db, run_id),
        render_remediation_markdown(db, run_id),
    ):
        assert "<script>alert(" not in md_out
        assert "<img src=x onerror=alert(2)>" not in md_out
        assert "\x1b[" not in md_out
        assert "`rm -rf /`" not in md_out
        assert "`evil`" not in md_out

    # SQL injection payload in simulate_remediation must fail safely without mutating DB
    sqli_payloads = [
        "rem_x' OR '1'='1",
        "'; DROP TABLE findings; --",
        "rem_000000000000) UNION SELECT finding_id FROM findings --",
    ]
    sim_sqli = simulate_remediation(db, run_id, sqli_payloads)
    assert sim_sqli["matched_action_ids"] == []
    assert sim_sqli["unknown_action_ids"] == sqli_payloads
    assert sim_sqli["delta"]["finding_count"] == 0
    assert db.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?", [run_id]).fetchone()[0] == 6


def test_p4_static_guardrails_on_owned_src_files() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    owned_py = [
        repo_root / "src/vulnparse_pin/core/passes/Remediation/__init__.py",
        repo_root / "src/vulnparse_pin/core/passes/Remediation/remediation_pass.py",
        repo_root / "src/vulnparse_pin/core/passes/__init__.py",
        repo_root / "src/vulnparse_pin/reporting/renderer.py",
    ]
    banned_tokens = (
        "pytest." + "skip",
        "pytest.mark." + "skip",
        "# " + "noqa",
        "# type" + ": ignore",
        "time." + "sleep(",
        '"*"',
        '"/*"',
        '"*.*"',
    )
    for path in owned_py:
        text = path.read_text(encoding="utf-8")
        assert text.startswith("# SPDX-License-Identifier: Apache-2.0\n# Copyright 2025-2026 Quashawn Ashley\n")
        for tok in banned_tokens:
            assert tok not in text, f"Forbidden token {tok!r} found in {path}"


def test_p4_ansi_service_name_cluster_normalization_and_db_cleanliness(tmp_path: Path) -> None:
    db = VppDatabase(tmp_path / "ansi_svc.vpp.db")
    run_id = "run-ansi-svc"
    ensure_run(db, run_id, profile="default")
    ingest_normalized_batches(
        db,
        run_id,
        [
            [
                {
                    "ip_address": "10.30.0.10",
                    "hostname": "svc.internal.test",
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:1001",
                    "title": "OpenSSH Legacy Cipher",
                    "solution": "Upgrade OpenSSH",
                    "severity": "High",
                    "cves": ["CVE-2024-5001"],
                    "affected_port": 22,
                    "protocol": "tcp",
                    "service_name": "\x1b[31mssh\x1b[0m",
                },
                {
                    "ip_address": "10.30.0.10",
                    "hostname": "svc.internal.test",
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:1002",
                    "title": "OpenSSH Weak KEX",
                    "solution": "Upgrade OpenSSH",
                    "severity": "High",
                    "cves": ["CVE-2024-5002"],
                    "affected_port": 22,
                    "protocol": "tcp",
                    "service_name": "ssh",
                },
            ]
        ],
    )
    upsert_scores(
        db,
        run_id,
        [
            {"finding_id": r[0], "asset_id": r[1], "operational_score": 7.5, "risk_band": "High"}
            for r in db.execute("SELECT finding_id, asset_id FROM findings WHERE run_id = ?", [run_id]).fetchall()
        ],
    )
    upsert_triage_decisions(
        db,
        run_id,
        [
            {"finding_id": r[0], "asset_id": r[1], "priority_tier": "P2", "decision_status": "active"}
            for r in db.execute("SELECT finding_id, asset_id FROM findings WHERE run_id = ?", [run_id]).fetchall()
        ],
    )

    res = RemediationPass().run(_make_ctx(tmp_path, db, run_id))
    assert res.data["action_count"] == 1
    actions = query_remediation_actions(db, run_id)
    assert len(actions) == 1
    assert actions[0]["finding_count"] == 2
    assert "\x1b[" not in actions[0]["target_key"]
    assert "\x1b[" not in actions[0]["title"]
    assert actions[0]["metadata"]["service_name"] == "ssh"


def test_p4_direct_cluster_and_metrics_nan_inf_negative_clamping() -> None:
    malformed = [
        _ActiveFinding(
            finding_id="f-nan",
            asset_id="aid-1",
            title="NaN Score",
            solution="Patch A",
            primary_cve="CVE-2025-0001",
            cwes=(),
            affected_port=-1,
            protocol="tcp",
            service_name="\x1b[31mhttp\x1b[0m",
            location_uri=None,
            package_purl=None,
            detection_mode="network_probe",
            image_or_repo=None,
            scanner_sig="sig:nan",
            in_kev=False,
            pre_kev_flag=False,
            priority_tier="P2",
            operational_score=float("nan"),
            decision_status="active",
        ),
        _ActiveFinding(
            finding_id="f-neg",
            asset_id="aid-1",
            title="Negative Score",
            solution="Patch A",
            primary_cve="CVE-2025-0002",
            cwes=(),
            affected_port=-1,
            protocol="tcp",
            service_name="http",
            location_uri=None,
            package_purl=None,
            detection_mode="network_probe",
            image_or_repo=None,
            scanner_sig="sig:neg",
            in_kev=False,
            pre_kev_flag=False,
            priority_tier="P2",
            operational_score=-5.0,
            decision_status="active",
        ),
        _ActiveFinding(
            finding_id="f-inf",
            asset_id="aid-1",
            title="Inf Score",
            solution="Patch A",
            primary_cve="CVE-2025-0003",
            cwes=(),
            affected_port=-1,
            protocol="tcp",
            service_name="http",
            location_uri=None,
            package_purl=None,
            detection_mode="network_probe",
            image_or_repo=None,
            scanner_sig="sig:inf",
            in_kev=False,
            pre_kev_flag=False,
            priority_tier="P2",
            operational_score=float("inf"),
            decision_status="active",
        ),
    ]

    metrics = _metrics_from_findings(malformed)
    assert metrics["total_operational_risk"] == 0.0

    actions, _, total_risk = _cluster_and_solve_set_cover(malformed)
    assert total_risk == 0.0
    assert len(actions) == 1
    assert actions[0].finding_count == 3
    assert actions[0].operational_risk_reduced == 0.0
    assert actions[0].cumulative_risk_share == 0.0
    assert actions[0].metadata["affected_port"] is None
    assert actions[0].metadata["service_name"] == "http"
    assert "\x1b[" not in actions[0].target_key
    assert "\x1b[" not in actions[0].title


def test_p4_dossier_md_inline_code_escape_underscores_and_backticks(tmp_path: Path) -> None:
    ws = _seed_v21_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["run_id"]

    # Update ml_model_id to include underscores AND an adversarial backtick
    db.execute(
        "UPDATE aci_signals SET ml_model_id = ? WHERE run_id = ?",
        ["aci_logreg_v3`injected", run_id],
    )
    dossier_md = render_dossier_markdown(db, run_id)

    # Underscores inside backtick spans must NOT be escaped, and backtick must become '
    assert "model=`aci_logreg_v3'injected`" in dossier_md
    ml_bullet_lines = [
        line for line in dossier_md.splitlines() if line.startswith("- **ACI@3.0 ML Feature Attributions:**")
    ]
    assert ml_bullet_lines
    assert all("\\`injected" not in line for line in ml_bullet_lines)
    assert "aci_logreg_v3\\`injected" in dossier_md  # table cell uses md_escape

    actions = query_remediation_actions(db, run_id)
    assert actions
    first_aid = actions[0]["action_id"]
    assert f"`{first_aid}`" in dossier_md
    assert "Track=`" in dossier_md
    assert "`cve_threat`" in dossier_md or "`exposure_weakness`" in dossier_md
    assert "`CVSS:3.1/" in dossier_md
    assert "\\`" not in [line for line in dossier_md.splitlines() if "Minimum Patch Set Action(s):" in line][0]

