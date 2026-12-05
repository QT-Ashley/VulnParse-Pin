# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar tests for counterfactual remediation simulation, MCP selectors, QBR Markdown, and offline simulator HTML."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Set, Tuple

import duckdb
import pytest

from vulnparse_pin.core.passes.Remediation.remediation_pass import (
    SIMULATION_GOALS,
    resolve_simulation_selection,
    simulate_remediation,
)
from vulnparse_pin.mcp.server import VppMcpServer
from vulnparse_pin.mcp.tools import (
    McpServerConfig,
    _invoke_simulate_remediation,
    _normalize_simulation_payload,
)
from vulnparse_pin.reporting.renderer import (
    build_simulator_snapshot,
    render_simulation_markdown,
    render_simulator_html,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    upsert_enrichment_snapshots,
    upsert_remediation_actions,
    upsert_scores,
    upsert_triage_decisions,
)


def _rpc_stdio_exchange(server: VppMcpServer, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    in_buf = io.BytesIO(b"".join((json.dumps(m).encode("utf-8") + b"\n") for m in messages))
    out_buf = io.BytesIO()
    server.serve_stdio(stdin_stream=in_buf, stdout_stream=out_buf)
    lines = [ln for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def _seed_simulation_workspace(
    tmp_path: Path,
    *,
    include_unlinked_kev: bool = False,
    inject_adversarial: bool = False,
) -> Tuple[Path, str]:
    db_path = tmp_path / "sim_v21.vpp.db"
    run_id = "run-sim-v21"
    xss_payload = "</script><script>alert(1)</script>"
    ansi_payload = "\x1b[31mRED_ALERT\x1b[0m"
    md_payload = "| `rm -rf /` ![x](y)"

    with VppDatabase(db_path, read_only=False) as db:
        ensure_run(db, run_id, profile="bod-26-04")

        edge_host = f"edge-api.acme.test {ansi_payload}" if inject_adversarial else "edge-api.acme.test"
        db.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
                image_or_repo, internet_facing, inventory_status
            ) VALUES
                (?, 'aid-edge', 'host=edge-api.acme.test', ?, '203.0.113.10', NULL, 'ghcr.io/acme/edge-api:1.0', TRUE, 'matched'),
                (?, 'aid-app', 'host=app-svc.acme.test', 'app-svc.acme.test', '10.10.0.20', NULL, NULL, FALSE, 'matched'),
                (?, 'aid-shadow', 'ip=10.99.0.5', NULL, '10.99.0.5', NULL, NULL, FALSE, 'unmatched_shadow')
            """,
            [run_id, edge_host, run_id, run_id],
        )

        f1_title = (
            f"Log4Shell RCE {xss_payload} {ansi_payload} {md_payload}"
            if inject_adversarial
            else "Log4Shell Remote Code Execution"
        )
        db.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve, title, solution,
                package_purl, location_uri, affected_port, protocol, service_name, detection_mode
            ) VALUES
                (?, 'f-kev-3d', 'aid-edge', 'cve_threat', 'CVE-2021-44228', ?, 'Upgrade log4j-core',
                 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', NULL, NULL, NULL, NULL, 'sca_container'),
                (?, 'f-overlap', 'aid-edge', 'cve_threat', 'CVE-2024-2222', 'Shared Container + Package Flaw', 'Upgrade log4j-core or rebuild image',
                 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', NULL, NULL, NULL, NULL, 'sca_container'),
                (?, 'f-prekev', 'aid-app', 'cve_threat', 'CVE-2025-3333', 'Emerging Pre-KEV Breakout', 'Rebuild base container image',
                 NULL, NULL, NULL, NULL, NULL, 'sca_container'),
                (?, 'f-code', 'aid-app', 'exposure_weakness', 'CVE-2025-4444', 'SQL Injection in Auth Handler', 'Use parameterized queries',
                 NULL, 'src/auth.py', NULL, NULL, NULL, 'static_sast'),
                (?, 'f-svc', 'aid-shadow', 'cve_threat', 'CVE-2025-5555', 'Legacy SSH Cipher Suite', 'Harden sshd_config',
                 NULL, NULL, 22, 'tcp', 'ssh', 'credentialed_host'),
                (?, 'f-suppressed', 'aid-shadow', 'cve_threat', 'CVE-2025-9999', 'Deferred KEV Control', 'Compensating control active',
                 NULL, NULL, 443, 'tcp', 'https', 'credentialed_host')
            """,
            [run_id, f1_title, run_id, run_id, run_id, run_id, run_id],
        )

        if include_unlinked_kev:
            db.execute(
                """
                INSERT INTO findings (
                    run_id, finding_id, asset_id, scoring_track, primary_cve, title, solution, detection_mode
                ) VALUES (
                    ?, 'f-orphan-kev', 'aid-shadow', 'cve_threat', 'CVE-2026-0001',
                    'Unlinked Hardware Firmware KEV', 'Vendor BIOS update pending', 'network_probe'
                )
                """,
                [run_id],
            )

        enrichment_rows = [
            {"cve_id": "CVE-2021-44228", "cvss_score": 10.0, "epss_score": 0.97, "in_kev": True, "pre_kev_flag": False},
            {"cve_id": "CVE-2024-2222", "cvss_score": 8.1, "epss_score": 0.42, "in_kev": False, "pre_kev_flag": True, "pre_kev_score": 0.86},
            {"cve_id": "CVE-2025-3333", "cvss_score": 7.8, "epss_score": 0.35, "in_kev": False, "pre_kev_flag": True, "pre_kev_score": 0.81},
            {"cve_id": "CVE-2025-4444", "cvss_score": 5.5, "epss_score": 0.05, "in_kev": False, "pre_kev_flag": False},
            {"cve_id": "CVE-2025-5555", "cvss_score": 4.3, "epss_score": 0.02, "in_kev": False, "pre_kev_flag": False},
            {"cve_id": "CVE-2025-9999", "cvss_score": 9.8, "epss_score": 0.91, "in_kev": True, "pre_kev_flag": False},
        ]
        if include_unlinked_kev:
            enrichment_rows.append(
                {"cve_id": "CVE-2026-0001", "cvss_score": 9.1, "epss_score": 0.80, "in_kev": True, "pre_kev_flag": False}
            )
        upsert_enrichment_snapshots(db, run_id, enrichment_rows)

        score_rows = [
            {"finding_id": "f-kev-3d", "asset_id": "aid-edge", "operational_score": 10.0, "risk_band": "Critical"},
            {"finding_id": "f-overlap", "asset_id": "aid-edge", "operational_score": 6.0, "risk_band": "High"},
            {"finding_id": "f-prekev", "asset_id": "aid-app", "operational_score": 7.0, "risk_band": "High"},
            {"finding_id": "f-code", "asset_id": "aid-app", "operational_score": 3.0, "risk_band": "Medium"},
            {"finding_id": "f-svc", "asset_id": "aid-shadow", "operational_score": 4.0, "risk_band": "Low"},
            {"finding_id": "f-suppressed", "asset_id": "aid-shadow", "operational_score": 9.5, "risk_band": "Critical"},
        ]
        if include_unlinked_kev:
            score_rows.append(
                {"finding_id": "f-orphan-kev", "asset_id": "aid-shadow", "operational_score": 9.0, "risk_band": "Critical"}
            )
        upsert_scores(db, run_id, score_rows)

        triage_rows = [
            {"finding_id": "f-kev-3d", "asset_id": "aid-edge", "profile": "bod-26-04", "priority_tier": "P1", "sla_bucket": "3-day + Forensic Triage", "decision_status": "active"},
            {"finding_id": "f-overlap", "asset_id": "aid-edge", "profile": "bod-26-04", "priority_tier": "P1B", "sla_bucket": "14-day", "decision_status": "active"},
            {"finding_id": "f-prekev", "asset_id": "aid-app", "profile": "bod-26-04", "priority_tier": "P2", "sla_bucket": "60-day", "decision_status": "active"},
            {"finding_id": "f-code", "asset_id": "aid-app", "profile": "bod-26-04", "priority_tier": "P3", "sla_bucket": "Fix on Upgrade", "decision_status": "active"},
            {"finding_id": "f-svc", "asset_id": "aid-shadow", "profile": "bod-26-04", "priority_tier": "P4", "sla_bucket": "Fix on Upgrade", "decision_status": "active"},
            {"finding_id": "f-suppressed", "asset_id": "aid-shadow", "profile": "bod-26-04", "priority_tier": "P1", "sla_bucket": "3-day + Forensic Triage", "decision_status": "deferred_valid"},
        ]
        if include_unlinked_kev:
            triage_rows.append(
                {"finding_id": "f-orphan-kev", "asset_id": "aid-shadow", "profile": "bod-26-04", "priority_tier": "P1", "sla_bucket": "3-day + Forensic Triage", "decision_status": "active"}
            )
        upsert_triage_decisions(db, run_id, triage_rows)

        act1_title = (
            f"Upgrade log4j-core {xss_payload} {ansi_payload} | `evil`"
            if inject_adversarial
            else "Upgrade log4j-core (maven)"
        )
        upsert_remediation_actions(
            db,
            run_id,
            [
                {
                    "action_id": "rem-pkg-log4j",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:maven/org.apache.logging.log4j/log4j-core",
                    "title": act1_title,
                    "summary": "Resolves Log4Shell KEV and shared dependency flaw",
                    "finding_count": 2,
                    "asset_count": 1,
                    "kev_count": 1,
                    "p1_count": 2,
                    "p2_count": 0,
                    "pre_kev_count": 1,
                    "operational_risk_reduced": 16.0,
                    "cumulative_risk_share": 0.533333,
                    "metadata": {"ecosystem": "maven", "package_name": "log4j-core"},
                },
                {
                    "action_id": "rem-img-edge",
                    "rank": 2,
                    "action_type": "rebuild_image",
                    "target_key": "ghcr.io/acme/edge-api:1.0",
                    "title": "Rebuild edge-api container image",
                    "summary": "Clears Pre-KEV breakout across edge workload",
                    "finding_count": 1,
                    "asset_count": 2,
                    "kev_count": 0,
                    "p1_count": 0,
                    "p2_count": 1,
                    "pre_kev_count": 1,
                    "operational_risk_reduced": 7.0,
                    "cumulative_risk_share": 0.766667,
                    "metadata": {"image_or_repo": "ghcr.io/acme/edge-api:1.0"},
                },
                {
                    "action_id": "rem-svc-ssh",
                    "rank": 3,
                    "action_type": "remediate_service",
                    "target_key": "aid-shadow|22|tcp|ssh",
                    "title": "Harden OpenSSH daemon configuration",
                    "summary": "Disables weak SSH ciphers on shadow host",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 0,
                    "p1_count": 0,
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 4.0,
                    "cumulative_risk_share": 0.9,
                    "metadata": {"service_name": "ssh", "affected_port": 22},
                },
                {
                    "action_id": "rem-code-app",
                    "rank": 4,
                    "action_type": "fix_code_location",
                    "target_key": "src/auth.py|CWE-89",
                    "title": "Fix CWE-89 in src/auth.py",
                    "summary": "Parameterize SQL queries in authentication handler",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 0,
                    "p1_count": 0,
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 3.0,
                    "cumulative_risk_share": 1.0,
                    "metadata": {"location_uri": "src/auth.py", "cwe": "CWE-89"},
                },
            ],
            [
                {"action_id": "rem-pkg-log4j", "finding_id": "f-kev-3d", "is_primary_action": True},
                {"action_id": "rem-pkg-log4j", "finding_id": "f-overlap", "is_primary_action": True},
                {"action_id": "rem-img-edge", "finding_id": "f-overlap", "is_primary_action": False},
                {"action_id": "rem-img-edge", "finding_id": "f-prekev", "is_primary_action": True},
                {"action_id": "rem-svc-ssh", "finding_id": "f-svc", "is_primary_action": True},
                {"action_id": "rem-svc-ssh", "finding_id": "f-suppressed", "is_primary_action": False},
                {"action_id": "rem-code-app", "finding_id": "f-code", "is_primary_action": True},
            ],
        )

    return db_path, run_id


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & Selector / MCP Contract Compliance
# ------------------------------------------------------------------


def test_p1_simulate_selectors_goals_and_mcp_contract(tmp_path: Path) -> None:
    assert SIMULATION_GOALS == ("clear-kev", "clear-p1", "clear-3day", "clear-pre-kev", "risk-pct")
    db_path, run_id = _seed_simulation_workspace(tmp_path)

    with VppDatabase(db_path, read_only=True) as db:
        # top_n selector
        sim_top2 = simulate_remediation(db, run_id, top_n=2)
        assert sim_top2["matched_action_ids"] == ["rem-pkg-log4j", "rem-img-edge"]
        assert sim_top2["unknown_action_ids"] == []
        assert sim_top2["before"]["finding_count"] == 5
        assert sim_top2["before"]["total_operational_risk"] == pytest.approx(30.0)
        assert sim_top2["delta"]["finding_count"] == 3
        assert sim_top2["delta"]["total_operational_risk"] == pytest.approx(23.0)
        assert sim_top2["risk_reduction_pct"] == pytest.approx(76.67, abs=0.01)
        assert sim_top2["goal_summary"] is None

        # action_types selector
        sim_types = simulate_remediation(db, run_id, action_types=["upgrade_package", "fix_code_location"])
        assert sim_types["matched_action_ids"] == ["rem-pkg-log4j", "rem-code-app"]
        assert sim_types["delta"]["finding_count"] == 3
        assert sim_types["delta"]["total_operational_risk"] == pytest.approx(19.0)

        # target_filter substring + fnmatchcase glob + metadata match
        sel_sub = resolve_simulation_selection(db, run_id, target_filter="LOG4J")
        assert sel_sub["matched_action_ids"] == ["rem-pkg-log4j"]

        sel_glob = resolve_simulation_selection(db, run_id, target_filter="GHCR.IO/ACME/edge-*")
        assert sel_glob["matched_action_ids"] == ["rem-img-edge"]

        sel_meta = resolve_simulation_selection(db, run_id, target_filter="CWE-89")
        assert sel_meta["matched_action_ids"] == ["rem-code-app"]

        # Goal: clear-kev
        sim_kev = simulate_remediation(db, run_id, goal="clear-kev")
        assert sim_kev["matched_action_ids"] == ["rem-pkg-log4j"]
        assert sim_kev["goal_summary"] == {
            "goal": "clear-kev",
            "target_risk_pct": None,
            "goal_met": True,
            "selected_count": 1,
        }
        assert sim_kev["unresolved_kevs"] == []
        assert sim_kev["after"]["kev_count"] == 0

        # Goal: clear-p1 (clears both P1 and P1B)
        sim_p1 = simulate_remediation(db, run_id, goal="clear-p1")
        assert sim_p1["matched_action_ids"] == ["rem-pkg-log4j"]
        assert sim_p1["goal_summary"]["goal_met"] is True
        assert sim_p1["by_priority"]["P1"] == {"before": 2, "after": 0, "resolved": 2}

        # Goal: clear-3day
        sim_3d = simulate_remediation(db, run_id, goal="clear-3day")
        assert sim_3d["matched_action_ids"] == ["rem-pkg-log4j"]
        assert sim_3d["goal_summary"]["goal_met"] is True
        assert sim_3d["by_sla"]["3-day + Forensic Triage"] == {"before": 1, "after": 0, "resolved": 1}

        # Goal: clear-pre-kev (requires both rank 1 and rank 2)
        sim_pk = simulate_remediation(db, run_id, goal="clear-pre-kev")
        assert sim_pk["matched_action_ids"] == ["rem-pkg-log4j", "rem-img-edge"]
        assert sim_pk["goal_summary"]["goal_met"] is True
        assert sim_pk["unresolved_pre_kevs"] == []

        # Goal: risk-pct (default 80.0% requires 3 actions -> 90.0%)
        sim_r80 = simulate_remediation(db, run_id, goal="risk-pct")
        assert sim_r80["matched_action_ids"] == ["rem-pkg-log4j", "rem-img-edge", "rem-svc-ssh"]
        assert sim_r80["goal_summary"] == {
            "goal": "risk-pct",
            "target_risk_pct": 80.0,
            "goal_met": True,
            "selected_count": 3,
        }
        assert sim_r80["risk_reduction_pct"] == pytest.approx(90.0, abs=0.01)

        # Goal: risk-pct custom 50.0% (only rank 1 needed -> 53.33%)
        sim_r50 = simulate_remediation(db, run_id, goal="risk-pct", target_risk_pct=50.0)
        assert sim_r50["matched_action_ids"] == ["rem-pkg-log4j"]
        assert sim_r50["goal_summary"]["target_risk_pct"] == 50.0
        assert sim_r50["goal_summary"]["goal_met"] is True

    # MCP server contract: exact 7 read-only tools preserved; top_n and goal work cleanly
    srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False))
    resps = _rpc_stdio_exchange(
        srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "vpp_simulate_remediation", "arguments": {"top_n": 2}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "vpp_simulate_remediation", "arguments": {"goal": "clear-kev"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "vpp_simulate_remediation",
                    "arguments": {"goal": "risk-pct", "target_risk_pct": 50.0},
                },
            },
        ],
    )
    by_id = {r["id"]: r for r in resps}
    assert len(by_id[1]["result"]["tools"]) == 7

    sc_top2 = by_id[2]["result"]["structuredContent"]
    assert by_id[2]["result"]["isError"] is False
    assert sc_top2["action_ids"] == ["rem-pkg-log4j", "rem-img-edge"]
    assert sc_top2["findings_resolved"] == 3
    assert sc_top2["risk_reduced"] == pytest.approx(23.0)

    sc_kev = by_id[3]["result"]["structuredContent"]
    assert by_id[3]["result"]["isError"] is False
    assert sc_kev["action_ids"] == ["rem-pkg-log4j"]
    assert sc_kev["goal_summary"]["goal_met"] is True
    assert sc_kev["unresolved_kevs"] == []

    sc_r50 = by_id[4]["result"]["structuredContent"]
    assert by_id[4]["result"]["isError"] is False
    assert sc_r50["action_ids"] == ["rem-pkg-log4j"]
    assert sc_r50["goal_summary"]["target_risk_pct"] == 50.0


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Overlap, Unachievable Goal, Empty)
# ------------------------------------------------------------------


def test_p2_no_double_counting_unachievable_goals_and_empty_runs(tmp_path: Path) -> None:
    db_path, run_id = _seed_simulation_workspace(tmp_path, include_unlinked_kev=True)

    with VppDatabase(db_path, read_only=True) as db:
        # Overlapping actions (rem-pkg-log4j & rem-img-edge both cover f-overlap) must NEVER double-count
        sim_ov = simulate_remediation(db, run_id, ["rem-pkg-log4j", "rem-img-edge"])
        # Total active risk = 30.0 + 9.0 (unlinked KEV) = 39.0; resolved = 10 + 6 + 7 = 23.0 (NOT 29.0)
        assert sim_ov["before"]["finding_count"] == 6
        assert sim_ov["before"]["total_operational_risk"] == pytest.approx(39.0)
        assert sim_ov["delta"]["finding_count"] == 3
        assert sim_ov["delta"]["total_operational_risk"] == pytest.approx(23.0)
        assert sim_ov["after"]["total_operational_risk"] == pytest.approx(16.0)

        curve = sim_ov["burn_down_curve"]
        assert len(curve) == 3
        assert curve[0]["step"] == 0
        assert curve[0]["remaining_risk"] == pytest.approx(39.0)
        assert curve[0]["remaining_findings"] == 6
        assert curve[0]["remaining_kev"] == 2
        assert curve[0]["remaining_p1"] == 3
        assert curve[1]["step"] == 1
        assert curve[1]["action_id"] == "rem-pkg-log4j"
        assert curve[1]["remaining_risk"] == pytest.approx(23.0)
        assert curve[1]["remaining_findings"] == 4
        assert curve[1]["remaining_kev"] == 1
        assert curve[1]["remaining_p1"] == 1
        assert curve[2]["step"] == 2
        assert curve[2]["action_id"] == "rem-img-edge"
        # Step 2 only subtracts f-prekev (7.0), NOT f-overlap (6.0) again
        assert curve[2]["remaining_risk"] == pytest.approx(16.0)
        assert curve[2]["remaining_findings"] == 3
        assert curve[2]["remaining_kev"] == 1
        assert curve[2]["remaining_p1"] == 1
        assert curve[-1]["remaining_risk"] == sim_ov["after"]["total_operational_risk"]
        assert curve[-1]["cumulative_risk_reduction_pct"] == sim_ov["risk_reduction_pct"]

        # Unachievable goal: f-orphan-kev has no remediation action linked -> goal_met=False
        sim_unmet = simulate_remediation(db, run_id, goal="clear-kev")
        assert sim_unmet["matched_action_ids"] == ["rem-pkg-log4j"]
        assert sim_unmet["goal_summary"] == {
            "goal": "clear-kev",
            "target_risk_pct": None,
            "goal_met": False,
            "selected_count": 1,
        }
        assert sim_unmet["unresolved_kevs"] == ["CVE-2026-0001"]

        # Goal capped by top_n so target_risk_pct is not achieved -> goal_met=False
        sim_capped = simulate_remediation(db, run_id, goal="risk-pct", target_risk_pct=90.0, top_n=1)
        assert sim_capped["matched_action_ids"] == ["rem-pkg-log4j"]
        assert sim_capped["goal_summary"]["goal_met"] is False
        assert sim_capped["goal_summary"]["selected_count"] == 1

        # Explicit empty action_ids=[] -> 0 resolved
        sim_empty_ids = simulate_remediation(db, run_id, [])
        assert sim_empty_ids["matched_action_ids"] == []
        assert sim_empty_ids["delta"]["finding_count"] == 0
        assert sim_empty_ids["delta"]["total_operational_risk"] == 0.0
        assert sim_empty_ids["risk_reduction_pct"] == 0.0
        assert len(sim_empty_ids["burn_down_curve"]) == 1

        # Invalid selector values fail closed
        with pytest.raises(ValueError, match="Unsupported simulation goal"):
            simulate_remediation(db, run_id, goal="invalid-goal")
        with pytest.raises(ValueError, match="Unsupported action_type"):
            simulate_remediation(db, run_id, action_types=["drop_table"])
        with pytest.raises(ValueError, match="top_n"):
            simulate_remediation(db, run_id, top_n=0)
        with pytest.raises(ValueError, match="target_risk_pct"):
            simulate_remediation(db, run_id, goal="risk-pct", target_risk_pct=150.0)

    # MCP empty action_ids=[] returns 0 resolved; missing all selectors returns isError=True
    srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False))
    mcp_edge = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "vpp_simulate_remediation", "arguments": {"action_ids": []}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "vpp_simulate_remediation", "arguments": {}},
            },
        ],
    )
    by_id = {r["id"]: r for r in mcp_edge}
    assert by_id[1]["result"]["isError"] is False
    assert by_id[1]["result"]["structuredContent"]["findings_resolved"] == 0
    assert by_id[1]["result"]["structuredContent"]["risk_reduced"] == 0.0
    assert by_id[2]["result"]["isError"] is True

    # Empty run / zero actions
    empty_db_path = tmp_path / "empty_sim.vpp.db"
    with VppDatabase(empty_db_path, read_only=False) as edb:
        ensure_run(edb, "run-zero", profile="default")
        sim_zero_kev = simulate_remediation(edb, "run-zero", goal="clear-kev")
        assert sim_zero_kev["before"]["finding_count"] == 0
        assert sim_zero_kev["selected_actions"] == []
        assert sim_zero_kev["goal_summary"]["goal_met"] is True
        assert sim_zero_kev["goal_summary"]["selected_count"] == 0

        sim_zero_pct = simulate_remediation(edb, "run-zero", goal="risk-pct")
        assert sim_zero_pct["goal_summary"]["goal_met"] is False
        assert sim_zero_pct["risk_reduction_pct"] == 0.0


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Parity (Markdown, Snapshot, HTML)
# ------------------------------------------------------------------


def test_p3_markdown_snapshot_and_html_parity_with_duckdb(tmp_path: Path) -> None:
    db_path, run_id = _seed_simulation_workspace(tmp_path)

    with VppDatabase(db_path, read_only=True) as db:
        sim_db = simulate_remediation(db, run_id, ["rem-pkg-log4j", "rem-img-edge"])
        md_memo = render_simulation_markdown(sim_db)

        # Verify all required QBR memo sections
        assert "## Executive Delta" in md_memo
        assert "## Selected Remediation Actions" in md_memo
        assert "## SLA Bucket Shift" in md_memo
        assert "## Top Asset Risk Reduction" in md_memo
        assert "## Residual KEV & Pre-KEV Guardrail" in md_memo
        assert "3-day + Forensic Triage" in md_memo
        assert "edge-api.acme.test" in md_memo
        assert "76.7%" in md_memo

        # Verify snapshot structure and exact mathematical parity with DuckDB simulation
        snap = build_simulator_snapshot(db, run_id)
        assert snap["schema_version"] == "vpp.simulator.v1"
        assert snap["run_id"] == run_id
        assert snap["profile"] == "bod-26-04"
        assert snap["summary"]["total_findings"] == sim_db["before"]["finding_count"]
        assert snap["summary"]["total_operational_risk"] == sim_db["before"]["total_operational_risk"]
        assert len(snap["findings"]) == 5
        assert len(snap["actions"]) == 4
        assert len(snap["assets"]) == 3

        required_finding_keys = {
            "id",
            "cve",
            "title",
            "score",
            "tier",
            "sla",
            "scoring_track",
            "in_kev",
            "pre_kev",
            "asset_id",
            "asset_label",
            "inventory_status",
        }
        for f_item in snap["findings"]:
            assert required_finding_keys.issubset(set(f_item.keys()))

        # Client-side union simulation using snapshot finding_indices MUST match DuckDB exactly
        by_aid = {a["action_id"]: a for a in snap["actions"]}
        resolved_indices: Set[int] = set()
        for aid in ("rem-pkg-log4j", "rem-img-edge"):
            resolved_indices.update(by_aid[aid]["finding_indices"])

        before_risk_snap = round(sum(f["score"] for f in snap["findings"]), 4)
        remaining_snap = [f for idx, f in enumerate(snap["findings"]) if idx not in resolved_indices]
        after_risk_snap = round(sum(f["score"] for f in remaining_snap), 4)
        delta_risk_snap = round(before_risk_snap - after_risk_snap, 4)
        pct_snap = round((delta_risk_snap / before_risk_snap) * 100.0, 2)

        assert before_risk_snap == sim_db["before"]["total_operational_risk"]
        assert after_risk_snap == sim_db["after"]["total_operational_risk"]
        assert delta_risk_snap == sim_db["delta"]["total_operational_risk"]
        assert pct_snap == sim_db["risk_reduction_pct"]
        assert len(resolved_indices) == sim_db["delta"]["finding_count"]
        assert sorted({(f["cve"] or f["id"]) for f in remaining_snap if f["in_kev"]}) == sim_db["unresolved_kevs"]
        assert sorted({(f["cve"] or f["id"]) for f in remaining_snap if f["pre_kev"]}) == sim_db["unresolved_pre_kevs"]

        # Verify render_simulator_html delegates cleanly and embeds vpp.simulator.v1
        html_out = render_simulator_html(db, run_id)
        assert "<!doctype html>" in html_out.lower()
        assert "vpp.simulator.v1" in html_out
        assert run_id in html_out


def test_p3_legacy_v20x_ro_safety_with_goals_and_snapshot(tmp_path: Path) -> None:
    legacy_path = tmp_path / "legacy_sim_v20x.vpp.db"
    conn = duckdb.connect(str(legacy_path))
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
            inventory_status VARCHAR, PRIMARY KEY (run_id, asset_id)
        );
        CREATE TABLE findings (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            scoring_track VARCHAR NOT NULL, primary_cve VARCHAR, cwes_json VARCHAR,
            title VARCHAR NOT NULL, solution VARCHAR, affected_port INTEGER, protocol VARCHAR,
            service_name VARCHAR, location_uri VARCHAR, package_purl VARCHAR, detection_mode VARCHAR,
            PRIMARY KEY (run_id, finding_id)
        );
        CREATE TABLE finding_cves (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, cve_id VARCHAR NOT NULL,
            PRIMARY KEY (run_id, finding_id, cve_id)
        );
        CREATE TABLE finding_evidence (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, evidence_idx INTEGER NOT NULL,
            scanner_sig VARCHAR
        );
        CREATE TABLE enrichment_snapshots (
            run_id VARCHAR NOT NULL, cve_id VARCHAR NOT NULL, in_kev BOOLEAN,
            epss_model_version VARCHAR, epss_date VARCHAR,
            PRIMARY KEY (run_id, cve_id)
        );
        CREATE TABLE scores (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            operational_score DOUBLE, score_trace_json VARCHAR, PRIMARY KEY (run_id, finding_id)
        );
        CREATE TABLE triage_decisions (
            run_id VARCHAR NOT NULL, finding_id VARCHAR NOT NULL, asset_id VARCHAR NOT NULL,
            priority_tier VARCHAR, sla_bucket VARCHAR, decision_status VARCHAR,
            PRIMARY KEY (run_id, finding_id)
        );
        """
    )
    conn.execute("INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES ('run-20x', '2026-10-01T00:00:00Z', '2.0.1', 'default')")
    conn.execute("INSERT INTO assets VALUES ('run-20x', 'a1', 'host=old.test', 'old.test', '10.0.0.1', NULL, NULL, 'matched')")
    conn.execute("INSERT INTO findings VALUES ('run-20x', 'f1', 'a1', 'cve_threat', 'CVE-2023-4444', '[]', 'Old KEV', 'Patch', 22, 'tcp', 'ssh', NULL, NULL, 'credentialed_host')")
    conn.execute("INSERT INTO enrichment_snapshots VALUES ('run-20x', 'CVE-2023-4444', TRUE, NULL, NULL)")
    conn.execute("INSERT INTO scores VALUES ('run-20x', 'f1', 'a1', 9.0, '{}')")
    conn.execute("INSERT INTO triage_decisions VALUES ('run-20x', 'f1', 'a1', 'P1', '3-day + Forensic Triage', 'active')")
    conn.close()

    with VppDatabase(legacy_path, read_only=True) as ro_db:
        sim_ro = simulate_remediation(ro_db, "run-20x", goal="clear-kev")
        assert sim_ro["before"]["kev_count"] == 1
        assert sim_ro["goal_summary"]["goal_met"] is False
        assert sim_ro["unresolved_kevs"] == ["CVE-2023-4444"]
        snap_ro = build_simulator_snapshot(ro_db, "run-20x")
        assert snap_ro["schema_version"] == "vpp.simulator.v1"
        assert snap_ro["actions"] == []
        assert len(snap_ro["findings"]) == 1


# ------------------------------------------------------------------
# Pillar 4: Adversarial Security & Escaping Gates
# ------------------------------------------------------------------


def test_p4_xss_ansi_markdown_injection_and_offline_html_gates(tmp_path: Path) -> None:
    db_path, run_id = _seed_simulation_workspace(tmp_path, inject_adversarial=True)

    with VppDatabase(db_path, read_only=True) as db:
        sim = simulate_remediation(db, run_id, top_n=2)
        md_out = render_simulation_markdown(sim)
        snap = build_simulator_snapshot(db, run_id)
        html_out = render_simulator_html(db, run_id)

        # Markdown sanitization gates
        assert "</script><script>alert(1)</script>" not in md_out
        assert "<script>alert(1)</script>" not in md_out
        assert "\x1b[" not in md_out
        assert "`rm -rf /`" not in md_out
        assert "`evil`" not in md_out
        assert "&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in md_out

        # Snapshot ANSI/control stripping gates
        snap_raw = json.dumps(snap, ensure_ascii=True, allow_nan=False)
        assert "\\u001b" not in snap_raw.lower()
        assert "\x1b" not in snap_raw

        # Offline Simulator HTML adversarial gates
        assert "</script><script>alert(1)</script>" not in html_out
        assert "<script>alert(1)</script>" not in html_out
        assert "\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e" in html_out
        assert "\x1b" not in html_out
        assert "\\u001b" not in html_out.lower()
        assert "http://" not in html_out.lower()
        assert "https://" not in html_out.lower()
        assert "innerHTML" not in html_out

        # SQL injection payloads in target_filter must fail safely with zero matches
        sqli_sim = simulate_remediation(db, run_id, target_filter="' OR '1'='1; DROP TABLE findings; --")
        assert sqli_sim["matched_action_ids"] == []
        assert sqli_sim["delta"]["finding_count"] == 0
        assert db.execute("SELECT COUNT(*) FROM findings WHERE run_id = ?", [run_id]).fetchone()[0] == 6


# ------------------------------------------------------------------
# Phase 4 Regression Gates (FV-04 & FV-06)
# ------------------------------------------------------------------


def test_fv04_snapshot_track_b_and_summary_counts(tmp_path: Path) -> None:
    db_path, run_id = _seed_simulation_workspace(tmp_path)

    with VppDatabase(db_path, read_only=True) as db:
        snap = build_simulator_snapshot(db, run_id)
        by_id = {f["id"]: f for f in snap["findings"]}
        assert by_id["f-code"]["scoring_track"] == "exposure_weakness"
        assert by_id["f-kev-3d"]["scoring_track"] == "cve_threat"
        assert snap["summary"]["cve_findings"] == 4
        assert snap["summary"]["exposure_findings"] == 1
        assert (
            snap["summary"]["cve_findings"] + snap["summary"]["exposure_findings"]
            == snap["summary"]["total_findings"]
        )

        html_out = render_simulator_html(db, run_id)
        assert '"scoring_track":"exposure_weakness"' in html_out
        assert '"exposure_findings":1' in html_out
        assert '"cve_findings":4' in html_out


def test_fv06_explicit_empty_action_ids_and_whitespace_rejection(tmp_path: Path) -> None:
    db_path, run_id = _seed_simulation_workspace(tmp_path)

    with VppDatabase(db_path, read_only=True) as db:
        # Explicit action_ids=[] must NOT fall through to top_n or goal
        sim_empty_top = simulate_remediation(db, run_id, action_ids=[], top_n=5)
        assert sim_empty_top["matched_action_ids"] == []
        assert sim_empty_top["selected_actions"] == []
        assert sim_empty_top["delta"]["finding_count"] == 0
        assert sim_empty_top["delta"]["total_operational_risk"] == 0.0

        sim_empty_goal = simulate_remediation(db, run_id, action_ids=[], goal="clear-kev")
        assert sim_empty_goal["matched_action_ids"] == []
        assert sim_empty_goal["selected_actions"] == []
        assert sim_empty_goal["goal_summary"] == {
            "goal": "clear-kev",
            "target_risk_pct": None,
            "goal_met": False,
            "selected_count": 0,
        }

        # Whitespace-only or non-string entries in action_ids fail closed
        with pytest.raises(ValueError, match="non-empty strings"):
            simulate_remediation(db, run_id, action_ids=["   "])
        with pytest.raises(ValueError, match="non-empty strings"):
            simulate_remediation(db, run_id, action_ids=["rem-pkg-log4j", ""])

        # target_risk_pct without goal="risk-pct" fails closed (CLI parity)
        with pytest.raises(ValueError, match="target_risk_pct"):
            simulate_remediation(db, run_id, top_n=2, target_risk_pct=50.0)


def test_fv06_malformed_nan_inf_payloads_safe_normalization_and_markdown() -> None:
    malformed = {
        "run_id": "run-malformed",
        "before": {
            "finding_count": "bad",
            "kev_count": float("nan"),
            "p1_count": float("inf"),
            "p2_count": None,
            "pre_kev_count": True,
            "total_operational_risk": float("nan"),
        },
        "after": {
            "finding_count": float("nan"),
            "kev_count": "oops",
            "p1_count": -3,
            "p2_count": float("-inf"),
            "pre_kev_count": "nan",
            "total_operational_risk": float("inf"),
        },
        "delta": {
            "finding_count": None,
            "kev_count": "bad",
            "p1_count": float("nan"),
            "p2_count": float("inf"),
            "pre_kev_count": None,
            "total_operational_risk": "not-a-number",
        },
        "risk_reduction_pct": float("nan"),
        "goal_summary": {
            "goal": "risk-pct",
            "target_risk_pct": float("nan"),
            "goal_met": False,
            "selected_count": "bad",
        },
        "selected_actions": [
            {
                "rank": "bad",
                "action_id": "rem-1",
                "action_type": "upgrade_package",
                "title": "Upgrade pkg",
                "target_key": "pkg:pypi/demo",
                "finding_count": float("nan"),
                "asset_count": None,
                "kev_count": "x",
                "p1_count": float("inf"),
                "pre_kev_count": False,
                "operational_risk_reduced": float("nan"),
                "cumulative_risk_share": float("inf"),
            }
        ],
        "by_sla": {"14-day": {"before": "bad", "after": float("nan"), "resolved": None}},
        "by_priority": {"P1": {"before": float("inf"), "after": "bad", "resolved": None}},
        "by_asset": [
            {
                "asset_id": "a1",
                "label": "host1",
                "inventory_status": "matched",
                "findings_before": "bad",
                "findings_after": float("nan"),
                "risk_before": float("nan"),
                "risk_after": float("inf"),
                "risk_reduced": "bad",
            }
        ],
    }

    norm = _normalize_simulation_payload(malformed, [])
    for key in ("total_risk_before", "simulated_risk_after", "risk_reduced", "risk_reduction_pct"):
        assert math.isfinite(norm[key])
        assert norm[key] >= 0.0
    for key in ("findings_resolved", "kev_resolved", "pre_kev_resolved", "p1_resolved"):
        assert isinstance(norm[key], int)
        assert norm[key] >= 0

    md_out = render_simulation_markdown(malformed)
    assert "## Executive Delta" in md_out
    assert "| Active Findings | 0 | 0 | -0 |" in md_out
    assert re.search(r"\b(?:nan|inf|infinity)\b", md_out, re.IGNORECASE) is None


def test_fv06_mcp_boundary_gates_and_fallback_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, run_id = _seed_simulation_workspace(tmp_path)
    srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False))

    resps = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "vpp_simulate_remediation",
                    "arguments": {"top_n": 2, "target_risk_pct": 50.0},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vpp_simulate_remediation",
                    "arguments": {"action_ids": ["   "]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "vpp_simulate_remediation",
                    "arguments": {"action_ids": [], "top_n": 3},
                },
            },
        ],
    )
    by_id = {r["id"]: r for r in resps}
    assert by_id[1]["result"]["isError"] is True
    assert "target_risk_pct" in by_id[1]["result"]["structuredContent"]["error"]
    assert by_id[2]["result"]["isError"] is True
    assert by_id[3]["result"]["isError"] is False
    assert by_id[3]["result"]["structuredContent"]["action_ids"] == []
    assert by_id[3]["result"]["structuredContent"]["findings_resolved"] == 0
    assert by_id[3]["result"]["structuredContent"]["risk_reduced"] == 0.0

    # ImportError fallback MUST fail closed when advanced selectors (goal/top_n) are requested
    monkeypatch.setitem(
        sys.modules,
        "vulnparse_pin.core.passes.Remediation.remediation_pass",
        None,
    )
    with VppDatabase(db_path, read_only=True) as db:
        with pytest.raises(RuntimeError, match="fallback mode"):
            _invoke_simulate_remediation(db, run_id, None, goal="clear-kev")
        with pytest.raises(RuntimeError, match="fallback mode"):
            _invoke_simulate_remediation(db, run_id, None, top_n=2)
        # Plain action_ids still works via fallback
        fb = _invoke_simulate_remediation(db, run_id, ["rem-pkg-log4j"])
        assert fb["findings_resolved"] == 2

    fb_mcp = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "vpp_simulate_remediation", "arguments": {"goal": "clear-kev"}},
            }
        ],
    )[0]["result"]
    assert fb_mcp["isError"] is True
    assert "fallback mode" in fb_mcp["structuredContent"]["error"]


def test_fv06_asset_breakdown_truncation_metadata_over_50_assets(tmp_path: Path) -> None:
    # Verify non-truncated case on standard 3-asset workspace
    small_db, small_run = _seed_simulation_workspace(tmp_path / "small")
    with VppDatabase(small_db, read_only=True) as db:
        sim_small = simulate_remediation(db, small_run, [])
        assert len(sim_small["by_asset"]) == 3
        assert sim_small["by_asset_total_count"] == 3
        assert sim_small["by_asset_truncated"] is False

    # Verify truncated case (>50 active assets)
    big_db = tmp_path / "many_assets.vpp.db"
    run_id = "run-60-assets"
    with VppDatabase(big_db, read_only=False) as db:
        ensure_run(db, run_id, profile="default")
        for idx in range(60):
            aid = f"aid-{idx:03d}"
            fid = f"fid-{idx:03d}"
            db.execute(
                """
                INSERT INTO assets (run_id, asset_id, canonical_key, hostname, inventory_status)
                VALUES (?, ?, ?, ?, 'matched')
                """,
                [run_id, aid, f"host=node-{idx:03d}.test", f"node-{idx:03d}.test"],
            )
            db.execute(
                """
                INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, title)
                VALUES (?, ?, ?, 'cve_threat', ?)
                """,
                [run_id, fid, aid, f"Finding {idx}"],
            )
            db.execute(
                """
                INSERT INTO scores (run_id, finding_id, asset_id, scoring_track, operational_score, risk_band)
                VALUES (?, ?, ?, 'cve_threat', ?, 'High')
                """,
                [run_id, fid, aid, float(idx + 1) / 10.0],
            )
            db.execute(
                """
                INSERT INTO triage_decisions (run_id, finding_id, asset_id, priority_tier, sla_bucket, decision_status)
                VALUES (?, ?, ?, 'P2', '60-day', 'active')
                """,
                [run_id, fid, aid],
            )

        sim_big = simulate_remediation(db, run_id, [])
        assert len(sim_big["by_asset"]) == 50
        assert sim_big["by_asset_total_count"] == 60
        assert sim_big["by_asset_truncated"] is True

        md_big = render_simulation_markdown(sim_big)
        assert "Showing top 25 of 60 active asset(s)" in md_big

