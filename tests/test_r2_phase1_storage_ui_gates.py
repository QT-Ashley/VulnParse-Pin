# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 2 Phase 1 adversarial gate tests for Storage, HTTP Hardening, MCP, GUI, TUI & Renderer."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple

import pytest


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _raw_http_exchange(port: int, payload: bytes, *, host: str = "127.0.0.1", timeout: float = 5.0) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: List[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def _parse_raw_http_response(raw: bytes) -> Tuple[str, int, Dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status_line = lines[0]
    status_code = int(status_line.split(" ", 2)[1])
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, status_code, headers, body


def _extract_sim_snapshot_body(html_text: str) -> str:
    class _SnapParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self._capture = False
            self._buf: List[str] = []
            self.matches: List[str] = []

        def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
            if tag.lower() == "script":
                attr_map = {k.lower(): (v or "") for k, v in attrs}
                if attr_map.get("id") == "vpp-sim-snapshot":
                    self._capture = True
                    self._buf = []

        def handle_data(self, data: str) -> None:
            if self._capture:
                self._buf.append(data)

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script" and self._capture:
                self.matches.append("".join(self._buf))
                self._capture = False
                self._buf = []

    parser = _SnapParser()
    parser.feed(html_text)
    parser.close()
    assert len(parser.matches) == 1, f"Expected 1 vpp-sim-snapshot script tag, found {len(parser.matches)}"
    return parser.matches[0]


def _seed_minimal_run(
    db: Any,
    run_id: str,
    *,
    created_at_utc: str = "2026-10-01T00:00:00Z",
    profile: str = "bod-26-04",
) -> None:
    from vulnparse_pin.storage.repositories import ensure_run

    ensure_run(db, run_id, created_at_utc=created_at_utc, profile=profile)


def _insert_asset(
    db: Any,
    run_id: str,
    asset_id: str,
    *,
    hostname: Optional[str],
    ip_address: Optional[str] = "10.10.0.10",
    declared_criticality: Optional[str] = "high",
    derived_criticality: Optional[str] = "high",
    internet_facing: Optional[bool] = False,
    owner: Optional[str] = "secops@acme.test",
    env_tags_json: str = '["prod"]',
    inventory_status: str = "matched",
    matched_rule_id: Optional[str] = "rule-prod",
    open_ports_json: str = "[443]",
) -> None:
    db.execute(
        """
        INSERT INTO assets (
            run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
            image_or_repo, os, declared_criticality, derived_criticality,
            internet_facing, owner, env_tags_json, inventory_status,
            matched_rule_id, open_ports_json
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'linux', ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            run_id,
            asset_id,
            f"host={hostname or ip_address or asset_id}",
            hostname,
            ip_address,
            declared_criticality,
            derived_criticality,
            internet_facing,
            owner,
            env_tags_json,
            inventory_status,
            matched_rule_id,
            open_ports_json,
        ],
    )


def _insert_finding_bundle(
    db: Any,
    run_id: str,
    finding_id: str,
    asset_id: str,
    *,
    primary_cve: str,
    title: str = "Sample Vulnerability",
    operational_score: float = 8.0,
    cvss_score: float = 8.5,
    epss_score: float = 0.20,
    in_kev: bool = False,
    internet_facing: bool = False,
    priority_tier: str = "P1",
    sla_bucket: str = "14-day",
    decision_status: str = "active",
    decision_id: Optional[str] = None,
) -> None:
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
            ?, ?, ?, 'cve_threat', ?, ?, '["CWE-94"]', '[]', ?, 'Description',
            'Upgrade package', 'output', 443, 'tcp', 'https', NULL, NULL,
            'pkg:pypi/demo@1.0.0', 'high', ?, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            'confirmed', 0.95, 0.95, 'high', 'trivy', '[]', '[]', FALSE, FALSE, 1
        )
        """,
        [run_id, finding_id, asset_id, primary_cve, json.dumps([primary_cve]), title, cvss_score],
    )
    db.execute(
        "INSERT INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
        [run_id, finding_id, primary_cve],
    )
    db.execute(
        """
        INSERT INTO enrichment_snapshots (
            run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
            epss_score, epss_percentile, epss_model_version, epss_date, in_kev,
            verified_exploit, heuristic_exploit_mention, exploit_refs_json,
            ghsa_ids_json, osv_ids_json, enrichment_confidence, sources_json,
            pre_kev_flag, pre_kev_reasons_json
        ) VALUES (
            ?, ?, ?, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '3.1', 'NVD',
            ?, 0.85, 'v2025.03.14', '2026-10-01', ?,
            FALSE, FALSE, '[]', '[]', '[]', 0.9, '["nvd","epss"]', FALSE, '[]'
        )
        ON CONFLICT (run_id, cve_id) DO UPDATE SET
            epss_score = EXCLUDED.epss_score,
            in_kev = EXCLUDED.in_kev
        """,
        [run_id, primary_cve, cvss_score, epss_score, in_kev],
    )
    trace = {
        "primary_cve": primary_cve,
        "in_kev": in_kev,
        "epss_score": epss_score,
        "internet_facing": internet_facing,
        "raw_risk_score": operational_score,
    }
    db.execute(
        """
        INSERT INTO scores (
            run_id, finding_id, asset_id, scoring_track, raw_risk_score,
            operational_score, risk_band, score_trace_json
        ) VALUES (?, ?, ?, 'cve_threat', ?, ?, 'High', ?)
        """,
        [run_id, finding_id, asset_id, operational_score, operational_score, json.dumps(trace)],
    )
    db.execute(
        """
        INSERT INTO triage_decisions (
            run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
            ssvc_action, sla_bucket, sla_days, decision_status, decision_id,
            assumed_state_json, rationale_summary
        ) VALUES (?, ?, ?, 'bod-26-04', ?, 'OAL-1', 'Act', ?, 14, ?, ?, '{}', 'seeded')
        """,
        [run_id, finding_id, asset_id, priority_tier, sla_bucket, decision_status, decision_id],
    )


# ---------------------------------------------------------------------------
# 1. R2A-008: HTTP Security Policy Validation & Handler OSError Surfacing
# ---------------------------------------------------------------------------


def test_http_security_policy_rejects_bool_max_body_and_surfaces_handler_oserror() -> None:
    from vulnparse_pin.utils.http_hardening import (
        BoundedThreadingHTTPServer,
        HardenedLocalHttpHandlerBase,
        HttpSecurityPolicy,
        SERVER_BANNER,
        build_http_security_policy,
    )

    for bad_max in (True, False, 0, -1, -1024, "64", 1.5):
        with pytest.raises(ValueError, match="max_body_bytes"):
            build_http_security_policy(
                host="127.0.0.1",
                port=0,
                auth_token_env=None,
                max_body_bytes=bad_max,  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError, match="max_body_bytes"):
            HttpSecurityPolicy(
                bind_host="127.0.0.1",
                listen_port=8080,
                allowed_hosts={"127.0.0.1"},
                expected_token=None,
                max_body_bytes=bad_max,  # type: ignore[arg-type]
            )

    for bad_port in (True, False, -1, 65536, "8080"):
        with pytest.raises(ValueError, match="listen_port"):
            HttpSecurityPolicy(
                bind_host="127.0.0.1",
                listen_port=bad_port,  # type: ignore[arg-type]
                allowed_hosts={"127.0.0.1"},
                expected_token=None,
                max_body_bytes=1024,
            )

    _, valid_policy = build_http_security_policy(
        host="127.0.0.1",
        port=0,
        auth_token_env=None,
        max_body_bytes=4096,
    )
    for bad_port in (True, False, -1, 65536):
        with pytest.raises(ValueError, match="port"):
            valid_policy.with_listen_port(bad_port)  # type: ignore[arg-type]
    assert valid_policy.with_listen_port(8787).listen_port == 8787

    class _FaultHandler(HardenedLocalHttpHandlerBase):
        def do_GET(self) -> None:
            if self.path == "/fnf":
                raise FileNotFoundError("/internal/secret/missing.db")
            if self.path == "/perm":
                raise PermissionError("/internal/secret/denied.key")
            if self.path == "/abort":
                raise ConnectionAbortedError("peer aborted mid-response")
            self._send_json_obj(int(HTTPStatus.OK), {"ok": True})

    srv = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        _FaultHandler,
        valid_policy,
        max_concurrency=4,
        request_timeout=5.0,
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port

        # Handler FileNotFoundError -> HTTP 500 JSON (never silently swallowed, never leaks path)
        raw_fnf = _raw_http_exchange(
            port,
            f"GET /fnf HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        _, st_fnf, hdrs_fnf, body_fnf = _parse_raw_http_response(raw_fnf)
        assert st_fnf == 500
        assert hdrs_fnf.get("server") == SERVER_BANNER
        assert "/internal/secret" not in body_fnf.decode("utf-8")
        assert json.loads(body_fnf.decode("utf-8")) == {"error": "Internal server error."}

        # Handler PermissionError -> HTTP 500 JSON
        raw_perm = _raw_http_exchange(
            port,
            f"GET /perm HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        _, st_perm, _, body_perm = _parse_raw_http_response(raw_perm)
        assert st_perm == 500
        assert "/internal/secret" not in body_perm.decode("utf-8")
        assert json.loads(body_perm.decode("utf-8")) == {"error": "Internal server error."}

        # Socket-level ConnectionAbortedError and immediate client EOF close cleanly
        raw_abort = _raw_http_exchange(
            port,
            f"GET /abort HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert raw_abort == b""
        with socket.create_connection(("127.0.0.1", port), timeout=5.0):
            pass

        # Server remains healthy after disconnect and handler errors
        raw_ok = _raw_http_exchange(
            port,
            f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        _, st_ok, _, body_ok = _parse_raw_http_response(raw_ok)
        assert st_ok == 200
        assert json.loads(body_ok.decode("utf-8")) == {"ok": True}
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5.0)


# ---------------------------------------------------------------------------
# 2. R2C-001: VppDatabase.query_findings_page forwards decision_status
# ---------------------------------------------------------------------------


def test_vpp_database_query_findings_page_forwards_decision_status_filter(tmp_path: Path) -> None:
    from vulnparse_pin.storage.db import VppDatabase

    db_path = tmp_path / "r2c001.vpp.db"
    with VppDatabase(db_path, read_only=False) as db:
        _seed_minimal_run(db, "run-r2c001")
        _insert_asset(db, "run-r2c001", "aid-1", hostname="app-01.acme.test")
        _insert_finding_bundle(
            db, "run-r2c001", "f-act", "aid-1", primary_cve="CVE-2025-1001", decision_status="active"
        )
        _insert_finding_bundle(
            db,
            "run-r2c001",
            "f-def",
            "aid-1",
            primary_cve="CVE-2025-1002",
            decision_status="deferred_valid",
            decision_id="dec-def-1",
        )
        _insert_finding_bundle(
            db,
            "run-r2c001",
            "f-acc",
            "aid-1",
            primary_cve="CVE-2025-1003",
            decision_status="accepted_valid",
            decision_id="dec-acc-1",
        )
        _insert_finding_bundle(
            db,
            "run-r2c001",
            "f-inv",
            "aid-1",
            primary_cve="CVE-2025-1004",
            decision_status="deferred_invalidated",
            decision_id="dec-inv-1",
        )

        act_rows, act_tot = db.query_findings_page("run-r2c001", decision_status="active")
        assert act_tot == 1
        assert [r["finding_id"] for r in act_rows] == ["f-act"]

        waived_rows, waived_tot = db.query_findings_page("run-r2c001", decision_status="waived")
        assert waived_tot == 2
        assert {r["finding_id"] for r in waived_rows} == {"f-def", "f-acc"}

        inv_rows, inv_tot = db.query_findings_page("run-r2c001", decision_status="invalidated")
        assert inv_tot == 1
        assert [r["finding_id"] for r in inv_rows] == ["f-inv"]

        non_act_rows, non_act_tot = db.query_findings_page("run-r2c001", decision_status="non_active")
        assert non_act_tot == 3
        assert {r["finding_id"] for r in non_act_rows} == {"f-def", "f-acc", "f-inv"}

        exact_rows, exact_tot = db.query_findings_page("run-r2c001", decision_status="deferred_valid")
        assert exact_tot == 1
        assert [r["finding_id"] for r in exact_rows] == ["f-def"]

        with pytest.raises(ValueError):
            db.query_findings_page("run-r2c001", decision_status="bogus_status")


# ---------------------------------------------------------------------------
# 3. R2C-002: DuckDB transaction COMMIT/ROLLBACK/close enforce 0o177 umask
# ---------------------------------------------------------------------------


def test_duckdb_transaction_commit_enforces_0177_umask_without_holding_lock_on_yield(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX umask permissions test requires posix OS")

    from vulnparse_pin.io.pfhandler import _UMASK_LOCK
    from vulnparse_pin.storage.db import VppDatabase

    db_path = tmp_path / "r2c002_umask.vpp.db"
    orig_umask = os.umask(0o022)
    try:
        db = VppDatabase(db_path, read_only=False)
        umask_calls: List[int] = []
        real_umask = os.umask

        def _spy_umask(mask: int) -> int:
            umask_calls.append(mask)
            return real_umask(mask)

        monkeypatch.setattr(os, "umask", _spy_umask)

        # 1. COMMIT path: _UMASK_LOCK must NOT be held across yield, and COMMIT must enforce 0o177
        with db.transaction() as conn:
            acquired = _UMASK_LOCK.acquire(blocking=False)
            assert acquired is True, "_UMASK_LOCK must NOT be held across yield in transaction()"
            _UMASK_LOCK.release()
            umask_calls.clear()
            conn.execute(
                "INSERT INTO runs (run_id, created_at_utc, profile) VALUES ('r-commit', '2026-10-01T00:00:00Z', 'default')"
            )
        # COMMIT wrapped in 0o177 and restored to 0o022
        assert umask_calls == [0o177, 0o022]
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        wal_path = Path(f"{db_path}.wal")
        if wal_path.exists():
            assert stat.S_IMODE(wal_path.stat().st_mode) == 0o600

        # 2. ROLLBACK path: exception inside transaction wraps ROLLBACK in 0o177 and restores 0o022
        umask_calls.clear()
        with pytest.raises(RuntimeError, match="forced rollback"):
            with db.transaction() as conn:
                acquired_rb = _UMASK_LOCK.acquire(blocking=False)
                assert acquired_rb is True, "_UMASK_LOCK must NOT be held across yield during rollback path"
                _UMASK_LOCK.release()
                umask_calls.clear()
                conn.execute(
                    "INSERT INTO runs (run_id, created_at_utc, profile) VALUES ('r-rb', '2026-10-01T00:00:00Z', 'default')"
                )
                raise RuntimeError("forced rollback")
        assert umask_calls == [0o177, 0o022]

        # 3. close() path: wraps DuckDB checkpoint/close in 0o177 and restores 0o022
        umask_calls.clear()
        db.close()
        assert umask_calls == [0o177, 0o022]
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

        # Verify process umask stayed cleanly at 0o022
        cur = real_umask(0o022)
        assert cur == 0o022
    finally:
        os.umask(orig_umask)


# ---------------------------------------------------------------------------
# 4. R2C-003: Unconfigured decisions.yaml / assets.yaml default to workspace_root
# ---------------------------------------------------------------------------


def test_mcp_and_gui_default_yaml_inside_workspace_root_when_db_external(tmp_path: Path) -> None:
    from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError
    from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    ext_db_dir = tmp_path / "ext_db"
    ext_db_dir.mkdir(parents=True)
    db_path = ext_db_dir / "external.vpp.db"
    with VppDatabase(db_path, read_only=False) as db:
        _seed_minimal_run(db, "run-ext-1")
        _insert_asset(
            db,
            "run-ext-1",
            "aid-shadow-1",
            hostname="shadow.internal.test",
            ip_address="10.99.1.5",
            inventory_status="unmatched_shadow",
            matched_rule_id=None,
        )
        _insert_finding_bundle(
            db,
            "run-ext-1",
            "f-ext-1",
            "aid-shadow-1",
            primary_cve="CVE-2025-4001",
            in_kev=False,
        )

    # Plant external decoy YAML files beside the external DB — MUST NOT be read or overwritten!
    ext_dec_decoy = ext_db_dir / "decisions.yaml"
    ext_dec_decoy.write_text(
        "version: v2\ndecisions:\n"
        "  - id: decoy-ext-dec\n"
        "    asset_pattern: '*'\n"
        "    cve_or_rule_id: CVE-2025-4001\n"
        "    status: deferred\n"
        "    rationale: External decoy decision\n"
        "    owner: decoy@ext.test\n",
        encoding="utf-8",
    )
    ext_assets_decoy = ext_db_dir / "assets.yaml"
    ext_assets_decoy.write_text(
        "version: v2\nrules:\n  - id: decoy-ext-rule\n    cidrs: ['10.99.1.5/32']\n",
        encoding="utf-8",
    )
    ext_dec_orig = ext_dec_decoy.read_bytes()
    ext_assets_orig = ext_assets_decoy.read_bytes()

    future_exp = (datetime.now(timezone.utc).date() + timedelta(days=45)).isoformat()

    # --- MCP workspace_root isolation ---
    ws_mcp = tmp_path / "ws_mcp"
    ws_mcp.mkdir(parents=True)
    mcp_disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=None,
            decisions_path=None,
            workspace_root=ws_mcp,
        )
    )
    # Must NOT load external decoy decisions before workspace_root has its own YAML
    assert mcp_disp._load_effective_decisions_registry() is None

    res_def = mcp_disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "run-ext-1",
            "asset_pattern": "shadow.internal.test",
            "cve_or_rule_id": "CVE-2025-4001",
            "status": "deferred",
            "rationale": "Workspace-scoped deferral",
            "owner": "mcp@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": False},
        },
    )
    assert res_def["isError"] is False, res_def
    ws_mcp_dec = ws_mcp / "decisions.yaml"
    assert ws_mcp_dec.exists()
    assert Path(res_def["structuredContent"]["decisions_path"]).resolve() == ws_mcp_dec.resolve()
    assert ext_dec_decoy.read_bytes() == ext_dec_orig

    # Inline assets.yaml inside workspace_root is loaded & merged with workspace_root/decisions.yaml
    ws_mcp_assets = ws_mcp / "assets.yaml"
    ws_mcp_assets.write_text(
        "version: v2\nrules:\n  - id: ws-rule-1\n    hostnames: ['shadow.internal.test']\n"
        "decisions:\n"
        "  - id: ws-inline-dec\n"
        "    asset_pattern: '*'\n"
        "    cve_or_rule_id: CVE-2025-9999\n"
        "    status: accepted\n"
        "    rationale: Workspace inline waiver\n"
        "    owner: inline@acme.test\n",
        encoding="utf-8",
    )
    eff_mcp = mcp_disp._load_effective_decisions_registry()
    assert eff_mcp is not None
    ids_mcp = {e.id for e in eff_mcp.entries}
    assert "ws-inline-dec" in ids_mcp
    assert "decoy-ext-dec" not in ids_mcp

    # Symlink decisions.yaml inside workspace_root MUST fail closed via PFH
    ws_mcp_dec.unlink()
    ws_mcp_dec.symlink_to(ext_dec_decoy)
    with pytest.raises((FilePathError, FilePermissionError)):
        mcp_disp._load_effective_decisions_registry()
    bad_def = mcp_disp.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "run-ext-1",
            "asset_pattern": "shadow.internal.test",
            "cve_or_rule_id": "CVE-2025-4001",
            "status": "deferred",
            "rationale": "Symlink attempt",
            "owner": "mcp@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": False},
        },
    )
    assert bad_def["isError"] is True

    # --- GUI workspace_root isolation ---
    ws_gui = tmp_path / "ws_gui"
    ws_gui.mkdir(parents=True)
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            run_id="run-ext-1",
            allow_write=True,
            assets_path=None,
            decisions_path=None,
            workspace_root=ws_gui,
        )
    )
    assert gui_app.dispatch("gui_assets_overview", {"run_id": "run-ext-1"})["assets_path"] is None
    assert gui_app.dispatch("gui_deferrals_overview", {"run_id": "run-ext-1"})["decisions_path"] is None

    gui_def = gui_app.dispatch(
        "gui_propose_deferral",
        {
            "run_id": "run-ext-1",
            "asset_pattern": "shadow.internal.test",
            "cve_or_rule_id": "CVE-2025-4001",
            "status": "deferred",
            "rationale": "GUI workspace deferral",
            "owner": "gui@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": False},
        },
    )
    assert Path(gui_def["decisions_path"]).resolve() == (ws_gui / "decisions.yaml").resolve()
    assert ext_dec_decoy.read_bytes() == ext_dec_orig

    gui_promo = gui_app.dispatch(
        "gui_promote_shadow_asset",
        {
            "run_id": "run-ext-1",
            "rule_id": "ws-promoted-shadow",
            "hostname": "shadow.internal.test",
            "criticality": "medium",
            "internet_facing": False,
            "owner": "gui-infra@acme.test",
        },
    )
    assert Path(gui_promo["assets_path"]).resolve() == (ws_gui / "assets.yaml").resolve()
    assert ext_assets_decoy.read_bytes() == ext_assets_orig

    # Reads now resolve inside ws_gui
    assert Path(gui_app.dispatch("gui_assets_overview", {"run_id": "run-ext-1"})["assets_path"]).resolve() == (
        ws_gui / "assets.yaml"
    ).resolve()
    assert Path(gui_app.dispatch("gui_deferrals_overview", {"run_id": "run-ext-1"})["decisions_path"]).resolve() == (
        ws_gui / "decisions.yaml"
    ).resolve()

    # Symlink assets.yaml inside ws_gui MUST fail closed via PFH
    (ws_gui / "assets.yaml").unlink()
    (ws_gui / "assets.yaml").symlink_to(ext_assets_decoy)
    with pytest.raises((FilePathError, FilePermissionError)):
        gui_app.dispatch("gui_assets_overview", {"run_id": "run-ext-1"})


# ---------------------------------------------------------------------------
# 5. R2C-004: UI run-switch resets run-scoped state, sequence guard, actionsRunId
# ---------------------------------------------------------------------------


def test_ui_app_run_switch_resets_run_scoped_state_and_tracks_actions_run_id() -> None:
    from vulnparse_pin.mcp.ui_app import _WORKBENCH_JS

    assert "actionsRunId" in _WORKBENCH_JS
    assert "state.actions = [];" in _WORKBENCH_JS
    assert "state.findings = [];" in _WORKBENCH_JS
    assert "state.findingsTotal = 0;" in _WORKBENCH_JS
    assert "state.preKevFindings = [];" in _WORKBENCH_JS
    assert "state.manifestVerify = null;" in _WORKBENCH_JS
    assert "state.actionsRunId = null;" in _WORKBENCH_JS
    assert "state.loadSeq" in _WORKBENCH_JS

    node_bin = shutil.which("node")
    if node_bin:
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const workbenchJs = fs.readFileSync(process.argv[2], "utf8");

function makeNode(tag, attrs = {}) {
  const listeners = {};
  const classes = new Set((attrs.className || "").split(/\s+/).filter(Boolean));
  const node = {
    tagName: String(tag).toUpperCase(),
    id: attrs.id || "",
    value: attrs.value || "",
    disabled: Boolean(attrs.disabled),
    selected: false,
    textContent: "",
    style: {},
    attrs: Object.assign({}, attrs),
    childNodes: [],
    get firstChild() { return this.childNodes[0] || null; },
    appendChild(child) {
      this.childNodes.push(child);
      if (this.tagName === "SELECT" && (child.selected || this.childNodes.length === 1)) {
        this.value = child.value;
      }
      return child;
    },
    removeChild(child) {
      const i = this.childNodes.indexOf(child);
      if (i >= 0) this.childNodes.splice(i, 1);
      if (this.tagName === "SELECT" && this.childNodes.length === 0) this.value = "";
      return child;
    },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    dispatch(ev, obj) { (listeners[ev] || []).forEach(fn => fn(obj || {})); },
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, force) { if (force) classes.add(c); else classes.delete(c); },
      contains(c) { return classes.has(c); }
    }
  };
  return node;
}

function collectText(node) {
  if (!node) return "";
  let out = node.textContent || "";
  for (const ch of (node.childNodes || [])) out += " " + collectText(ch);
  return out;
}

function buildDom(metaMap) {
  const byId = {};
  const ids = [
    ["vpp-status", "span"], ["vpp-run-meta", "div"], ["vpp-kpis", "div"],
    ["vpp-sla-bars", "div"], ["vpp-overview-burndown", "div"], ["vpp-prekev-list", "div"],
    ["vpp-remediation-list", "div"], ["vpp-sim-summary", "div"], ["vpp-sim-kev-warn", "div"],
    ["vpp-sim-burndown", "div"], ["vpp-findings-list", "div"], ["vpp-findings-count", "span"],
    ["vpp-findings-prev", "button", { disabled: true }], ["vpp-findings-next", "button", { disabled: true }],
    ["vpp-findings-search", "input"], ["vpp-findings-search-btn", "button"],
    ["vpp-finding-detail", "div"], ["vpp-deferral-box", "div"],
    ["vpp-assets-kpis", "div"], ["vpp-assets-list", "div"], ["vpp-stale-rules-list", "div"],
    ["vpp-promote-box", "div"], ["vpp-tab-deferrals", "button"], ["vpp-deferrals-kpis", "div"],
    ["vpp-deferrals-findings-list", "div"], ["vpp-deferrals-rules-list", "div"],
    ["vpp-deferrals-new-btn", "button"], ["vpp-diff-kpis", "div"], ["vpp-diff-tables", "div"],
    ["vpp-diff-controls", "div"], ["vpp-export-actions", "div"], ["vpp-manifest-proof", "div"],
    ["vpp-export-msg", "div"], ["vpp-manifest-verify-controls", "div"], ["vpp-manifest-path-in", "input"],
    ["vpp-verify-manifest-btn", "button"], ["vpp-refresh-btn", "button"],
    ["vpp-run-select", "select"], ["vpp-diff-base", "select"], ["vpp-diff-target", "select"],
    ["vpp-run-diff-btn", "button"]
  ];
  ids.forEach(([id, tag, attrs]) => { byId[id] = makeNode(tag, Object.assign({ id }, attrs || {})); });
  let domReadyCb = null;
  const doc = {
    documentElement: { scrollHeight: 800, setAttribute() {}, getAttribute() { return "dark"; }, style: { setProperty() {} } },
    body: makeNode("body"),
    createElement: (t) => makeNode(t),
    getElementById: (id) => byId[id] || null,
    querySelector: (sel) => {
      const m = sel.match(/^meta\[name="([^"]+)"\]$/);
      if (m && Object.prototype.hasOwnProperty.call(metaMap, m[1])) {
        return { getAttribute: () => metaMap[m[1]] };
      }
      return null;
    },
    querySelectorAll: () => [],
    addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") domReadyCb = fn; }
  };
  return { byId, doc, ready: () => domReadyCb() };
}

async function flush() { for (let i = 0; i < 16; i++) await new Promise(r => setImmediate(r)); }

(async () => {
  // Part A: Loopback run switch resets run-scoped state + monotonic sequence guard rejects stale RPC
  const { byId, doc, ready } = buildDom({
    "vpp-gui-mode": "loopback",
    "vpp-csrf": "tok",
    "vpp-allow-write": "false",
    "vpp-initial-run": "run-A"
  });

  let releaseStaleRunB = null;
  const win = {
    parent: null,
    setTimeout,
    clearTimeout,
    addEventListener() {},
    fetch: async (_url, opts) => {
      const req = JSON.parse(opts.body);
      const rid = (req.params && req.params.run_id) || "run-A";
      if (req.method === "vpp_run_overview" && rid === "run-B") {
        await new Promise(resolve => { releaseStaleRunB = resolve; });
      }
      let result = {};
      if (req.method === "gui_list_runs") {
        result = {
          runs: [
            { run_id: "run-A", profile: "default", finding_count: 1 },
            { run_id: "run-B", profile: "default", finding_count: 1 },
            { run_id: "run-C", profile: "default", finding_count: 1 }
          ],
          default_run_id: "run-A",
          allow_write: false
        };
      } else if (req.method === "vpp_verify_manifest") {
        result = { run_id: "run-A", ledger_entry_count: 3, manifest_digest: "sha256:aaa" };
      } else if (req.method === "vpp_run_overview") {
        result = {
          run_id: rid,
          run_meta: { run_id: rid },
          summary: { total_findings: 1, by_priority_tier: { P1: 1 }, by_sla_bucket: {}, by_decision_status: {} },
          top_remediation_actions: [{ action_id: "act-" + rid, rank: 1, action_type: "upgrade_package", title: "Action for " + rid, finding_count: 1, asset_count: 1, operational_risk_reduced: 8.0 }],
          pre_kev_findings: rid === "run-C" ? [] : [{ finding_id: "pk-" + rid, primary_cve: "CVE-2026-" + rid, pre_kev_score: 0.9 }],
          shadow_assets: []
        };
      } else if (req.method === "vpp_remediation_plan") {
        result = {
          run_id: rid,
          actions: rid === "run-C"
            ? [{ action_id: "act-C-only", rank: 1, action_type: "upgrade_package", title: "Action C Only", finding_count: 1, asset_count: 1, operational_risk_reduced: 5.0 }]
            : [{ action_id: "act-" + rid, rank: 1, action_type: "upgrade_package", title: "Action for " + rid, finding_count: 1, asset_count: 1, operational_risk_reduced: 8.0 }]
        };
      } else if (req.method === "vpp_query_findings") {
        result = { run_id: rid, total: 1, limit: 100, offset: 0, findings: [{ finding_id: "f-" + rid, primary_cve: "CVE-" + rid, title: "Finding " + rid, priority_tier: "P1", operational_score: 8.0 }] };
      } else if (req.method === "gui_assets_overview") {
        result = { total_assets: 0, matched_assets: 0, shadow_assets_count: 0, assets: [], stale_rules: [] };
      } else if (req.method === "gui_deferrals_overview") {
        result = { summary: {}, findings: [], rules: [] };
      }
      return { ok: true, status: 200, json: async () => ({ ok: true, result }) };
    }
  };
  win.parent = win;
  vm.runInNewContext(workbenchJs, { window: win, document: doc, URL: { createObjectURL: () => "", revokeObjectURL() {} }, Blob: function() {} });
  ready();
  await flush();

  // Verify manifest in run-A so manifestVerify is populated
  byId["vpp-manifest-path-in"].value = "/ws/runmanifest.json";
  byId["vpp-verify-manifest-btn"].dispatch("click");
  await flush();
  if (!collectText(byId["vpp-manifest-proof"]).includes("sha256:aaa")) {
    throw new Error("Expected run-A manifest verify output");
  }

  // Switch to run-B (stalls), then immediately switch to run-C
  byId["vpp-run-select"].value = "run-B";
  byId["vpp-run-select"].dispatch("change");
  await flush();
  byId["vpp-run-select"].value = "run-C";
  byId["vpp-run-select"].dispatch("change");
  await flush();

  // Now release the stale run-B RPC after run-C has finished
  if (!releaseStaleRunB) throw new Error("Expected delayed run-B resolver");
  releaseStaleRunB();
  await flush();

  const remText = collectText(byId["vpp-remediation-list"]);
  const findText = collectText(byId["vpp-findings-list"]);
  const pkText = collectText(byId["vpp-prekev-list"]);
  const proofText = collectText(byId["vpp-manifest-proof"]);

  if (!remText.includes("Action C Only") || remText.includes("run-B") || remText.includes("run-A")) {
    throw new Error("Stale actions survived run switch: " + remText);
  }
  if (!findText.includes("Finding run-C") || findText.includes("run-B") || findText.includes("run-A")) {
    throw new Error("Stale findings survived run switch: " + findText);
  }
  if (pkText.includes("pk-run-A") || pkText.includes("CVE-2026-run-A") || pkText.includes("run-B")) {
    throw new Error("Stale preKevFindings survived run switch: " + pkText);
  }
  if (proofText.includes("sha256:aaa")) {
    throw new Error("Stale manifestVerify survived run switch: " + proofText);
  }

  // Part B: MCP mode run switch tracks actionsRunId so top_remediation_actions updates on new run_id
  // but does NOT overwrite full actions list for the same run_id
  const mcpDom = buildDom({ "vpp-gui-mode": "mcp" });
  let msgHandler = null;
  let initMsgId = null;
  const fakeParent = {
    postMessage(msg) {
      if (msg && msg.method === "ui/initialize") { initMsgId = msg.id; }
    }
  };
  const mcpWin = {
    parent: fakeParent,
    setTimeout,
    clearTimeout,
    addEventListener(ev, fn) { if (ev === "message") msgHandler = fn; }
  };
  vm.runInNewContext(workbenchJs, { window: mcpWin, document: mcpDom.doc, URL: { createObjectURL: () => "", revokeObjectURL() {} }, Blob: function() {} });
  mcpDom.ready();
  await flush();

  // Complete ui/initialize handshake to lock hostOrigin
  msgHandler({
    source: fakeParent,
    origin: "https://mcp-host.local",
    data: { jsonrpc: "2.0", id: initMsgId, result: { hostContext: { theme: "dark" } } }
  });
  await flush();

  // Push run-1 overview
  msgHandler({
    source: fakeParent,
    origin: "https://mcp-host.local",
    data: {
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: {
        structuredContent: {
          run_id: "run-1",
          summary: { total_findings: 1, by_priority_tier: { P1: 1 }, by_sla_bucket: {} },
          top_remediation_actions: [{ action_id: "r1-act", rank: 1, action_type: "upgrade_package", title: "Run1 Action", finding_count: 1, asset_count: 1, operational_risk_reduced: 7.0 }],
          pre_kev_watch: [{ finding_id: "r1-pk", primary_cve: "CVE-2025-0001", pre_kev_score: 0.85 }]
        }
      }
    }
  });
  await flush();
  if (!collectText(mcpDom.byId["vpp-remediation-list"]).includes("Run1 Action")) {
    throw new Error("Expected Run1 Action");
  }
  if (!collectText(mcpDom.byId["vpp-prekev-list"]).includes("CVE-2025-0001")) {
    throw new Error("Expected run-1 pre_kev_watch");
  }

  // Push run-2 overview -> actionsRunId !== "run-2" MUST replace run-1 actions & pre_kev_watch!
  msgHandler({
    source: fakeParent,
    origin: "https://mcp-host.local",
    data: {
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: {
        structuredContent: {
          run_id: "run-2",
          summary: { total_findings: 2, by_priority_tier: { P1: 2 }, by_sla_bucket: {} },
          top_remediation_actions: [{ action_id: "r2-act", rank: 1, action_type: "upgrade_package", title: "Run2 Action", finding_count: 2, asset_count: 1, operational_risk_reduced: 9.0 }],
          pre_kev_watch: [{ finding_id: "r2-pk", primary_cve: "CVE-2025-0002", pre_kev_score: 0.92 }]
        }
      }
    }
  });
  await flush();
  const mcpRem2 = collectText(mcpDom.byId["vpp-remediation-list"]);
  const mcpPk2 = collectText(mcpDom.byId["vpp-prekev-list"]);
  if (!mcpRem2.includes("Run2 Action") || mcpRem2.includes("Run1 Action")) {
    throw new Error("Run2 top_remediation_actions did not replace Run1: " + mcpRem2);
  }
  if (!mcpPk2.includes("CVE-2025-0002") || mcpPk2.includes("CVE-2025-0001")) {
    throw new Error("Run2 pre_kev_watch did not replace Run1: " + mcpPk2);
  }

  // Push full run-2 plan (2 actions), then repeat run-2 overview (1 top action): full list MUST remain intact
  msgHandler({
    source: fakeParent,
    origin: "https://mcp-host.local",
    data: {
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: {
        structuredContent: {
          run_id: "run-2",
          actions: [
            { action_id: "r2-a", rank: 1, action_type: "upgrade_package", title: "Run2 Full A", finding_count: 1, asset_count: 1, operational_risk_reduced: 5.0 },
            { action_id: "r2-b", rank: 2, action_type: "remediate_service", title: "Run2 Full B", finding_count: 1, asset_count: 1, operational_risk_reduced: 4.0 }
          ]
        }
      }
    }
  });
  msgHandler({
    source: fakeParent,
    origin: "https://mcp-host.local",
    data: {
      jsonrpc: "2.0",
      method: "ui/notifications/tool-result",
      params: {
        structuredContent: {
          run_id: "run-2",
          summary: { total_findings: 2, by_priority_tier: { P1: 2 }, by_sla_bucket: {} },
          top_remediation_actions: [{ action_id: "r2-a", rank: 1, action_type: "upgrade_package", title: "Run2 Truncated", finding_count: 1, asset_count: 1, operational_risk_reduced: 5.0 }]
        }
      }
    }
  });
  await flush();
  const mcpRemFull = collectText(mcpDom.byId["vpp-remediation-list"]);
  if (!mcpRemFull.includes("Run2 Full A") || !mcpRemFull.includes("Run2 Full B")) {
    throw new Error("Same-run overview clobbered full actions list: " + mcpRemFull);
  }

  console.log("R2C004_OK");
})().catch(err => { console.error(err); process.exit(1); });
"""

        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as jsf:
            jsf.write(_WORKBENCH_JS)
            wb_path = Path(jsf.name)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as hf:
            hf.write(js_harness)
            h_path = Path(hf.name)
        try:
            proc = subprocess.run([node_bin, str(h_path), str(wb_path)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"R2C-004 Node check failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
            assert "R2C004_OK" in proc.stdout
        finally:
            wb_path.unlink(missing_ok=True)
            h_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 6. R2C-005: Simulator snapshot includes zero-finding & 100%-waived assets
# ---------------------------------------------------------------------------


def test_simulator_snapshot_includes_zero_finding_and_waived_assets_with_sanitized_meta(tmp_path: Path) -> None:
    from vulnparse_pin.mcp.ui_app import _WORKBENCH_JS
    from vulnparse_pin.reporting.renderer import build_simulator_snapshot
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.gui_server import _render_simulator_html_fallback

    db_path = tmp_path / "r2c005_assets.vpp.db"
    with VppDatabase(db_path, read_only=False) as db:
        _seed_minimal_run(db, "run-r2c005")
        # 1. Asset with active finding + ANSI escape payloads in metadata
        _insert_asset(
            db,
            "run-r2c005",
            "aid-active",
            hostname="web-01.acme.test\x1b[31m",
            ip_address="203.0.113.10",
            declared_criticality="high\x1b[31m",
            derived_criticality="critical\x1b[0m",
            internet_facing=True,
            owner="secops\x1b[31m@acme.test",
            env_tags_json=json.dumps(["prod\x1b[31m", "dmz"]),
            inventory_status="matched",
            matched_rule_id="rule-web\x1b[32m",
            open_ports_json=json.dumps([443, "\x1b[31m8443/tcp"]),
        )
        # 2. Asset with ZERO findings
        _insert_asset(
            db,
            "run-r2c005",
            "aid-zero",
            hostname="clean-host.acme.test",
            ip_address="10.20.0.5",
            declared_criticality="medium",
            derived_criticality="low",
            internet_facing=False,
            owner="clean-owner@acme.test",
            env_tags_json='{"env": ["staging"]}',
            inventory_status="matched",
            matched_rule_id="rule-clean",
            open_ports_json="[22]",
        )
        # 3. Shadow asset whose ONLY finding is 100% waived (deferred_valid)
        _insert_asset(
            db,
            "run-r2c005",
            "aid-waived",
            hostname="waived-shadow.internal.test",
            ip_address="10.99.0.8",
            declared_criticality=None,
            derived_criticality="high",
            internet_facing=False,
            owner=None,
            env_tags_json="{}",
            inventory_status="unmatched_shadow",
            matched_rule_id=None,
            open_ports_json="[6379]",
        )
        _insert_finding_bundle(
            db, "run-r2c005", "f-act-1", "aid-active", primary_cve="CVE-2025-5001", decision_status="active"
        )
        _insert_finding_bundle(
            db,
            "run-r2c005",
            "f-waived-1",
            "aid-waived",
            primary_cve="CVE-2025-5002",
            decision_status="deferred_valid",
            decision_id="dec-waived-1",
        )

        snap = build_simulator_snapshot(db, "run-r2c005")
        raw_snap = json.dumps(snap, ensure_ascii=True, allow_nan=False)
        assert "\x1b" not in raw_snap
        assert "\\u001b" not in raw_snap.lower()

        by_aid = {a["asset_id"]: a for a in snap["assets"]}
        assert set(by_aid.keys()) == {"aid-active", "aid-zero", "aid-waived"}
        assert snap["summary"]["total_assets"] == 3
        assert snap["summary"]["shadow_assets"] == 1

        a_act = by_aid["aid-active"]
        assert a_act["finding_count"] == 1
        assert a_act["declared_criticality"] == "high"
        assert a_act["derived_criticality"] == "critical"
        assert a_act["matched_rule_id"] == "rule-web"
        assert a_act["internet_facing"] is True
        assert a_act["open_ports"] == [443, "8443/tcp"]
        assert a_act["owner"] == "secops@acme.test"
        assert a_act["environment"] == "prod, dmz"

        a_zero = by_aid["aid-zero"]
        assert a_zero["finding_count"] == 0
        assert a_zero["total_risk"] == 0.0
        assert a_zero["matched_rule_id"] == "rule-clean"
        assert a_zero["declared_criticality"] == "medium"
        assert a_zero["derived_criticality"] == "low"
        assert a_zero["internet_facing"] is False
        assert a_zero["open_ports"] == [22]
        assert a_zero["owner"] == "clean-owner@acme.test"
        assert a_zero["environment"] == "staging"

        a_waived = by_aid["aid-waived"]
        assert a_waived["finding_count"] == 0
        assert a_waived["total_risk"] == 0.0
        assert a_waived["inventory_status"] == "unmatched_shadow"
        assert a_waived["matched_rule_id"] is None
        assert a_waived["open_ports"] == [6379]

        # Fallback HTML builder must ALSO include zero-finding & 100%-waived assets with sanitized metadata
        fb_html = _render_simulator_html_fallback(db, "run-r2c005")
        fb_snap_raw = _extract_sim_snapshot_body(fb_html)
        assert "\x1b" not in fb_snap_raw
        assert "\\u001b" not in fb_snap_raw.lower()
        fb_snap = json.loads(fb_snap_raw)
        fb_by_aid = {a["asset_id"]: a for a in fb_snap["assets"]}
        assert set(fb_by_aid.keys()) == {"aid-active", "aid-zero", "aid-waived"}
        assert fb_by_aid["aid-zero"]["finding_count"] == 0
        assert fb_by_aid["aid-waived"]["finding_count"] == 0
        assert fb_by_aid["aid-active"]["owner"] == "secops@acme.test"
        assert fb_by_aid["aid-active"]["environment"] == "prod, dmz"

    # JS empty shadow_assets fallback test in Node VM
    node_bin = shutil.which("node")
    if node_bin:
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const workbenchJs = fs.readFileSync(process.argv[2], "utf8");

function makeNode(tag, attrs = {}) {
  const classes = new Set((attrs.className || "").split(/\s+/).filter(Boolean));
  return {
    tagName: String(tag).toUpperCase(),
    id: attrs.id || "",
    value: "",
    disabled: false,
    textContent: attrs.textContent || "",
    style: {},
    attrs: Object.assign({}, attrs),
    childNodes: [],
    get firstChild() { return this.childNodes[0] || null; },
    appendChild(c) { this.childNodes.push(c); return c; },
    removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) this.childNodes.splice(i, 1); return c; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    addEventListener() {},
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, f) { if (f) classes.add(c); else classes.delete(c); },
      contains(c) { return classes.has(c); }
    }
  };
}

const byId = {};
[
  "vpp-status", "vpp-run-meta", "vpp-kpis", "vpp-sla-bars", "vpp-overview-burndown",
  "vpp-prekev-list", "vpp-remediation-list", "vpp-sim-summary", "vpp-sim-kev-warn",
  "vpp-sim-burndown", "vpp-findings-list", "vpp-findings-count", "vpp-findings-prev",
  "vpp-findings-next", "vpp-finding-detail", "vpp-deferral-box", "vpp-assets-kpis",
  "vpp-assets-list", "vpp-stale-rules-list", "vpp-promote-box", "vpp-tab-deferrals",
  "vpp-deferrals-kpis", "vpp-deferrals-findings-list", "vpp-deferrals-rules-list",
  "vpp-deferrals-new-btn", "vpp-diff-kpis", "vpp-diff-tables", "vpp-export-actions",
  "vpp-manifest-proof", "vpp-export-msg", "vpp-run-select"
].forEach(id => { byId[id] = makeNode("div", { id }); });

// Explicit empty shadow_assets: [] while assets contains 1 matched + 2 shadow (!matched_rule_id / unmatched_shadow)
byId["vpp-sim-snapshot"] = makeNode("script", {
  id: "vpp-sim-snapshot",
  textContent: JSON.stringify({
    schema_version: "vpp.simulator.v1",
    run_id: "snap-empty-shadows",
    summary: { total_findings: 0, total_assets: 3, shadow_assets: 2 },
    findings: [],
    actions: [],
    shadow_assets: [],
    assets: [
      { asset_id: "a1", label: "web.test", inventory_status: "matched", matched_rule_id: "rule-1", finding_count: 0 },
      { asset_id: "a2", label: "rogue1.test", inventory_status: "unmatched_shadow", matched_rule_id: null, finding_count: 0 },
      { asset_id: "a3", label: "rogue2.test", inventory_status: "unknown", matched_rule_id: null, finding_count: 0 }
    ]
  })
});

let domReadyCb = null;
const doc = {
  documentElement: { scrollHeight: 800, setAttribute() {}, getAttribute() { return "dark"; }, style: { setProperty() {} } },
  body: makeNode("body"),
  createElement: (t) => makeNode(t),
  getElementById: (id) => byId[id] || null,
  querySelector: (sel) => sel === 'meta[name="vpp-gui-mode"]' ? { getAttribute: () => "static-simulator" } : null,
  querySelectorAll: () => [],
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") domReadyCb = fn; }
};
const win = { parent: null, setTimeout, clearTimeout, addEventListener() {} };
win.parent = win;
vm.runInNewContext(workbenchJs, { window: win, document: doc, URL: { createObjectURL: () => "", revokeObjectURL() {} }, Blob: function() {} });
domReadyCb();

const kpiCards = byId["vpp-assets-kpis"].childNodes.map(c => c.childNodes.map(n => n.textContent).join("="));
if (!kpiCards.includes("Total Assets=3") || !kpiCards.includes("Matched Inventory=1") || !kpiCards.includes("Unmatched Shadow IT=2")) {
  throw new Error("Unexpected asset KPIs when shadow_assets is empty: " + JSON.stringify(kpiCards));
}
console.log("R2C005_JS_OK");
"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as jsf:
            jsf.write(_WORKBENCH_JS)
            wb_path = Path(jsf.name)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as hf:
            hf.write(js_harness)
            h_path = Path(hf.name)
        try:
            proc = subprocess.run([node_bin, str(h_path), str(wb_path)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"R2C-005 Node check failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
            assert "R2C005_JS_OK" in proc.stdout
        finally:
            wb_path.unlink(missing_ok=True)
            h_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 7. R2C-006: Static-simulator hides/disables live controls preserving JS gates
# ---------------------------------------------------------------------------


def test_static_simulator_hides_or_disables_live_server_controls_preserving_js_gates() -> None:
    from vulnparse_pin.mcp.ui_app import _WORKBENCH_JS, render_workbench_html

    snap_json = json.dumps(
        {
            "schema_version": "vpp.simulator.v1",
            "run_id": "offline-r1",
            "summary": {"total_findings": 0, "total_assets": 0, "shadow_assets": 0},
            "actions": [],
            "findings": [],
            "assets": [],
        }
    )
    static_html = render_workbench_html(
        mode="static-simulator",
        embedded_snapshot_json=snap_json,
        initial_run_id="offline-r1",
    )
    mcp_html = render_workbench_html(mode="mcp")
    loop_html = render_workbench_html(mode="loopback", csrf_token="tok-123", allow_write=False)

    # Zero unsafe DOM sinks or http(s):// literals across all modes
    for doc_html in (static_html, mcp_html, loop_html):
        assert not re.search(r"https?://", doc_html, re.IGNORECASE)
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            assert sink not in doc_html
            assert sink.lower() not in doc_html.lower()
    assert len(mcp_html.encode("utf-8")) < 200_000

    # Static-simulator HTML marks Refresh, Run Diff, and Verify Manifest hidden + disabled
    assert 'id="vpp-refresh-btn" class="vpp-btn vpp-hidden" type="button" disabled' in static_html
    assert 'id="vpp-run-diff-btn" class="vpp-btn vpp-btn-primary vpp-hidden" type="button" disabled' in static_html
    assert 'id="vpp-verify-manifest-btn" class="vpp-btn vpp-hidden" type="button" disabled' in static_html

    # MCP and loopback modes KEEP #vpp-verify-manifest-btn, #vpp-run-diff-btn, #vpp-refresh-btn enabled & visible
    for live_html in (mcp_html, loop_html):
        assert 'id="vpp-verify-manifest-btn" class="vpp-btn" type="button">' in live_html
        assert 'id="vpp-run-diff-btn" class="vpp-btn vpp-btn-primary" type="button">' in live_html
        assert 'id="vpp-refresh-btn" class="vpp-btn" type="button">' in live_html

    node_bin = shutil.which("node")
    if node_bin:
        js_harness = r"""
const fs = require("fs");
const vm = require("vm");
const workbenchJs = fs.readFileSync(process.argv[2], "utf8");

function makeNode(tag, attrs = {}) {
  const listeners = {};
  const classes = new Set((attrs.className || "").split(/\s+/).filter(Boolean));
  return {
    tagName: String(tag).toUpperCase(),
    id: attrs.id || "",
    value: attrs.value || "",
    disabled: Boolean(attrs.disabled),
    textContent: attrs.textContent || "",
    style: {},
    attrs: Object.assign({}, attrs),
    childNodes: [],
    get firstChild() { return this.childNodes[0] || null; },
    appendChild(c) { this.childNodes.push(c); return c; },
    removeChild(c) { const i = this.childNodes.indexOf(c); if (i >= 0) this.childNodes.splice(i, 1); return c; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    dispatch(ev, obj) { (listeners[ev] || []).forEach(fn => fn(obj || {})); },
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, f) { if (f) classes.add(c); else classes.delete(c); },
      contains(c) { return classes.has(c); }
    }
  };
}

function collectText(node) {
  if (!node) return "";
  let out = node.textContent || "";
  for (const ch of (node.childNodes || [])) out += " " + collectText(ch);
  return out;
}

function runMode(mode) {
  const byId = {};
  [
    "vpp-status", "vpp-run-meta", "vpp-kpis", "vpp-sla-bars", "vpp-overview-burndown",
    "vpp-prekev-list", "vpp-remediation-list", "vpp-sim-summary", "vpp-sim-kev-warn",
    "vpp-sim-burndown", "vpp-findings-list", "vpp-findings-count", "vpp-findings-prev",
    "vpp-findings-next", "vpp-finding-detail", "vpp-deferral-box", "vpp-assets-kpis",
    "vpp-assets-list", "vpp-stale-rules-list", "vpp-promote-box", "vpp-tab-deferrals",
    "vpp-deferrals-kpis", "vpp-deferrals-findings-list", "vpp-deferrals-rules-list",
    "vpp-deferrals-new-btn", "vpp-diff-kpis", "vpp-diff-tables", "vpp-diff-controls",
    "vpp-diff-base", "vpp-diff-target", "vpp-run-diff-btn", "vpp-export-actions",
    "vpp-manifest-proof", "vpp-export-msg", "vpp-manifest-verify-controls",
    "vpp-manifest-path-in", "vpp-verify-manifest-btn", "vpp-refresh-btn", "vpp-run-select"
  ].forEach(id => { byId[id] = makeNode("div", { id }); });

  if (mode === "static-simulator") {
    byId["vpp-sim-snapshot"] = makeNode("script", {
      id: "vpp-sim-snapshot",
      textContent: JSON.stringify({ schema_version: "vpp.simulator.v1", run_id: "off-1", summary: {}, findings: [], actions: [], assets: [] })
    });
  }

  let domReadyCb = null;
  let fetchCalled = 0;
  const doc = {
    documentElement: { scrollHeight: 800, setAttribute() {}, getAttribute() { return "dark"; }, style: { setProperty() {} } },
    body: makeNode("body"),
    createElement: (t) => makeNode(t),
    getElementById: (id) => byId[id] || null,
    querySelector: (sel) => sel === 'meta[name="vpp-gui-mode"]' ? { getAttribute: () => mode } : null,
    querySelectorAll: () => [],
    addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") domReadyCb = fn; }
  };
  const win = {
    parent: null,
    setTimeout,
    clearTimeout,
    addEventListener() {},
    fetch: () => { fetchCalled += 1; return Promise.reject(new Error("no network")); }
  };
  win.parent = win;
  vm.runInNewContext(workbenchJs, { window: win, document: doc, URL: { createObjectURL: () => "", revokeObjectURL() {} }, Blob: function() {} });
  domReadyCb();
  return { byId, getFetchCalled: () => fetchCalled };
}

const st = runMode("static-simulator");
for (const id of ["vpp-refresh-btn", "vpp-run-diff-btn", "vpp-verify-manifest-btn"]) {
  if (!st.byId[id].disabled || !st.byId[id].classList.contains("vpp-hidden")) {
    throw new Error("Expected disabled+hidden in static-simulator for " + id);
  }
}
st.byId["vpp-manifest-path-in"].value = "/tmp/runmanifest.json";
st.byId["vpp-refresh-btn"].dispatch("click");
st.byId["vpp-run-diff-btn"].dispatch("click");
st.byId["vpp-verify-manifest-btn"].dispatch("click");
if (st.getFetchCalled() !== 0) throw new Error("Static mode triggered fetch!");
const diffNotice = collectText(st.byId["vpp-diff-tables"]);
const expNotice = collectText(st.byId["vpp-manifest-proof"]);
if (!diffNotice.includes("Offline static snapshot")) throw new Error("Missing offline diff notice: " + diffNotice);
if (!expNotice.includes("Offline static snapshot")) throw new Error("Missing offline exports notice: " + expNotice);

const mcp = runMode("mcp");
if (mcp.byId["vpp-verify-manifest-btn"].disabled || mcp.byId["vpp-verify-manifest-btn"].classList.contains("vpp-hidden")) {
  throw new Error("Expected #vpp-verify-manifest-btn enabled in mcp mode!");
}
console.log("R2C006_OK");
"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as jsf:
            jsf.write(_WORKBENCH_JS)
            wb_path = Path(jsf.name)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as hf:
            hf.write(js_harness)
            h_path = Path(hf.name)
        try:
            proc = subprocess.run([node_bin, str(h_path), str(wb_path)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"R2C-006 Node check failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
            assert "R2C006_OK" in proc.stdout
        finally:
            wb_path.unlink(missing_ok=True)
            h_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 8. R2C-007: Export dossier & GUI render export pass merged decisions_registry
# ---------------------------------------------------------------------------


def test_export_dossier_and_gui_render_export_include_decisions_registry_in_diff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnparse_pin.core.diff_engine import DiffEngine as RealDiffEngine
    import vulnparse_pin.mcp.tools as mcp_tools_mod
    from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
    from vulnparse_pin.storage.db import VppDatabase
    import vulnparse_pin.ui.gui_server as gui_mod
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    ws_dir = tmp_path / "ws_r2c007"
    ws_dir.mkdir(parents=True)
    db_path = ws_dir / "diff_reg.vpp.db"
    decisions_path = ws_dir / "decisions.yaml"
    assets_path = ws_dir / "assets.yaml"

    future_exp = (datetime.now(timezone.utc).date() + timedelta(days=60)).isoformat()
    decisions_path.write_text(
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-file-kev-waiver\n"
        "    asset_pattern: '*edge-r2c007*'\n"
        "    cve_or_rule_id: CVE-2025-77771\n"
        "    status: deferred\n"
        "    rationale: Deferred prior to KEV addition\n"
        "    owner: secops@acme.test\n"
        f"    expires_at: '{future_exp}'\n"
        "    assumptions:\n"
        "      in_kev: false\n",
        encoding="utf-8",
    )
    assets_path.write_text(
        "version: v2\n"
        "rules:\n"
        "  - id: rule-edge-r2c007\n"
        "    hostnames: ['edge-r2c007.acme.test']\n"
        "    internet_facing: true\n"
        "    criticality: critical\n"
        "decisions:\n"
        "  - id: dec-inline-epss-waiver\n"
        "    asset_pattern: '*edge-r2c007*'\n"
        "    cve_or_rule_id: CVE-2025-77772\n"
        "    status: accepted\n"
        "    rationale: Accepted while EPSS stays low\n"
        "    owner: platform@acme.test\n"
        f"    expires_at: '{future_exp}'\n"
        "    assumptions:\n"
        "      max_epss: 0.10\n",
        encoding="utf-8",
    )

    with VppDatabase(db_path, read_only=False) as db:
        _seed_minimal_run(db, "run-base", created_at_utc="2026-10-01T00:00:00Z")
        _seed_minimal_run(db, "run-target", created_at_utc="2026-10-08T00:00:00Z")
        for rid in ("run-base", "run-target"):
            _insert_asset(
                db,
                rid,
                "aid-edge",
                hostname="edge-r2c007.acme.test",
                ip_address="203.0.113.77",
                internet_facing=True,
                matched_rule_id="rule-edge-r2c007",
            )
        # Base and target runs have identical facts (zero implicit baseline drift),
        # and neither finding is marked deferred in DuckDB triage_decisions.
        # Therefore DiffEngine ONLY reports these 2 explicit invalidations if the merged
        # decisions.yaml + inline assets.yaml DecisionsRegistry is passed!
        for rid in ("run-base", "run-target"):
            _insert_finding_bundle(
                db,
                rid,
                "f-kev",
                "aid-edge",
                primary_cve="CVE-2025-77771",
                in_kev=True,
                epss_score=0.05,
                internet_facing=True,
                decision_status="active",
            )
            _insert_finding_bundle(
                db,
                rid,
                "f-epss",
                "aid-edge",
                primary_cve="CVE-2025-77772",
                in_kev=False,
                epss_score=0.75,
                internet_facing=True,
                decision_status="active",
            )

    captured_calls: List[Tuple[str, Optional[set[str]], set[str]]] = []

    def _make_spy_diff_engine(source_label: str) -> Any:
        class _SpyDiffEngine(RealDiffEngine):
            def __init__(self, db_arg: Any, *, decisions_registry: Any = None, **kwargs: Any) -> None:
                super().__init__(db_arg, decisions_registry=decisions_registry, **kwargs)
                self._captured_ids = (
                    {e.id for e in self.decisions_registry.entries}
                    if self.decisions_registry is not None
                    else None
                )

            def compare(self, *args: Any, **kwargs: Any) -> Any:
                rep = super().compare(*args, **kwargs)
                inv_ids = {item.decision_id for item in rep.invalidated_assumptions if item.decision_id}
                captured_calls.append((source_label, self._captured_ids, inv_ids))
                return rep

        return _SpyDiffEngine

    monkeypatch.setattr(mcp_tools_mod, "DiffEngine", _make_spy_diff_engine("mcp"))
    monkeypatch.setattr(gui_mod, "DiffEngine", _make_spy_diff_engine("gui"))

    # 1. MCP vpp_export_dossier passes merged decisions.yaml + inline assets.yaml registry
    mcp_disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=assets_path,
            decisions_path=decisions_path,
            workspace_root=ws_dir,
        )
    )
    out_md = ws_dir / "exported_dossier.md"
    mcp_res = mcp_disp.call_tool(
        "vpp_export_dossier",
        {"run_id": "run-target", "format": "dossier-md", "output_path": str(out_md)},
    )
    assert mcp_res["isError"] is False, mcp_res
    assert "| Invalidated Assumptions | 2 |" in out_md.read_text(encoding="utf-8")

    # 2. GUI gui_render_export passes merged decisions.yaml + inline assets.yaml registry
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            run_id="run-target",
            allow_write=False,
            assets_path=assets_path,
            decisions_path=decisions_path,
            workspace_root=ws_dir,
        )
    )
    gui_res = gui_app.dispatch("gui_render_export", {"format": "roadmap-md", "run_id": "run-target"})
    assert "| Invalidated Assumptions | 2 |" in gui_res["content"]

    assert len(captured_calls) == 2
    for label, reg_ids, inv_ids in captured_calls:
        assert reg_ids is not None, f"{label} did not pass decisions_registry to DiffEngine"
        assert {"dec-file-kev-waiver", "dec-inline-epss-waiver"}.issubset(reg_ids), (label, reg_ids)
        assert {"dec-file-kev-waiver", "dec-inline-epss-waiver"}.issubset(inv_ids), (label, inv_ids)


# ---------------------------------------------------------------------------
# 9. R2C-008: TUI DeferralModal validates future expiry, assumptions, inline label
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tui_deferral_modal_validates_future_expiry_assumptions_and_inline_label(tmp_path: Path) -> None:
    from textual.widgets import Button, Input, Select, Static, TabbedContent

    from vulnparse_pin.core.assets_context import DecisionsRegistry
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.app import DeferralModal, VppApp

    ws_dir = tmp_path / "ws_r2c008"
    ws_dir.mkdir(parents=True)
    db_path = ws_dir / "tui_r2c008.vpp.db"
    decisions_path = ws_dir / "decisions.yaml"
    export_dir = ws_dir / "exports"
    export_dir.mkdir(parents=True)

    with VppDatabase(db_path, read_only=False) as db:
        _seed_minimal_run(db, "run-tui-r2c008")
        _insert_asset(
            db,
            "run-tui-r2c008",
            "aid-kev",
            hostname="edge-kev.acme.test",
            ip_address="203.0.113.20",
            internet_facing=True,
        )
        _insert_asset(
            db,
            "run-tui-r2c008",
            "aid-int",
            hostname="int-app.acme.test",
            ip_address="10.20.0.20",
            internet_facing=False,
        )
        _insert_finding_bundle(
            db,
            "run-tui-r2c008",
            "f-kev-1",
            "aid-kev",
            primary_cve="CVE-2021-44228",
            title="KEV Finding",
            operational_score=9.9,
            epss_score=0.97,
            in_kev=True,
            internet_facing=True,
        )
        _insert_finding_bundle(
            db,
            "run-tui-r2c008",
            "f-nonkev-1",
            "aid-int",
            primary_cve="CVE-2025-88881",
            title="Non-KEV Finding",
            operational_score=6.5,
            epss_score=0.12,
            in_kev=False,
            internet_facing=False,
        )
        # BOD 26-04 3-day KEV waivers require a verified CLEAN_NO_IOC_DETECTED triage_runs record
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
                "trg_v1_0123456789abcdef",
                "run-tui-r2c008",
                None,
                "2026-06-01T00:00:00Z",
                "2026-06-01T00:05:00Z",
                "TriagePlan@1.0",
                "VERIFIED",
                "CLEAN_NO_IOC_DETECTED",
                "{}",
                json.dumps(["aid-kev"]),
                json.dumps(["f-kev-1"]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "0" * 64,
                "sha256:" + "a" * 64,
                json.dumps({"triage_id": "trg_v1_0123456789abcdef", "run_id": "run-tui-r2c008"}),
                json.dumps({"triage_id": "trg_v1_0123456789abcdef", "run_id": "run-tui-r2c008"}),
                None,
                0,
                "{}",
            ],
        )

    today_utc = datetime.now(timezone.utc).date()
    yesterday_str = (today_utc - timedelta(days=1)).isoformat()
    today_str = today_utc.isoformat()
    future_str = (today_utc + timedelta(days=90)).isoformat()

    app = VppApp(
        db_path=db_path,
        run_id="run-tui-r2c008",
        decisions_path=decisions_path,
        output_dir=export_dir,
        page_size=25,
    )
    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()

        # Select KEV finding first (highest score)
        assert app.selected_finding_id == "f-kev-1"
        await pilot.press("f")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        modal = app.screen
        modal.query_one("#defer-save", Button).active_effect_duration = 0

        modal.query_one("#defer-rationale", Input).value = "Compensating WAF rule"
        modal.query_one("#defer-owner", Input).value = "secops@acme.test"

        # 1. Past date rejected
        modal.query_one("#defer-expires", Input).value = yesterday_str
        await pilot.click("#defer-save")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        assert "future" in str(modal.query_one("#defer-error", Static).render()).lower()

        # 2. Today UTC rejected (strictly > today required)
        modal.query_one("#defer-expires", Input).value = today_str
        await pilot.click("#defer-save")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        assert "future" in str(modal.query_one("#defer-error", Static).render()).lower()

        # 3. Malformed date rejected
        modal.query_one("#defer-expires", Input).value = "not-a-date"
        await pilot.click("#defer-save")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        assert "YYYY-MM-DD" in str(modal.query_one("#defer-error", Static).render())

        # 4. Invalid max_epss rejected
        modal.query_one("#defer-expires", Input).value = future_str
        modal.query_one("#defer-max-epss", Input).value = "1.5"
        await pilot.click("#defer-save")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        assert "Max EPSS" in str(modal.query_one("#defer-error", Static).render())

        # 5. Blank assumptions on KEV finding smart-default safely WITHOUT in_kev=False -> deferred_valid
        modal.query_one("#defer-max-epss", Input).value = ""
        await pilot.click("#defer-save")
        await pilot.pause()
        assert not isinstance(app.screen, DeferralModal)
        assert "[OK] Saved deferred" in app.last_status_message

        reg = DecisionsRegistry.from_file(decisions_path)
        kev_entry = next(e for e in reg.entries if e.cve_or_rule_id == "CVE-2021-44228")
        assert kev_entry.assumptions.get("in_kev") is not False
        assert kev_entry.assumptions.get("internet_facing") is True
        assert kev_entry.assumptions.get("max_epss") is not None
        assert float(kev_entry.assumptions["max_epss"]) >= 0.97

        with VppDatabase(db_path, read_only=True) as db:
            rows, _ = db.query_findings_page("run-tui-r2c008", search="CVE-2021-44228", limit=10)
            assert rows and rows[0]["decision_status"] == "deferred_valid"

        # 6. Explicit assumption inputs on non-KEV finding are recorded verbatim
        await pilot.press("/")
        await pilot.press(*"88881", "enter")
        await pilot.pause()
        assert app.selected_finding_id == "f-nonkev-1"
        await pilot.press("f")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        modal2 = app.screen
        modal2.query_one("#defer-rationale", Input).value = "Internal service with strict EPSS cap"
        modal2.query_one("#defer-owner", Input).value = "infra@acme.test"
        modal2.query_one("#defer-expires", Input).value = future_str
        modal2.query_one("#defer-max-epss", Input).value = "0.25"
        modal2.query_one("#defer-in-kev", Select).value = "false"
        modal2.query_one("#defer-internet-exposed", Select).value = "false"
        await pilot.click("#defer-save")
        await pilot.pause()
        assert not isinstance(app.screen, DeferralModal)

        reg2 = DecisionsRegistry.from_file(decisions_path)
        nonkev_entry = next(e for e in reg2.entries if e.cve_or_rule_id == "CVE-2025-88881")
        assert nonkev_entry.assumptions == {
            "max_epss": 0.25,
            "in_kev": False,
            "internet_facing": False,
        }

    # 7. Inline assets.yaml label in _render_deferrals_panel when decisions_path is None (no 'from None')
    inline_assets = ws_dir / "assets.yaml"
    inline_assets.write_text(
        "version: v2\n"
        "rules:\n"
        "  - id: rule-int-tui\n"
        "    hostnames: ['int-app.acme.test']\n"
        "decisions:\n"
        "  - id: dec-inline-tui-label\n"
        "    asset_pattern: '*int-app*'\n"
        "    cve_or_rule_id: CVE-2025-88881\n"
        "    status: accepted\n"
        "    rationale: Inline waiver from assets.yaml\n"
        "    owner: inline-tui@acme.test\n",
        encoding="utf-8",
    )
    inline_app = VppApp(
        db_path=db_path,
        run_id="run-tui-r2c008",
        assets_path=inline_assets,
        decisions_path=None,
        output_dir=export_dir,
    )
    async with inline_app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()
        await pilot.press("w")
        await pilot.pause()
        assert inline_app.query_one("#main-tabs", TabbedContent).active == "tab-deferrals"
        panel_text = str(inline_app.query_one("#deferrals-panel", Static).render())
        assert "from inline assets.yaml" in panel_text
        assert "from None" not in panel_text
