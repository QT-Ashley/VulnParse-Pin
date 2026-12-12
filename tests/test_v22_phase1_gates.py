# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 adversarial gate tests for v2.2.0 findings V22-001 through V22-018."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from html.parser import HTMLParser
import importlib.util
import io
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import threading
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

import duckdb
import pytest
from ruamel.yaml import YAML

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


# ---------------------------------------------------------------------------
# Shared Helpers (zero external network, zero sleeps)
# ---------------------------------------------------------------------------


def _load_script_module(rel_path: str, mod_name: str) -> Any:
    target = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_pfh(root: Path, *, logger_name: str = "vulnparse_pin.test.v22_phase1") -> Any:
    from vulnparse_pin.io.pfhandler import PermFileHandler

    logger = logging.getLogger(logger_name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return PermFileHandler(
        logger=logger,
        root_dir=root,
        allowed_roots=[root],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _raw_http_exchange(
    port: int,
    payload: bytes,
    *,
    host: str = "127.0.0.1",
    timeout: float = 5.0,
) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: List[bytes] = []
        while True:
            try:
                data = sock.recv(65536)
            except (socket.timeout, TimeoutError):
                break
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def _raw_http_expect_100_valid(
    port: int,
    headers_bytes: bytes,
    body_bytes: bytes,
    *,
    host: str = "127.0.0.1",
    timeout: float = 5.0,
) -> Tuple[bytes, bytes]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(headers_bytes)
        interim = bytearray()
        while b"\r\n\r\n" not in interim:
            chunk = sock.recv(4096)
            if not chunk:
                break
            interim.extend(chunk)
        idx = interim.find(b"\r\n\r\n")
        assert idx != -1, f"Missing 100 Continue terminator: {bytes(interim)!r}"
        interim_head = bytes(interim[: idx + 4])
        remainder = bytearray(interim[idx + 4 :])
        sock.sendall(body_bytes)
        while True:
            try:
                chunk = sock.recv(65536)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            remainder.extend(chunk)
        return interim_head, bytes(remainder)


def _parse_raw_http_response(raw: bytes) -> Tuple[str, int, Dict[str, str], bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    assert sep == b"\r\n\r\n", f"Missing HTTP header terminator: {raw!r}"
    lines = head.decode("iso-8859-1").split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    assert len(parts) >= 2 and parts[0].startswith("HTTP/1."), f"Invalid status line: {status_line!r}"
    status_code = int(parts[1])
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, status_code, headers, body


@contextmanager
def _serve_in_thread(server: Any) -> Iterator[Any]:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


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
    baseline_run_id: Optional[str] = None,
) -> None:
    from vulnparse_pin.storage.repositories import ensure_run

    ensure_run(
        db,
        run_id,
        created_at_utc=created_at_utc,
        profile=profile,
        baseline_run_id=baseline_run_id,
    )


def _insert_asset(
    db: Any,
    run_id: str,
    asset_id: str,
    *,
    hostname: Optional[str],
    ip_address: Optional[str] = "10.10.0.10",
    internet_facing: Optional[bool] = False,
    inventory_status: str = "matched",
    matched_rule_id: Optional[str] = "rule-prod",
) -> None:
    db.execute(
        """
        INSERT INTO assets (
            run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
            image_or_repo, os, declared_criticality, derived_criticality,
            internet_facing, owner, env_tags_json, inventory_status,
            matched_rule_id, open_ports_json
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'linux', 'high', 'high', ?, 'secops@acme.test',
                  '["prod"]', ?, ?, '[443]')
        """,
        [
            run_id,
            asset_id,
            f"host={hostname or ip_address or asset_id}",
            hostname,
            ip_address,
            internet_facing,
            inventory_status,
            matched_rule_id,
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
    assumed_state_json: str = "{}",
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
        ) VALUES (?, ?, ?, 'bod-26-04', ?, 'OAL-1', 'Act', ?, 14, ?, ?, ?, 'seeded')
        """,
        [
            run_id,
            finding_id,
            asset_id,
            priority_tier,
            sla_bucket,
            decision_status,
            decision_id,
            assumed_state_json,
        ],
    )


class _AppenderFaultConn:
    """Proxy wrapping a DuckDB connection whose appender raises on `append_rows`."""

    def __init__(self, inner: Any, *, fault_table: Optional[str] = None, error_msg: str = "appender boom") -> None:
        self._inner = inner
        self._fault_table = fault_table
        self._error_msg = error_msg

    def execute(self, *args: Any, **kwargs: Any) -> Any:
        return self._inner.execute(*args, **kwargs)

    def appender(self, table: str, *args: Any, **kwargs: Any) -> Any:
        if self._fault_table is None or table == self._fault_table:
            msg = self._error_msg

            class _FailingAppender:
                def __enter__(self) -> "_FailingAppender":
                    return self

                def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                    return None

                def append_rows(self, _rows: Sequence[Any]) -> None:
                    raise RuntimeError(msg)

            return _FailingAppender()
        return self._inner.appender(table, *args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _registry_with_raw_assumptions(assumptions: Dict[str, Any]) -> Any:
    from vulnparse_pin.core.assets_context import DecisionsRegistry

    reg = DecisionsRegistry(
        [
            {
                "id": "dec-adv-raw",
                "asset_id": "aid-1",
                "cve_or_rule_id": "CVE-2025-9999",
                "status": "deferred",
                "rationale": "Adversarial assumption evaluation check",
                "expires_at": "2030-01-01",
                "assumptions": {},
            }
        ]
    )
    reg.entries[0].assumptions.update(assumptions)
    return reg


# ---------------------------------------------------------------------------
# V22-001: Expect: 100-continue pre-auth / CSRF / method / size / invalid Expect
# ---------------------------------------------------------------------------


def test_v22_001_expect_100_preauth_and_csrf_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vulnparse_pin.mcp.server import create_http_server
    from vulnparse_pin.mcp.tools import McpServerConfig
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server
    from vulnparse_pin.utils.http_hardening import MAX_MESSAGE_BYTES

    token_env = "VPP_TEST_V22_001_TOKEN"
    token_val = "v22-001-secret-bearer-token-987654"
    monkeypatch.setenv(token_env, token_val)

    db_path = tmp_path / "v22_001.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_minimal_run(db, "run-001")

    gui_srv = create_gui_http_server(
        GuiServerConfig(db_path=db_path, workspace_root=tmp_path),
        host="127.0.0.1",
        port=0,
        auth_token_env=token_env,
    )
    mcp_srv = create_http_server(
        McpServerConfig(db_path=db_path, workspace_root=tmp_path),
        host="127.0.0.1",
        port=0,
        auth_token_env=token_env,
    )

    with _serve_in_thread(gui_srv), _serve_in_thread(mcp_srv):
        gport = gui_srv.server_port
        mport = mcp_srv.server_port
        csrf = gui_srv.csrf_token
        oversize = MAX_MESSAGE_BYTES + 1

        # --- GUI rejected Expect requests (zero 100 Continue on wire) ---
        gui_rejects = [
            (
                "bad_host",
                403,
                (
                    f"POST /api/rpc HTTP/1.1\r\n"
                    f"Host: evil.example:{gport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-VPP-CSRF: {csrf}\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "missing_bearer",
                401,
                (
                    f"POST /api/rpc HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    f"Origin: http://127.0.0.1:{gport}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-VPP-CSRF: {csrf}\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "missing_csrf",
                403,
                (
                    f"POST /api/rpc HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    f"Origin: http://127.0.0.1:{gport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "wrong_csrf",
                403,
                (
                    f"POST /api/rpc HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    f"Origin: http://127.0.0.1:{gport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-VPP-CSRF: wrong-token-value\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "disallowed_put",
                405,
                (
                    f"PUT /api/rpc HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    f"Origin: http://127.0.0.1:{gport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-VPP-CSRF: {csrf}\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "oversize_body",
                413,
                (
                    f"POST /api/rpc HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    f"Origin: http://127.0.0.1:{gport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-VPP-CSRF: {csrf}\r\n"
                    f"Content-Length: {oversize}\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "invalid_expect",
                417,
                (
                    f"POST /api/rpc HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    f"Origin: http://127.0.0.1:{gport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"X-VPP-CSRF: {csrf}\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: bogus\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
        ]
        for label, expected_status, raw_req in gui_rejects:
            raw_resp = _raw_http_exchange(gport, raw_req)
            assert b"100 Continue" not in raw_resp, f"GUI {label} leaked 100 Continue: {raw_resp!r}"
            assert b" 100 " not in raw_resp, f"GUI {label} leaked 100 status: {raw_resp!r}"
            _, status, _, _ = _parse_raw_http_response(raw_resp)
            assert status == expected_status, f"GUI {label}: expected {expected_status}, got {status}"

        # --- MCP rejected Expect requests (zero 100 Continue on wire) ---
        mcp_rejects = [
            (
                "bad_host",
                403,
                (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: evil.example:{mport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "missing_bearer",
                401,
                (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{mport}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "disallowed_put",
                405,
                (
                    f"PUT /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{mport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "oversize_body",
                413,
                (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{mport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {oversize}\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
            (
                "invalid_expect",
                417,
                (
                    f"POST /mcp HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{mport}\r\n"
                    f"Authorization: Bearer {token_val}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 32\r\n"
                    f"Expect: bogus\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
            ),
        ]
        for label, expected_status, raw_req in mcp_rejects:
            raw_resp = _raw_http_exchange(mport, raw_req)
            assert b"100 Continue" not in raw_resp, f"MCP {label} leaked 100 Continue: {raw_resp!r}"
            assert b" 100 " not in raw_resp, f"MCP {label} leaked 100 status: {raw_resp!r}"
            _, status, _, _ = _parse_raw_http_response(raw_resp)
            assert status == expected_status, f"MCP {label}: expected {expected_status}, got {status}"

        # --- Valid authenticated GUI POST with Expect: 100-continue ---
        gui_body = json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8")
        gui_headers = (
            f"POST /api/rpc HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{gport}\r\n"
            f"Origin: http://127.0.0.1:{gport}\r\n"
            f"Authorization: Bearer {token_val}\r\n"
            f"Content-Type: application/json\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Content-Length: {len(gui_body)}\r\n"
            f"Expect: 100-continue\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        g_interim, g_final = _raw_http_expect_100_valid(gport, gui_headers, gui_body)
        assert g_interim.startswith(b"HTTP/1.1 100 Continue\r\n")
        _, g_status, _, g_resp_body = _parse_raw_http_response(g_final)
        assert g_status == 200
        g_json = json.loads(g_resp_body.decode("utf-8"))
        assert g_json["ok"] is True
        assert g_json["result"]["default_run_id"] == "run-001"

        # --- Valid authenticated MCP POST with Expect: 100-continue ---
        mcp_body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}).encode("utf-8")
        mcp_headers = (
            f"POST /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{mport}\r\n"
            f"Authorization: Bearer {token_val}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(mcp_body)}\r\n"
            f"Expect: 100-continue\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        m_interim, m_final = _raw_http_expect_100_valid(mport, mcp_headers, mcp_body)
        assert m_interim.startswith(b"HTTP/1.1 100 Continue\r\n")
        _, m_status, _, m_resp_body = _parse_raw_http_response(m_final)
        assert m_status == 200
        assert json.loads(m_resp_body.decode("utf-8")) == {"jsonrpc": "2.0", "id": 7, "result": {}}


# ---------------------------------------------------------------------------
# V22-002: Unspecified wildcard bind fail-closed + explicit --allowed-host
# ---------------------------------------------------------------------------


def test_v22_002_unspecified_bind_fail_closed_and_explicit_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnparse_pin.utils.http_hardening import HttpSecurityPolicy, build_http_security_policy

    token_env = "VPP_TEST_V22_002_TOKEN"
    monkeypatch.setenv(token_env, "v22-002-strong-token-abcdef123456")

    for bind_host in ("0.0.0.0", "::", "::ffff:0.0.0.0"):
        # Missing auth token fails the token check first
        with pytest.raises(ValueError, match="--auth-token-env"):
            build_http_security_policy(
                host=bind_host,
                port=8787,
                auth_token_env=None,
                allowed_hosts=None,
            )

        # Valid token without explicit allowlist fails closed mentioning --allowed-host
        with pytest.raises(ValueError, match="--allowed-host"):
            build_http_security_policy(
                host=bind_host,
                port=8787,
                auth_token_env=token_env,
                allowed_hosts=None,
            )
        with pytest.raises(ValueError, match="--allowed-host"):
            build_http_security_policy(
                host=bind_host,
                port=8787,
                auth_token_env=token_env,
                allowed_hosts=[],
            )

        # Explicit allowlist admits only vpp.internal and excludes unspecified wildcards
        _, policy = build_http_security_policy(
            host=bind_host,
            port=8787,
            auth_token_env=token_env,
            allowed_hosts=["vpp.internal"],
        )
        assert policy.allowed_hosts == {"vpp.internal"}
        assert "0.0.0.0" not in policy.allowed_hosts
        assert "::" not in policy.allowed_hosts
        assert policy.check_host("0.0.0.0:8787") is False
        assert policy.check_host("[::]:8787") is False
        assert policy.check_host("evil.test:8787") is False
        assert policy.check_host("vpp.internal:8787") is True
        assert policy.check_origin("http://vpp.internal:8787") is True
        assert policy.check_origin("http://0.0.0.0:8787") is False

        # Wildcard / unspecified entries in allowed_hosts are rejected fail-closed
        for bad_allowed in (["*"], ["*.vpp.internal"], ["0.0.0.0"], ["::"], ["::ffff:0.0.0.0"]):
            with pytest.raises(ValueError):
                build_http_security_policy(
                    host=bind_host,
                    port=8787,
                    auth_token_env=token_env,
                    allowed_hosts=bad_allowed,
                )

    with pytest.raises(ValueError, match="unspecified"):
        HttpSecurityPolicy(
            bind_host="0.0.0.0",
            listen_port=8787,
            allowed_hosts={"0.0.0.0"},
            expected_token="v22-002-strong-token-abcdef123456",
        )


# ---------------------------------------------------------------------------
# V22-003: Bracketed Host header strict IPv6 canonicalization
# ---------------------------------------------------------------------------


def test_v22_003_bracketed_host_strict_ipv6_canonical(tmp_path: Path) -> None:
    from vulnparse_pin.mcp.server import create_http_server
    from vulnparse_pin.mcp.tools import McpServerConfig
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.utils.http_hardening import LOOPBACK_HOSTS, parse_host_header

    for invalid_host in ("[localhost]:8787", "[127.0.0.1]:8787", "[]:8787", "[::1%lo]:8787"):
        assert parse_host_header(invalid_host) == (None, None), f"Expected (None, None) for {invalid_host!r}"

    assert parse_host_header("[0:0:0:0:0:0:0:1]:8787") == ("::1", 8787)

    expected_v4mapped = str(ipaddress.IPv6Address("::ffff:127.0.0.1")).lower()
    assert parse_host_header("[::ffff:127.0.0.1]:8787") == (expected_v4mapped, 8787)
    assert expected_v4mapped not in LOOPBACK_HOSTS

    db_path = tmp_path / "v22_003.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_minimal_run(db, "run-003")

    srv = create_http_server(McpServerConfig(db_path=db_path, workspace_root=tmp_path), host="127.0.0.1", port=0)
    with _serve_in_thread(srv):
        port = srv.server_port
        assert "::1" in srv.security_policy.allowed_hosts

        for rejected_host in (
            f"[localhost]:{port}",
            f"[127.0.0.1]:{port}",
            f"[]:{port}",
            f"[::1%lo]:{port}",
            f"[::ffff:127.0.0.1]:{port}",
        ):
            raw = _raw_http_exchange(
                port,
                f"GET /healthz HTTP/1.1\r\nHost: {rejected_host}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            _, status, _, _ = _parse_raw_http_response(raw)
            assert status == 403, f"Expected 403 for Host {rejected_host!r}, got {status}"

        raw_ok = _raw_http_exchange(
            port,
            (
                f"GET /healthz HTTP/1.1\r\n"
                f"Host: [0:0:0:0:0:0:0:1]:{port}\r\n"
                f"Origin: http://[0:0:0:0:0:0:0:1]:{port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        _, status_ok, _, body_ok = _parse_raw_http_response(raw_ok)
        assert status_ok == 200
        assert json.loads(body_ok.decode("utf-8"))["status"] == "ok"


# ---------------------------------------------------------------------------
# V22-004: Stdio overlong header smuggling, huge line without LF, header cap, NaN/Inf
# ---------------------------------------------------------------------------


def test_v22_004_stdio_overlong_header_smuggling_and_bad_header_desync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vulnparse_pin.mcp.server import (
        MAX_MESSAGE_BYTES,
        MAX_STDIO_HEADERS,
        VppMcpServer,
    )
    from vulnparse_pin.mcp.tools import McpServerConfig
    from vulnparse_pin.storage.db import VppDatabase

    db_path = tmp_path / "v22_004.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_minimal_run(db, "run-004")

    server = VppMcpServer(McpServerConfig(db_path=db_path, workspace_root=tmp_path))
    executed_tools: List[Tuple[str, Dict[str, Any]]] = []

    def _spy_call_tool(name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        executed_tools.append((name, dict(arguments or {})))
        raise AssertionError(f"Smuggled tool call must NEVER execute: {name}")

    monkeypatch.setattr(server.dispatcher, "call_tool", _spy_call_tool)

    smuggled = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "vpp_run_overview", "arguments": {}},
        }
    ).encode("utf-8")
    smuggled_framed = f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii") + smuggled

    def _run_stdio(raw_in: bytes) -> List[Dict[str, Any]]:
        out_buf = io.BytesIO()
        rc = server.serve_stdio(io.BytesIO(raw_in), out_buf)
        assert rc == 0
        lines = [ln for ln in out_buf.getvalue().splitlines() if ln.strip()]
        return [json.loads(ln.decode("utf-8")) for ln in lines]

    # (a) 8200-byte header line splitting Content-Length + smuggled tools/call
    overlong_first = b"X-Pad: " + (b"A" * 8200) + b"\r\n" + smuggled_framed + b"\n" + smuggled + b"\n"
    resps_a1 = _run_stdio(overlong_first)
    assert len(resps_a1) == 1
    assert resps_a1[0]["error"]["code"] == -32600
    assert executed_tools == []

    overlong_second = (
        f"Content-Length: {len(smuggled)}\r\n".encode("ascii")
        + b"X-Pad: "
        + (b"B" * 8200)
        + b"\r\n\r\n"
        + smuggled
        + b"\n"
        + smuggled
        + b"\n"
    )
    resps_a2 = _run_stdio(overlong_second)
    assert len(resps_a2) == 1
    assert resps_a2[0]["error"]["code"] == -32600
    assert executed_tools == []

    # (b) > MAX_MESSAGE_BYTES first line without '\n'
    huge_no_lf = b"X-Huge: " + (b"C" * (MAX_MESSAGE_BYTES + 64))
    resps_b1 = _run_stdio(huge_no_lf)
    assert len(resps_b1) == 1
    assert resps_b1[0]["error"]["code"] == -32600
    assert executed_tools == []

    huge_ndjson_no_lf = (
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vpp_run_overview","pad":"'
        + (b"D" * MAX_MESSAGE_BYTES)
        + b'"}}'
    )
    resps_b2 = _run_stdio(huge_ndjson_no_lf)
    assert len(resps_b2) == 1
    assert resps_b2[0]["error"]["code"] == -32600
    assert executed_tools == []

    # (c) MAX_STDIO_HEADERS + 2 headers + smuggled RPC frame
    too_many_headers = (
        b"".join(f"X-Hdr-{i}: val\r\n".encode("ascii") for i in range(MAX_STDIO_HEADERS + 2))
        + smuggled_framed
        + b"\n"
        + smuggled
        + b"\n"
    )
    resps_c = _run_stdio(too_many_headers)
    assert len(resps_c) == 1
    assert resps_c[0]["error"]["code"] == -32600
    assert executed_tools == []

    # (d) NaN / Infinity JSON payloads -> -32700 and zero tool execution
    nan_ndjson = (
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vpp_run_overview","arguments":{"x":NaN}}}\n'
        b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vpp_run_overview","arguments":{"x":Infinity}}}\n'
    )
    resps_d = _run_stdio(nan_ndjson)
    assert len(resps_d) == 2
    assert all(r["error"]["code"] == -32700 for r in resps_d)
    assert executed_tools == []


# ---------------------------------------------------------------------------
# V22-005: Bool & non-finite float rejection across _safe_int/_safe_float & ingestion/remediation
# ---------------------------------------------------------------------------


def test_v22_005_bool_and_nonfinite_coercion_rejected_across_all_helpers() -> None:
    from vulnparse_pin.core import diff_engine
    from vulnparse_pin.reporting import renderer
    from vulnparse_pin.storage import repositories
    from vulnparse_pin.storage.db import VppDatabase

    for mod in (repositories, diff_engine, renderer):
        for bad_int in (True, False, float("nan"), float("inf"), float("-inf")):
            assert mod._safe_int(bad_int) is None, f"{mod.__name__}._safe_int({bad_int!r}) should be None"
        for bad_flt in (True, False, float("nan"), float("inf"), float("-inf"), "NaN", "Infinity", "-inf"):
            assert mod._safe_float(bad_flt) is None, f"{mod.__name__}._safe_float({bad_flt!r}) should be None"
        assert mod._safe_int(443) == 443
        assert mod._safe_int(0) == 0
        assert mod._safe_float(7.5) == 7.5
        assert mod._safe_float(0.0) == 0.0

    with VppDatabase(":memory:") as db:
        batch = [
            {
                "ip_address": "10.20.0.5",
                "hostname": "bool-host.test",
                "cves": ["CVE-2025-5001"],
                "title": "Bool Port Test",
                "affected_port": True,
                "line_number": False,
                "scanner_cvss_score": float("nan"),
                "ingestion_confidence": float("inf"),
                "signal_reliability": True,
                "asset_metadata": {"open_ports": [True, False, float("nan"), float("inf"), 443]},
            },
            {
                "ip_address": "10.20.0.5",
                "hostname": "bool-host.test",
                "cves": ["CVE-2025-5002"],
                "title": "Bool False Port Test",
                "affected_port": False,
                "line_number": True,
                "scanner_cvss_score": True,
                "ingestion_confidence": float("-inf"),
                "signal_reliability": float("nan"),
            },
        ]
        repositories.ingest_normalized_batches(db, "run-bool-005", [batch])

        f_rows = db.execute(
            """
            SELECT primary_cve, affected_port, line_number, scanner_cvss_score,
                   signal_reliability, ingestion_confidence
            FROM findings
            WHERE run_id = 'run-bool-005'
            ORDER BY primary_cve ASC
            """
        ).fetchall()
        assert len(f_rows) == 2
        for _cve, port, line_no, cvss, sig_rel, ing_conf in f_rows:
            assert port is None, f"affected_port leaked non-null value {port!r} from bool"
            assert line_no is None
            assert cvss is None
            assert isinstance(sig_rel, float) and math.isfinite(sig_rel) and sig_rel == pytest.approx(0.7)
            assert isinstance(ing_conf, float) and math.isfinite(ing_conf) and ing_conf == 0.0

        ports_json = db.execute(
            "SELECT open_ports_json FROM assets WHERE run_id = 'run-bool-005'"
        ).fetchone()[0]
        assert json.loads(ports_json) == [443]

        repositories.upsert_remediation_actions(
            db,
            "run-bool-005",
            [
                {
                    "action_id": "act-bool-005",
                    "rank": True,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:pypi/demo",
                    "title": "Upgrade demo",
                    "finding_count": True,
                    "asset_count": False,
                    "kev_count": True,
                    "p1_count": float("nan"),
                    "p2_count": float("inf"),
                    "pre_kev_count": True,
                    "operational_risk_reduced": float("nan"),
                    "cumulative_risk_share": float("inf"),
                }
            ],
            [],
        )
        act_row = db.execute(
            """
            SELECT rank, finding_count, asset_count, kev_count, p1_count, p2_count,
                   pre_kev_count, operational_risk_reduced, cumulative_risk_share
            FROM remediation_actions
            WHERE run_id = 'run-bool-005' AND action_id = 'act-bool-005'
            """
        ).fetchone()
        assert act_row == (1, 0, 0, 0, 0, 0, 0, 0.0, 0.0)


# ---------------------------------------------------------------------------
# V22-006: Predicates, DB re-evaluation (multi-CVE [0.1, NaN]), and DecisionsRegistry fail closed
# ---------------------------------------------------------------------------


def test_v22_006_predicate_and_registry_fail_closed_on_bool_nan_invalid() -> None:
    from vulnparse_pin.cli.commands import _re_evaluate_stored_triage_assumptions
    from vulnparse_pin.core.diff_engine import _evaluate_assumed_state_predicates
    from vulnparse_pin.storage.db import VppDatabase

    now_dt = datetime(2026, 6, 1, tzinfo=timezone.utc)

    # 1. _evaluate_assumed_state_predicates fail-closed checks
    for bad_val in (True, "bad", float("nan"), float("inf")):
        v_epss, _ = _evaluate_assumed_state_predicates(
            {"max_epss": bad_val},
            target_in_kev=False,
            target_epss=0.01,
            target_epss_pct=0.05,
            target_facing=False,
            target_cvss=3.0,
            now_dt=now_dt,
        )
        assert "max_epss_invalid" in v_epss

        v_pct, _ = _evaluate_assumed_state_predicates(
            {"max_epss_percentile": bad_val},
            target_in_kev=False,
            target_epss=0.01,
            target_epss_pct=0.05,
            target_facing=False,
            target_cvss=3.0,
            now_dt=now_dt,
        )
        assert "max_epss_percentile_invalid" in v_pct

        v_cvss, _ = _evaluate_assumed_state_predicates(
            {"max_cvss": bad_val},
            target_in_kev=False,
            target_epss=0.01,
            target_epss_pct=0.05,
            target_facing=False,
            target_cvss=3.0,
            now_dt=now_dt,
        )
        assert "max_cvss_invalid" in v_cvss

    v_nan_target, _ = _evaluate_assumed_state_predicates(
        {"max_epss": 0.5},
        target_in_kev=False,
        target_epss=float("nan"),
        target_epss_pct=0.1,
        target_facing=False,
        target_cvss=4.0,
        now_dt=now_dt,
    )
    assert "epss_invalid" in v_nan_target

    for actual_kev in (True, False):
        v_kev_str, _ = _evaluate_assumed_state_predicates(
            {"in_kev": "false"},
            target_in_kev=actual_kev,
            target_epss=0.01,
            target_epss_pct=0.05,
            target_facing=False,
            target_cvss=3.0,
            now_dt=now_dt,
        )
        assert "in_kev_invalid" in v_kev_str

    # 2. _re_evaluate_stored_triage_assumptions via real DuckDB with multi-CVE [0.1, NaN]
    with VppDatabase(":memory:") as db:
        _seed_minimal_run(db, "run-src", created_at_utc="2026-05-01T00:00:00Z")
        _seed_minimal_run(db, "run-tgt", created_at_utc="2026-06-01T00:00:00Z")
        for rid in ("run-src", "run-tgt"):
            _insert_asset(db, rid, "aid-1", hostname="web-01.acme.test", internet_facing=False)

        src_assumed = json.dumps(
            {"assumed_state": {"max_epss": 0.5, "in_kev": False}, "expires_at": "2030-01-01"}
        )
        _insert_finding_bundle(
            db,
            "run-src",
            "f-multi",
            "aid-1",
            primary_cve="CVE-2025-6001",
            epss_score=0.1,
            in_kev=False,
            decision_status="deferred_valid",
            decision_id="dec-multi",
            assumed_state_json=src_assumed,
        )
        _insert_finding_bundle(
            db,
            "run-tgt",
            "f-multi",
            "aid-1",
            primary_cve="CVE-2025-6001",
            epss_score=0.1,
            in_kev=False,
            decision_status="active",
        )
        # Attach secondary CVE with NaN epss_score directly in DuckDB -> multi-CVE list [0.1, NaN]
        db.execute(
            "INSERT INTO finding_cves (run_id, finding_id, cve_id) VALUES ('run-tgt', 'f-multi', 'CVE-2025-6002')"
        )
        db.execute(
            """
            INSERT INTO enrichment_snapshots (
                run_id, cve_id, cvss_score, cvss_version, cvss_provenance,
                epss_score, epss_percentile, in_kev, verified_exploit,
                heuristic_exploit_mention, exploit_refs_json, ghsa_ids_json,
                osv_ids_json, enrichment_confidence, sources_json,
                pre_kev_flag, pre_kev_reasons_json
            ) VALUES (
                'run-tgt', 'CVE-2025-6002', 5.0, '3.1', 'NVD',
                CAST('NaN' AS DOUBLE), 0.2, FALSE, FALSE,
                FALSE, '[]', '[]', '[]', 0.9, '["nvd"]', FALSE, '[]'
            )
            """
        )

        # Also seed a finding with malformed stored assumptions (bool/string)
        bad_assumed = json.dumps(
            {"assumed_state": {"max_epss": True, "in_kev": "false"}, "expires_at": "2030-01-01"}
        )
        _insert_finding_bundle(
            db,
            "run-src",
            "f-bad-asm",
            "aid-1",
            primary_cve="CVE-2025-6003",
            epss_score=0.05,
            in_kev=True,
            decision_status="deferred_valid",
            decision_id="dec-bad-asm",
            assumed_state_json=bad_assumed,
        )
        _insert_finding_bundle(
            db,
            "run-tgt",
            "f-bad-asm",
            "aid-1",
            primary_cve="CVE-2025-6003",
            epss_score=0.05,
            in_kev=True,
            decision_status="active",
        )

        _re_evaluate_stored_triage_assumptions(db, "run-src", "run-tgt")

        st_multi, json_multi = db.execute(
            "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'run-tgt' AND finding_id = 'f-multi'"
        ).fetchone()
        assert st_multi == "deferred_invalidated"
        assert "epss_invalid" in json.loads(json_multi)["violated_predicates"]

        st_bad, json_bad = db.execute(
            "SELECT decision_status, assumed_state_json FROM triage_decisions WHERE run_id = 'run-tgt' AND finding_id = 'f-bad-asm'"
        ).fetchone()
        assert st_bad == "deferred_invalidated"
        bad_preds = set(json.loads(json_bad)["violated_predicates"])
        assert {"max_epss_invalid", "in_kev_invalid"}.issubset(bad_preds)

    # 3. DecisionsRegistry.evaluate fail-closed on bool, string, NaN, Inf, and target NaN
    asset_ctx = {"asset_id": "aid-1", "internet_facing": False}
    for bad_val in (True, "bad", float("nan"), float("inf")):
        for key, expected_pred in (
            ("max_epss", "max_epss_invalid"),
            ("max_epss_percentile", "max_epss_percentile_invalid"),
            ("max_cvss", "max_cvss_invalid"),
        ):
            reg = _registry_with_raw_assumptions({key: bad_val})
            ev = reg.evaluate(
                asset_ctx,
                {
                    "primary_cve": "CVE-2025-9999",
                    "in_kev": False,
                    "epss_score": 0.01,
                    "epss_percentile": 0.05,
                    "cvss_score": 2.0,
                },
                now_utc=now_dt,
            )
            assert ev.matched is True
            assert ev.status == "invalidated"
            assert expected_pred in ev.violated_predicates

    reg_target_nan = _registry_with_raw_assumptions({"max_epss": 0.5})
    ev_target_nan = reg_target_nan.evaluate(
        asset_ctx,
        {"primary_cve": "CVE-2025-9999", "epss_score": float("nan")},
        now_utc=now_dt,
    )
    assert ev_target_nan.matched is True
    assert ev_target_nan.status == "invalidated"
    assert "epss_invalid" in ev_target_nan.violated_predicates

    reg_str_kev = _registry_with_raw_assumptions({"in_kev": "false"})
    ev_str_kev = reg_str_kev.evaluate(
        asset_ctx,
        {"primary_cve": "CVE-2025-9999", "in_kev": True},
        now_utc=now_dt,
    )
    assert ev_str_kev.matched is True
    assert ev_str_kev.status == "invalidated"
    assert "in_kev_invalid" in ev_str_kev.violated_predicates


# ---------------------------------------------------------------------------
# V22-007: DuckDB JSON serialization & passthrough reject NaN/Infinity
# ---------------------------------------------------------------------------


def test_v22_007_duckdb_json_and_passthrough_reject_nonfinite() -> None:
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import (
        ensure_run,
        ingest_normalized_batches,
        insert_diff_events,
        insert_ledger_events,
        upsert_aci_signals,
        upsert_enrichment_snapshots,
        upsert_remediation_actions,
        upsert_scores,
        upsert_triage_decisions,
    )

    class _BadTagMatcher:
        def __init__(self, bad_val: float) -> None:
            self._bad_val = bad_val

        def resolve(self, **_kwargs: Any) -> Any:
            return SimpleNamespace(
                asset_id="aid-nan-test",
                canonical_key="ip=10.99.0.1",
                declared_criticality="high",
                internet_facing=False,
                owner="secops",
                env_tags=("prod",),
                tags={"k": self._bad_val},
                inventory_status="matched",
                matched_rule_id="rule-nan",
                aliases=(),
            )

    with VppDatabase(":memory:") as db:
        # 1. ensure_run
        for bad_f in (float("nan"), float("inf")):
            with pytest.raises(ValueError):
                ensure_run(db, "run-bad-ensure", intel_metadata={"k": bad_f})
        assert db.execute("SELECT COUNT(*) FROM runs WHERE run_id = 'run-bad-ensure'").fetchone()[0] == 0

        ensure_run(db, "run-v007")

        # 2. ingest_normalized_batches
        for bad_f in (float("nan"), float("inf")):
            with pytest.raises(ValueError):
                ingest_normalized_batches(
                    db,
                    "run-v007",
                    [[{"ip_address": "10.99.0.1", "title": "T", "cves": ["CVE-2025-7001"]}]],
                    asset_matcher=_BadTagMatcher(bad_f),
                )
        assert db.execute("SELECT COUNT(*) FROM assets WHERE run_id = 'run-v007'").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM findings WHERE run_id = 'run-v007'").fetchone()[0] == 0

        # 3. upsert_enrichment_snapshots
        for payload in (
            {"cve_id": "CVE-2025-7001", "pre_kev_reasons": [float("nan")]},
            {"cve_id": "CVE-2025-7001", "pre_kev_reasons": [float("inf")]},
            {"cve_id": "CVE-2025-7001", "exploit_refs_json": '{"k":NaN}'},
            {"cve_id": "CVE-2025-7001", "sources_json": '{"k":Infinity}'},
        ):
            with pytest.raises(ValueError):
                upsert_enrichment_snapshots(db, "run-v007", [payload])
        assert db.execute("SELECT COUNT(*) FROM enrichment_snapshots WHERE run_id = 'run-v007'").fetchone()[0] == 0

        # 4. upsert_aci_signals
        for payload in (
            {"finding_id": "f1", "asset_id": "a1", "ml_capabilities": {"k": float("nan")}},
            {"finding_id": "f1", "asset_id": "a1", "ml_attributions": [{"w": float("inf")}]},
            {"finding_id": "f1", "asset_id": "a1", "capabilities_json": '{"k":NaN}'},
        ):
            with pytest.raises(ValueError):
                upsert_aci_signals(db, "run-v007", [payload])
        assert db.execute("SELECT COUNT(*) FROM aci_signals WHERE run_id = 'run-v007'").fetchone()[0] == 0

        # 5. upsert_scores
        for payload in (
            {"finding_id": "f1", "asset_id": "a1", "score_trace": {"k": float("nan")}},
            {"finding_id": "f1", "asset_id": "a1", "score_trace": {"k": float("inf")}},
            {"finding_id": "f1", "asset_id": "a1", "score_trace_json": '{"k":NaN}'},
        ):
            with pytest.raises(ValueError):
                upsert_scores(db, "run-v007", [payload])
        assert db.execute("SELECT COUNT(*) FROM scores WHERE run_id = 'run-v007'").fetchone()[0] == 0

        # 6. upsert_triage_decisions
        for payload in (
            {"finding_id": "f1", "asset_id": "a1", "assumed_state": {"k": float("nan")}},
            {"finding_id": "f1", "asset_id": "a1", "assumed_state": {"k": float("inf")}},
            {"finding_id": "f1", "asset_id": "a1", "assumed_state_json": '{"k":NaN}'},
        ):
            with pytest.raises(ValueError):
                upsert_triage_decisions(db, "run-v007", [payload])
        assert db.execute("SELECT COUNT(*) FROM triage_decisions WHERE run_id = 'run-v007'").fetchone()[0] == 0

        # 7. insert_ledger_events
        base_ev = {
            "seq": 1,
            "ts": "2026-10-01T00:00:00Z",
            "component": "T",
            "event_type": "E",
            "subject_ref": "run:run-v007",
        }
        for extra in (
            {"why": {"k": float("nan")}},
            {"why": {"k": float("inf")}},
            {"why_json": '{"k":NaN}'},
        ):
            with pytest.raises(ValueError):
                insert_ledger_events(db, "run-v007", [{**base_ev, **extra}])
        assert db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-v007'").fetchone()[0] == 0

        # 8. insert_diff_events
        for extra in (
            {"details": {"k": float("nan")}},
            {"details": {"k": float("inf")}},
            {"details_json": '{"k":NaN}'},
        ):
            with pytest.raises(ValueError):
                insert_diff_events(db, "diff-v007", "r1", "r2", [{"category": "cat", **extra}])
        assert db.execute("SELECT COUNT(*) FROM diff_events WHERE diff_id = 'diff-v007'").fetchone()[0] == 0

        # 9. upsert_remediation_actions
        for extra in (
            {"metadata": {"k": float("nan")}},
            {"metadata": {"k": float("inf")}},
            {"metadata_json": '{"k":NaN}'},
        ):
            with pytest.raises(ValueError):
                upsert_remediation_actions(db, "run-v007", [{"action_id": "act-1", **extra}], [])
        assert db.execute("SELECT COUNT(*) FROM remediation_actions WHERE run_id = 'run-v007'").fetchone()[0] == 0


# ---------------------------------------------------------------------------
# V22-008: VppDatabase init cleanup, COMMIT failure rollback chain, nested tx, umask
# ---------------------------------------------------------------------------


def test_v22_008_db_init_cleanup_and_commit_failure_rollback_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vulnparse_pin.storage.db import VppDatabase

    # 1. Fail initialize_schema() on :memory: and file DB -> _conn closed & _closed=True
    for target in (":memory:", tmp_path / "init_fail.vpp.db"):
        captured: List[VppDatabase] = []

        def _boom_schema(self: VppDatabase) -> None:
            captured.append(self)
            raise RuntimeError("schema init boom")

        with monkeypatch.context() as mp:
            mp.setattr(VppDatabase, "initialize_schema", _boom_schema)
            with pytest.raises(RuntimeError, match="schema init boom"):
                VppDatabase(target)

        assert len(captured) == 1
        failed_db = captured[0]
        assert failed_db._closed is True
        assert failed_db.is_closed is True
        with pytest.raises(RuntimeError, match="closed"):
            _ = failed_db.conn
        with pytest.raises(Exception):
            failed_db._conn.execute("SELECT 1")

    # 2. Fault COMMIT -> best-effort ROLLBACK runs and subsequent clean db.transaction() succeeds
    tx_db_path = tmp_path / "tx_chain.vpp.db"
    orig_umask = os.umask(0o022)
    os.umask(orig_umask)
    try:
        with VppDatabase(tx_db_path) as db:
            real_conn = db._conn
            seen_sql: List[str] = []

            class _CommitFaultConn:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner
                    self._faulted = False

                def execute(self, query: str, *args: Any, **kwargs: Any) -> Any:
                    seen_sql.append(query)
                    if query == "COMMIT" and not self._faulted:
                        self._faulted = True
                        raise RuntimeError("simulated COMMIT failure")
                    return self._inner.execute(query, *args, **kwargs)

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._inner, name)

            db._conn = _CommitFaultConn(real_conn)
            with pytest.raises(RuntimeError, match="simulated COMMIT failure"):
                with db.transaction() as c:
                    c.execute(
                        "INSERT INTO runs (run_id, created_at_utc) VALUES ('run-aborted', '2026-10-01T00:00:00Z')"
                    )
            assert "COMMIT" in seen_sql
            assert "ROLLBACK" in seen_sql
            assert db._in_tx is False

            db._conn = real_conn
            assert db.execute("SELECT COUNT(*) FROM runs WHERE run_id = 'run-aborted'").fetchone()[0] == 0

            # Subsequent clean transaction succeeds cleanly
            with db.transaction() as c:
                c.execute("INSERT INTO runs (run_id, created_at_utc) VALUES ('run-clean', '2026-10-02T00:00:00Z')")
            assert db.execute("SELECT COUNT(*) FROM runs WHERE run_id = 'run-clean'").fetchone()[0] == 1

            # 3. Nested db.transaction() raises RuntimeError without rolling back outer transaction
            with db.transaction() as c:
                c.execute("INSERT INTO runs (run_id, created_at_utc) VALUES ('run-outer', '2026-10-03T00:00:00Z')")
                with pytest.raises(RuntimeError, match="Nested VppDatabase.transaction"):
                    with db.transaction():
                        pass
            assert db._in_tx is False
            assert db.execute("SELECT COUNT(*) FROM runs WHERE run_id = 'run-outer'").fetchone()[0] == 1

        # 4. Happy-path umask stays intact and file DB has 0o600 POSIX permissions
        after_umask = os.umask(orig_umask)
        os.umask(orig_umask)
        assert after_umask == orig_umask
        if os.name == "posix":
            assert stat.S_IMODE(os.lstat(tx_db_path).st_mode) == 0o600
    finally:
        os.umask(orig_umask)


# ---------------------------------------------------------------------------
# V22-009: Atomic DELETE+INSERT for diff_events & _persist_diff_events
# ---------------------------------------------------------------------------


def test_v22_009_atomic_delete_insert_diff_and_ledger_events() -> None:
    from vulnparse_pin.core.diff_engine import (
        DiffEngine,
        NewlyIntroducedFinding,
        ShadowAssetsDelta,
        compute_diff_id,
    )
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import insert_diff_events, insert_ledger_events

    diff_id = compute_diff_id("run-base", "run-target")
    other_diff_id = compute_diff_id("run-other-a", "run-other-b")

    with VppDatabase(":memory:") as db:
        _seed_minimal_run(db, "run-base", created_at_utc="2026-10-01T00:00:00Z")
        _seed_minimal_run(db, "run-target", created_at_utc="2026-10-02T00:00:00Z")

        seeded_diff = [
            {
                "category": "newly_introduced_high_risk",
                "finding_id": "f-seed-1",
                "asset_id": "a-1",
                "cve_id": "CVE-2025-9001",
                "details": {"seeded": 1},
            },
            {
                "category": "threat_intel_escalated",
                "finding_id": "f-seed-2",
                "asset_id": "a-1",
                "cve_id": "CVE-2025-9002",
                "details": {"seeded": 2},
            },
        ]
        assert insert_diff_events(db, diff_id, "run-base", "run-target", seeded_diff, replace_existing=True) == 2
        assert (
            insert_diff_events(
                db,
                other_diff_id,
                "run-other-a",
                "run-other-b",
                [{"category": "other", "finding_id": "f-other", "asset_id": "a-2", "cve_id": None, "details": {}}],
                replace_existing=True,
            )
            == 1
        )
        before_diff_rows = db.execute(
            "SELECT category, finding_id, cve_id, details_json FROM diff_events WHERE diff_id = ? ORDER BY finding_id",
            [diff_id],
        ).fetchall()

        # Fault appender inside insert_diff_events(..., replace_existing=True)
        real_conn = db._conn
        db._conn = _AppenderFaultConn(real_conn, fault_table="diff_events", error_msg="diff appender boom")
        try:
            with pytest.raises(RuntimeError, match="diff appender boom"):
                insert_diff_events(
                    db,
                    diff_id,
                    "run-base",
                    "run-target",
                    [{"category": "new", "finding_id": "f-new", "asset_id": "a-1", "cve_id": "CVE-2025-9999", "details": {}}],
                    replace_existing=True,
                )
        finally:
            db._conn = real_conn

        after_direct = db.execute(
            "SELECT category, finding_id, cve_id, details_json FROM diff_events WHERE diff_id = ? ORDER BY finding_id",
            [diff_id],
        ).fetchall()
        assert after_direct == before_diff_rows

        # Fault appender inside DiffEngine._persist_diff_events
        sample_new = NewlyIntroducedFinding(
            asset_id="a-1",
            finding_id="f-new-persist",
            primary_cve="CVE-2025-9099",
            title="New High Risk",
            scoring_track="cve_threat",
            hostname="app-01.test",
            ip_address="10.0.0.5",
            inventory_status="matched",
            internet_facing=True,
            priority_tier="P1",
            sla_bucket="3-day",
            sla_days=3,
            ssvc_action="act",
            operational_score=9.5,
            raw_risk_score=9.5,
            risk_band="Critical",
            cvss_score=9.8,
            cvss_provenance="NVD",
            epss_score=0.8,
            epss_percentile=0.98,
            in_kev=True,
            decision_status="active",
            decision_id=None,
            is_active=True,
        )
        engine = DiffEngine(db)
        db._conn = _AppenderFaultConn(real_conn, fault_table="diff_events", error_msg="persist appender boom")
        try:
            with pytest.raises(RuntimeError, match="persist appender boom"):
                engine._persist_diff_events(
                    diff_id=diff_id,
                    base_run_id="run-base",
                    target_run_id="run-target",
                    newly_introduced_high_risk=[sample_new],
                    threat_intel_escalated=[],
                    verified_remediated=[],
                    invalidated_assumptions=[],
                    shadow_assets_delta=ShadowAssetsDelta(),
                )
        finally:
            db._conn = real_conn

        after_persist_fault = db.execute(
            "SELECT category, finding_id, cve_id, details_json FROM diff_events WHERE diff_id = ? ORDER BY finding_id",
            [diff_id],
        ).fetchall()
        assert after_persist_fault == before_diff_rows

        # Empty events in _persist_diff_events atomically clears stale rows for diff_id only
        cleared = engine._persist_diff_events(
            diff_id=diff_id,
            base_run_id="run-base",
            target_run_id="run-target",
            newly_introduced_high_risk=[],
            threat_intel_escalated=[],
            verified_remediated=[],
            invalidated_assumptions=[],
            shadow_assets_delta=ShadowAssetsDelta(),
        )
        assert cleared == 0
        assert db.execute("SELECT COUNT(*) FROM diff_events WHERE diff_id = ?", [diff_id]).fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM diff_events WHERE diff_id = ?", [other_diff_id]).fetchone()[0] == 1

        # Also confirm atomic replace_existing rollback for insert_ledger_events
        seed_ledger = [
            {
                "seq": 1,
                "ts": "2026-10-01T00:00:00Z",
                "component": "Scoring",
                "event_type": "PASS_OK",
                "subject_ref": "run:run-target",
                "why": {"reason_code": "OK"},
                "evidence_digest": "sha256:aaa",
                "prev_hash": "sha256:000",
                "entry_hash": "sha256:111",
            }
        ]
        assert insert_ledger_events(db, "run-target", seed_ledger, replace_existing=True) == 1
        db._conn = _AppenderFaultConn(real_conn, fault_table="ledger_events", error_msg="ledger appender boom")
        try:
            with pytest.raises(RuntimeError, match="ledger appender boom"):
                insert_ledger_events(db, "run-target", seed_ledger, replace_existing=True)
        finally:
            db._conn = real_conn
        assert db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-target'").fetchone()[0] == 1


# ---------------------------------------------------------------------------
# V22-010: WAL snapshot TOCTOU, symlink rejection, concurrent checkpoint retry
# ---------------------------------------------------------------------------


def test_v22_010_wal_snapshot_toctou_symlink_and_concurrent_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vulnparse_pin.storage import db as db_mod
    from vulnparse_pin.storage.db import VppDatabase, copy_readonly_duckdb_snapshot
    from vulnparse_pin.storage.repositories import list_runs

    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    src_db = src_dir / "work.vpp.db"
    src_wal = Path(f"{src_db}.wal")
    pfh = _make_pfh(tmp_path)

    # Keep writer open with committed WAL data so both .vpp.db and .vpp.db.wal exist live
    live_db = VppDatabase(src_db)
    try:
        with live_db.transaction():
            _seed_minimal_run(live_db, "run-wal-1", created_at_utc="2026-10-01T00:00:00Z")
            _insert_asset(live_db, "run-wal-1", "aid-wal", hostname="wal-node.acme.test")
        assert src_db.is_file()
        assert src_wal.is_file() and src_wal.stat().st_size > 0

        # (a) Consistent RO snapshot copy with 0o600 permissions
        dst_a_dir = tmp_path / "dst_a"
        dst_a = dst_a_dir / "snap_a.vpp.db"
        snap_a = copy_readonly_duckdb_snapshot(src_db, dst_a, pfh=pfh)
        assert snap_a == dst_a
        assert dst_a.is_file()
        dst_a_wal = Path(f"{dst_a}.wal")
        assert dst_a_wal.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(os.lstat(dst_a).st_mode) == 0o600
            assert stat.S_IMODE(os.lstat(dst_a_wal).st_mode) == 0o600
        with VppDatabase(snap_a, read_only=False) as check_a:
            assert [r["run_id"] for r in list_runs(check_a)] == ["run-wal-1"]
            assert check_a.execute("SELECT COUNT(*) FROM assets WHERE asset_id = 'aid-wal'").fetchone()[0] == 1

        # (b) Simulated concurrent checkpoint removing .wal mid-copy triggers retry without WAL loss
        dst_b_dir = tmp_path / "dst_b"
        dst_b = dst_b_dir / "snap_b.vpp.db"
        real_copy = db_mod._copy_snapshot_file_0600
        call_count = {"db": 0, "wal": 0}
        checkpointed = {"done": False}

        def _checkpoint_mid_copy(src: Path, dst: Path, **kwargs: Any) -> Optional[int]:
            if src == src_db:
                call_count["db"] += 1
            elif src == src_wal:
                call_count["wal"] += 1
                if not checkpointed["done"]:
                    checkpointed["done"] = True
                    # Closing checkpoints WAL into src_db and removes src_wal
                    live_db.close()
                    if src_wal.exists() and src_wal.stat().st_size == 0:
                        src_wal.unlink()
                    assert not src_wal.exists()
            return real_copy(src, dst, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(db_mod, "_copy_snapshot_file_0600", _checkpoint_mid_copy)
            snap_b = copy_readonly_duckdb_snapshot(src_db, dst_b, pfh=pfh, max_attempts=3)

        assert checkpointed["done"] is True
        assert call_count["db"] >= 2, "Expected clean retry after concurrent WAL checkpoint disappearance"
        assert snap_b == dst_b
        assert not Path(f"{dst_b}.wal").exists()
        with VppDatabase(snap_b, read_only=True) as check_b:
            assert [r["run_id"] for r in list_runs(check_b)] == ["run-wal-1"]
            assert check_b.execute("SELECT COUNT(*) FROM assets WHERE asset_id = 'aid-wal'").fetchone()[0] == 1
    finally:
        if not live_db.is_closed:
            live_db.close()

    # (c) Symlink .wal raises ValueError and leaves zero temp artifacts
    sym_dir = tmp_path / "sym_src"
    sym_dir.mkdir(parents=True, exist_ok=True)
    sym_db = sym_dir / "sym.vpp.db"
    with VppDatabase(sym_db) as sdb:
        _seed_minimal_run(sdb, "run-sym")
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("do-not-read", encoding="utf-8")
    sym_wal = Path(f"{sym_db}.wal")
    if sym_wal.exists():
        sym_wal.unlink()
    sym_wal.symlink_to(secret_file)

    dst_c_dir = tmp_path / "dst_c"
    dst_c_dir.mkdir(parents=True, exist_ok=True)
    dst_c = dst_c_dir / "copy_c.vpp.db"
    with pytest.raises(ValueError, match="symlink"):
        copy_readonly_duckdb_snapshot(sym_db, dst_c)
    assert list(dst_c_dir.iterdir()) == []

    # (d) Persistent concurrent mutation exhausts retries raising RuntimeError with zero leaked temp files
    dst_d_dir = tmp_path / "dst_d"
    dst_d_dir.mkdir(parents=True, exist_ok=True)
    dst_d = dst_d_dir / "copy_d.vpp.db"
    real_copy = db_mod._copy_snapshot_file_0600
    mut_attempts = {"count": 0}

    def _mutate_every_copy(src: Path, dst: Path, **kwargs: Any) -> Optional[int]:
        res = real_copy(src, dst, **kwargs)
        if src == src_db:
            mut_attempts["count"] += 1
            st = os.lstat(src_db)
            os.utime(src_db, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        return res

    with monkeypatch.context() as mp:
        mp.setattr(db_mod, "_copy_snapshot_file_0600", _mutate_every_copy)
        with pytest.raises(RuntimeError, match="concurrent mutation"):
            copy_readonly_duckdb_snapshot(src_db, dst_d, max_attempts=3)

    assert mut_attempts["count"] == 3
    assert list(dst_d_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# V22-011: Diff error handling suppresses ONLY NoBaselineRunError, never ValueError/duckdb.Error
# ---------------------------------------------------------------------------


def test_v22_011_diff_error_only_suppresses_missing_prior_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vulnparse_pin.cli.args import get_args
    from vulnparse_pin.cli.commands import run_export_command
    from vulnparse_pin.core.diff_engine import DiffEngine, NoBaselineRunError, resolve_run_ids
    from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
    from vulnparse_pin.reporting import renderer
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "v22_011.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_minimal_run(db, "run-1", created_at_utc="2026-10-01T00:00:00Z")
        _insert_asset(db, "run-1", "aid-1", hostname="host-1.acme.test")
        _insert_finding_bundle(db, "run-1", "f-1", "aid-1", primary_cve="CVE-2025-1101")

        # Single-run oldest raises NoBaselineRunError
        with pytest.raises(NoBaselineRunError):
            resolve_run_ids(db, target_run_id="run-1")

        _seed_minimal_run(db, "run-2", created_at_utc="2026-10-02T00:00:00Z", baseline_run_id="run-1")
        _insert_asset(db, "run-2", "aid-1", hostname="host-1.acme.test")
        _insert_finding_bundle(db, "run-2", "f-1", "aid-1", primary_cve="CVE-2025-1101")

        # Oldest run in multi-run DB raises NoBaselineRunError
        with pytest.raises(NoBaselineRunError):
            resolve_run_ids(db, target_run_id="run-1")

    seen_diff_reports: List[Any] = []
    real_render_dossier_md = renderer.render_dossier_markdown

    def _spy_render_dossier_md(db_arg: Any, run_id: str, **kwargs: Any) -> str:
        seen_diff_reports.append(kwargs.get("diff_report"))
        return real_render_dossier_md(db_arg, run_id, **kwargs)

    gui_app = VppGuiApp(GuiServerConfig(db_path=db_path, workspace_root=tmp_path))
    mcp_disp = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=True, workspace_root=tmp_path))

    # 1. Oldest run (NoBaselineRunError) -> diff_report=None across GUI, MCP, and CLI
    with monkeypatch.context() as mp:
        mp.setattr(renderer, "render_dossier_markdown", _spy_render_dossier_md)

        gui_res = gui_app._handle_render_export({"format": "dossier-md", "run_id": "run-1"})
        assert gui_res["run_id"] == "run-1"
        assert gui_res["content"]

        mcp_out = tmp_path / "mcp_oldest.md"
        mcp_res = mcp_disp._handle_export_dossier(
            {"format": "dossier-md", "run_id": "run-1", "output_path": str(mcp_out)}
        )
        assert mcp_res["isError"] is False
        assert mcp_out.is_file()

        cli_out = tmp_path / "cli_oldest.md"
        cli_args = get_args(
            ["export", "--db", str(db_path), "--run-id", "run-1", "--format", "dossier-md", "-o", str(cli_out)]
        )
        assert run_export_command(cli_args) == 0
        assert cli_out.is_file()

    assert len(seen_diff_reports) == 3
    assert all(dr is None for dr in seen_diff_reports)

    # 2. Dangling baseline_run_id raises plain ValueError (NOT NoBaselineRunError) and surfaces across all 3
    with VppDatabase(db_path) as db:
        db.execute("UPDATE runs SET baseline_run_id = 'run-dangling-ghost' WHERE run_id = 'run-1'")
        with pytest.raises(ValueError, match="missing baseline_run_id") as exc_info:
            resolve_run_ids(db, target_run_id="run-1")
        assert not isinstance(exc_info.value, NoBaselineRunError)

    with pytest.raises(ValueError, match="missing baseline_run_id"):
        gui_app._handle_render_export({"format": "dossier-md", "run_id": "run-1"})

    mcp_bad_out = tmp_path / "mcp_dangling.md"
    with pytest.raises(ValueError, match="missing baseline_run_id"):
        mcp_disp._handle_export_dossier(
            {"format": "dossier-md", "run_id": "run-1", "output_path": str(mcp_bad_out)}
        )
    tool_err = mcp_disp.call_tool(
        "vpp_export_dossier",
        {"format": "dossier-md", "run_id": "run-1", "output_path": str(mcp_bad_out)},
    )
    assert tool_err["isError"] is True
    assert "missing baseline_run_id" in tool_err["structuredContent"]["error"]
    assert not mcp_bad_out.exists()

    cli_bad_out = tmp_path / "cli_dangling.md"
    cli_bad_args = get_args(
        ["export", "--db", str(db_path), "--run-id", "run-1", "--format", "dossier-md", "-o", str(cli_bad_out)]
    )
    with pytest.raises(ValueError, match="missing baseline_run_id"):
        run_export_command(cli_bad_args)
    assert not cli_bad_out.exists()

    # 3. duckdb.Error inside DiffEngine.compare surfaces across GUI, MCP, and CLI (never swallowed)
    def _boom_duckdb(*_args: Any, **_kwargs: Any) -> Any:
        raise duckdb.InvalidInputException("simulated duckdb failure")

    with monkeypatch.context() as mp:
        mp.setattr(DiffEngine, "compare", _boom_duckdb)

        with pytest.raises(duckdb.Error, match="simulated duckdb failure"):
            gui_app._handle_render_export({"format": "dossier-md", "run_id": "run-2"})

        mcp_db_err_out = tmp_path / "mcp_dberr.md"
        with pytest.raises(duckdb.Error, match="simulated duckdb failure"):
            mcp_disp._handle_export_dossier(
                {"format": "dossier-md", "run_id": "run-2", "output_path": str(mcp_db_err_out)}
            )
        assert not mcp_db_err_out.exists()

        cli_db_err_out = tmp_path / "cli_dberr.md"
        cli_db_err_args = get_args(
            ["export", "--db", str(db_path), "--run-id", "run-2", "--format", "dossier-md", "-o", str(cli_db_err_out)]
        )
        with pytest.raises(duckdb.Error, match="simulated duckdb failure"):
            run_export_command(cli_db_err_args)
        assert not cli_db_err_out.exists()


# ---------------------------------------------------------------------------
# V22-012: GUI simulator fallback parity for >500 non_active, >500 actions, >50 shadows
# ---------------------------------------------------------------------------


def test_v22_012_gui_deferrals_and_simulator_truncation_parity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnparse_pin.reporting import renderer
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import query_remediation_actions, upsert_remediation_actions
    from vulnparse_pin.ui import gui_server
    from vulnparse_pin.ui.gui_server import _render_simulator_html_fallback

    run_id = "run-sim-parity"
    num_deferred = 520
    num_actions = 520
    num_shadows = 60

    with VppDatabase(":memory:") as db:
        _seed_minimal_run(db, run_id)

        # Seed 1 matched asset + 60 shadow assets (>50)
        asset_rows: List[Tuple[Any, ...]] = [
            (
                run_id,
                "aid-matched-000",
                "host=matched-000.acme.test",
                "matched-000.acme.test",
                "10.1.0.1",
                None,
                None,
                "linux",
                "high",
                "high",
                False,
                "secops",
                '["prod"]',
                "matched",
                "rule-prod",
                "[443]",
            )
        ]
        for idx in range(num_shadows):
            aid = f"aid-shadow-{idx:03d}"
            asset_rows.append(
                (
                    run_id,
                    aid,
                    f"ip=10.2.{idx // 250}.{(idx % 250) + 1}",
                    f"shadow-{idx:03d}.acme.test",
                    f"10.2.{idx // 250}.{(idx % 250) + 1}",
                    None,
                    None,
                    "linux",
                    None,
                    None,
                    True,
                    None,
                    "[]",
                    "unmatched_shadow",
                    None,
                    "[80]",
                )
            )
        with db.conn.appender("assets") as app:
            app.append_rows(asset_rows)

        # Seed 5 active findings + 520 non_active findings (>500)
        finding_rows: List[Tuple[Any, ...]] = []
        score_rows: List[Tuple[Any, ...]] = []
        td_rows: List[Tuple[Any, ...]] = []
        for idx in range(5):
            fid = f"f-act-{idx:03d}"
            aid = f"aid-shadow-{idx:03d}"
            cve = f"CVE-2025-{1000 + idx}"
            finding_rows.append(
                (
                    run_id,
                    fid,
                    aid,
                    "cve_threat",
                    cve,
                    json.dumps([cve]),
                    "[]",
                    "[]",
                    f"Active Finding {idx}",
                    "desc",
                    "fix",
                    "out",
                    443,
                    "tcp",
                    "https",
                    None,
                    None,
                    f"pkg:pypi/demo-{idx}@1.0.0",
                    "high",
                    8.5,
                    None,
                    "confirmed",
                    0.95,
                    0.95,
                    "high",
                    "trivy",
                    "[]",
                    "[]",
                    False,
                    False,
                    1,
                )
            )
            score_rows.append((run_id, fid, aid, "cve_threat", 8.0, 8.0, "High", json.dumps({"primary_cve": cve})))
            td_rows.append(
                (run_id, fid, aid, "bod-26-04", "P1", "OAL-1", "Act", "14-day", 14, "active", None, "{}", "active", None, None, None)
            )

        for idx in range(num_deferred):
            fid = f"f-def-{idx:04d}"
            cve = f"CVE-2025-{2000 + idx}"
            dstat = "deferred_invalidated" if idx >= 500 else "deferred_valid"
            finding_rows.append(
                (
                    run_id,
                    fid,
                    "aid-matched-000",
                    "cve_threat",
                    cve,
                    json.dumps([cve]),
                    "[]",
                    "[]",
                    f"Deferred Finding {idx}",
                    "desc",
                    "fix",
                    "out",
                    443,
                    "tcp",
                    "https",
                    None,
                    None,
                    "pkg:pypi/lib@1.0.0",
                    "medium",
                    5.5,
                    None,
                    "confirmed",
                    0.9,
                    0.9,
                    "medium",
                    "trivy",
                    "[]",
                    "[]",
                    False,
                    False,
                    1,
                )
            )
            score_rows.append((run_id, fid, "aid-matched-000", "cve_threat", 5.0, 5.0, "Medium", json.dumps({"primary_cve": cve})))
            td_rows.append(
                (run_id, fid, "aid-matched-000", "bod-26-04", "P3", "OAL-3", "Track", "fix on upgrade", 90, dstat, "dec-bulk", "{}", "waived", None, None, None)
            )

        with db.conn.appender("findings") as app:
            app.append_rows(finding_rows)
        with db.conn.appender("scores") as app:
            app.append_rows(score_rows)
        with db.conn.appender("triage_decisions") as app:
            app.append_rows(td_rows)

        # Seed 520 remediation actions (>500)
        actions = [
            {
                "action_id": f"act-{idx:04d}",
                "rank": idx + 1,
                "action_type": "upgrade_package",
                "target_key": f"pkg:pypi/pkg-{idx:04d}",
                "title": f"Upgrade pkg-{idx:04d}",
                "finding_count": 1,
                "asset_count": 1,
                "operational_risk_reduced": 1.0,
                "cumulative_risk_share": 0.01,
            }
            for idx in range(num_actions)
        ]
        upsert_remediation_actions(
            db,
            run_id,
            actions,
            [{"action_id": "act-0000", "finding_id": "f-act-000", "is_primary_action": True}],
        )

        html_doc = _render_simulator_html_fallback(db, run_id)
        fb_snap = json.loads(_extract_sim_snapshot_body(html_doc))
        ref_snap = renderer.build_simulator_snapshot(db, run_id)

        assert fb_snap["schema_version"] == "vpp.simulator.v1"
        assert fb_snap["schema_version"] == ref_snap["schema_version"]

        assert fb_snap["summary"]["total_remediation_actions"] == num_actions
        assert fb_snap["summary"]["remediation_action_count"] == num_actions
        assert fb_snap["summary"]["actions_truncated"] is False
        assert fb_snap["summary"]["total_remediation_actions"] == ref_snap["summary"]["total_remediation_actions"]
        assert fb_snap["summary"]["actions_truncated"] == ref_snap["summary"]["actions_truncated"]

        assert fb_snap["summary"]["total_deferred_findings"] == num_deferred
        assert len(fb_snap["deferred_findings"]) == num_deferred
        assert fb_snap["summary"]["deferred_truncated"] is False
        assert fb_snap["summary"]["total_deferred_findings"] == len(ref_snap["deferred_findings"])

        assert fb_snap["summary"]["shadow_assets_total"] == num_shadows
        assert fb_snap["summary"]["shadow_assets"] == num_shadows
        assert fb_snap["summary"]["shadow_assets_truncated"] is True
        assert len(fb_snap["shadow_assets"]) == 50
        assert fb_snap["summary"]["shadow_assets_total"] == ref_snap["summary"]["shadow_assets"]

        # Verify actions_truncated becomes True accurately when query limit caps returned actions
        def _capped_actions(d: Any, r: str, **kwargs: Any) -> List[Dict[str, Any]]:
            return query_remediation_actions(d, r, limit=25)

        with monkeypatch.context() as mp:
            mp.setattr(gui_server, "query_remediation_actions", _capped_actions)
            mp.setattr(renderer, "query_remediation_actions", _capped_actions)
            fb_trunc = json.loads(_extract_sim_snapshot_body(_render_simulator_html_fallback(db, run_id)))
            ref_trunc = renderer.build_simulator_snapshot(db, run_id)
            assert fb_trunc["summary"]["total_remediation_actions"] == num_actions
            assert fb_trunc["summary"]["remediation_action_count"] == 25
            assert fb_trunc["summary"]["actions_truncated"] is True
            assert ref_trunc["summary"]["total_remediation_actions"] == num_actions
            assert ref_trunc["summary"]["remediation_action_count"] == 25
            assert ref_trunc["summary"]["actions_truncated"] is True


# ---------------------------------------------------------------------------
# V22-013: RC version drift, release.yml awk heading literal match, PEP 440 wheel & Gate 3
# ---------------------------------------------------------------------------


def test_v22_013_rc_version_drift_changelog_wheel_and_rpm_parity(tmp_path: Path) -> None:
    crd = _load_script_module("scripts/check_release_drift.py", "vpp_check_release_drift_v22")
    blp = _load_script_module("packaging/build_linux_pkg.py", "vpp_build_linux_pkg_v22_013")

    release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    m_awk = re.search(
        r"""release_line="\$\(awk '([^']+)' CHANGELOG\.md\)"(?:\s|$)""",
        release_yml,
    )
    assert m_awk is not None, "Expected literal awk heading matcher in .github/workflows/release.yml"
    awk_prog = m_awk.group(1)
    assert 'ENVIRON["RELEASE_VERSION"]' in awk_prog
    assert "index($0, heading) == 1" in awk_prog

    def _run_awk(changelog_body: str, rel_ver: str) -> str:
        cl_path = tmp_path / f"CHANGELOG_{rel_ver}.md"
        cl_path.write_text(changelog_body, encoding="utf-8")
        env = dict(os.environ, RELEASE_VERSION=rel_ver)
        proc = subprocess.run(
            ["awk", awk_prog, str(cl_path)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    valid_rc_cl = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.2.0-rc1] - 2026-12-10\n\n"
        "- RC notes\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.2.0-rc1...HEAD\n"
        "[2.2.0-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.3...v2.2.0-rc1\n"
    )
    decoy_regex_cl = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2x2x0-rc1] - 2026-12-10\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.2.0-rc1...HEAD\n"
        "[2.2.0-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.3...v2.2.0-rc1\n"
    )
    stable_on_rc_cl = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.2.0] - 2026-12-10\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.2.0...HEAD\n"
        "[2.2.0]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.3...v2.2.0\n"
    )
    mixed_rc_and_stable_cl = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.2.0-rc1] - 2026-12-10\n\n"
        "## [2.2.0] - 2026-12-10\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.2.0-rc1...HEAD\n"
        "[2.2.0-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.3...v2.2.0-rc1\n"
    )

    assert _run_awk(valid_rc_cl, "2.2.0-rc1") == "5"
    assert _run_awk(decoy_regex_cl, "2.2.0-rc1") == ""
    assert _run_awk(stable_on_rc_cl, "2.2.0-rc1") == ""

    # Preserve F-033 in check_changelog_parity: accept valid -rc1, reject decoy and stable 2.2.0 on -rc1
    assert crd.check_changelog_parity(valid_rc_cl, "2.2.0-rc1") == []
    assert crd.check_changelog_parity(decoy_regex_cl, "2.2.0-rc1") != []
    assert crd.check_changelog_parity(stable_on_rc_cl, "2.2.0-rc1") != []
    mixed_issues = crd.check_changelog_parity(mixed_rc_and_stable_cl, "2.2.0-rc1")
    assert any("stable heading '## [2.2.0]'" in msg for msg in mixed_issues)

    # PEP 440 wheel conversion & .dockerignore Gate 3 on 2.2.0-rc1
    assert crd._to_pep440_wheel_version("2.2.0-rc1") == "2.2.0rc1"
    assert crd._to_pep440_wheel_version("2.2.0-alpha1") == "2.2.0a1"
    assert crd._to_pep440_wheel_version("2.2.0-beta2") == "2.2.0b2"
    assert crd._to_pep440_wheel_version("2.2.0") == "2.2.0"

    dockerignore_lines = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert crd.is_dockerignored("wheelhouse/vulnparse_pin-2.2.0rc1-py3-none-any.whl", dockerignore_lines) is False
    gate3_issues = [
        i for i in crd._check_gate3_and_4_ignores_and_modes(REPO_ROOT, "2.2.0-rc1") if i.startswith("Gate 3:")
    ]
    assert gate3_issues == []

    # RPM version parity on RC tag
    assert blp.rpm_version_for_semver("2.2.0-rc1") == "2.2.0~rc1"
    assert "-" not in blp.rpm_version_for_semver("2.2.0-rc1")


# ---------------------------------------------------------------------------
# V22-014: MCP handle_raw_bytes and GUI HTTP POST /api/rpc reject NaN/Infinity
# ---------------------------------------------------------------------------


def test_v22_014_mcp_gui_json_rejects_nan_and_infinity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vulnparse_pin.mcp.server import VppMcpServer
    from vulnparse_pin.mcp.tools import McpServerConfig
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server

    db_path = tmp_path / "v22_014.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_minimal_run(db, "run-014")

    mcp_server = VppMcpServer(McpServerConfig(db_path=db_path, workspace_root=tmp_path))
    mcp_calls: List[str] = []
    monkeypatch.setattr(mcp_server.dispatcher, "call_tool", lambda name, _a=None: mcp_calls.append(name))

    for bad_mcp in (
        b'{"cvss": NaN}',
        b'{"target_epss": Infinity}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vpp_run_overview","arguments":{"cvss": NaN}}}',
        b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vpp_run_overview","arguments":{"target_epss": Infinity}}}',
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vpp_run_overview","arguments":{"target_epss": -Infinity}}}',
    ):
        resp_bytes = mcp_server.handle_raw_bytes(bad_mcp)
        assert resp_bytes is not None
        resp_obj = json.loads(resp_bytes.decode("utf-8"))
        assert resp_obj["error"]["code"] == -32700
    assert mcp_calls == []

    gui_srv = create_gui_http_server(
        GuiServerConfig(db_path=db_path, workspace_root=tmp_path),
        host="127.0.0.1",
        port=0,
    )
    gui_dispatches: List[str] = []
    real_dispatch = gui_srv.gui_app.dispatch

    def _spy_dispatch(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        gui_dispatches.append(method)
        return real_dispatch(method, params)

    monkeypatch.setattr(gui_srv.gui_app, "dispatch", _spy_dispatch)

    with _serve_in_thread(gui_srv):
        port = gui_srv.server_port
        csrf = gui_srv.csrf_token
        for bad_body in (
            b'{"cvss": NaN}',
            b'{"target_epss": Infinity}',
            b'{"method":"gui_list_runs","params":{"cvss": NaN}}',
            b'{"method":"gui_list_runs","params":{"target_epss": Infinity}}',
            b'{"method":"gui_list_runs","params":{"target_epss": -Infinity}}',
        ):
            req = (
                f"POST /api/rpc HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"X-VPP-CSRF: {csrf}\r\n"
                f"Content-Length: {len(bad_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + bad_body
            raw = _raw_http_exchange(port, req)
            _, status, _, resp_body = _parse_raw_http_response(raw)
            assert status == 400
            err_obj = json.loads(resp_body.decode("utf-8"))
            assert err_obj["ok"] is False
            assert "non-finite" in err_obj["error"].lower()
        assert gui_dispatches == []


# ---------------------------------------------------------------------------
# V22-015: Ledger flush preserves existing ledger_events rows on insert/NaN failure
# ---------------------------------------------------------------------------


def test_v22_015_ledger_flush_preserves_rows_on_insert_failure() -> None:
    from vulnparse_pin.app.output import _flush_ledger_events_to_db
    from vulnparse_pin.cli.commands import _flush_ledger_to_db
    from vulnparse_pin.core.classes.execution_manifest import (
        DecisionLedgerEntry,
        DecisionLedgerSnapshot,
        DecisionWhy,
        LedgerService,
    )
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import insert_ledger_events

    with VppDatabase(":memory:") as db:
        _seed_minimal_run(db, "run-ledger-keep")
        seeded = [
            {
                "seq": 1,
                "ts": "2026-10-01T00:00:00Z",
                "component": "Scoring",
                "event_type": "SCORE_INIT",
                "subject_ref": "run:run-ledger-keep",
                "why": {"reason_code": "OK", "reason_text": "initial"},
                "evidence_digest": "sha256:ev1",
                "prev_hash": "sha256:000",
                "entry_hash": "sha256:h1",
            },
            {
                "seq": 2,
                "ts": "2026-10-01T00:00:01Z",
                "component": "Triage",
                "event_type": "TRIAGE_DONE",
                "subject_ref": "run:run-ledger-keep",
                "why": {"reason_code": "OK", "reason_text": "second"},
                "evidence_digest": "sha256:ev2",
                "prev_hash": "sha256:h1",
                "entry_hash": "sha256:h2",
            },
        ]
        assert insert_ledger_events(db, "run-ledger-keep", seeded, replace_existing=True) == 2
        before_rows = db.execute(
            "SELECT seq, component, event_type, why, entry_hash FROM ledger_events WHERE run_id = 'run-ledger-keep' ORDER BY seq"
        ).fetchall()

        # 1. Poisoned NaN inside ledger entry -> ValueError, prior rows untouched via both flush helpers
        nan_factors: Any = [float("nan")]
        nan_entry = DecisionLedgerEntry(
            seq=1,
            ts="2026-10-02T00:00:00Z",
            component="Triage",
            event_type="BAD_NAN",
            subject_ref="run:run-ledger-keep",
            why=DecisionWhy(reason_code="BAD", reason_text="nan", factor_refs=nan_factors),
            evidence_digest="sha256:bad",
            prev_hash="sha256:000",
            entry_hash="sha256:bad",
        )
        nan_ledger = SimpleNamespace(
            snapshot=lambda: DecisionLedgerSnapshot(
                chain_version="1.0",
                entry_count=1,
                chain_root="sha256:bad",
                entries=[nan_entry],
            )
        )
        nan_ctx: Any = SimpleNamespace(services=SimpleNamespace(ledger=nan_ledger))

        with pytest.raises(ValueError):
            _flush_ledger_to_db(db, "run-ledger-keep", nan_ctx)
        assert (
            db.execute(
                "SELECT seq, component, event_type, why, entry_hash FROM ledger_events WHERE run_id = 'run-ledger-keep' ORDER BY seq"
            ).fetchall()
            == before_rows
        )

        with pytest.raises(ValueError):
            _flush_ledger_events_to_db(db, "run-ledger-keep", nan_ctx)
        assert (
            db.execute(
                "SELECT seq, component, event_type, why, entry_hash FROM ledger_events WHERE run_id = 'run-ledger-keep' ORDER BY seq"
            ).fetchall()
            == before_rows
        )

        # 2. Appender failure AFTER DELETE inside transaction -> ROLLBACK preserves prior rows via both helpers
        valid_ledger = LedgerService()
        valid_ledger.append_event(
            component="Scoring",
            event_type="NEW_EVENT",
            subject_ref="run:run-ledger-keep",
            reason_code="OK",
            reason_text="replacement attempt",
        )
        valid_ctx: Any = SimpleNamespace(services=SimpleNamespace(ledger=valid_ledger))

        real_conn = db._conn
        for flush_fn in (_flush_ledger_to_db, _flush_ledger_events_to_db):
            db._conn = _AppenderFaultConn(real_conn, fault_table="ledger_events", error_msg="ledger insert boom")
            try:
                with pytest.raises(RuntimeError, match="ledger insert boom"):
                    flush_fn(db, "run-ledger-keep", valid_ctx)
            finally:
                db._conn = real_conn
            assert (
                db.execute(
                    "SELECT seq, component, event_type, why, entry_hash FROM ledger_events WHERE run_id = 'run-ledger-keep' ORDER BY seq"
                ).fetchall()
                == before_rows
            )


# ---------------------------------------------------------------------------
# V22-016: Deferrals overview never drops invalidated findings past row 500
# ---------------------------------------------------------------------------


def test_v22_016_deferrals_overview_never_drops_invalidated_past_500(tmp_path: Path) -> None:
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp

    db_path = tmp_path / "v22_016.vpp.db"
    decisions_path = tmp_path / "decisions.yaml"
    decisions_path.write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-valid-bulk\n"
            "    asset_pattern: '*'\n"
            "    cve_or_rule_id: 'CVE-2025-*'\n"
            "    status: deferred\n"
            "    rationale: Bulk valid deferrals\n"
            "    owner: secops\n"
            "    expires_at: '2030-01-01'\n"
            "    assumptions:\n"
            "      in_kev: false\n"
            "  - id: dec-inv-tail\n"
            "    asset_pattern: '*'\n"
            "    cve_or_rule_id: 'CVE-2026-*'\n"
            "    status: deferred\n"
            "    rationale: Tail invalidated deferrals past row 500\n"
            "    owner: secops\n"
            "    expires_at: '2030-01-01'\n"
            "    assumptions:\n"
            "      in_kev: false\n"
        ),
        encoding="utf-8",
    )

    run_id = "run-def-550"
    with VppDatabase(db_path) as db:
        _seed_minimal_run(db, run_id)
        _insert_asset(db, run_id, "aid-1", hostname="app-01.acme.test")

        finding_rows: List[Tuple[Any, ...]] = []
        score_rows: List[Tuple[Any, ...]] = []
        td_rows: List[Tuple[Any, ...]] = []

        # Rows #1..504: deferred_valid (P1, high score so they sort first)
        # Rows #505..550 (46 findings): deferred_invalidated (P4, low score so they sort past row 500)
        for row_num in range(1, 551):
            is_inv = row_num >= 505
            fid = f"f-nonactive-{row_num:04d}"
            cve = f"CVE-2026-{row_num:04d}" if is_inv else f"CVE-2025-{row_num:04d}"
            tier = "P4" if is_inv else "P1"
            sla = "fix on upgrade" if is_inv else "14-day"
            score = 1.0 if is_inv else round(9.5 - row_num * 0.001, 4)
            dstat = "deferred_invalidated" if is_inv else "deferred_valid"
            did = "dec-inv-tail" if is_inv else "dec-valid-bulk"
            assumed_json = (
                json.dumps({"violated_predicates": ["kev_flipped"], "reasons": ["CVE entered KEV"]})
                if is_inv
                else "{}"
            )
            finding_rows.append(
                (
                    run_id,
                    fid,
                    "aid-1",
                    "cve_threat",
                    cve,
                    json.dumps([cve]),
                    "[]",
                    "[]",
                    f"Tagged Finding {row_num}",
                    "desc",
                    "fix",
                    "out",
                    443,
                    "tcp",
                    "https",
                    None,
                    None,
                    "pkg:pypi/demo@1.0.0",
                    "high",
                    7.5,
                    None,
                    "confirmed",
                    0.95,
                    0.95,
                    "high",
                    "trivy",
                    "[]",
                    "[]",
                    False,
                    False,
                    1,
                )
            )
            score_rows.append((run_id, fid, "aid-1", "cve_threat", score, score, "High", json.dumps({"primary_cve": cve})))
            td_rows.append(
                (run_id, fid, "aid-1", "bod-26-04", tier, "OAL-1", "Act", sla, 14, dstat, did, assumed_json, "seeded", None, None, None)
            )

        with db.conn.appender("findings") as app:
            app.append_rows(finding_rows)
        with db.conn.appender("scores") as app:
            app.append_rows(score_rows)
        with db.conn.appender("triage_decisions") as app:
            app.append_rows(td_rows)

    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            run_id=run_id,
            decisions_path=decisions_path,
            workspace_root=tmp_path,
        )
    )
    res = gui_app._handle_deferrals_overview({"run_id": run_id})

    assert res["summary"]["total_tagged_findings"] == 550
    assert res["summary"]["returned_tagged_findings"] == 550
    assert res["summary"]["deferred_valid_count"] == 504
    assert res["summary"]["invalidated_count"] == 46
    assert res["summary"]["findings_truncated"] is False
    assert res["findings_truncated"] is False

    rules_by_id = {r["id"]: r for r in res["rules"]}
    assert rules_by_id["dec-valid-bulk"]["matched_findings_count"] == 504
    assert rules_by_id["dec-inv-tail"]["matched_findings_count"] == 46
    assert rules_by_id["dec-inv-tail"]["effective_statuses"] == {"deferred_invalidated": 46}
    assert res["summary"]["invalidated_count"] == rules_by_id["dec-inv-tail"]["matched_findings_count"]

    returned_inv = [f for f in res["findings"] if f["decision_status"] == "deferred_invalidated"]
    assert len(returned_inv) == 46
    expected_tail_ids = {f"f-nonactive-{n:04d}" for n in range(505, 551)}
    assert {f["finding_id"] for f in returned_inv} == expected_tail_ids
    assert all(f["violated_predicates"] == ["kev_flipped"] for f in returned_inv)


# ---------------------------------------------------------------------------
# V22-017: DecisionsRegistry rejects bool/NaN/Inf/string-bool assumptions fail-closed
# ---------------------------------------------------------------------------


def test_v22_017_decisions_registry_rejects_bool_nan_inf_assumptions() -> None:
    from vulnparse_pin.core.assets_context import DecisionsRegistry

    now_dt = datetime(2026, 6, 1, tzinfo=timezone.utc)
    bad_cases = [
        ("max_epss", True, "max_epss_invalid"),
        ("max_cvss", float("inf"), "max_cvss_invalid"),
        ("max_epss_percentile", float("nan"), "max_epss_percentile_invalid"),
        ("in_kev", "false", "in_kev_invalid"),
        ("internet_facing", "false", "internet_facing_invalid"),
    ]

    # Schema + JSON compatibility gate rejects malformed assumptions at construction time
    for key, val, _pred in bad_cases:
        with pytest.raises(ValueError):
            DecisionsRegistry(
                [
                    {
                        "id": f"dec-ctor-{key}",
                        "asset_id": "aid-1",
                        "cve_or_rule_id": "CVE-2025-9999",
                        "status": "deferred",
                        "rationale": "Should reject invalid assumption",
                        "expires_at": "2030-01-01",
                        "assumptions": {key: val},
                    }
                ]
            )

    # Direct DecisionsRegistry.evaluate defense-in-depth with adversarial trap facts
    trap_asset_ctx = {"asset_id": "aid-1", "internet_facing": True}
    trap_facts = {
        "primary_cve": "CVE-2025-9999",
        "in_kev": True,
        "internet_facing": True,
        "epss_score": 0.01,
        "epss_percentile": 0.05,
        "cvss_score": 2.0,
    }

    for key, val, expected_pred in bad_cases:
        reg = _registry_with_raw_assumptions({key: val})
        ev = reg.evaluate(trap_asset_ctx, trap_facts, now_utc=now_dt)
        assert ev.matched is True
        assert ev.status == "invalidated"
        assert (ev.status == "valid") is False
        assert expected_pred in ev.violated_predicates

    # Confirm in_kev="false" and internet_facing="false" never coerce to True or pass when actual is False
    for actual_bool in (True, False):
        reg_bool_str = _registry_with_raw_assumptions({"in_kev": "false", "internet_facing": "false"})
        ev = reg_bool_str.evaluate(
            {"asset_id": "aid-1", "internet_facing": actual_bool},
            {"primary_cve": "CVE-2025-9999", "in_kev": actual_bool, "internet_facing": actual_bool},
            now_utc=now_dt,
        )
        assert ev.matched is True
        assert ev.status == "invalidated"
        assert {"in_kev_invalid", "internet_facing_invalid"}.issubset(set(ev.violated_predicates))

    # Combined payload triggers all five invalidation predicates fail-closed
    reg_all = _registry_with_raw_assumptions(
        {
            "max_epss": True,
            "max_cvss": float("inf"),
            "max_epss_percentile": float("nan"),
            "in_kev": "false",
            "internet_facing": "false",
        }
    )
    ev_all = reg_all.evaluate(trap_asset_ctx, trap_facts, now_utc=now_dt)
    assert ev_all.matched is True
    assert ev_all.status == "invalidated"
    assert (ev_all.status == "valid") is False
    assert {
        "max_epss_invalid",
        "max_cvss_invalid",
        "max_epss_percentile_invalid",
        "in_kev_invalid",
        "internet_facing_invalid",
    }.issubset(set(ev_all.violated_predicates))


# ---------------------------------------------------------------------------
# V22-018: RC nFPM SemVer schema, RPM tilde version (zero hyphens), rehearsal contract
# ---------------------------------------------------------------------------


def test_v22_018_rc_nfpm_rpm_version_and_rehearsal_contract(tmp_path: Path) -> None:
    blp = _load_script_module("packaging/build_linux_pkg.py", "vpp_build_linux_pkg_v22_018")
    yaml_loader = YAML(typ="safe", pure=True)

    common_kwargs = {
        "arch": "amd64",
        "stage_opt_dir": tmp_path / "opt",
        "wrapper_vpp": tmp_path / "vpp",
        "wrapper_vulnparse_pin": tmp_path / "vulnparse-pin",
        "man_vpp_gz": tmp_path / "vpp.1.gz",
        "man_vulnparse_pin_gz": tmp_path / "vulnparse-pin.1.gz",
        "bash_completion": tmp_path / "vpp.bash",
        "zsh_completion": tmp_path / "_vpp",
        "fish_completion": tmp_path / "vpp.fish",
        "license_path": tmp_path / "LICENSE",
        "notice_path": tmp_path / "NOTICE",
    }

    for raw_ver in ("2.2.0-rc1", "2.2.0.rc1"):
        rendered = blp.render_nfpm_config(version=raw_ver, **common_kwargs)
        assert 'version_schema: "semver"' in rendered
        assert 'version: "2.2.0-rc1"' in rendered
        parsed = yaml_loader.load(rendered)
        assert parsed["version_schema"] == "semver"
        assert parsed["version"] == "2.2.0-rc1"
        assert parsed["release"] == "1"

        rpm_ver = blp.rpm_version_for_semver(raw_ver)
        assert rpm_ver == "2.2.0~rc1"
        assert "-" not in rpm_ver

    assert blp.rpm_version_for_semver("2.2.0") == "2.2.0"
    assert "-" not in blp.rpm_version_for_semver("2.2.0")

    # Verify release.yml runs downstream signing & formula rehearsal on all tags (including -rcN)
    # while gating external publish jobs behind is_prerelease != 'true'
    release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "Rehearse APT/RPM repo GPG signing and Homebrew formula rendering" in release_yml
    assert "--sign-rpms" in release_yml
    assert "ruby -c" in release_yml
    assert "needs.validation-gate.outputs.is_prerelease != 'true'" in release_yml
