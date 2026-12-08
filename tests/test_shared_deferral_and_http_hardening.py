# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit and adversarial tests for shared deferral_tx, http_hardening, and F-030 VppApp cleanup."""

from __future__ import annotations

from contextlib import ExitStack
from datetime import date, datetime, timedelta, timezone
from http import HTTPStatus
from importlib import resources
import json
import logging
import math
import os
from pathlib import Path
import shutil
import socket
import threading
from typing import Any, Dict, List, Tuple

import pytest

from vulnparse_pin.core.assets_context import (
    DecisionsRegistry,
    make_deterministic_decision_id,
)
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.deferral_tx import (
    DEFERRAL_SNAPSHOT_TABLES,
    DeferralTxRequest,
    acquire_decisions_lock,
    execute_transactional_deferral,
    rollback_yaml_file_safely,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.server import (
    VppMcpHttpServer,
    _VppMcpHttpHandler,
    create_http_server,
)
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import _table_exists, query_findings_page, upsert_remediation_actions
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    VppGuiApp,
    VppGuiHttpServer,
    _VppGuiHttpHandler,
    create_gui_http_server,
)
from vulnparse_pin.utils.http_hardening import (
    BoundedThreadingHTTPServer,
    HardenedLocalHttpHandlerBase,
    HardenedLocalHttpServerMixin,
    HttpSecurityPolicy,
    build_http_security_policy,
    is_loopback_host,
    safe_finite_nonneg,
    validate_http_security,
)


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _raw_http_exchange(port: int, raw_bytes: bytes, *, timeout: float = 4.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_bytes)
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


def _parse_raw_http_response(raw: bytes) -> Tuple[str, int, Dict[str, str], bytes]:
    head_bytes, sep, body = raw.partition(b"\r\n\r\n")
    assert sep == b"\r\n\r\n", f"Missing HTTP header terminator: {raw!r}"
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    assert len(parts) >= 2 and parts[0].startswith("HTTP/1."), f"Invalid status line: {status_line!r}"
    status_code = int(parts[1])
    headers: Dict[str, str] = {}
    for hdr in lines[1:]:
        if ":" in hdr:
            k, v = hdr.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, status_code, headers, body


def _make_pfh(root: Path) -> PermFileHandler:
    logger = logging.getLogger("vulnparse_pin.test.shared_tx")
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


def _seed_workspace(tmp_path: Path, *, with_inline_decision: bool = False) -> Tuple[Path, Path, Path, str]:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = ws_dir / "work.vpp.db"
    out_dir = ws_dir / "demo_out"
    assets_path = ws_dir / "assets.yaml"
    decisions_path = ws_dir / "decisions.yaml"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "assets.yaml", assets_path)
        shutil.copy2(demo_dir / "decisions.yaml", decisions_path)

    rc = cli_main(
        [
            "demo",
            "--db",
            str(db_path),
            "--output-dir",
            str(out_dir),
            "--profile",
            "bod-26-04",
            "--no-ui",
        ]
    )
    assert rc == 0

    with VppDatabase(db_path, read_only=True) as db:
        rows, _ = query_findings_page(db, "demo-current", limit=50)
        assert len(rows) >= 2
        if with_inline_decision:
            inline_target = next(
                (r for r in rows if r.get("primary_cve") and r.get("primary_cve") != "CVE-2021-44228"),
                rows[1],
            )
            inline_cve = str(inline_target.get("primary_cve") or inline_target["finding_id"])
            inline_asset = str(
                inline_target.get("hostname")
                or inline_target.get("ip_address")
                or inline_target["asset_id"]
            )
            future_date = (date.today() + timedelta(days=120)).isoformat()
            assets_txt = assets_path.read_text(encoding="utf-8").rstrip()
            assets_path.write_text(
                assets_txt
                + "\ndecisions:\n"
                + "  - id: dec-inline-shared-tx\n"
                + f"    asset_pattern: \"{inline_asset}\"\n"
                + f"    cve_or_rule_id: \"{inline_cve}\"\n"
                + "    status: accepted\n"
                + "    rationale: Inline waiver from assets.yaml\n"
                + "    owner: inline-owner@acme.test\n"
                + f"    expires_at: \"{future_date}\"\n",
                encoding="utf-8",
            )

    return db_path, assets_path, decisions_path, "demo-current"


def _snapshot_db_tables(db_path: Path, run_id: str) -> Dict[str, Any]:
    with VppDatabase(db_path, read_only=True) as db:
        run_row = db.execute(
            "SELECT decisions_sha256, manifest_digest FROM runs WHERE run_id = ?",
            [run_id],
        ).fetchone()
        tables: Dict[str, List[Tuple[Any, ...]]] = {}
        for tbl in DEFERRAL_SNAPSHOT_TABLES:
            if _table_exists(db.conn, tbl):
                rows = db.execute(f"SELECT * FROM {tbl} WHERE run_id = ?", [run_id]).fetchall()
                tables[tbl] = sorted(tuple(r) for r in rows)
            else:
                tables[tbl] = []
    return {"run_row": tuple(run_row) if run_row is not None else None, "tables": tables}


def _make_entry(cve: str, asset_pattern: str, *, status: str = "deferred", rationale: str = "Valid rationale") -> Dict[str, Any]:
    future_date = (date.today() + timedelta(days=60)).isoformat()
    return {
        "id": make_deterministic_decision_id(cve, asset_pattern),
        "asset_pattern": asset_pattern,
        "cve_or_rule_id": cve,
        "status": status,
        "rationale": rationale,
        "owner": "secops@acme.test",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "expires_at": future_date,
        "assumptions": {"in_kev": False, "max_cvss": 10.0},
    }


# ------------------------------------------------------------------
# Required F-034 Gate Test
# ------------------------------------------------------------------


def test_shared_deferral_rollback_and_strict_http_base_invariants(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-034 gate: shared deferral rollback + shared strict HTTP base invariants across MCP and GUI."""
    assert issubclass(VppMcpHttpServer, BoundedThreadingHTTPServer)
    assert issubclass(VppMcpHttpServer, HardenedLocalHttpServerMixin)
    assert issubclass(VppGuiHttpServer, BoundedThreadingHTTPServer)
    assert issubclass(VppGuiHttpServer, HardenedLocalHttpServerMixin)
    assert issubclass(_VppMcpHttpHandler, HardenedLocalHttpHandlerBase)
    assert issubclass(_VppGuiHttpHandler, HardenedLocalHttpHandlerBase)

    db_path, assets_path, decisions_path, run_id = _seed_workspace(tmp_path)
    pfh = _make_pfh(db_path.parent)
    before_bytes = decisions_path.read_bytes()
    before_db = _snapshot_db_tables(db_path, run_id)
    bundle = ConfigProjector.load_packaged_default_bundle()
    from vulnparse_pin.core.apppaths import AppPaths

    paths = AppPaths.resolve(portable=True)

    def _boom_append(*_args: Any, **_kwargs: Any) -> int:
        raise RuntimeError("injected ledger failure for F-034 gate")

    with pytest.raises(RuntimeError, match="injected ledger failure for F-034 gate"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_path,
                entry=_make_entry("CVE-2021-44228", "198.51.100.77"),
                decisions_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id=run_id,
                bundle=bundle,
                paths=paths,
                ledger_component="Gate",
                ledger_event_type="GATE_DEFERRAL_TEST",
                ledger_append_fn=_boom_append,
            )
        )

    assert decisions_path.read_bytes() == before_bytes
    assert _snapshot_db_tables(db_path, run_id) == before_db

    # Both MCP and GUI HTTP servers must enforce pre-dispatch security and custom banner via shared base
    secret = "f034-shared-http-base-gate-token-2026"
    monkeypatch.setenv("VPP_F034_GATE_TOKEN", secret)
    mcp_srv = create_http_server(
        McpServerConfig(db_path=db_path, allow_write=False, workspace_root=db_path.parent),
        host="127.0.0.1",
        port=0,
        auth_token_env="VPP_F034_GATE_TOKEN",
    )
    gui_srv = create_gui_http_server(
        GuiServerConfig(
            db_path=db_path,
            allow_write=False,
            assets_path=assets_path,
            decisions_path=decisions_path,
            workspace_root=db_path.parent,
        ),
        host="127.0.0.1",
        port=0,
        auth_token_env="VPP_F034_GATE_TOKEN",
    )
    t_mcp = threading.Thread(target=mcp_srv.serve_forever, daemon=True)
    t_gui = threading.Thread(target=gui_srv.serve_forever, daemon=True)
    t_mcp.start()
    t_gui.start()
    try:
        for kind, port in (("mcp", mcp_srv.server_port), ("gui", gui_srv.server_port)):
            raw = _raw_http_exchange(
                port,
                f"TRACE /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            _, status, hdrs, body = _parse_raw_http_response(raw)
            assert status == 401
            assert hdrs.get("server") == "VulnParse-Pin"
            assert hdrs.get("cache-control") == "no-store"
            assert hdrs.get("x-content-type-options") == "nosniff"
            assert hdrs.get("x-frame-options") == "DENY"
            parsed = json.loads(body.decode("utf-8"))
            assert "error" in parsed
            assert (parsed.get("ok") is False) if kind == "gui" else ("ok" not in parsed)
    finally:
        mcp_srv.shutdown()
        mcp_srv.server_close()
        gui_srv.shutdown()
        gui_srv.server_close()
        t_mcp.join(timeout=3)
        t_gui.join(timeout=3)


# ------------------------------------------------------------------
# Pillar 1: Ergonomics (Diagnostics, Custom Hooks, Loopback Defaults)
# ------------------------------------------------------------------


def test_pillar1_http_hardening_ergonomics_loopback_defaults_and_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for host in ("127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST", "127.0.0.42"):
        assert is_loopback_host(host) is True
        assert validate_http_security(host=host, port=0, auth_token_env=None) is None

    for non_loop in ("0.0.0.0", "192.0.2.10", "::", "example.com"):
        assert is_loopback_host(non_loop) is False

    with pytest.raises(ValueError, match="Invalid HTTP port"):
        validate_http_security(host="127.0.0.1", port=-1, auth_token_env=None)
    with pytest.raises(ValueError, match="Invalid HTTP port"):
        validate_http_security(host="127.0.0.1", port=70000, auth_token_env=None)
    with pytest.raises(ValueError, match="Invalid HTTP port"):
        validate_http_security(host="127.0.0.1", port=True, auth_token_env=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="must not be empty"):
        validate_http_security(host="   ", port=8765, auth_token_env=None)
    with pytest.raises(ValueError, match="Refusing non-loopback HTTP bind"):
        validate_http_security(host="0.0.0.0", port=8765, auth_token_env=None)

    monkeypatch.setenv("VPP_SHORT_TOK", "too-short")
    with pytest.raises(ValueError, match="at least 16 characters"):
        validate_http_security(host="0.0.0.0", port=8765, auth_token_env="VPP_SHORT_TOK")

    monkeypatch.delenv("VPP_UNSET_TOK", raising=False)
    with pytest.raises(ValueError, match="unset or empty"):
        validate_http_security(host="127.0.0.1", port=8765, auth_token_env="VPP_UNSET_TOK")

    monkeypatch.setenv("VPP_STRONG_TOK", "strong-non-loopback-token-2026")
    norm_host, policy = build_http_security_policy(
        host="127.0.0.1", port=0, auth_token_env="VPP_STRONG_TOK", max_body_bytes=1024
    )
    assert norm_host == "127.0.0.1"
    assert {"127.0.0.1", "::1", "localhost"}.issubset(policy.allowed_hosts)
    bound_policy = policy.with_listen_port(9999)
    assert bound_policy.listen_port == 9999
    assert bound_policy.check_host("localhost:9999") is True
    assert bound_policy.check_host("localhost:8888") is False


def test_pillar1_deferral_tx_custom_event_names_hooks_and_missing_run_diagnostic(tmp_path: Path) -> None:
    db_path, _, decisions_path, run_id = _seed_workspace(tmp_path)
    pfh = _make_pfh(db_path.parent)
    bundle = ConfigProjector.load_packaged_default_bundle()
    from vulnparse_pin.core.apppaths import AppPaths

    paths = AppPaths.resolve(portable=True)
    before_bytes = decisions_path.read_bytes()

    # Nonexistent run_id fails with clear message BEFORE touching decisions.yaml
    with pytest.raises(ValueError, match="Run 'does-not-exist' does not exist"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_path,
                entry=_make_entry("CVE-2021-44228", "198.51.100.77"),
                decisions_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id="does-not-exist",
                bundle=bundle,
                paths=paths,
            )
        )
    assert decisions_path.read_bytes() == before_bytes

    # Custom component/event/reason/evidence hooks
    res = execute_transactional_deferral(
        DeferralTxRequest(
            decisions_path=decisions_path,
            entry=_make_entry("CVE-2021-44228", "198.51.100.77", status="mitigated"),
            decisions_pfh=pfh,
            db_opener=lambda: VppDatabase(db_path, read_only=False),
            requested_run_id=run_id,
            bundle=bundle,
            paths=paths,
            ledger_component="CustomGov",
            ledger_event_type="CUSTOM_DEFERRAL_RECORDED",
            ledger_reason_text=lambda s: f"Custom hook recorded {s['id']}",
            ledger_evidence_builder=lambda s, sha: {"decision_id": s["id"], "custom_sha": sha},
        )
    )
    assert res.run_id == run_id
    assert res.ledger_event_type == "CUSTOM_DEFERRAL_RECORDED"
    assert res.ledger_events_appended >= 1
    assert res.decisions_sha256.startswith("sha256:")
    reg_after = DecisionsRegistry.from_file(decisions_path, pfh=pfh)
    assert any(e.id == res.decision["id"] and e.status == "mitigated" for e in reg_after.entries)
    with VppDatabase(db_path, read_only=True) as db:
        ev_rows = db.execute(
            "SELECT component, event_type FROM ledger_events WHERE run_id = ? ORDER BY seq ASC",
            [run_id],
        ).fetchall()
    assert ("CustomGov", "CUSTOM_DEFERRAL_RECORDED") in ev_rows


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ------------------------------------------------------------------


def test_pillar2_http_hardening_payload_bounds_head_and_503_concurrency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered_slow = threading.Event()
    release_slow = threading.Event()

    class _TestHandler(HardenedLocalHttpHandlerBase):
        def do_GET(self) -> None:
            if not getattr(self, "_security_checked", False) and not self._enforce_security():
                return
            if not self._reject_body_headers_on_bodyless():
                return
            if self.path == "/slow":
                entered_slow.set()
                release_slow.wait(timeout=5.0)
                self._send_json_obj(int(HTTPStatus.OK), {"slow": True})
                return
            self._send_json_obj(int(HTTPStatus.OK), {"ok": True})

        def do_POST(self) -> None:
            if not getattr(self, "_security_checked", False) and not self._enforce_security():
                return
            if not self._require_json_content_type():
                return
            body = self._read_bounded_body()
            if body is None:
                return
            self._send_json_obj(int(HTTPStatus.OK), {"size": len(body)})

    policy = HttpSecurityPolicy(
        bind_host="127.0.0.1",
        listen_port=0,
        allowed_hosts={"127.0.0.1", "localhost"},
        expected_token=None,
        max_body_bytes=64,
    )
    srv = BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        _TestHandler,
        policy,
        max_concurrency=1,
        request_timeout=5.0,
    )
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    try:
        port = srv.server_port

        # 1. Empty POST body (Content-Length: 0) succeeds
        raw_empty = _raw_http_exchange(
            port,
            (
                f"POST /echo HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        _, st_empty, _, body_empty = _parse_raw_http_response(raw_empty)
        assert st_empty == 200
        assert json.loads(body_empty.decode("utf-8")) == {"size": 0}

        # 2. Exact max_body_bytes (64) succeeds; max_body_bytes + 1 (65) -> 413 JSON
        exact_payload = b"{" + b" " * 62 + b"}"
        assert len(exact_payload) == 64
        raw_max = _raw_http_exchange(
            port,
            (
                f"POST /echo HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 64\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            + exact_payload,
        )
        _, st_max, _, body_max = _parse_raw_http_response(raw_max)
        assert st_max == 200 and json.loads(body_max.decode("utf-8")) == {"size": 64}

        raw_over = _raw_http_exchange(
            port,
            (
                f"POST /echo HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 65\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        _, st_over, hdrs_over, body_over = _parse_raw_http_response(raw_over)
        assert st_over == 413
        assert hdrs_over.get("server") == "VulnParse-Pin"
        assert "exceeds 64 byte limit" in json.loads(body_over.decode("utf-8"))["error"]

        # 3. HEAD returns empty body with accurate non-zero Content-Length
        raw_head = _raw_http_exchange(
            port,
            f"HEAD /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        _, st_head, hdrs_head, body_head = _parse_raw_http_response(raw_head)
        assert st_head == 405
        assert hdrs_head.get("allow") == "GET, POST"
        assert body_head == b""
        expected_405 = json.dumps({"error": "Method not allowed"}, separators=(",", ":")).encode("utf-8")
        assert int(hdrs_head["content-length"]) == len(expected_405)

        # 4. Concurrency semaphore exhaustion returns immediate hardened 503 JSON and recovers after release
        slow_holder: List[bytes] = []

        def _hold_slot() -> None:
            slow_holder.append(
                _raw_http_exchange(
                    port,
                    f"GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
                    timeout=6.0,
                )
            )

        t_slow = threading.Thread(target=_hold_slot, daemon=True)
        t_slow.start()
        assert entered_slow.wait(timeout=3.0)

        raw_503 = _raw_http_exchange(
            port,
            f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        _, st_503, hdrs_503, body_503 = _parse_raw_http_response(raw_503)
        assert st_503 == 503
        assert hdrs_503.get("server") == "VulnParse-Pin"
        assert hdrs_503.get("cache-control") == "no-store"
        assert hdrs_503.get("x-content-type-options") == "nosniff"
        assert hdrs_503.get("x-frame-options") == "DENY"
        assert json.loads(body_503.decode("utf-8")) == {"error": "Server busy: concurrency limit reached."}

        release_slow.set()
        t_slow.join(timeout=4.0)
        assert slow_holder and _parse_raw_http_response(slow_holder[0])[1] == 200

        # Semaphore permit recovered cleanly
        raw_after = _raw_http_exchange(
            port,
            f"GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert _parse_raw_http_response(raw_after)[1] == 200
    finally:
        release_slow.set()
        srv.shutdown()
        srv.server_close()
        t_srv.join(timeout=3)

    # 5. Live TCP concurrency exhaustion on real VppGuiHttpServer (max_concurrency=1) emits GUI 503 envelope
    db_path, assets_path, decisions_path, _ = _seed_workspace(tmp_path)
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            allow_write=False,
            assets_path=assets_path,
            decisions_path=decisions_path,
            workspace_root=db_path.parent,
        )
    )
    gui_entered = threading.Event()
    gui_release = threading.Event()
    orig_dispatch = gui_app.dispatch

    def _gated_dispatch(method: str, params: Any = None) -> Dict[str, Any]:
        gui_entered.set()
        gui_release.wait(timeout=5.0)
        return orig_dispatch(method, params)

    monkeypatch.setattr(gui_app, "dispatch", _gated_dispatch)
    _, gui_pol = build_http_security_policy(host="127.0.0.1", port=0, auth_token_env=None)
    gui_srv = VppGuiHttpServer(("127.0.0.1", 0), gui_app, gui_pol, max_concurrency=1, request_timeout=5.0)
    t_gui = threading.Thread(target=gui_srv.serve_forever, daemon=True)
    t_gui.start()
    try:
        gp = gui_srv.server_port
        rpc_body = json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8")
        gui_holder: List[bytes] = []

        def _hold_gui_slot() -> None:
            gui_holder.append(
                _raw_http_exchange(
                    gp,
                    (
                        f"POST /api/rpc HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{gp}\r\n"
                        f"Content-Type: application/json\r\n"
                        f"X-VPP-CSRF: {gui_srv.csrf_token}\r\n"
                        f"Content-Length: {len(rpc_body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + rpc_body,
                    timeout=6.0,
                )
            )

        t_hold = threading.Thread(target=_hold_gui_slot, daemon=True)
        t_hold.start()
        assert gui_entered.wait(timeout=3.0)

        raw_gb = _raw_http_exchange(
            gp,
            f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{gp}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        _, st_gb, hdrs_gb, body_gb = _parse_raw_http_response(raw_gb)
        assert st_gb == 503
        assert hdrs_gb.get("server") == "VulnParse-Pin"
        assert hdrs_gb.get("cache-control") == "no-store"
        assert hdrs_gb.get("x-content-type-options") == "nosniff"
        assert hdrs_gb.get("x-frame-options") == "DENY"
        assert hdrs_gb.get("referrer-policy") == "no-referrer"
        assert json.loads(body_gb.decode("utf-8")) == {
            "ok": False,
            "error": "Server busy: concurrency limit reached.",
        }

        gui_release.set()
        t_hold.join(timeout=4.0)
        assert gui_holder and _parse_raw_http_response(gui_holder[0])[1] == 200

        # Permit released cleanly
        raw_gb_ok = _raw_http_exchange(
            gp,
            f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{gp}\r\nConnection: close\r\n\r\n".encode("ascii"),
        )
        assert _parse_raw_http_response(raw_gb_ok)[1] == 200
    finally:
        gui_release.set()
        gui_srv.shutdown()
        gui_srv.server_close()
        t_gui.join(timeout=3)

    # 6. Invalid max_concurrency / request_timeout rejected fail-closed
    with pytest.raises(ValueError, match="Invalid max_concurrency"):
        BoundedThreadingHTTPServer(("127.0.0.1", 0), _TestHandler, policy, max_concurrency=0)
    with pytest.raises(ValueError, match="Invalid request_timeout"):
        BoundedThreadingHTTPServer(("127.0.0.1", 0), _TestHandler, policy, request_timeout=float("nan"))


def test_pillar2_deferral_tx_mid_pass_rollback_upsert_scope_and_double_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import vulnparse_pin.core.deferral_tx as tx_mod
    from vulnparse_pin.core.apppaths import AppPaths

    db_path, _, decisions_path, run_id = _seed_workspace(tmp_path)
    pfh = _make_pfh(db_path.parent)
    bundle = ConfigProjector.load_packaged_default_bundle()
    paths = AppPaths.resolve(portable=True)

    # 1. Mid-pass RemediationPass failure rolls back BOTH decisions.yaml AND DuckDB
    before_bytes = decisions_path.read_bytes()
    before_db = _snapshot_db_tables(db_path, run_id)

    class _BoomRemediation:
        def run(self, _ctx: Any) -> Any:
            raise RuntimeError("mid-pass remediation boom")

    with pytest.raises(RuntimeError, match="mid-pass remediation boom"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_path,
                entry=_make_entry("CVE-2021-44228", "198.51.100.77"),
                decisions_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id=run_id,
                bundle=bundle,
                paths=paths,
                remediation_pass_cls=_BoomRemediation,
            )
        )
    assert decisions_path.read_bytes() == before_bytes
    assert _snapshot_db_tables(db_path, run_id) == before_db

    # 2. Failure INSIDE upsert_decision after mutating decisions.yaml rolls back cleanly (was outside try in mcp/tools.py)
    def _dirty_failing_upsert(path: Path, entry: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        Path(path).write_text("version: v2\ndecisions: []\n# corrupted partial write\n", encoding="utf-8")
        raise ValueError("upsert failed after partial write")

    with pytest.raises(ValueError, match="upsert failed after partial write"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_path,
                entry=_make_entry("CVE-2021-44228", "198.51.100.77"),
                decisions_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id=run_id,
                bundle=bundle,
                paths=paths,
                upsert_fn=_dirty_failing_upsert,
            )
        )
    assert decisions_path.read_bytes() == before_bytes
    assert _snapshot_db_tables(db_path, run_id) == before_db

    # 3. Double failure (original pass error + rollback error) MUST raise RuntimeError chaining original error
    def _boom_yaml_rb(*_a: Any, **_kw: Any) -> None:
        raise OSError("disk full during YAML rollback")

    with monkeypatch.context() as mp:
        mp.setattr(tx_mod, "rollback_yaml_file_safely", _boom_yaml_rb)
        with pytest.raises(RuntimeError, match="rollback encountered error") as exc_info:
            execute_transactional_deferral(
                DeferralTxRequest(
                    decisions_path=decisions_path,
                    entry=_make_entry("CVE-2021-44228", "198.51.100.77"),
                    decisions_pfh=pfh,
                    db_opener=lambda: VppDatabase(db_path, read_only=False),
                    requested_run_id=run_id,
                    bundle=bundle,
                    paths=paths,
                    remediation_pass_cls=_BoomRemediation,
                )
            )
        assert isinstance(exc_info.value.__cause__, RuntimeError)
        assert "mid-pass remediation boom" in str(exc_info.value.__cause__)
        assert "disk full during YAML rollback" in str(exc_info.value)

    # Restore decisions.yaml so subsequent checks have clean file
    decisions_path.write_bytes(before_bytes)

    # 4. Newly created decisions.yaml is safely unlinked on failure when file did not exist before
    new_decisions = db_path.parent / "fresh_decisions.yaml"
    assert not new_decisions.exists()
    with pytest.raises(RuntimeError, match="mid-pass remediation boom"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=new_decisions,
                entry=_make_entry("CVE-2021-44228", "198.51.100.77"),
                decisions_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id=run_id,
                bundle=bundle,
                paths=paths,
                remediation_pass_cls=_BoomRemediation,
            )
        )
    assert not new_decisions.exists()


@pytest.mark.asyncio
async def test_pillar2_tui_set_unavailable_state_clears_remediation_table_and_state(tmp_path: Path) -> None:
    """F-030: VppApp._set_unavailable_state clears #remediation-table, remediation_actions, and selected_remediation_ids."""
    from textual.widgets import DataTable, Static

    from vulnparse_pin.ui.app import VppApp

    db_path, _, decisions_path, run_id = _seed_workspace(tmp_path)
    with VppDatabase(db_path, read_only=False) as db:
        rows, _ = query_findings_page(db, run_id, limit=5)
        upsert_remediation_actions(
            db,
            run_id,
            [
                {
                    "action_id": "rem-f030-1",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:pypi/demo",
                    "title": "Upgrade demo package",
                    "summary": "Fix top finding",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 1,
                    "p1_count": 1,
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 9.5,
                    "cumulative_risk_share": 1.0,
                    "metadata": {},
                }
            ],
            [{"action_id": "rem-f030-1", "finding_id": str(rows[0]["finding_id"]), "is_primary_action": True}],
        )

    app = VppApp(
        db_path=db_path,
        run_id=run_id,
        decisions_path=decisions_path,
        output_dir=tmp_path / "out",
    )
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        rem_table = app.query_one("#remediation-table", DataTable)
        assert len(app.remediation_actions) >= 1
        assert rem_table.row_count >= 1
        app.selected_remediation_ids.add("rem-f030-1")
        app.remediation_sim_result = {"risk_reduced": 9.5}

        # Simulate workspace becoming unavailable (e.g., DB deleted/corrupted)
        db_path.unlink()
        app._reload_all()
        await pilot.pause()

        assert app.remediation_actions == []
        assert app.selected_remediation_ids == set()
        assert app.remediation_sim_result is None
        assert rem_table.row_count == 0
        assert "No workspace loaded." in str(app.query_one("#remediation-sim-banner", Static).render())

    # Also verify _set_unavailable_state safely tolerates missing/unmounted #remediation-table
    class _DummyWidget:
        def update(self, _v: Any) -> None:
            return None

        def clear(self) -> None:
            return None

    unmounted_app = VppApp(db_path=tmp_path / "missing.vpp.db")
    unmounted_app.remediation_actions = [{"action_id": "stale-1"}]
    unmounted_app.selected_remediation_ids = {"stale-1"}
    unmounted_app.remediation_sim_result = {"risk_reduced": 1.0}

    def _partial_query_one(selector: str, *_args: Any, **_kwargs: Any) -> Any:
        if selector in ("#remediation-table", "#remediation-sim-banner"):
            raise LookupError("not mounted")
        return _DummyWidget()

    unmounted_app.query_one = _partial_query_one  # type: ignore[method-assign]
    unmounted_app._set_unavailable_state("Unavailable", "Missing DB")
    assert unmounted_app.remediation_actions == []
    assert unmounted_app.selected_remediation_ids == set()
    assert unmounted_app.remediation_sim_result is None


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries
# ------------------------------------------------------------------


def test_pillar3_mcp_monkeypatch_hook_inline_assets_and_shared_envelopes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import vulnparse_pin.mcp.tools as tools_mod
    import vulnparse_pin.ui.gui_server as gui_mod

    # 1. Shared safe_finite_nonneg identity across MCP and GUI
    assert tools_mod._safe_finite_nonneg is safe_finite_nonneg
    assert gui_mod._safe_finite_nonneg is safe_finite_nonneg

    db_path, assets_path, decisions_path, run_id = _seed_workspace(tmp_path, with_inline_decision=True)
    future_date = (date.today() + timedelta(days=90)).isoformat()

    # 2. monkeypatch on tools_mod._append_rechained_ledger_events_to_db still intercepts MCP deferrals
    mcp_cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )
    dispatcher = McpToolDispatcher(mcp_cfg)
    before_bytes = decisions_path.read_bytes()
    before_db = _snapshot_db_tables(db_path, run_id)

    def _boom_mcp_ledger(*_a: Any, **_kw: Any) -> int:
        raise RuntimeError("monkeypatched MCP ledger boom")

    with monkeypatch.context() as mp:
        mp.setattr(tools_mod, "_append_rechained_ledger_events_to_db", _boom_mcp_ledger)
        err_res = dispatcher.call_tool(
            "vpp_propose_deferral",
            {
                "run_id": run_id,
                "asset_pattern": "198.51.100.77",
                "cve_or_rule_id": "CVE-2021-44228",
                "status": "deferred",
                "rationale": "Must intercept and roll back",
                "owner": "secops@acme.test",
                "expires_at": future_date,
                "assumptions": {"in_kev": False},
            },
        )
    assert err_res["isError"] is True
    assert "monkeypatched MCP ledger boom" in err_res["structuredContent"]["error"]
    assert decisions_path.read_bytes() == before_bytes
    assert _snapshot_db_tables(db_path, run_id) == before_db

    # 3. Successful MCP deferral preserves inline assets.yaml waiver in DuckDB triage_decisions
    ok_mcp = dispatcher.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": run_id,
            "asset_pattern": "198.51.100.77",
            "cve_or_rule_id": "CVE-2021-44228",
            "status": "mitigated",
            "rationale": "Compensating runtime filter",
            "owner": "secops@acme.test",
            "expires_at": future_date,
            "assumptions": {"in_kev": True, "max_cvss": 10.0},
        },
    )
    assert ok_mcp["isError"] is False, ok_mcp
    assert ok_mcp["structuredContent"]["ledger_event_type"] == "MCP_DEFERRAL_PROPOSED"
    with VppDatabase(db_path, read_only=True) as db:
        decision_ids = {
            str(r[0])
            for r in db.execute(
                "SELECT DISTINCT decision_id FROM triage_decisions WHERE run_id = ? AND decision_id IS NOT NULL",
                [run_id],
            ).fetchall()
        }
    assert "dec-inline-shared-tx" in decision_ids

    # 4. GUI deferral ALSO preserves inline assets.yaml waiver and emits GUI_DEFERRAL_RECORDED
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            run_id=run_id,
            allow_write=True,
            assets_path=assets_path,
            decisions_path=decisions_path,
            workspace_root=db_path.parent,
        )
    )
    ok_gui = gui_app.dispatch(
        "gui_propose_deferral",
        {
            "run_id": run_id,
            "asset_pattern": "edge-api.acme.test",
            "cve_or_rule_id": "CVE-2024-88888",
            "status": "deferred",
            "rationale": "Scheduled patch window",
            "owner": "gui-ops@acme.test",
            "expires_at": future_date,
            "assumptions": {"in_kev": False},
        },
    )
    assert ok_gui["ledger_event_type"] == "GUI_DEFERRAL_RECORDED"
    assert ok_gui["ledger_events_appended"] >= 1
    with VppDatabase(db_path, read_only=True) as db:
        decision_ids_gui = {
            str(r[0])
            for r in db.execute(
                "SELECT DISTINCT decision_id FROM triage_decisions WHERE run_id = ? AND decision_id IS NOT NULL",
                [run_id],
            ).fetchall()
        }
    assert "dec-inline-shared-tx" in decision_ids_gui


# ------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests
# ------------------------------------------------------------------


def test_pillar4_adversarial_symlink_decisions_lockfile_and_rollback_swap(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True)
    victim = outside_dir / "victim.yaml"
    victim.write_text("DO_NOT_TOUCH: true\n", encoding="utf-8")
    pfh = _make_pfh(ws_dir)

    # 1. Symlinked decisions.yaml rejected fail-closed BEFORE mutation
    sym_decisions = ws_dir / "decisions.yaml"
    sym_decisions.symlink_to(victim)
    with pytest.raises((FilePathError, ValueError)):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=sym_decisions,
                entry=_make_entry("CVE-2024-11111", "host-1"),
                decisions_pfh=pfh,
            )
        )
    assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH: true\n"
    sym_decisions.unlink()

    # 2. Symlinked .decisions.yaml.lock rejected fail-closed BEFORE mutation
    real_decisions = ws_dir / "decisions.yaml"
    sym_lock = ws_dir / ".decisions.yaml.lock"
    sym_lock.symlink_to(victim)
    with pytest.raises((FilePathError, ValueError, OSError)):
        with acquire_decisions_lock(real_decisions, pfh=pfh):
            raise AssertionError("Should never enter locked context on symlink lockfile")
    assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH: true\n"
    assert not real_decisions.exists()
    sym_lock.unlink()

    # 3. Rollback symlink swap (existed_before=False) MUST fail closed via os.lstat and NOT unlink symlink or victim
    swap_target = ws_dir / "swapped_decisions.yaml"
    swap_target.symlink_to(victim)
    with pytest.raises((FilePathError, ValueError)):
        rollback_yaml_file_safely(
            swap_target,
            existed_before=False,
            orig_bytes=None,
            pfh=pfh,
            label="Decisions Config",
        )
    assert os.path.islink(str(swap_target))
    assert victim.read_text(encoding="utf-8") == "DO_NOT_TOUCH: true\n"

    # 4. Rollback against a directory (non-regular file) MUST fail closed and NOT remove the directory
    dir_target = ws_dir / "not_a_regular_file"
    dir_target.mkdir()
    with pytest.raises((FilePathError, ValueError)):
        rollback_yaml_file_safely(
            dir_target,
            existed_before=False,
            orig_bytes=None,
            pfh=pfh,
            label="Decisions Config",
        )
    assert dir_target.is_dir()

    # 5. NUL-byte or empty decisions path rejected fail-closed before lock acquisition
    with pytest.raises(ValueError, match="NUL bytes"):
        with acquire_decisions_lock(str(ws_dir / "bad\x00decisions.yaml"), pfh=pfh):
            raise AssertionError("Should never enter lock with NUL byte path")


def test_pillar4_adversarial_http_verbs_duplicates_smuggling_and_safe_finite_nonneg(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Adversarial safe_finite_nonneg inputs
    for bad in (
        True,
        False,
        None,
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.0001,
        -99,
        "nan",
        "NaN",
        "inf",
        "-inf",
        "-1.5",
        "not-a-number",
        object(),
    ):
        assert safe_finite_nonneg(bad) == 0.0
        assert safe_finite_nonneg(bad, default=2.5) == 2.5

    assert safe_finite_nonneg(-0.0) == 0.0
    assert math.copysign(1.0, safe_finite_nonneg(-0.0)) > 0
    assert safe_finite_nonneg(0) == 0.0
    assert safe_finite_nonneg("7.25") == 7.25
    assert safe_finite_nonneg(9.8) == 9.8
    for bad_default in (True, float("nan"), float("inf"), -1.0):
        with pytest.raises(ValueError, match="default must be a finite non-negative number"):
            safe_finite_nonneg(1.0, default=bad_default)  # type: ignore[arg-type]

    # RFC 6454 Origin hardening rejects userinfo, paths, queries, fragments
    strict_pol = HttpSecurityPolicy(
        bind_host="127.0.0.1",
        listen_port=8765,
        allowed_hosts={"127.0.0.1", "localhost"},
        expected_token=None,
    )
    assert strict_pol.check_origin("http://127.0.0.1:8765") is True
    for bad_origin in (
        "http://user:pass@127.0.0.1:8765",
        "http://127.0.0.1:8765/path",
        "http://127.0.0.1:8765?q=1",
        "http://127.0.0.1:8765#frag",
        "null",
    ):
        assert strict_pol.check_origin(bad_origin) is False
    assert strict_pol.check_host("127.0.0.1:8765\t") is True  # trailing OWS stripped cleanly
    assert strict_pol.check_host("127.0.0.1 :8765") is False

    # 2. Live TCP adversarial suite across BOTH MCP and GUI HTTP servers
    db_path, assets_path, decisions_path, _ = _seed_workspace(tmp_path)
    secret = "adversarial-p4-bearer-token-2026-strong"
    monkeypatch.setenv("VPP_P4_ADV_TOKEN", secret)

    mcp_srv = create_http_server(
        McpServerConfig(db_path=db_path, allow_write=False, workspace_root=db_path.parent),
        host="127.0.0.1",
        port=0,
        auth_token_env="VPP_P4_ADV_TOKEN",
    )
    gui_srv = create_gui_http_server(
        GuiServerConfig(
            db_path=db_path,
            allow_write=False,
            assets_path=assets_path,
            decisions_path=decisions_path,
            workspace_root=db_path.parent,
        ),
        host="127.0.0.1",
        port=0,
        auth_token_env="VPP_P4_ADV_TOKEN",
    )
    t_mcp = threading.Thread(target=mcp_srv.serve_forever, daemon=True)
    t_gui = threading.Thread(target=gui_srv.serve_forever, daemon=True)
    t_mcp.start()
    t_gui.start()
    try:
        for kind, port in (("mcp", mcp_srv.server_port), ("gui", gui_srv.server_port)):
            endpoint = "/mcp" if kind == "mcp" else "/api/rpc"

            # Unsupported/custom verbs MUST reject auth/Host/Origin BEFORE 405
            for verb in ("TRACE", "PROPFIND", "OPTIONS", "PUT", "DELETE", "CUSTOMVERB"):
                raw_noauth = _raw_http_exchange(
                    port,
                    f"{verb} {endpoint} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
                )
                assert _parse_raw_http_response(raw_noauth)[1] == 401

                raw_bad_host = _raw_http_exchange(
                    port,
                    (
                        f"{verb} {endpoint} HTTP/1.1\r\n"
                        f"Host: attacker.evil:{port}\r\n"
                        f"Authorization: Bearer {secret}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii"),
                )
                assert _parse_raw_http_response(raw_bad_host)[1] == 403

                raw_bad_origin = _raw_http_exchange(
                    port,
                    (
                        f"{verb} {endpoint} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Origin: https://attacker.evil\r\n"
                        f"Authorization: Bearer {secret}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii"),
                )
                assert _parse_raw_http_response(raw_bad_origin)[1] == 403

            # Duplicate sensitive headers MUST be rejected with 400 JSON
            dup_cases = (
                (
                    f"GET /healthz HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {secret}\r\n"
                    f"Connection: close\r\n\r\n"
                ),
                (
                    f"GET /healthz HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {secret}\r\n"
                    f"Authorization: Bearer {secret}\r\n"
                    f"Connection: close\r\n\r\n"
                ),
                (
                    f"POST {endpoint} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {secret}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 2\r\n"
                    f"Content-Length: 2\r\n"
                    f"Connection: close\r\n\r\n{{}}"
                ),
                (
                    f"POST {endpoint} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {secret}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 2\r\n"
                    f"Connection: close\r\n\r\n{{}}"
                ),
            )
            for req_str in dup_cases:
                raw_dup = _raw_http_exchange(port, req_str.encode("ascii"))
                _, st_dup, hdrs_dup, body_dup = _parse_raw_http_response(raw_dup)
                assert st_dup == 400, f"{kind} expected 400 on duplicate header, got {st_dup}: {raw_dup!r}"
                assert hdrs_dup.get("server") == "VulnParse-Pin"
                assert "application/json" in hdrs_dup.get("content-type", "")
                parsed_dup = json.loads(body_dup.decode("utf-8"))
                assert "error" in parsed_dup

            # Transfer-Encoding: chunked smuggling MUST be rejected with 501 JSON
            raw_te = _raw_http_exchange(
                port,
                (
                    f"POST {endpoint} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {secret}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Content-Length: 5\r\n"
                    f"Connection: close\r\n\r\n"
                    f"0\r\n\r\n"
                ).encode("ascii"),
            )
            _, st_te, hdrs_te, body_te = _parse_raw_http_response(raw_te)
            assert st_te == 501
            assert hdrs_te.get("server") == "VulnParse-Pin"
            assert "application/json" in hdrs_te.get("content-type", "")
            assert b"BaseHTTP" not in raw_te and b"Python/" not in raw_te
            parsed_te = json.loads(body_te.decode("utf-8"))
            assert "Transfer-Encoding" in parsed_te["error"]
    finally:
        mcp_srv.shutdown()
        mcp_srv.server_close()
        gui_srv.shutdown()
        gui_srv.server_close()
        t_mcp.join(timeout=3)
        t_gui.join(timeout=3)
