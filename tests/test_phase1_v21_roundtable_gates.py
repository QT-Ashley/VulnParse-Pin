# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 Required Adversarial Gate Tests for SEC-01..SEC-10 and ADJ-01..ADJ-03."""

from __future__ import annotations

from contextlib import ExitStack
from importlib import resources
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import threading
import time
from typing import Any, Dict

import pytest

from vulnparse_pin.cli.args import SUBCOMMANDS, build_parser, get_args
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    make_deterministic_decision_id,
    upsert_decision,
)
from vulnparse_pin.core.passes.Remediation.remediation_pass import simulate_remediation
from vulnparse_pin.io.pfhandler import FilePathError
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.server import (
    MAX_BATCH_ITEMS,
    MAX_MESSAGE_BYTES,
    VppMcpServer,
    create_http_server,
)
from vulnparse_pin.mcp.tools import McpServerConfig, _simulate_remediation_fallback
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.reporting.renderer import _build_dossier_context, render_remediation_json
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run, query_findings_page


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _seed_workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
    db_path = tmp_path / "ws" / "vpp.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "ws" / "out"
    decisions_path = tmp_path / "ws" / "decisions.yaml"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "decisions.yaml", decisions_path)
    rc = cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--profile", "bod-26-04", "--no-ui"])
    assert rc == 0
    return db_path, out_dir, decisions_path


def _raw_http_exchange(port: int, raw_request: bytes, *, timeout: float = 3.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_request)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def test_sec01_and_adj02_http_smuggling_content_type_host_port_and_timeout(tmp_path: Path) -> None:
    db_path, _, _ = _seed_workspace(tmp_path)
    cfg = McpServerConfig(db_path=db_path, allow_write=False)
    srv = create_http_server(cfg, host="127.0.0.1", port=0)
    srv.request_timeout = 0.5
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_port

        # Transfer-Encoding rejected (501 + Connection: close)
        resp_te = _raw_http_exchange(
            port,
            (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ).encode("ascii"),
        )
        assert b"501 " in resp_te and b"Connection: close" in resp_te

        # Duplicate Host -> 400
        resp_dup_host = _raw_http_exchange(
            port,
            (
                f"GET /healthz HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Host: 127.0.0.1:{port}\r\n\r\n"
            ).encode("ascii"),
        )
        assert b"400 " in resp_dup_host

        # Duplicate Content-Length -> 400
        resp_dup_cl = _raw_http_exchange(
            port,
            (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 2\r\n"
                f"Content-Length: 2\r\n\r\n{{}}"
            ).encode("ascii"),
        )
        assert b"400 " in resp_dup_cl

        # GET /healthz with Content-Length > 0 -> 400
        resp_get_cl = _raw_http_exchange(
            port,
            (
                f"GET /healthz HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Length: 5\r\n\r\nhello"
            ).encode("ascii"),
        )
        assert b"400 " in resp_get_cl

        # POST /mcp with non-JSON Content-Type -> 415
        resp_ct = _raw_http_exchange(
            port,
            (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: 2\r\n\r\n{{}}"
            ).encode("ascii"),
        )
        assert b"415 " in resp_ct

        # Portless Host on non-80 port -> 403
        resp_portless = _raw_http_exchange(
            port,
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        assert b"403 " in resp_portless

        # Unicode digit port in Host -> 403
        resp_unicode_port = _raw_http_exchange(
            port,
            "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:²\r\n\r\n".encode("utf-8"),
        )
        assert b"403 " in resp_unicode_port

        # Stalled partial body times out cleanly (408)
        t0 = time.monotonic()
        resp_slow = _raw_http_exchange(
            port,
            (
                f"POST /mcp HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 100\r\n\r\n{{"
            ).encode("ascii"),
            timeout=2.5,
        )
        assert b"408 " in resp_slow
        assert time.monotonic() - t0 < 2.2
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)


def test_sec02_batch_cap_recursion_sanitized_errors_and_stdio_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, _, _ = _seed_workspace(tmp_path)
    srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False))

    # Batch > 64 -> -32600
    huge_batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(MAX_BATCH_ITEMS + 5)]
    resp_batch = json.loads(srv.handle_raw_bytes(json.dumps(huge_batch).encode("utf-8")).decode("utf-8"))
    assert resp_batch["error"]["code"] == -32600

    # Deep recursion -> -32700 (no crash)
    deep_json = ("[" * 2000 + "]" * 2000).encode("ascii")
    resp_deep = json.loads(srv.handle_raw_bytes(deep_json).decode("utf-8"))
    assert resp_deep["error"]["code"] == -32700

    # Internal exception (-32603) sanitized (no path/secret leaked)
    def _boom(_name: str, _args: Dict[str, Any]) -> Dict[str, Any]:
        raise KeyError("/secret/internal/path/boom.db")

    monkeypatch.setattr(srv.dispatcher, "call_tool", _boom)
    resp_err = srv.handle_message({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "vpp_run_overview"}})
    assert resp_err["error"]["code"] == -32603
    assert "/secret/internal" not in resp_err["error"]["message"]

    # Stdio Content-Type before Content-Length + duplicate Content-Length + oversized frame drain
    ping_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
    frame_ok = (
        b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n"
        + f"Content-Length: {len(ping_body)}\r\n\r\n".encode("ascii")
        + ping_body
    )
    frame_dup = (
        b"Content-Length: 10\r\n"
        b"Content-Length: 10\r\n\r\n"
    )
    frame_big = f"Content-Length: {MAX_MESSAGE_BYTES + 16}\r\n\r\n".encode("ascii") + (b"x" * (MAX_MESSAGE_BYTES + 16))
    ping2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8")
    frame_after = f"Content-Length: {len(ping2)}\r\n\r\n".encode("ascii") + ping2

    out_buf = io.BytesIO()
    srv.serve_stdio(stdin_stream=io.BytesIO(frame_ok + frame_big + frame_after), stdout_stream=out_buf)
    lines = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    assert len(lines) == 3
    assert lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert lines[1]["error"]["code"] == -32600
    assert lines[2] == {"jsonrpc": "2.0", "id": 2, "result": {}}

    # Duplicate Content-Length fails closed and terminates stdio framing (no trailing frame execution)
    dup_out_buf = io.BytesIO()
    srv.serve_stdio(stdin_stream=io.BytesIO(frame_ok + frame_dup + frame_after), stdout_stream=dup_out_buf)
    dup_lines = [json.loads(ln) for ln in dup_out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    assert len(dup_lines) == 2
    assert dup_lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert dup_lines[1]["error"]["code"] == -32600


def test_sec03_workbench_csp_origin_prototype_and_error_guards() -> None:
    doc = render_workbench_html()
    assert len(doc.encode("utf-8")) < 200_000
    assert 'http-equiv="Content-Security-Policy"' in doc
    assert "http://" not in doc and "https://" not in doc
    assert "innerHTML" not in doc
    assert "Object.create(null)" in doc
    assert "hasOwn(pendingCalls" in doc
    assert "hasVerifiedHostOrigin" in doc
    assert "RPC_TIMEOUT_MS" in doc
    assert "res.isError === true" in doc
    assert 'vLow.indexOf("url(")' in doc
    assert "Number.isFinite(rawContrib)" in doc


def test_sec04_sec05_mcp_protected_overwrite_symlinks_rollback_and_cache_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _, decisions_path = _seed_workspace(tmp_path)
    ws_dir = db_path.parent
    (ws_dir / "config.yaml").write_text("version: v2\n", encoding="utf-8")

    # SEC-05: Symlinked --decisions fails closed before allowed_roots expansion
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_dec = outside_dir / "real_decisions.yaml"
    outside_dec.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    sym_dec = ws_dir / "sym_decisions.yaml"
    sym_dec.symlink_to(outside_dec)

    with pytest.raises(ValueError, match="symlink"):
        VppMcpServer(McpServerConfig(db_path=db_path, decisions_path=sym_dec, allow_write=True))
    rc_sym = cli_main(["mcp", "--db", str(db_path), "--decisions", str(sym_dec), "--allow-write"])
    assert rc_sym == 1

    # SEC-04: vpp_export_dossier refuses overwriting protected DB, decisions.yaml, config.yaml
    rw_srv = VppMcpServer(
        McpServerConfig(
            db_path=db_path,
            decisions_path=decisions_path,
            workspace_root=ws_dir,
            allow_write=True,
        )
    )
    orig_db_size = db_path.stat().st_size
    orig_dec_text = decisions_path.read_text(encoding="utf-8")
    for protected in (db_path, decisions_path, ws_dir / "config.yaml", ws_dir / "hack.yaml"):
        res = rw_srv.dispatcher.call_tool("vpp_export_dossier", {"output_path": str(protected), "format": "dossier-md"})
        assert res["isError"] is True
    assert db_path.stat().st_size == orig_db_size
    assert decisions_path.read_text(encoding="utf-8") == orig_dec_text

    # SEC-04: Broken symlink decisions_path fails closed instead of silent skip
    dangling = ws_dir / "dangling.yaml"
    dangling.symlink_to(ws_dir / "does_not_exist.yaml")
    with pytest.raises(ValueError, match="symlink"):
        VppMcpServer(McpServerConfig(db_path=db_path, decisions_path=dangling, allow_write=False))

    # ADJ-03: Tampered SQLite cache fails closed in vpp_scan_and_diff
    cache_dir = tmp_path / "xdg_cache" / "VulnParse-Pin"
    cache_dir.mkdir(parents=True, exist_ok=True)
    bad_kev = cache_dir / "kev_cache.sqlite3"
    bad_kev.write_bytes(b"corrupted-not-signed")
    scan_copy = ws_dir / "input.nessus"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "demo.nessus", scan_copy)
    res_tamper = rw_srv.dispatcher.call_tool("vpp_scan_and_diff", {"inputs": [str(scan_copy)]})
    assert res_tamper["isError"] is True


def test_sec06_sec07_decision_ids_rollback_schema_and_nan_guards(tmp_path: Path) -> None:
    # SEC-06: Collision-resistant deterministic decision IDs
    id_a = make_deterministic_decision_id("CVE-2024-99999", "a" * 60 + "-one")
    id_b = make_deterministic_decision_id("CVE-2024-99999", "a" * 60 + "-two")
    id_ip = make_deterministic_decision_id("CVE-2024-99999", "10.0.0.1")
    id_dash = make_deterministic_decision_id("CVE-2024-99999", "10-0-0-1")
    assert len({id_a, id_b, id_ip, id_dash}) == 4
    assert id_ip == make_deterministic_decision_id("CVE-2024-99999", "10.0.0.1")

    # SEC-06: upsert_decision rejects symlink and non-list decisions
    real_dec = tmp_path / "real.yaml"
    real_dec.write_text("version: v2\ndecisions: {}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="list"):
        upsert_decision(
            real_dec,
            {"id": "dec-1", "cve_or_rule_id": "CVE-2024-1", "status": "deferred", "rationale": "ok"},
        )
    sym_dec = tmp_path / "sym.yaml"
    sym_dec.symlink_to(real_dec)
    with pytest.raises(ValueError, match="symlink"):
        upsert_decision(
            sym_dec,
            {"id": "dec-1", "cve_or_rule_id": "CVE-2024-1", "status": "deferred", "rationale": "ok"},
        )

    # SEC-07: criticality: null allowed, whitespace-only IDs rejected, eager inline_decisions validation
    matcher = AssetContextMatcher(
        {
            "version": "v2",
            "defaults": {"criticality": None},
            "rules": [{"id": "host-1", "cidrs": ["10.0.0.1/32"], "criticality": None}],
        }
    )
    assert len(matcher.rules) == 1
    with pytest.raises(ValueError):
        AssetContextMatcher({"version": "v2", "rules": [{"id": "   "}]})
    with pytest.raises(ValueError):
        AssetContextMatcher(
            {
                "version": "v2",
                "rules": [{"id": "h1", "cidrs": ["10.0.0.1/32"]}],
                "decisions": [
                    {
                        "id": "dec-bad-date",
                        "cve_or_rule_id": "CVE-2024-1",
                        "status": "deferred",
                        "rationale": "ok",
                        "expires_at": "not-a-date",
                    }
                ],
            }
        )

    # SEC-07: Case-insensitive asset_id match & NaN fails closed
    reg = DecisionsRegistry(
        [
            {
                "id": "dec-case",
                "asset_id": "Prod-Web-01",
                "cve_or_rule_id": "CVE-2024-1",
                "status": "deferred",
                "rationale": "ok",
                "assumptions": {"max_epss": 0.5},
            }
        ]
    )
    ev_nan = reg.evaluate(
        {"asset_id": "prod-web-01"},
        {"primary_cve": "CVE-2024-1", "epss_score": float("nan")},
    )
    assert ev_nan.matched is True
    assert ev_nan.status == "invalidated"
    assert "epss_invalid" in ev_nan.violated_predicates


def test_sec08_sec09_sec10_simulation_renderer_and_cli_gates(tmp_path: Path) -> None:
    db_path, _, _ = _seed_workspace(tmp_path)

    # SEC-08: Unknown run_id raises ValueError; >500 action_ids chunked cleanly
    with VppDatabase(db_path, read_only=True) as db:
        with pytest.raises(ValueError, match="does not exist"):
            simulate_remediation(db, "no-such-run", [])
        with pytest.raises(ValueError, match="does not exist"):
            _simulate_remediation_fallback(db, "no-such-run", [])
        many_ids = [f"rem-missing-{i}" for i in range(1200)]
        sim_many = simulate_remediation(db, "demo-current", many_ids)
        assert len(sim_many["unknown_action_ids"]) == 1200
        sim_fb = _simulate_remediation_fallback(db, "demo-current", many_ids)
        assert len(sim_fb["unknown_action_ids"]) == 1200

    # SEC-08: Secondary-CVE Pre-KEV finding picked up by renderer & strict JSON allow_nan=False
    with VppDatabase(db_path, read_only=False) as db:
        rows, _ = query_findings_page(db, "demo-current", limit=5)
        fid = str(rows[0]["finding_id"])
        db.execute(
            "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
            ["demo-current", fid, "CVE-2099-7777"],
        )
        db.execute(
            """
            INSERT OR REPLACE INTO enrichment_snapshots (
                run_id, cve_id, pre_kev_score, pre_kev_flag, pre_kev_reasons_json
            ) VALUES (?, ?, ?, ?, ?)
            """,
            ["demo-current", "CVE-2099-7777", 0.93, True, '["secondary_cve_breakout"]'],
        )
        ctx = _build_dossier_context(db, "demo-current")
        assert any(r["finding_id"] == fid for r in ctx["pre_kev_findings"])
        rem_json = render_remediation_json(db, "demo-current")
        assert json.loads(rem_json)["schema_version"] == "remediation.v1"

    # SEC-09: --version bypasses missing -f file; `-- scan` does not promote scan to subcommand
    with pytest.raises(SystemExit) as exc_ver:
        get_args(["-f", str(tmp_path / "missing.xml"), "--version"])
    assert exc_ver.value.code == 0
    with pytest.raises(SystemExit) as exc_sep:
        get_args(["--", "scan"])
    assert exc_sep.value.code == 2

    # SEC-10: Temp DB copy helper enforces 0o600 on POSIX
    if os.name == "posix":
        from vulnparse_pin.cli.commands import _copy_db_to_temp_for_re_enrich
        from vulnparse_pin.io.pfhandler import PermFileHandler
        import logging

        pfh = PermFileHandler(logger=logging.getLogger("test"), root_dir=tmp_path, allowed_roots=[tmp_path])
        dst_dir = tmp_path / "re_tmp"
        dst_dir.mkdir()
        copied = _copy_db_to_temp_for_re_enrich(pfh, db_path, dst_dir)
        assert stat.S_IMODE(os.lstat(copied).st_mode) == 0o600


def test_sec10_demo_tty_launch_passes_valid_pfh_bundle_and_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-10 Pass B gate: `vpp demo` in a TTY launches VppApp with valid pfh, config_bundle, and app_paths."""
    import sys
    import vulnparse_pin.ui.app as ui_mod

    captured: Dict[str, Any] = {}

    class _FakeApp:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)
            self._exception = None

        def run(self) -> None:
            captured["ran"] = True

    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(ui_mod, "VppApp", _FakeApp)

    db_path = tmp_path / "demo_tty.db"
    out_dir = tmp_path / "demo_tty_out"
    rc = cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir)])
    assert rc == 0
    assert captured.get("ran") is True
    assert captured.get("pfh") is not None
    assert captured.get("config_bundle") is not None
    assert captured.get("app_paths") is not None
    assert out_dir.resolve() in captured["pfh"].allowed_roots

