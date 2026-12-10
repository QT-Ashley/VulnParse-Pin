# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1.4 remediation gate tests for MCP, GUI, TUI, Workbench, Homebrew Formula, and Drift Gate (F-027..F-029, F-031..F-033)."""

from __future__ import annotations

from contextlib import ExitStack
from datetime import date, timedelta
import importlib.util
import json
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple

import pytest

from vulnparse_pin import __version__

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _raw_http_exchange(port: int, raw_bytes: bytes, *, timeout: float = 3.0) -> bytes:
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
    assert sep == b"\r\n\r\n", f"Missing HTTP header terminator in response: {raw!r}"
    lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    assert len(parts) >= 2 and parts[0].startswith("HTTP/1."), f"Invalid HTTP status line: {status_line!r}"
    status_code = int(parts[1])
    headers: Dict[str, str] = {}
    for hdr in lines[1:]:
        if ":" in hdr:
            k, v = hdr.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, status_code, headers, body


def _seed_demo_db_in_dir(target_dir: Path) -> Tuple[Path, Path, Path, Path]:
    from importlib import resources
    from vulnparse_pin.main import main as cli_main

    target_dir.mkdir(parents=True, exist_ok=True)
    db_path = target_dir / "work.vpp.db"
    out_dir = target_dir / "demo_out"
    assets_path = target_dir / "assets.yaml"
    decisions_path = target_dir / "decisions.yaml"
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
    return db_path, assets_path, decisions_path, out_dir


# ------------------------------------------------------------------
# F-027: workspace_root confinement & cache-scoped re_enrich PFH
# ------------------------------------------------------------------


def test_workspace_root_blocks_arbitrary_and_external_db_sibling_reads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-027: workspace_root implies enforce_root_read=True and confines PFH strictly to [workspace_root]."""
    from vulnparse_pin.app.runtime_helpers import build_feed_cache_policy
    from vulnparse_pin.core.apppaths import AppPaths
    from vulnparse_pin.core.classes.dataclass import FeedSpec
    from vulnparse_pin.core.config_projector import ConfigProjector
    from vulnparse_pin.io.pfhandler import PermFileHandler
    from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher, _SilentFeedLogger
    from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp
    from vulnparse_pin.utils.feed_cache import FeedCacheManager

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))

    # Separate directories: workspace_root vs external DB dir vs external config dir vs outside dir
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(parents=True)
    ext_db_dir = tmp_path / "ext_db"
    ext_cfg_dir = tmp_path / "ext_cfg"
    ext_cfg_dir.mkdir(parents=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True)

    db_path, seeded_assets, seeded_decisions, out_dir = _seed_demo_db_in_dir(ext_db_dir)
    ext_assets = ext_cfg_dir / "assets.yaml"
    ext_decisions = ext_cfg_dir / "decisions.yaml"
    shutil.copy2(seeded_assets, ext_assets)
    shutil.copy2(seeded_decisions, ext_decisions)
    # Remove sibling YAML files in ext_db_dir except leave one explicitly later for GUI sibling test
    seeded_assets.unlink()
    seeded_decisions.unlink()

    # Copy valid RunManifest into workspace_root AND into ext_db_dir (sibling) AND outside_dir
    src_manifest = out_dir / "runmanifest.json"
    ws_manifest = ws_dir / "runmanifest.json"
    sibling_manifest = ext_db_dir / "sibling_manifest.json"
    outside_manifest = outside_dir / "outside_manifest.json"
    shutil.copy2(src_manifest, ws_manifest)
    shutil.copy2(src_manifest, sibling_manifest)
    shutil.copy2(src_manifest, outside_manifest)

    sibling_scan = ext_db_dir / "sibling_scan.sarif"
    sibling_scan.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    ext_cfg_sibling = ext_cfg_dir / "sibling_secret.json"
    ext_cfg_sibling.write_text('{"secret": "do-not-read"}', encoding="utf-8")

    # 1. MCP with workspace_root set and enforce_root_read omitted (defaults to None -> True)
    mcp_cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=ext_assets,
        decisions_path=ext_decisions,
        workspace_root=ws_dir,
        portable=True,
    )
    assert mcp_cfg.enforce_root_read is None
    dispatcher = McpToolDispatcher(mcp_cfg)
    assert dispatcher.pfh.enforce_roots_on_read is True
    assert dispatcher.pfh.allowed_roots == [ws_dir.resolve()]

    # Startup-configured DB, assets, and decisions remain fully usable
    ov_res = dispatcher.call_tool("vpp_run_overview", {})
    assert ov_res["isError"] is False, ov_res

    diff_res = dispatcher.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "demo-baseline", "target_run_id": "demo-current", "re_enrich": False},
    )
    assert diff_res["isError"] is False, diff_res

    future_date = (date.today() + timedelta(days=30)).isoformat()
    def_res = dispatcher.call_tool(
        "vpp_propose_deferral",
        {
            "run_id": "demo-current",
            "asset_pattern": "198.51.100.77",
            "cve_or_rule_id": "CVE-2021-44228",
            "status": "deferred",
            "rationale": "F-027 exact-target startup config access check",
            "owner": "secops@acme.test",
            "expires_at": future_date,
            "assumptions": {"in_kev": False},
        },
    )
    assert def_res["isError"] is False, def_res

    # Manifest inside workspace_root succeeds
    ok_verify = dispatcher.call_tool(
        "vpp_verify_manifest",
        {"manifest_path": str(ws_manifest), "verify_outputs": False},
    )
    assert ok_verify["isError"] is False, ok_verify

    # Arbitrary outside path, ext_db_dir sibling, and ext_cfg_dir sibling MUST all be blocked
    for blocked_path in (sibling_manifest, ext_cfg_sibling, outside_manifest):
        bad_verify = dispatcher.call_tool(
            "vpp_verify_manifest",
            {"manifest_path": str(blocked_path), "verify_outputs": False},
        )
        assert bad_verify["isError"] is True, f"Expected blocked read for {blocked_path}: {bad_verify}"

    bad_scan = dispatcher.call_tool(
        "vpp_scan_and_diff",
        {"inputs": [str(sibling_scan)]},
    )
    assert bad_scan["isError"] is True, f"Expected blocked scan input in ext_db_dir: {bad_scan}"

    # 2. vpp_diff_and_drift(re_enrich=True) uses cache-scoped PFH without widening self.pfh
    app_paths = AppPaths.resolve(portable=False)
    app_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    seed_cache_pfh = PermFileHandler(
        logger=_SilentFeedLogger(),
        root_dir=app_paths.cache_dir,
        allowed_roots=[app_paths.cache_dir],
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    bundle = ConfigProjector.load_packaged_default_bundle()
    fc = FeedCacheManager(
        cache_dir=app_paths.cache_dir,
        pfh=seed_cache_pfh,
        logger=_SilentFeedLogger(),
        specs={
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
        },
        policy=build_feed_cache_policy(bundle.global_config),
        nvd_feeds_dir=app_paths.nvd_feeds_dir,
    )
    fc.write_atomic(
        "kev",
        json.dumps({"catalogVersion": "2026.03.10", "dateReleased": "2026-03-10", "vulnerabilities": []}).encode("utf-8"),
        source_url="file:///offline/kev.json",
        mode="Offline-Import",
        validated=False,
        checksum_src="Local",
    )
    re_cfg = McpServerConfig(
        db_path=db_path,
        allow_write=False,
        assets_path=ext_assets,
        decisions_path=ext_decisions,
        workspace_root=ws_dir,
        portable=False,
    )
    re_dispatcher = McpToolDispatcher(re_cfg)
    re_res = re_dispatcher.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "demo-baseline", "target_run_id": "demo-current", "re_enrich": True},
    )
    assert re_res["isError"] is False, re_res
    assert re_dispatcher.pfh.allowed_roots == [ws_dir.resolve()]

    # 3. workspace_root=None keeps enforce_roots_on_read=False by default; explicit bool is honored
    no_ws_disp = McpToolDispatcher(McpServerConfig(db_path=db_path, portable=True))
    assert no_ws_disp.pfh.enforce_roots_on_read is False
    explicit_false_disp = McpToolDispatcher(
        McpServerConfig(db_path=db_path, workspace_root=ws_dir, enforce_root_read=False)
    )
    assert explicit_false_disp.pfh.enforce_roots_on_read is False
    assert explicit_false_disp.pfh.allowed_roots == [ws_dir.resolve()]

    # 4. GUI workbench enforces identical workspace_root confinement while accessing configured DB/assets/decisions
    gui_cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=False,
        assets_path=ext_assets,
        decisions_path=ext_decisions,
        workspace_root=ws_dir,
    )
    assert gui_cfg.enforce_root_read is None
    gui_app = VppGuiApp(gui_cfg)
    assert gui_app.pfh.enforce_roots_on_read is True
    assert gui_app.pfh.allowed_roots == [ws_dir.resolve()]
    assert gui_app.dispatch("gui_list_runs", {})["runs"]
    assert gui_app.dispatch("gui_assets_overview", {"run_id": "demo-current"})["assets_path"] == str(ext_assets.resolve())
    assert gui_app.dispatch("gui_deferrals_overview", {"run_id": "demo-current"})["decisions_path"] == str(ext_decisions.resolve())
    assert gui_app.dispatch("vpp_verify_manifest", {"manifest_path": str(ws_manifest), "verify_outputs": False})["verified"] is True
    with pytest.raises(ValueError):
        gui_app.dispatch("vpp_verify_manifest", {"manifest_path": str(sibling_manifest), "verify_outputs": False})
    with pytest.raises(ValueError):
        gui_app.dispatch("vpp_verify_manifest", {"manifest_path": str(outside_manifest), "verify_outputs": False})

    # Unconfigured sibling assets.yaml in external db_path.parent must NOT be implicitly read when workspace_root is set
    ext_sibling_assets = ext_db_dir / "assets.yaml"
    shutil.copy2(ext_assets, ext_sibling_assets)
    gui_no_assets = VppGuiApp(GuiServerConfig(db_path=db_path, workspace_root=ws_dir, assets_path=None))
    assets_ov = gui_no_assets.dispatch("gui_assets_overview", {"run_id": "demo-current"})
    assert assets_ov["assets_path"] is None


# ------------------------------------------------------------------
# F-028: All-verb security gating, Server banner, & JSON send_error
# ------------------------------------------------------------------


def test_mcp_and_gui_gate_all_verbs_and_malformed_requests_with_json_headers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-028: MCP and GUI HTTP servers enforce security before verb dispatch, hide Python banner, and return JSON errors."""
    from vulnparse_pin.mcp.server import create_http_server
    from vulnparse_pin.mcp.tools import McpServerConfig
    from vulnparse_pin.ui.gui_server import GuiServerConfig, create_gui_http_server

    db_path, assets_path, decisions_path, _ = _seed_demo_db_in_dir(tmp_path / "http_ws")
    secret = "phase14-f028-strong-bearer-token-2026"
    monkeypatch.setenv("VPP_F028_TEST_TOKEN", secret)

    mcp_srv = create_http_server(
        McpServerConfig(db_path=db_path, allow_write=False, workspace_root=db_path.parent),
        host="127.0.0.1",
        port=0,
        auth_token_env="VPP_F028_TEST_TOKEN",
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
        auth_token_env="VPP_F028_TEST_TOKEN",
    )
    t_mcp = threading.Thread(target=mcp_srv.serve_forever, daemon=True)
    t_gui = threading.Thread(target=gui_srv.serve_forever, daemon=True)
    t_mcp.start()
    t_gui.start()

    unsupported_verbs = (
        "OPTIONS",
        "PUT",
        "HEAD",
        "PATCH",
        "DELETE",
        "TRACE",
        "PROPFIND",
        "CONNECT",
        "BREW",
    )

    try:
        for kind, port in (("mcp", mcp_srv.server_port), ("gui", gui_srv.server_port)):
            target_path = "/mcp" if kind == "mcp" else "/api/rpc"

            for verb in unsupported_verbs:
                req_target = "127.0.0.1:443" if verb == "CONNECT" else target_path

                # 1. Missing Bearer token MUST fail with 401 BEFORE 405 verb rejection
                raw_unauth = _raw_http_exchange(
                    port,
                    f"{verb} {req_target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii"),
                )
                _, st_unauth, hdrs_unauth, body_unauth = _parse_raw_http_response(raw_unauth)
                assert st_unauth == 401, f"{kind} {verb} bypassed Bearer auth: {st_unauth} {raw_unauth!r}"
                assert hdrs_unauth.get("server") == "VulnParse-Pin"
                assert hdrs_unauth.get("www-authenticate") == "Bearer"
                assert hdrs_unauth.get("cache-control") == "no-store"
                assert hdrs_unauth.get("x-content-type-options") == "nosniff"
                assert hdrs_unauth.get("x-frame-options") == "DENY"
                assert b"BaseHTTP" not in raw_unauth and b"Python/" not in raw_unauth
                if verb == "HEAD":
                    assert body_unauth == b""
                    assert int(hdrs_unauth["content-length"]) > 0
                else:
                    parsed_unauth = json.loads(body_unauth.decode("utf-8"))
                    assert "error" in parsed_unauth
                    if kind == "gui":
                        assert parsed_unauth["ok"] is False

                # 2. Bad Host header MUST fail with 403 BEFORE 405 verb rejection
                raw_host = _raw_http_exchange(
                    port,
                    (
                        f"{verb} {req_target} HTTP/1.1\r\n"
                        f"Host: evil.attacker.test:{port}\r\n"
                        f"Authorization: Bearer {secret}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii"),
                )
                _, st_host, hdrs_host, _ = _parse_raw_http_response(raw_host)
                assert st_host == 403, f"{kind} {verb} bypassed Host gate: {st_host}"
                assert hdrs_host.get("server") == "VulnParse-Pin"

                # 3. Bad Origin header MUST fail with 403 BEFORE 405 verb rejection
                raw_origin = _raw_http_exchange(
                    port,
                    (
                        f"{verb} {req_target} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Origin: https://evil.attacker.test\r\n"
                        f"Authorization: Bearer {secret}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii"),
                )
                _, st_origin, _, _ = _parse_raw_http_response(raw_origin)
                assert st_origin == 403, f"{kind} {verb} bypassed Origin gate: {st_origin}"

                # 4. Authenticated valid security + unsupported verb -> 405 JSON + Allow + security headers
                raw_405 = _raw_http_exchange(
                    port,
                    (
                        f"{verb} {req_target} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {secret}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii"),
                )
                _, st_405, hdrs_405, body_405 = _parse_raw_http_response(raw_405)
                assert st_405 == 405, f"{kind} {verb} expected 405, got {st_405}: {raw_405!r}"
                assert hdrs_405.get("server") == "VulnParse-Pin"
                assert hdrs_405.get("allow") == "GET, POST"
                assert hdrs_405.get("cache-control") == "no-store"
                assert hdrs_405.get("x-content-type-options") == "nosniff"
                assert hdrs_405.get("x-frame-options") == "DENY"
                assert "application/json" in hdrs_405.get("content-type", "")
                assert b"BaseHTTP" not in raw_405 and b"Python/" not in raw_405 and b"<html" not in raw_405.lower()

                expected_obj: Dict[str, Any] = (
                    {"error": "Method not allowed"}
                    if kind == "mcp"
                    else {"ok": False, "error": "Method not allowed"}
                )
                expected_bytes = json.dumps(expected_obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
                assert int(hdrs_405["content-length"]) == len(expected_bytes)
                if verb == "HEAD":
                    assert body_405 == b""
                else:
                    assert json.loads(body_405.decode("utf-8")) == expected_obj

            # 5. Malformed request lines MUST emit JSON + VulnParse-Pin Server + security headers (zero HTML/Python banner)
            malformed_cases = (
                (b"GARBAGE\r\n\r\n", 400),
                (b"GET /bad path HTTP/1.1\r\n\r\n", 400),
                (b"GET / HTTP/9.9\r\n\r\n", 505),
                (b"GET /healthz\r\n", 505),
                (b"GET /" + (b"a" * 66000) + b" HTTP/1.1\r\n\r\n", 414),
            )
            for raw_bad, expected_code in malformed_cases:
                resp_bad = _raw_http_exchange(port, raw_bad)
                _, st_bad, hdrs_bad, body_bad = _parse_raw_http_response(resp_bad)
                assert st_bad == expected_code, f"{kind} malformed expected {expected_code}, got {st_bad}: {resp_bad!r}"
                assert hdrs_bad.get("server") == "VulnParse-Pin"
                assert hdrs_bad.get("cache-control") == "no-store"
                assert hdrs_bad.get("x-content-type-options") == "nosniff"
                assert hdrs_bad.get("x-frame-options") == "DENY"
                assert "application/json" in hdrs_bad.get("content-type", "")
                assert b"BaseHTTP" not in resp_bad and b"Python/" not in resp_bad and b"<html" not in resp_bad.lower()
                parsed_bad = json.loads(body_bad.decode("utf-8"))
                assert "error" in parsed_bad
                if kind == "gui":
                    assert parsed_bad["ok"] is False
    finally:
        mcp_srv.shutdown()
        mcp_srv.server_close()
        gui_srv.shutdown()
        gui_srv.server_close()
        t_mcp.join(timeout=3)
        t_gui.join(timeout=3)


# ------------------------------------------------------------------
# F-029: TUI remediation-table highlight must not clobber selected_finding_id
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tui_remediation_table_highlight_preserves_selected_finding_id(tmp_path: Path) -> None:
    """F-029: Highlighting rows in #remediation-table leaves selected_finding_id and #finding-inspector intact."""
    from textual.widgets import DataTable, Static, TabbedContent

    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import query_findings_page, upsert_remediation_actions
    from vulnparse_pin.ui.app import VppApp

    db_path, _, decisions_path, _ = _seed_demo_db_in_dir(tmp_path / "tui_f029")
    with VppDatabase(db_path, read_only=False) as db:
        rows, _ = query_findings_page(db, "demo-current", limit=5)
        assert len(rows) >= 2
        upsert_remediation_actions(
            db,
            "demo-current",
            [
                {
                    "action_id": "rem-f029-001",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:pypi/alpha",
                    "title": "Upgrade alpha",
                    "summary": "Primary action",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 1,
                    "p1_count": 1,
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 9.0,
                    "cumulative_risk_share": 0.6,
                    "metadata": {},
                },
                {
                    "action_id": "rem-f029-002",
                    "rank": 2,
                    "action_type": "remediate_service",
                    "target_key": "svc:443",
                    "title": "Harden service",
                    "summary": "Secondary action",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 0,
                    "p1_count": 0,
                    "p2_count": 1,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 4.0,
                    "cumulative_risk_share": 1.0,
                    "metadata": {},
                },
            ],
            [
                {"action_id": "rem-f029-001", "finding_id": str(rows[0]["finding_id"]), "is_primary_action": True},
                {"action_id": "rem-f029-002", "finding_id": str(rows[1]["finding_id"]), "is_primary_action": True},
            ],
        )

    app = VppApp(
        db_path=db_path,
        run_id="demo-current",
        decisions_path=decisions_path,
        output_dir=tmp_path / "tui_exports",
    )
    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()
        orig_fid = app.selected_finding_id
        assert orig_fid is not None and not orig_fid.startswith("rem-")
        orig_inspector = str(app.query_one("#finding-inspector", Static).render())

        # Switch to Remediation Actions tab and highlight rows in #remediation-table
        await pilot.press("a")
        await pilot.pause()
        assert app.query_one("#main-tabs", TabbedContent).active == "tab-remediation"
        rem_table = app.query_one("#remediation-table", DataTable)
        assert rem_table.row_count >= 2
        await pilot.press("down")
        await pilot.pause()

        assert app.selected_finding_id == orig_fid
        assert str(app.query_one("#finding-inspector", Static).render()) == orig_inspector

        # Returning to Findings tab and moving cursor on #findings-table still updates selection
        await pilot.press("a")
        await pilot.pause()
        assert app.query_one("#main-tabs", TabbedContent).active == "tab-findings"
        await pilot.press("down")
        await pilot.pause()
        assert app.selected_finding_id != orig_fid
        assert app.selected_finding_id is not None


# ------------------------------------------------------------------
# F-031: Findings pagination, P1 includes P1B, and diff selector persistence
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_findings_pagination_p1_includes_p1b_and_run_switcher_keeps_diff_selection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-031: Workbench paginates findings, queries P1+P1B, preserves diff selectors, and TUI P1 filter queries P1,P1B."""
    from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
    from vulnparse_pin.mcp.ui_app import _WORKBENCH_JS, render_workbench_html
    from vulnparse_pin.storage.db import VppDatabase
    import vulnparse_pin.ui.app as ui_app_mod
    from vulnparse_pin.ui.app import VppApp

    # 1. Rendered HTML & JS wiring assertions
    loop_html = render_workbench_html(mode="loopback", csrf_token="tok", allow_write=False)
    assert 'id="vpp-findings-prev"' in loop_html
    assert 'id="vpp-findings-next"' in loop_html
    assert 'id="vpp-findings-count"' in loop_html
    assert "findingsOffset: 0" in _WORKBENCH_JS
    assert "findingsPageSize: 100" in _WORKBENCH_JS
    assert 'params.priority = "P1,P1B"' in _WORKBENCH_JS
    assert "offset: state.findingsOffset" in _WORKBENCH_JS
    assert "limit: state.findingsPageSize" in _WORKBENCH_JS
    assert len(render_workbench_html(mode="mcp").encode("utf-8")) < 200_000

    # 2. Live JS behavioral verification in Node (when node is installed)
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
      if (this.tagName === "SELECT") {
        if (child.selected || this.childNodes.length === 1) {
          this.value = child.value;
        }
      }
      return child;
    },
    removeChild(child) {
      const i = this.childNodes.indexOf(child);
      if (i >= 0) this.childNodes.splice(i, 1);
      if (this.tagName === "SELECT" && this.childNodes.length === 0) {
        this.value = "";
      }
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

const byId = {};
const fFilterBtns = [];
function reg(id, tag, attrs = {}) {
  const n = makeNode(tag, Object.assign({ id }, attrs));
  byId[id] = n;
  return n;
}
[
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
  ["vpp-export-actions", "div"], ["vpp-manifest-proof", "div"], ["vpp-export-msg", "div"],
  ["vpp-run-select", "select"], ["vpp-diff-base", "select"], ["vpp-diff-target", "select"],
  ["vpp-run-diff-btn", "button"]
].forEach(([id, tag, attrs]) => reg(id, tag, attrs || {}));

["all", "p1"].forEach(ff => fFilterBtns.push(makeNode("button", { "data-ffilter": ff })));

const rpcCalls = [];
const allRuns = [
  { run_id: "run-3", profile: "default", finding_count: 125 },
  { run_id: "run-2", profile: "default", finding_count: 10 },
  { run_id: "run-1", profile: "default", finding_count: 5 }
];
const metaMap = {
  "vpp-gui-mode": "loopback",
  "vpp-csrf": "tok",
  "vpp-allow-write": "false",
  "vpp-initial-run": "run-3"
};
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
  querySelectorAll: (sel) => (sel === "[data-ffilter]" ? fFilterBtns : []),
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") domReadyCb = fn; }
};

function makeFakeFindings(count, offset, tier) {
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push({ finding_id: "f-" + (offset + i), primary_cve: "CVE-2026-" + (1000 + offset + i), priority_tier: tier || "P2", operational_score: 5.0 });
  }
  return out;
}

const win = {
  parent: null,
  setTimeout,
  clearTimeout,
  addEventListener() {},
  fetch: async (_url, opts) => {
    const req = JSON.parse(opts.body);
    rpcCalls.push(req);
    let result = {};
    if (req.method === "gui_list_runs") {
      result = { runs: allRuns, default_run_id: "run-3", allow_write: false };
    } else if (req.method === "vpp_run_overview") {
      result = { run_id: req.params.run_id || "run-3", run_meta: { run_id: req.params.run_id || "run-3" }, summary: { total_findings: 125, by_priority_tier: { P1: 1, P1B: 1 }, by_sla_bucket: {}, by_decision_status: {} }, top_remediation_actions: [], pre_kev_findings: [], shadow_assets: [] };
    } else if (req.method === "vpp_remediation_plan") {
      result = { run_id: "run-3", actions: [] };
    } else if (req.method === "vpp_query_findings") {
      const off = req.params.offset || 0;
      const lim = req.params.limit || 100;
      if (req.params.priority === "P1,P1B") {
        result = { run_id: "run-3", total: 2, limit: lim, offset: off, findings: [
          { finding_id: "f-p1", priority_tier: "P1", operational_score: 9.5 },
          { finding_id: "f-p1b", priority_tier: "P1B", operational_score: 8.8 }
        ]};
      } else {
        const rem = Math.max(0, Math.min(lim, 125 - off));
        result = { run_id: "run-3", total: 125, limit: lim, offset: off, findings: makeFakeFindings(rem, off, "P2") };
      }
    } else if (req.method === "gui_assets_overview") {
      result = { total_assets: 0, matched_assets: 0, shadow_assets_count: 0, assets: [], stale_rules: [] };
    } else if (req.method === "gui_deferrals_overview") {
      result = { summary: {}, findings: [], rules: [] };
    } else if (req.method === "vpp_diff_and_drift") {
      result = { base_run_id: req.params.base_run_id, target_run_id: req.params.target_run_id, summary: {} };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, result }) };
  }
};
win.parent = win;

const ctx = { window: win, document: doc, URL: { createObjectURL: () => "", revokeObjectURL() {} }, Blob: function() {} };
vm.runInNewContext(workbenchJs, ctx);
domReadyCb();

async function flush() { for (let i = 0; i < 12; i++) await new Promise(r => setImmediate(r)); }
(async () => {
  await flush();
  // Page 1: Showing 1-100 of 125, Prev disabled, Next enabled
  if (byId["vpp-findings-count"].textContent !== "Showing 1-100 of 125") throw new Error("Bad p1 label: " + byId["vpp-findings-count"].textContent);
  if (!byId["vpp-findings-prev"].disabled || byId["vpp-findings-next"].disabled) throw new Error("Bad p1 button states");

  // Click Next -> offset=100, Showing 101-125 of 125, Prev enabled, Next disabled
  byId["vpp-findings-next"].dispatch("click");
  await flush();
  if (byId["vpp-findings-count"].textContent !== "Showing 101-125 of 125") throw new Error("Bad p2 label: " + byId["vpp-findings-count"].textContent);
  if (byId["vpp-findings-prev"].disabled || !byId["vpp-findings-next"].disabled) throw new Error("Bad p2 button states");

  // Click P1 filter -> resets offset=0 AND sends priority="P1,P1B"
  fFilterBtns[1].dispatch("click");
  await flush();
  const lastQ = rpcCalls.filter(c => c.method === "vpp_query_findings").slice(-1)[0];
  if (lastQ.params.priority !== "P1,P1B" || lastQ.params.offset !== 0) {
    throw new Error("Bad P1 query params: " + JSON.stringify(lastQ.params));
  }
  if (byId["vpp-findings-count"].textContent !== "Showing 1-2 of 2") throw new Error("Bad P1 label: " + byId["vpp-findings-count"].textContent);

  // User picks custom diff base=run-1 and target=run-2, runs diff -> re-render MUST preserve both!
  byId["vpp-diff-base"].value = "run-1";
  byId["vpp-diff-target"].value = "run-2";
  byId["vpp-run-diff-btn"].dispatch("click");
  await flush();
  if (byId["vpp-diff-base"].value !== "run-1" || byId["vpp-diff-target"].value !== "run-2") {
    throw new Error("renderRunSwitcher clobbered diff selection: base=" + byId["vpp-diff-base"].value + " target=" + byId["vpp-diff-target"].value);
  }
  console.log("WORKBENCH_JS_F031_OK");
})().catch(err => { console.error(err); process.exit(1); });
"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as jsf:
            jsf.write(_WORKBENCH_JS)
            wb_path = Path(jsf.name)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as hf:
            hf.write(js_harness)
            h_path = Path(hf.name)
        try:
            proc = subprocess.run(
                [node_bin, str(h_path), str(wb_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"Node F-031 verification failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
            assert "WORKBENCH_JS_F031_OK" in proc.stdout
        finally:
            wb_path.unlink(missing_ok=True)
            h_path.unlink(missing_ok=True)

    # 3. TUI P1 filter passes priority_tier="P1,P1B" and MCP query returns both P1 and P1B (once multi-tier repository support is present)
    db_path, _, decisions_path, _ = _seed_demo_db_in_dir(tmp_path / "tui_f031")
    with VppDatabase(db_path, read_only=False) as db:
        all_fids = [
            str(r[0])
            for r in db.execute(
                "SELECT finding_id FROM triage_decisions WHERE run_id = 'demo-current' ORDER BY finding_id ASC"
            ).fetchall()
        ]
        assert len(all_fids) >= 3
        db.execute(
            "UPDATE triage_decisions SET priority_tier = 'P1' WHERE run_id = 'demo-current' AND finding_id = ?",
            [all_fids[0]],
        )
        db.execute(
            "UPDATE triage_decisions SET priority_tier = 'P1B' WHERE run_id = 'demo-current' AND finding_id = ?",
            [all_fids[1]],
        )
        db.execute(
            "UPDATE triage_decisions SET priority_tier = 'P2' WHERE run_id = 'demo-current' AND finding_id = ?",
            [all_fids[2]],
        )

    captured_priority_tiers: List[Optional[str]] = []
    orig_qfp = ui_app_mod.query_findings_page

    def _spy_qfp(*args: Any, **kwargs: Any) -> Any:
        captured_priority_tiers.append(kwargs.get("priority_tier"))
        return orig_qfp(*args, **kwargs)

    monkeypatch.setattr(ui_app_mod, "query_findings_page", _spy_qfp)

    app = VppApp(
        db_path=db_path,
        run_id="demo-current",
        decisions_path=decisions_path,
        output_dir=tmp_path / "tui_f031_out",
        page_size=50,
    )
    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()
        captured_priority_tiers.clear()
        await pilot.press("1")
        await pilot.pause()
        assert app.filter_priority == "P1"
        assert "P1,P1B" in captured_priority_tiers
        returned_tiers = {str(r.get("priority_tier") or "").upper() for r in app.current_rows}
        assert "P1" in returned_tiers and "P1B" in returned_tiers
        assert "P2" not in returned_tiers

    # MCP vpp_query_findings with priority="P1,P1B" and pagination offset/limit
    mcp_disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=db_path.parent))
    p1_res = mcp_disp.call_tool("vpp_query_findings", {"run_id": "demo-current", "priority": "P1,P1B", "limit": 50, "offset": 0})
    assert p1_res["isError"] is False, p1_res
    p1_tiers = {str(item.get("priority_tier") or "").upper() for item in p1_res["structuredContent"]["findings"]}
    assert "P1" in p1_tiers and "P1B" in p1_tiers and "P2" not in p1_tiers


# ------------------------------------------------------------------
# F-032: MANIFEST.in, hash-locked Homebrew Formula, and Gate 5 drift audit
# ------------------------------------------------------------------


def test_drift_gate_enforces_packaging_pip_only_binary_and_workflow_permissions(tmp_path: Path) -> None:
    """F-032: MANIFEST.in, Formula lockfile install (zero '__'), and Gate 5 packaging/pip/workflow checks."""
    # 1. MANIFEST.in ships build & ui lockfiles in sdist
    manifest_text = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "include packaging/requirements-build.txt" in manifest_text
    assert "include packaging/requirements-ui.txt" in manifest_text

    # 2. Homebrew Formula template renders cleanly with hash-locked venvs, zero '__', and ruby -c (if installed)
    hb = _load_module("hb_f032", "packaging/build_homebrew_bottle.py")
    rendered = hb.render_formula(
        version=__version__,
        sdist_url=f"https://github.com/QT-Ashley/VulnParse-Pin/releases/download/v{__version__}/vulnparse_pin-{__version__}.tar.gz",
        sdist_sha256="a" * 64,
        bottle_sha256s={
            "arm64_sequoia": "b" * 64,
            "x86_64_linux": "c" * 64,
            "arm64_linux": "d" * 64,
        },
    )
    assert "__" not in rendered
    assert 'require "digest"' in rendered
    assert 'build_venv = buildpath/"build-venv"' in rendered
    assert '"--no-isolation"' in rendered
    assert '"--require-hashes"' in rendered
    assert '"--only-binary=:all:"' in rendered
    assert "Digest::SHA256.file(wheel).hexdigest" in rendered
    assert 'buildpath/"vpp-wheel.txt"' in rendered
    assert '"--no-index", "--no-deps", "--require-hashes"' in rendered
    assert '". [ui]"' not in rendered and '".[ui]"' not in rendered

    ruby_bin = shutil.which("ruby")
    if ruby_bin:
        rb_file = tmp_path / "vulnparse-pin.rb"
        rb_file.write_text(rendered, encoding="utf-8")
        chk = subprocess.run([ruby_bin, "-c", str(rb_file)], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"ruby -c failed: {chk.stderr}"

    # 3. Live drift gate passes cleanly and scripts/check_release_drift.py remains 0o644
    drift = _load_module("drift_f032", "scripts/check_release_drift.py")
    drift_mode = stat.S_IMODE((REPO_ROOT / "scripts" / "check_release_drift.py").lstat().st_mode)
    assert drift_mode == 0o644
    assert drift.check_repository_drift(REPO_ROOT, expect_version=__version__) == []

    # 4. Adversarial negative proofs for Formula, packaging/*.py, --only-binary=:all:, and workflow permissions
    # 4a. Unhashed Homebrew formula install rejected
    bad_formula_unhashed = 'system libexec/"bin/python", "-m", "pip", "install", "--no-cache-dir", ".[ui]"\n'
    assert drift.check_formula_supply_chain(bad_formula_unhashed), "Unhashed formula pip install MUST fail"

    # 4b. Hashed formula install without --only-binary=:all: or (--no-index --no-deps) rejected
    bad_formula_sdist = (
        'system libexec/"bin/python", "-m", "pip", "install", "--require-hashes", "-r", "packaging/requirements-ui.txt"\n'
    )
    assert drift.check_formula_supply_chain(bad_formula_sdist), "Formula pip install missing --only-binary=:all: MUST fail"

    # 4c. Isolated build in formula rejected
    bad_formula_iso = 'system build_venv/"bin/python", "-m", "build", "--wheel", buildpath\n'
    assert drift.check_formula_supply_chain(bad_formula_iso), "Isolated build in formula MUST fail"

    # 4d. packaging/*.py list and shell-string pip installs without --require-hashes / --only-binary=:all: rejected
    bad_pkg_py_list = (
        'import subprocess\n'
        'cmd = ["python3", "-m", "pip", "install", "--require-hashes", "-r", "reqs.txt"]\n'
        'subprocess.run(cmd, check=True)\n'
    )
    assert drift.check_packaging_python_supply_chain(bad_pkg_py_list, "packaging/bad.py")

    bad_pkg_py_shell = 'import os\nos.system("pip install --no-cache-dir requests")\n'
    assert drift.check_packaging_python_supply_chain(bad_pkg_py_shell, "packaging/bad_shell.py")

    good_pkg_py = (
        'cmd1 = ["python3", "-m", "pip", "install", "--require-hashes", "--only-binary=:all:", "-r", "reqs.txt"]\n'
        'cmd2 = ["python3", "-m", "pip", "install", "--no-index", "--no-deps", "--require-hashes", "-r", "w.txt"]\n'
    )
    assert drift.check_packaging_python_supply_chain(good_pkg_py, "packaging/good.py") == []

    # 4e. Shell pip install segment requiring --only-binary=:all: or (--no-index --no-deps)
    assert drift._check_pip_install_segment("pip install --require-hashes -r reqs.txt", "ci.yml")
    assert drift._check_pip_install_segment("pip install --require-hashes --no-index -r wheel.txt", "ci.yml")
    assert drift._check_pip_install_segment("pip install --require-hashes --only-binary=:all: -r reqs.txt", "ci.yml") == []
    assert drift._check_pip_install_segment("pip install --require-hashes --no-index --no-deps -r wheel.txt", "ci.yml") == []

    # 4f. Workflow top-level permissions: and forbidden write-all
    wf_missing_top = (
        "name: Bad\n"
        "on: [push]\n"
        "jobs:\n"
        "  t:\n"
        "    permissions:\n"
        "      contents: read\n"
    )
    assert drift.check_workflow_permissions(wf_missing_top, ".github/workflows/bad.yml")

    wf_write_all = (
        "name: Bad\n"
        "on: [push]\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
    )
    assert drift.check_workflow_permissions(wf_write_all, ".github/workflows/bad.yml")

    wf_job_write_all = (
        "name: Bad\n"
        "on: [push]\n"
        "permissions: {}\n"
        "jobs:\n"
        "  t:\n"
        "    permissions: write-all\n"
    )
    assert drift.check_workflow_permissions(wf_job_write_all, ".github/workflows/bad.yml")

    wf_valid_read = (
        "name: Good\n"
        "on: [push]\n"
        "permissions: read-all\n"
        "jobs:\n"
        "  t:\n"
        "    permissions:\n"
        "      contents: read\n"
    )
    assert drift.check_workflow_permissions(wf_valid_read, ".github/workflows/good.yml") == []


# ------------------------------------------------------------------
# F-033: Strict -rcN vs stable CHANGELOG.md parity
# ------------------------------------------------------------------


def test_check_changelog_parity_strict_rc_vs_stable_mismatch() -> None:
    """F-033: check_changelog_parity enforces exact -rcN headings/compare links and rejects split-brain stable entries."""
    drift = _load_module("drift_f033", "scripts/check_release_drift.py")

    valid_rc = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.1.2-rc1] - 2026-12-08\n\n"
        "- Pre-release candidate\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.2-rc1...HEAD\n"
        "[2.1.2-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.1...v2.1.2-rc1\n"
    )
    assert drift.check_changelog_parity(valid_rc, "2.1.2-rc1") == []

    valid_stable = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.1.2] - 2026-12-09\n\n"
        "- Stable release\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.2...HEAD\n"
        "[2.1.2]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.1...v2.1.2\n"
    )
    assert drift.check_changelog_parity(valid_stable, "2.1.2") == []

    # Pre-release version against stable CHANGELOG MUST fail
    rc_vs_stable = drift.check_changelog_parity(valid_stable, "2.1.2-rc1")
    assert rc_vs_stable, "2.1.2-rc1 MUST reject stable [2.1.2] / v2.1.2...HEAD changelog"
    assert any("2.1.2-rc1" in msg for msg in rc_vs_stable)

    # Pre-release version with [2.1.2-rc1] heading but stale stable compare/v2.1.2...HEAD MUST fail
    rc_with_stable_compare = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.1.2-rc1] - 2026-12-08\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.2...HEAD\n"
        "[2.1.2-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.1...v2.1.2-rc1\n"
    )
    assert drift.check_changelog_parity(rc_with_stable_compare, "2.1.2-rc1")

    # Pre-release version with premature stable heading alongside rc1 heading MUST fail
    rc_with_both_headings = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [2.1.2] - 2026-12-09\n\n"
        "## [2.1.2-rc1] - 2026-12-08\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.2-rc1...HEAD\n"
        "[2.1.2-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.1...v2.1.2-rc1\n"
    )
    assert drift.check_changelog_parity(rc_with_both_headings, "2.1.2-rc1")

    # Stable version against pre-release CHANGELOG MUST fail
    stable_vs_rc = drift.check_changelog_parity(valid_rc, "2.1.2")
    assert stable_vs_rc, "Stable 2.1.2 MUST reject pre-release [2.1.2-rc1] changelog"
    assert any("2.1.2" in msg for msg in stable_vs_rc)

    # Ordering violation MUST fail for pre-release too
    bad_order = (
        "# Changelog\n\n"
        "## [2.1.2-rc1] - 2026-12-08\n\n"
        "## [Unreleased]\n\n"
        "[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.2-rc1...HEAD\n"
        "[2.1.2-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.1...v2.1.2-rc1\n"
    )
    assert any("above current release heading" in msg for msg in drift.check_changelog_parity(bad_order, "2.1.2-rc1"))
