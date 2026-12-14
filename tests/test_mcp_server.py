# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit and adversarial tests for VulnParse-Pin MCP server, App UI, CLI, and TUI."""

from __future__ import annotations

from contextlib import ExitStack
import concurrent.futures as cf
from datetime import datetime, timezone
from hashlib import sha256
import http.client
from importlib import resources
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import types
import urllib.error
import urllib.request

import pytest
from textual.widgets import DataTable, Static, TabbedContent

from vulnparse_pin.cli.args import get_args
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.server import (
    MAX_MESSAGE_BYTES,
    VppMcpServer,
    create_http_server,
    validate_http_security,
)
from vulnparse_pin.mcp.tools import McpServerConfig
from vulnparse_pin.mcp.ui_app import (
    WORKBENCH_MIME_TYPE,
    WORKBENCH_RESOURCE_META,
    WORKBENCH_RESOURCE_URI,
    render_workbench_html,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    get_finding_detail,
    list_runs,
    query_findings_page,
    upsert_remediation_actions,
)
from vulnparse_pin.ui.app import VppApp


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _seed_v21_workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create a real DuckDB workspace from demo fixtures plus v2.1 ML/Pre-KEV/Remediation rows."""
    db_path = tmp_path / "ws" / "vpp_v21.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "ws" / "demo_out"
    decisions_path = tmp_path / "ws" / "decisions.yaml"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "decisions.yaml", decisions_path)

    rc = cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--profile", "bod-26-04", "--no-ui"])
    assert rc == 0

    with VppDatabase(db_path, read_only=False) as db:
        rows, _ = query_findings_page(db, "demo-current", limit=50)
        assert len(rows) >= 2
        target_row = next((r for r in rows if r.get("primary_cve")), rows[0])
        target_fid = str(target_row["finding_id"])
        target_cve = str(target_row.get("primary_cve") or "")
        second_fid = str(rows[1]["finding_id"])

        if target_cve:
            db.execute(
                """
                UPDATE enrichment_snapshots
                SET epss_delta_7d = 0.085,
                    epss_delta_30d = 0.210,
                    epss_slope = 0.0125,
                    pre_kev_score = 0.88,
                    pre_kev_flag = TRUE,
                    pre_kev_reasons_json = '["epss_velocity_spike","poc_observed"]'
                WHERE run_id = ? AND UPPER(cve_id) = UPPER(?)
                """,
                ["demo-current", target_cve],
            )
        else:
            db.execute(
                """
                INSERT INTO enrichment_snapshots (
                    run_id, cve_id, pre_kev_score, pre_kev_flag, pre_kev_reasons_json, epss_slope
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                ["demo-current", "CVE-2099-0001", 0.88, True, '["epss_velocity_spike"]', 0.0125],
            )

        ml_caps = json.dumps({"remote_execution": 0.91, "initial_access": 0.78})
        ml_attrs = json.dumps([
            {"feature": "token:rce", "contribution": 0.42, "capability": "remote_execution"},
            {"feature": "cwe:CWE-94", "contribution": 0.29, "capability": "remote_execution"},
        ])
        db.execute(
            """
            UPDATE aci_signals
            SET ml_capabilities_json = ?,
                ml_attributions_json = ?,
                ml_confidence = 0.91,
                ml_model_id = 'aci-logreg-v3'
            WHERE run_id = ? AND finding_id = ?
            """,
            [ml_caps, ml_attrs, "demo-current", target_fid],
        )

        upsert_remediation_actions(
            db,
            "demo-current",
            [
                {
                    "action_id": "rem-001",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:maven/org.apache.logging.log4j/log4j-core",
                    "title": "Upgrade log4j-core to >= 2.17.1",
                    "summary": "Mitigates Log4Shell across exposed hosts",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 1 if target_row.get("in_kev") else 0,
                    "p1_count": 1,
                    "p2_count": 0,
                    "pre_kev_count": 1,
                    "operational_risk_reduced": float(target_row.get("operational_score") or 9.0),
                    "cumulative_risk_share": 0.55,
                    "metadata": {"patch": "2.17.1"},
                },
                {
                    "action_id": "rem-002",
                    "rank": 2,
                    "action_type": "remediate_service",
                    "target_key": "svc:ssh:22",
                    "title": "Harden SSH daemon configuration",
                    "summary": "Restrict legacy ciphers and key exchange",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 0,
                    "p1_count": 0,
                    "p2_count": 1,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": float(rows[1].get("operational_score") or 4.0),
                    "cumulative_risk_share": 0.85,
                    "metadata": {},
                },
            ],
            [
                {"action_id": "rem-001", "finding_id": target_fid, "is_primary_action": True},
                {"action_id": "rem-002", "finding_id": second_fid, "is_primary_action": True},
            ],
        )

    return db_path, out_dir, decisions_path


def _rpc_stdio_exchange(server: VppMcpServer, messages: list[dict]) -> list[dict]:
    in_buf = io.BytesIO(
        b"".join((json.dumps(m).encode("utf-8") + b"\n") for m in messages)
    )
    out_buf = io.BytesIO()
    server.serve_stdio(stdin_stream=in_buf, stdout_stream=out_buf)
    lines = [ln for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def _http_post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8")
        return err.code, (json.loads(body) if body else {})


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & Contract Compliance
# ------------------------------------------------------------------


def test_stdio_protocol_and_all_7_readonly_tools(tmp_path: Path) -> None:
    db_path, out_dir, _ = _seed_v21_workspace(tmp_path)
    cfg = McpServerConfig(db_path=db_path, allow_write=False)
    srv = VppMcpServer(cfg)

    with VppDatabase(db_path, read_only=True) as db:
        rows, _ = query_findings_page(db, "demo-current", pre_kev=True, limit=5)
        assert rows
        target_fid = str(rows[0]["finding_id"])

    manifest_path = out_dir / "runmanifest.json"
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
        {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": WORKBENCH_RESOURCE_URI}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "vpp_run_overview", "arguments": {}}},
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "vpp_query_findings", "arguments": {"pre_kev": True, "limit": 10}},
        },
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "vpp_explain_finding", "arguments": {"finding_id": target_fid}},
        },
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "vpp_remediation_plan", "arguments": {"limit": 5}},
        },
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "vpp_simulate_remediation", "arguments": {"action_ids": ["rem-001"]}},
        },
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "vpp_diff_and_drift", "arguments": {"base_run_id": "demo-baseline", "target_run_id": "demo-current"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "vpp_verify_manifest", "arguments": {"manifest_path": str(manifest_path), "verify_outputs": True}},
        },
    ]
    resps = _rpc_stdio_exchange(srv, reqs)
    # notifications/initialized has no id, so 12 responses for 13 messages
    assert len(resps) == 12
    by_id = {r["id"]: r for r in resps}

    assert by_id[1]["result"]["serverInfo"]["name"] == "vulnparse-pin"
    assert by_id[2]["result"] == {}

    tools = by_id[3]["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert tool_names == [
        "vpp_run_overview",
        "vpp_query_findings",
        "vpp_explain_finding",
        "vpp_remediation_plan",
        "vpp_simulate_remediation",
        "vpp_diff_and_drift",
        "vpp_verify_manifest",
        "vpp_list_triage_runs",
    ]
    overview_meta = next(t["_meta"] for t in tools if t["name"] == "vpp_run_overview")
    assert overview_meta["ui"]["resourceUri"] == WORKBENCH_RESOURCE_URI
    assert overview_meta["com.google.antigravity/ui"]["entrypoints"] == [
        {"type": "aux_pane", "title": "VulnParse-Pin"},
        {"type": "global", "title": "VulnParse-Pin"},
    ]
    sim_meta = next(t["_meta"] for t in tools if t["name"] == "vpp_simulate_remediation")
    assert sim_meta["ui"]["visibility"] == ["model", "app"]

    res_list = by_id[4]["result"]["resources"]
    assert res_list[0]["uri"] == WORKBENCH_RESOURCE_URI
    assert res_list[0]["mimeType"] == WORKBENCH_MIME_TYPE
    assert res_list[0]["_meta"] == WORKBENCH_RESOURCE_META

    res_html = by_id[5]["result"]["contents"][0]["text"]
    assert len(res_html.encode("utf-8")) < 200_000
    assert "ui/initialize" in res_html
    assert "ui/notifications/tool-result" in res_html
    assert "vpp_simulate_remediation" in res_html
    assert "innerHTML" not in res_html
    assert "https://" not in res_html and "http://" not in res_html

    ov_sc = by_id[6]["result"]["structuredContent"]
    assert ov_sc["run_id"] == "demo-current"
    assert ov_sc["summary"]["pre_kev_findings"] >= 1
    assert ov_sc["summary"]["remediation_action_count"] == 2

    q_sc = by_id[7]["result"]["structuredContent"]
    assert q_sc["total"] >= 1
    assert all(bool(item["pre_kev_flag"]) for item in q_sc["findings"])

    exp_sc = by_id[8]["result"]["structuredContent"]
    assert "ml_aci" in exp_sc["score_trace"]
    assert "pre_kev" in exp_sc["score_trace"]
    assert exp_sc["ml_aci"]["model_id"] == "aci-logreg-v3"
    assert len(exp_sc["remediation_actions"]) >= 1

    plan_sc = by_id[9]["result"]["structuredContent"]
    assert plan_sc["actions"][0]["action_id"] == "rem-001"

    sim_sc = by_id[10]["result"]["structuredContent"]
    assert sim_sc["findings_resolved"] == 1
    assert sim_sc["risk_reduced"] > 0.0

    diff_sc = by_id[11]["result"]["structuredContent"]
    assert diff_sc["base_run_id"] == "demo-baseline"
    assert diff_sc["target_run_id"] == "demo-current"

    ver_sc = by_id[12]["result"]["structuredContent"]
    assert ver_sc["verified"] is True
    assert ver_sc["outputs_verified"] is True


def test_stdio_content_length_framing_and_zero_stdout_pollution_subprocess(tmp_path: Path) -> None:
    db_path, _, _ = _seed_v21_workspace(tmp_path)

    # Test Content-Length framing in-process
    srv = VppMcpServer(McpServerConfig(db_path=db_path))
    body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    frame = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
    out_buf = io.BytesIO()
    srv.serve_stdio(stdin_stream=io.BytesIO(frame), stdout_stream=out_buf)
    resp = json.loads(out_buf.getvalue().decode("utf-8").strip())
    assert resp == {"jsonrpc": "2.0", "id": 99, "result": {}}

    # Test real CLI subprocess `vpp mcp` emits ZERO non-JSON lines on stdout
    repo_root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    stdin_payload = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vpp_run_overview", "arguments": {}}}) + "\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "vulnparse_pin", "mcp", "--db", str(db_path), "--portable"],
        input=stdin_payload,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 2
    assert json.loads(lines[0])["id"] == 1
    assert json.loads(lines[1])["result"]["structuredContent"]["run_id"] == "demo-current"


def test_plugin_bundle_and_cli_args_wiring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    plugin_dir = repo_root / "plugins" / "vpp-mcp"
    p_json = json.loads((plugin_dir / "plugin.json").read_text(encoding="utf-8"))
    assert p_json["name"] == "vpp-mcp"
    assert len(p_json["suggestedPrompts"]) == 3
    mcp_cfg = json.loads((plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
    dot_mcp = json.loads((plugin_dir / ".mcp.json").read_text(encoding="utf-8"))
    assert "vpp-mcp" in mcp_cfg["mcpServers"]
    assert "vpp-mcp" in dot_mcp["mcpServers"]
    assert (plugin_dir / "README.md").is_file()
    skill_text = (plugin_dir / "skills" / "vpp-triage" / "SKILL.md").read_text(encoding="utf-8")
    assert "name: vpp-triage" in skill_text

    # CLI parser flags
    scan_file = tmp_path / "s.nessus"
    scan_file.write_text("<NessusClientData_v2/>", encoding="utf-8")
    args_scan = get_args(["scan", str(scan_file), "--ml-mode", "active"])
    assert args_scan.ml_mode == "active"
    args_legacy = get_args(["--ml-mode", "off", "-f", str(scan_file)])
    assert args_legacy.command == "scan"
    assert args_legacy.ml_mode == "off"
    args_diff = get_args(["diff", "r1", "r2", "--fail-on", "pre-kev"])
    assert args_diff.fail_on == "pre-kev"
    args_exp = get_args(["export", "--format", "remediation-json"])
    assert args_exp.format == "remediation-json"
    args_exp_md = get_args(["export", "--format", "remediation-md"])
    assert args_exp_md.format == "remediation-md"

    # CLI `vpp export --format remediation-json` and `remediation-md` + `vpp diff --fail-on pre-kev`
    db_path, _, _ = _seed_v21_workspace(tmp_path)
    rem_json_out = tmp_path / "rem.json"
    rem_md_out = tmp_path / "rem.md"
    assert cli_main(["export", "--db", str(db_path), "--run-id", "demo-current", "--format", "remediation-json", "--output", str(rem_json_out)]) == 0
    assert cli_main(["export", "--db", str(db_path), "--run-id", "demo-current", "--format", "remediation-md", "--output", str(rem_md_out)]) == 0
    rem_payload = json.loads(rem_json_out.read_text(encoding="utf-8"))
    assert rem_payload["schema_version"] == "remediation.v1"
    assert "Minimum Patch" in rem_md_out.read_text(encoding="utf-8")
    assert cli_main(["diff", "demo-baseline", "demo-current", "--db", str(db_path), "--fail-on", "pre-kev"]) in (0, 2)
    capsys.readouterr()

    # CLI `vpp ml status` real integration + `eval`/`calibrate`/`train` corpus flow
    assert cli_main(["ml", "status", "--json"]) == 0
    real_ml_status = json.loads(capsys.readouterr().out)
    assert "ml_mode" in real_ml_status
    assert "models" in real_ml_status

    corpus_file = tmp_path / "ml_corpus.json"
    corpus_file.write_text(
        json.dumps([
            {"title": "Remote code execution via crafted HTTP header", "cwes": ["CWE-94"], "labels": {"remote_execution": True, "pre_kev": True}, "text": "remote code execution exploit"},
            {"title": "Informational banner", "cwes": [], "labels": {"remote_execution": False, "pre_kev": False}, "text": "version banner"},
        ]),
        encoding="utf-8",
    )
    calls: list[str] = []
    fake_ml = types.ModuleType("vulnparse_pin.ml")
    fake_ml.get_ml_status = lambda **kw: (calls.append("status"), {"mode": "shadow", "ready": True})[1]
    fake_ml.evaluate_ml_corpus = lambda corpus, **kw: (calls.append("eval"), {"samples": len(corpus)})[1]
    fake_ml.calibrate_ml_model = lambda model_id, corpus, **kw: (calls.append("calibrate"), {"samples": len(corpus)})[1]
    fake_ml.train_ml_model = lambda corpus, **kw: (calls.append("train"), {"samples": len(corpus)})[1]
    monkeypatch.setitem(sys.modules, "vulnparse_pin.ml", fake_ml)

    for action in ("status", "eval", "calibrate", "train"):
        argv = ["ml", action, "--json"] + (["--corpus", str(corpus_file)] if action != "status" else [])
        assert cli_main(argv) == 0
        parsed = json.loads(capsys.readouterr().out)
        assert isinstance(parsed, dict)
    assert calls == ["status", "eval", "calibrate", "train"]


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases & TUI Pilot Checks
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tui_remediation_view_pre_kev_filter_and_ansi_sanitized_inspector(tmp_path: Path) -> None:
    db_path, _, decisions_path = _seed_v21_workspace(tmp_path)

    # Inject ANSI escape sequence into an ML attribution & remediation title to verify sanitization
    with VppDatabase(db_path, read_only=False) as db:
        rows, _ = query_findings_page(db, "demo-current", pre_kev=True, limit=5)
        fid = str(rows[0]["finding_id"])
        evil_attrs = json.dumps([
            {"feature": "token:\x1b[31mEVIL_OSC\x1b]0;pwn\x07", "contribution": 0.55, "capability": "remote_execution"}
        ])
        db.execute(
            "UPDATE aci_signals SET ml_attributions_json = ? WHERE run_id = ? AND finding_id = ?",
            [evil_attrs, "demo-current", fid],
        )

    app = VppApp(db_path=db_path, run_id="demo-current", decisions_path=decisions_path, page_size=25)
    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()

        # Press 'b' to toggle Pre-KEV Breakout filter
        await pilot.press("b")
        await pilot.pause()
        assert app.filter_pre_kev is True
        assert app.current_rows
        assert all(bool(r["pre_kev_flag"]) for r in app.current_rows)

        inspector_text = str(app.query_one("#finding-inspector", Static).render())
        assert "[Pre-KEV Breakout]" in inspector_text
        assert "[ML Feature Attributions]" in inspector_text
        assert "[Linked Remediation Actions" in inspector_text
        assert "\x1b" not in inspector_text
        assert "\x07" not in inspector_text

        # Toggle 'b' off
        await pilot.press("b")
        await pilot.pause()
        assert app.filter_pre_kev is None

        # Press 'a' to switch to Remediation Actions view and simulate top action with Enter
        await pilot.press("a")
        await pilot.pause()
        assert app.query_one("#main-tabs", TabbedContent).active == "tab-remediation"
        rem_table = app.query_one("#remediation-table", DataTable)
        assert rem_table.row_count == 2
        await pilot.press("enter")
        await pilot.pause()
        sim_banner = str(app.query_one("#remediation-sim-banner", Static).render())
        assert "Simulation (1 selected):" in sim_banner
        assert "Resolved=1" in sim_banner

        # Toggle 'a' back to Findings
        await pilot.press("a")
        await pilot.pause()
        assert app.query_one("#main-tabs", TabbedContent).active == "tab-findings"


def test_http_loopback_and_edge_cases(tmp_path: Path) -> None:
    db_path, _, _ = _seed_v21_workspace(tmp_path)
    cfg = McpServerConfig(db_path=db_path, allow_write=False)

    # Empty action_ids simulation returns 0 resolved
    srv = VppMcpServer(cfg)
    empty_sim = _rpc_stdio_exchange(
        srv,
        [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "vpp_simulate_remediation", "arguments": {"action_ids": []}}}],
    )[0]["result"]["structuredContent"]
    assert empty_sim["findings_resolved"] == 0
    assert empty_sim["risk_reduced"] == 0.0

    # re_enrich=True diff stays read-only on original DB
    with VppDatabase(db_path, read_only=True) as db:
        before_runs = len(db.execute("SELECT run_id FROM runs").fetchall())
    re_diff = _rpc_stdio_exchange(
        srv,
        [{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vpp_diff_and_drift", "arguments": {"base_run_id": "demo-baseline", "target_run_id": "demo-current", "re_enrich": True}}}],
    )[0]["result"]["structuredContent"]
    assert re_diff["base_run_id"] == "demo-baseline"
    with VppDatabase(db_path, read_only=True) as db:
        after_runs = len(db.execute("SELECT run_id FROM runs").fetchall())
    assert after_runs == before_runs

    # Loopback HTTP server on ephemeral port
    http_srv = create_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t.start()
    try:
        port = http_srv.server_port
        status, body = _http_post_json(
            f"http://127.0.0.1:{port}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Host": f"127.0.0.1:{port}", "Origin": f"http://localhost:{port}"},
        )
        assert status == 200
        assert body["result"] == {}
    finally:
        http_srv.shutdown()
        http_srv.server_close()
        t.join(timeout=2)


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries & Write-Gated Workflows
# ------------------------------------------------------------------


def test_write_gated_scan_propose_deferral_and_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _, decisions_path = _seed_v21_workspace(tmp_path)
    ws_dir = db_path.parent
    scan_copy = ws_dir / "new_scan.nessus"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "demo.nessus", scan_copy)

    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_path,
        workspace_root=ws_dir,
        enforce_root_read=True,
        enforce_root_write=True,
    )
    srv = VppMcpServer(cfg)

    resps = _rpc_stdio_exchange(
        srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vpp_scan_and_diff",
                    "arguments": {"inputs": [str(scan_copy)], "baseline_run_id": "demo-baseline"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": "198.51.100.77",
                        "cve_or_rule_id": "CVE-2021-44228",
                        "status": "deferred",
                        "rationale": "Isolated behind strict egress firewall and WAF",
                        "owner": "secops@acme.test",
                        "expires_at": "2028-12-31",
                        "assumptions": {"in_kev": False, "max_epss": 0.95},
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "vpp_export_dossier",
                    "arguments": {
                        "output_path": str(ws_dir / "out_dossier.md"),
                        "format": "dossier-md",
                    },
                },
            },
        ],
    )
    by_id = {r["id"]: r for r in resps}
    assert len(by_id[1]["result"]["tools"]) == 13
    assert "vpp_create_handoff" in {t["name"] for t in by_id[1]["result"]["tools"]}

    scan_sc = by_id[2]["result"]["structuredContent"]
    assert scan_sc["summary"]["total_findings"] > 0
    assert scan_sc["diff"] is not None

    def_res = by_id[3]["result"]
    assert def_res["isError"] is False
    def_sc = def_res["structuredContent"]
    assert def_sc["ledger_event_type"] == "MCP_DEFERRAL_PROPOSED"
    assert def_sc["ledger_events_appended"] >= 1
    assert "Isolated behind strict egress firewall" in decisions_path.read_text(encoding="utf-8")

    # Verify hash-chained ledger integrity in DuckDB after MCP_DEFERRAL_PROPOSED
    with VppDatabase(db_path, read_only=True) as db:
        ledger_rows = db.execute(
            """
            SELECT seq, ts, component, event_type, subject_ref, why, evidence_digest, prev_hash, entry_hash
            FROM ledger_events
            WHERE run_id = ?
            ORDER BY seq ASC
            """,
            [def_sc["run_id"]],
        ).fetchall()
        assert any(r[3] == "MCP_DEFERRAL_PROPOSED" for r in ledger_rows)
        for idx, row in enumerate(ledger_rows):
            if idx > 0:
                assert row[7] == ledger_rows[idx - 1][8]
            hash_input = {
                "seq": row[0],
                "ts": row[1],
                "component": row[2],
                "event_type": row[3],
                "subject_ref": row[4],
                "why": json.loads(row[5]),
                "evidence_digest": row[6],
                "prev_hash": row[7],
            }
            expected_hash = f"sha256:{sha256(json.dumps(hash_input, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')).hexdigest()}"
            assert row[8] == expected_hash

    exp_sc = by_id[4]["result"]["structuredContent"]
    assert (ws_dir / "out_dossier.md").is_file()
    assert exp_sc["bytes_written"] > 0

    # Verify remediation_pass delegation when present
    fake_rem_pkg = types.ModuleType("vulnparse_pin.core.passes.Remediation")
    fake_rem_mod = types.ModuleType("vulnparse_pin.core.passes.Remediation.remediation_pass")
    fake_rem_mod.simulate_remediation = lambda db, rid, aids: {
        "run_id": rid,
        "action_ids": aids,
        "total_risk_before": 10.0,
        "simulated_risk_after": 2.0,
        "risk_reduced": 8.0,
        "risk_reduction_pct": 80.0,
        "findings_resolved": 3,
        "delegated": True,
    }
    monkeypatch.setitem(sys.modules, "vulnparse_pin.core.passes.Remediation", fake_rem_pkg)
    monkeypatch.setitem(sys.modules, "vulnparse_pin.core.passes.Remediation.remediation_pass", fake_rem_mod)
    sim_del = _rpc_stdio_exchange(
        srv,
        [{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "vpp_simulate_remediation", "arguments": {"action_ids": ["rem-001"]}}}],
    )[0]["result"]["structuredContent"]
    assert sim_del["delegated"] is True
    assert sim_del["findings_resolved"] == 3


# ------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests
# ------------------------------------------------------------------


def test_adversarial_write_gating_deferral_validation_and_pfh_jail(tmp_path: Path) -> None:
    db_path, out_dir, decisions_path = _seed_v21_workspace(tmp_path)
    ws_dir = db_path.parent

    # 1. Read-only mode MUST omit write tools from tools/list AND reject them with -32601/isError
    ro_srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False))
    ro_resps = _rpc_stdio_exchange(
        ro_srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "vpp_scan_and_diff", "arguments": {"inputs": ["x"]}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "vpp_propose_deferral", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vpp_export_dossier", "arguments": {"output_path": "a.md", "format": "dossier-md"}}},
        ],
    )
    for resp in ro_resps:
        assert resp["error"]["code"] == -32601
        assert resp["error"]["data"]["isError"] is True

    # 2. vpp_propose_deferral rejects missing/empty/non-falsifiable assumptions & past expiry
    rw_srv = VppMcpServer(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            decisions_path=decisions_path,
            workspace_root=ws_dir,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    bad_deferrals = [
        {"asset_pattern": "1.2.3.4", "cve_or_rule_id": "CVE-2024-1111", "status": "deferred", "rationale": "r", "owner": "o", "expires_at": "2028-01-01"},
        {"asset_pattern": "1.2.3.4", "cve_or_rule_id": "CVE-2024-1111", "status": "deferred", "rationale": "r", "owner": "o", "expires_at": "2028-01-01", "assumptions": {}},
        {"asset_pattern": "1.2.3.4", "cve_or_rule_id": "CVE-2024-1111", "status": "deferred", "rationale": "r", "owner": "o", "expires_at": "2028-01-01", "assumptions": []},
        {"asset_pattern": "1.2.3.4", "cve_or_rule_id": "CVE-2024-1111", "status": "deferred", "rationale": "r", "owner": "o", "expires_at": "2028-01-01", "assumptions": ["vague excuse"]},
        {"asset_pattern": "1.2.3.4", "cve_or_rule_id": "CVE-2024-1111", "status": "deferred", "rationale": "r", "owner": "o", "expires_at": "2020-01-01", "assumptions": {"in_kev": False}},
    ]
    bad_resps = _rpc_stdio_exchange(
        rw_srv,
        [
            {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": {"name": "vpp_propose_deferral", "arguments": payload}}
            for idx, payload in enumerate(bad_deferrals)
        ],
    )
    for r in bad_resps:
        assert r["result"]["isError"] is True

    # 3. Export path traversal & symlink confinement checks
    outside_target = tmp_path / "escaped.md"
    sym_export = ws_dir / "sym_out.md"
    sym_export.symlink_to(outside_target)
    sym_manifest = ws_dir / "sym_manifest.json"
    sym_manifest.symlink_to(out_dir / "runmanifest.json")

    jail_resps = _rpc_stdio_exchange(
        rw_srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "vpp_export_dossier", "arguments": {"output_path": str(outside_target), "format": "dossier-md"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "vpp_export_dossier", "arguments": {"output_path": str(sym_export), "format": "dossier-md"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "vpp_verify_manifest", "arguments": {"manifest_path": str(sym_manifest)}},
            },
        ],
    )
    assert jail_resps[0]["result"]["isError"] is True
    assert not outside_target.exists()
    assert jail_resps[1]["result"]["isError"] is True
    assert jail_resps[2]["result"]["isError"] is True

    # 4. Oversized stdio line (> 4 MiB) is rejected without OOM
    oversized = b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + (b"a" * (MAX_MESSAGE_BYTES + 64)) + b'"}\n'
    out_buf = io.BytesIO()
    rw_srv.serve_stdio(stdin_stream=io.BytesIO(oversized), stdout_stream=out_buf)
    err_obj = json.loads(out_buf.getvalue().decode("utf-8").strip())
    assert err_obj["error"]["code"] == -32600


def test_adversarial_http_auth_host_origin_and_size_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _, _ = _seed_v21_workspace(tmp_path)
    cfg = McpServerConfig(db_path=db_path, allow_write=False)

    # Non-loopback host MUST fail closed without auth-token-env or with short/empty token
    with pytest.raises(ValueError, match="auth-token-env"):
        validate_http_security(host="0.0.0.0", port=8765, auth_token_env=None)

    monkeypatch.setenv("VPP_MCP_TEST_SECRET", "short")
    with pytest.raises(ValueError, match="at least 16"):
        validate_http_security(host="0.0.0.0", port=8765, auth_token_env="VPP_MCP_TEST_SECRET")

    # Strong token allows loopback HTTP server with bearer enforcement
    secret = "super-strong-mcp-secret-token-2026"
    monkeypatch.setenv("VPP_MCP_TEST_SECRET", secret)
    http_srv = create_http_server(cfg, host="127.0.0.1", port=0, auth_token_env="VPP_MCP_TEST_SECRET")
    t = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t.start()
    try:
        port = http_srv.server_port
        url = f"http://127.0.0.1:{port}/mcp"

        # Missing auth -> 401
        st, _ = _http_post_json(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers={"Host": f"127.0.0.1:{port}"})
        assert st == 401

        # Wrong auth -> 401
        st, _ = _http_post_json(
            url,
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Host": f"127.0.0.1:{port}", "Authorization": "Bearer wrong-token"},
        )
        assert st == 401

        # DNS rebinding Host header -> 403
        st, _ = _http_post_json(
            url,
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Host": f"evil.attacker.test:{port}", "Authorization": f"Bearer {secret}"},
        )
        assert st == 403

        # CSWSH foreign Origin header -> 403
        st, _ = _http_post_json(
            url,
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://evil.attacker.test",
                "Authorization": f"Bearer {secret}",
            },
        )
        assert st == 403

        # Null Origin -> 403
        st, _ = _http_post_json(
            url,
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "null",
                "Authorization": f"Bearer {secret}",
            },
        )
        assert st == 403

        # Oversized body (> 4 MiB) -> 413
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("POST", "/mcp", skip_host=True)
            conn.putheader("Host", f"127.0.0.1:{port}")
            conn.putheader("Authorization", f"Bearer {secret}")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(MAX_MESSAGE_BYTES + 128))
            conn.endheaders()
            resp_413 = conn.getresponse()
            assert resp_413.status == 413
        finally:
            conn.close()

        # Valid Host + Origin + Bearer -> 200
        st, body = _http_post_json(
            url,
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://localhost:{port}",
                "Authorization": f"Bearer {secret}",
            },
        )
        assert st == 200
        assert body["result"] == {}
    finally:
        http_srv.shutdown()
        http_srv.server_close()
        t.join(timeout=2)


def test_mcp01_concurrent_http_ro_rw_and_stdout_safety(tmp_path: Path) -> None:
    """MCP-01: Concurrent HTTP tool calls serialize safely without DuckDB lock conflicts or stdout race."""
    db_path, _, decisions_path = _seed_v21_workspace(tmp_path)
    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )
    http_srv = create_http_server(cfg, host="127.0.0.1", port=0)
    t = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t.start()
    orig_stdout = sys.stdout
    try:
        port = http_srv.server_port
        url = f"http://127.0.0.1:{port}/mcp"
        hdrs = {"Host": f"127.0.0.1:{port}"}

        def _worker(idx: int) -> tuple[int, dict]:
            if idx % 3 == 0:
                payload = {
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": {
                        "name": "vpp_propose_deferral",
                        "arguments": {
                            "asset_pattern": "198.51.100.77",
                            "cve_or_rule_id": "CVE-2021-44228",
                            "status": "deferred",
                            "rationale": f"Concurrent check #{idx}",
                            "owner": "secops@acme.test",
                            "expires_at": "2028-12-31",
                            "assumptions": {"in_kev": False},
                        },
                    },
                }
            else:
                payload = {
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": {"name": "vpp_run_overview", "arguments": {}},
                }
            return _http_post_json(url, payload, headers=hdrs)

        with cf.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, range(12)))

        for status, body in results:
            assert status == 200
            assert "result" in body
            assert body["result"]["isError"] is False
        assert sys.stdout is orig_stdout
    finally:
        http_srv.shutdown()
        http_srv.server_close()
        t.join(timeout=2)


def test_mcp02_deferral_rollback_on_db_failure_and_workspace_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MCP-02: Failed DB update rolls back decisions.yaml; workspace config overrides packaged defaults."""
    db_path, _, decisions_path = _seed_v21_workspace(tmp_path)
    ws_dir = db_path.parent
    before_bytes = decisions_path.read_bytes()

    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_path,
        workspace_root=ws_dir,
    )
    srv = VppMcpServer(cfg)

    # 1. Unknown run_id fails BEFORE mutating decisions.yaml
    err_resp = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": "198.51.100.77",
                        "cve_or_rule_id": "CVE-2021-44228",
                        "status": "deferred",
                        "rationale": "Should not persist on missing run",
                        "owner": "secops@acme.test",
                        "expires_at": "2028-12-31",
                        "assumptions": {"in_kev": False},
                        "run_id": "nonexistent-run",
                    },
                },
            }
        ],
    )[0]
    assert err_resp["result"]["isError"] is True
    assert decisions_path.read_bytes() == before_bytes

    # 2. Failure AFTER upsert_decision (e.g. ledger append error) rolls back decisions.yaml
    import vulnparse_pin.mcp.tools as tools_mod

    def _boom(*_a, **_kw):
        raise RuntimeError("simulated ledger write failure")

    monkeypatch.setattr(tools_mod, "_append_rechained_ledger_events_to_db", _boom)
    rollback_resp = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": "198.51.100.77",
                        "cve_or_rule_id": "CVE-2021-44228",
                        "status": "deferred",
                        "rationale": "Should roll back on ledger failure",
                        "owner": "secops@acme.test",
                        "expires_at": "2028-12-31",
                        "assumptions": {"in_kev": False},
                    },
                },
            }
        ],
    )[0]
    assert rollback_resp["result"]["isError"] is True
    assert decisions_path.read_bytes() == before_bytes
    monkeypatch.undo()

    # 3. Workspace config triplet overrides packaged defaults (F-05 parity)
    res_dir = resources.files("vulnparse_pin.resources")
    cfg_yaml_txt = res_dir.joinpath("config.yaml").read_text(encoding="utf-8")
    cfg_yaml_txt = cfg_yaml_txt.replace("static_sast_p1_cap: true", "static_sast_p1_cap: false")
    cfg_yaml_txt = cfg_yaml_txt.replace("mode: shadow", "mode: active")
    (ws_dir / "config.yaml").write_text(cfg_yaml_txt, encoding="utf-8")
    (ws_dir / "scoring.json").write_text(res_dir.joinpath("scoring.json").read_text(encoding="utf-8"), encoding="utf-8")
    (ws_dir / "tn_triage.json").write_text(res_dir.joinpath("tn_triage.json").read_text(encoding="utf-8"), encoding="utf-8")

    bundle, resolved_paths = srv.dispatcher._resolve_active_config_bundle_and_paths()
    assert resolved_paths.config_dir == ws_dir.resolve()
    assert bundle.triage_policy.static_sast_p1_cap is False
    assert bundle.ml_policy.mode == "active"


def test_mcp03_strict_schema_booleans_and_sep1865_parent_origin_checks(tmp_path: Path) -> None:
    """MCP-03: Reject string 'false' for boolean args, reject unknown keys, and enforce parent/origin checks in UI JS."""
    db_path, out_dir, _ = _seed_v21_workspace(tmp_path)
    srv = VppMcpServer(McpServerConfig(db_path=db_path, allow_write=False))
    manifest_path = out_dir / "runmanifest.json"

    bad_calls = [
        {"name": "vpp_query_findings", "arguments": {"in_kev": "false"}},
        {"name": "vpp_query_findings", "arguments": {"pre_kev": "false"}},
        {"name": "vpp_query_findings", "arguments": {"unmatched_shadow": "false"}},
        {"name": "vpp_diff_and_drift", "arguments": {"re_enrich": "false"}},
        {"name": "vpp_verify_manifest", "arguments": {"manifest_path": str(manifest_path), "verify_outputs": "false"}},
        {"name": "vpp_run_overview", "arguments": {"unexpected_extra": 123}},
    ]
    resps = _rpc_stdio_exchange(
        srv,
        [
            {"jsonrpc": "2.0", "id": idx + 1, "method": "tools/call", "params": call}
            for idx, call in enumerate(bad_calls)
        ],
    )
    for resp in resps:
        assert resp["result"]["isError"] is True

    res_html = render_workbench_html()
    assert "event.source !== window.parent" in res_html
    assert "event.origin !== hostOrigin" in res_html
    assert "getPostTargetOrigin()" in res_html


def test_rem01_and_mcp03_post_deferral_remediation_sync_and_fallback_suppression(tmp_path: Path) -> None:
    """REM-01 & MCP-03: vpp_propose_deferral re-syncs RemediationPass; fallback excludes suppressed findings."""
    from vulnparse_pin.core.passes.Remediation.remediation_pass import simulate_remediation
    from vulnparse_pin.mcp.tools import _simulate_remediation_fallback

    db_path = tmp_path / "ws" / "vpp_rem.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "ws" / "demo_out"
    decisions_path = tmp_path / "ws" / "decisions.yaml"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "decisions.yaml", decisions_path)
    assert cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--profile", "bod-26-04", "--no-ui"]) == 0

    cfg = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )
    srv = VppMcpServer(cfg)

    with VppDatabase(db_path, read_only=True) as db:
        rows, _ = query_findings_page(db, "demo-current", limit=50)
        log4j_row = next(r for r in rows if r.get("primary_cve") == "CVE-2021-44228")
        log4j_fid = str(log4j_row["finding_id"])
        log4j_asset_id = str(log4j_row["asset_id"])
        log4j_asset = str(
            log4j_row.get("ip_address")
            or log4j_row.get("hostname")
            or log4j_row.get("asset_id")
        )

    # Seed a verified CLEAN_NO_IOC_DETECTED triage_runs attestation covering log4j_row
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
                "trg_v1_0123456789abcdef",
                "demo-current",
                None,
                "2026-06-01T00:00:00Z",
                "2026-06-01T00:05:00Z",
                "TriagePlan@1.0",
                "VERIFIED",
                "CLEAN_NO_IOC_DETECTED",
                "{}",
                json.dumps([log4j_asset_id]),
                json.dumps([log4j_fid]),
                json.dumps(["linux_os_baseline"]),
                "{}",
                "sha256:" + "0" * 64,
                "sha256:" + "a" * 64,
                json.dumps({"triage_id": "trg_v1_0123456789abcdef", "run_id": "demo-current"}),
                json.dumps({"triage_id": "trg_v1_0123456789abcdef", "run_id": "demo-current"}),
                None,
                0,
                "{}",
            ],
        )

    plan_before = _rpc_stdio_exchange(
        srv,
        [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "vpp_remediation_plan", "arguments": {"limit": 50}}}],
    )[0]["result"]["structuredContent"]
    total_covered_before = sum(int(a["finding_count"]) for a in plan_before["actions"])
    assert total_covered_before > 0

    # Propose a deferral on CVE-2021-44228 -> must re-sync RemediationPass in DuckDB
    def_resp = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": log4j_asset,
                        "cve_or_rule_id": "CVE-2021-44228",
                        "status": "mitigated",
                        "rationale": "Compensating runtime control verified",
                        "owner": "secops@acme.test",
                        "expires_at": "2028-12-31",
                        "assumptions": {"in_kev": True, "max_cvss": 10.0},
                        "forensic_evidence": {
                            "triage_id": "trg_v1_0123456789abcdef",
                            "manifest_sha256": "sha256:" + "a" * 64,
                            "verdict": "CLEAN_NO_IOC_DETECTED",
                        },
                    },
                },
            }
        ],
    )[0]["result"]
    assert def_resp["isError"] is False

    plan_after = _rpc_stdio_exchange(
        srv,
        [{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vpp_remediation_plan", "arguments": {"limit": 50}}}],
    )[0]["result"]["structuredContent"]
    action_ids_after = [a["action_id"] for a in plan_after["actions"]]

    sim_after = _rpc_stdio_exchange(
        srv,
        [{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "vpp_simulate_remediation", "arguments": {"action_ids": action_ids_after}}}],
    )[0]["result"]["structuredContent"]

    total_covered_after = sum(int(a["finding_count"]) for a in plan_after["actions"])
    assert total_covered_after < total_covered_before
    assert sim_after["before"]["finding_count"] == total_covered_after
    assert sim_after["findings_resolved"] == total_covered_after
    assert sim_after["simulated_risk_after"] == 0.0

    # Verify _simulate_remediation_fallback matches real simulate_remediation and ignores suppressed links
    with VppDatabase(db_path, read_only=False) as db:
        db.execute(
            "INSERT OR IGNORE INTO remediation_action_findings (run_id, action_id, finding_id, is_primary_action) VALUES (?, ?, ?, ?)",
            ["demo-current", action_ids_after[0], log4j_fid, False],
        )
        real_sim = simulate_remediation(db, "demo-current", action_ids_after)
        fb_sim = _simulate_remediation_fallback(db, "demo-current", action_ids_after)
        assert fb_sim["before"]["finding_count"] == real_sim["before"]["finding_count"]
        assert fb_sim["before"]["total_operational_risk"] == real_sim["before"]["total_operational_risk"]
        assert fb_sim["delta"]["finding_count"] == real_sim["delta"]["finding_count"]
        assert fb_sim["delta"]["total_operational_risk"] == real_sim["delta"]["total_operational_risk"]
        assert log4j_fid not in fb_sim["resolved_finding_ids"]
