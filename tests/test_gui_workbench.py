# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit and adversarial tests for the VulnParse-Pin v2.1 GUI Workbench."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import concurrent.futures as cf
from datetime import date, timedelta
from html.parser import HTMLParser
import http.client
from importlib import resources
import json
import os
from pathlib import Path
import re
import shutil
import socket
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest

from vulnparse_pin import __version__
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.classes.execution_manifest import (
    EMPTY_LEDGER_ROOT,
    _canonical_json,
    _sha256_text,
)
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    get_shadow_assets,
    query_findings_page,
    upsert_remediation_actions,
)
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    VppGuiHttpServer,
    create_gui_http_server,
    serve_gui,
)


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _extract_sim_snapshot_body(html_text: str) -> str:
    """Extract the embedded #vpp-sim-snapshot JSON payload using stdlib HTMLParser."""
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


def _seed_gui_workspace(tmp_path: Path) -> Tuple[Path, Path, Path, Path]:
    """Create a populated DuckDB workspace plus demo assets.yaml (with stale rule) & decisions.yaml."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = ws_dir / "vpp_gui.db"
    out_dir = ws_dir / "demo_out"
    assets_path = ws_dir / "assets.yaml"
    decisions_path = ws_dir / "decisions.yaml"

    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "assets.yaml", assets_path)
        shutil.copy2(demo_dir / "decisions.yaml", decisions_path)

    # Append a guaranteed stale rule to assets.yaml using non-overlapping RFC 5737 TEST-NET-1
    assets_text = assets_path.read_text(encoding="utf-8")
    assets_path.write_text(
        assets_text.rstrip()
        + "\n  - id: stale-retired-subnet\n"
        + "    cidrs:\n"
        + "      - \"192.0.2.0/24\"\n"
        + "    internet_facing: false\n"
        + "    criticality: low\n"
        + "    owner: retired-ops@acme.test\n",
        encoding="utf-8",
    )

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
                SET epss_delta_7d = 0.08,
                    epss_delta_30d = 0.22,
                    epss_slope = 0.011,
                    pre_kev_score = 0.86,
                    pre_kev_flag = TRUE,
                    pre_kev_reasons_json = '["epss_velocity_spike","poc_observed"]'
                WHERE run_id = ? AND UPPER(cve_id) = UPPER(?)
                """,
                ["demo-current", target_cve],
            )

        db.execute(
            """
            UPDATE aci_signals
            SET ml_capabilities_json = ?,
                ml_attributions_json = ?,
                ml_confidence = 0.89,
                ml_model_id = 'aci-logreg-v3'
            WHERE run_id = ? AND finding_id = ?
            """,
            [
                json.dumps({"remote_execution": 0.89}),
                json.dumps([{"feature": "token:rce", "contribution": 0.41, "capability": "remote_execution"}]),
                "demo-current",
                target_fid,
            ],
        )

        # Ensure deterministic Remediation@1.0 actions exist for simulation tests
        existing_actions = db.execute(
            "SELECT COUNT(*) FROM remediation_actions WHERE run_id = ?", ["demo-current"]
        ).fetchone()[0]
        if int(existing_actions or 0) == 0:
            upsert_remediation_actions(
                db,
                "demo-current",
                [
                    {
                        "action_id": "rem-gui-001",
                        "rank": 1,
                        "action_type": "upgrade_package",
                        "target_key": "pkg:pypi/demo-pkg",
                        "title": "Upgrade demo-pkg",
                        "summary": "Resolves top risk finding",
                        "finding_count": 1,
                        "asset_count": 1,
                        "kev_count": 1,
                        "p1_count": 1,
                        "p2_count": 0,
                        "pre_kev_count": 1,
                        "operational_risk_reduced": 9.2,
                        "cumulative_risk_share": 0.65,
                        "metadata": {},
                    },
                    {
                        "action_id": "rem-gui-002",
                        "rank": 2,
                        "action_type": "remediate_service",
                        "target_key": "host:443:tls",
                        "title": "Harden TLS service",
                        "summary": "Resolves secondary finding",
                        "finding_count": 1,
                        "asset_count": 1,
                        "kev_count": 0,
                        "p1_count": 0,
                        "p2_count": 1,
                        "pre_kev_count": 0,
                        "operational_risk_reduced": 5.0,
                        "cumulative_risk_share": 1.0,
                        "metadata": {},
                    },
                ],
                [
                    {"action_id": "rem-gui-001", "finding_id": target_fid, "is_primary_action": True},
                    {"action_id": "rem-gui-002", "finding_id": second_fid, "is_primary_action": True},
                ],
            )

        # Ensure at least one unmatched shadow asset exists in demo-current
        if not get_shadow_assets(db, "demo-current"):
            db.execute(
                """
                INSERT INTO assets (
                    run_id, asset_id, canonical_key, hostname, ip_address,
                    declared_criticality, derived_criticality, internet_facing,
                    owner, env_tags_json, inventory_status, matched_rule_id, open_ports_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    "demo-current",
                    "ast_shadow_demo_01",
                    "ip:10.99.42.7",
                    "rogue-cache.internal.test",
                    "10.99.42.7",
                    "medium",
                    "high",
                    False,
                    None,
                    "{}",
                    "unmatched_shadow",
                    None,
                    "[6379, 8080]",
                ],
            )

    return db_path, assets_path, decisions_path, out_dir


@contextmanager
def _running_gui_server(
    config: GuiServerConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    auth_token_env: Optional[str] = None,
) -> Iterator[VppGuiHttpServer]:
    srv = create_gui_http_server(config, host=host, port=port, auth_token_env=auth_token_env)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    host: str = "127.0.0.1",
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        hdrs = dict(headers or {})
        conn.putrequest(method, path, skip_host=("Host" in hdrs), skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        if body is not None and "Content-Length" not in hdrs and "Transfer-Encoding" not in hdrs:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders()
        if body is not None:
            conn.send(body)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _rpc_post(
    port: int,
    csrf_token: str,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    body = json.dumps({"method": method, "params": params or {}}).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "X-VPP-CSRF": csrf_token,
    }
    if extra_headers:
        hdrs.update(extra_headers)
    status, _, raw = _http_call(port, "POST", "/api/rpc", headers=hdrs, body=body)
    return status, json.loads(raw.decode("utf-8"))


def _extract_meta(doc: str, name: str) -> Optional[str]:
    match = re.search(rf'<meta\s+name="{re.escape(name)}"\s+content="([^"]*)"', doc)
    return match.group(1) if match else None


def _verify_ledger_chain(db_path: Path, run_id: str) -> List[str]:
    """Verify unbroken SHA-256 hash chain across all ledger_events for `run_id`, returning event_types."""
    with VppDatabase(db_path, read_only=True) as db:
        rows = db.execute(
            """
            SELECT seq, ts, component, event_type, subject_ref, why, evidence_digest, prev_hash, entry_hash
            FROM ledger_events
            WHERE run_id = ?
            ORDER BY seq ASC
            """,
            [run_id],
        ).fetchall()
    assert rows, f"Expected ledger_events rows for run {run_id}"
    expected_prev = EMPTY_LEDGER_ROOT
    event_types: List[str] = []
    for idx, (seq, ts, comp, ev_type, subj, why_raw, ev_digest, prev_hash, entry_hash) in enumerate(rows, start=1):
        assert int(seq) == idx
        assert prev_hash == expected_prev
        why_obj = json.loads(why_raw) if isinstance(why_raw, str) else why_raw
        hash_input = {
            "seq": int(seq),
            "ts": ts,
            "component": comp,
            "event_type": ev_type,
            "subject_ref": subj,
            "why": why_obj,
            "evidence_digest": ev_digest,
            "prev_hash": prev_hash,
        }
        assert entry_hash == _sha256_text(_canonical_json(hash_input))
        expected_prev = entry_hash
        event_types.append(str(ev_type))
    return event_types


# ------------------------------------------------------------------
# Pillar 1: Ergonomics & Core GUI HTTP Endpoints
# ------------------------------------------------------------------


def test_pillar1_gui_workbench_html_headers_and_readonly_rpcs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path, assets_path, decisions_path, _ = _seed_gui_workspace(tmp_path)
    ws_files_before = sorted(p.relative_to(db_path.parent) for p in db_path.parent.rglob("*"))

    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=False,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )

    with _running_gui_server(cfg) as srv:
        port = srv.server_port

        # GET / returns 8-tab HTML with strict security headers and CSRF meta
        status, hdrs, raw_html = _http_call(port, "GET", "/")
        assert status == 200
        assert "text/html" in hdrs["content-type"]
        assert hdrs["x-frame-options"] == "DENY"
        assert hdrs["x-content-type-options"] == "nosniff"
        assert hdrs["referrer-policy"] == "no-referrer"
        assert hdrs["cache-control"] == "no-store"
        csp = hdrs["content-security-policy"]
        assert "default-src 'none'" in csp
        assert "connect-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp

        doc = raw_html.decode("utf-8")
        csrf = _extract_meta(doc, "vpp-csrf")
        assert csrf == srv.csrf_token
        assert _extract_meta(doc, "vpp-gui-mode") == "loopback"
        assert _extract_meta(doc, "vpp-allow-write") == "false"
        for tab_id in ("overview", "simulator", "findings", "assets", "deferrals", "diff", "exports", "triage"):
            assert f'data-tab="{tab_id}"' in doc
            assert f'data-panel="{tab_id}"' in doc

        # GET /healthz
        st_hz, _, raw_hz = _http_call(port, "GET", "/healthz")
        assert st_hz == 200
        hz = json.loads(raw_hz.decode("utf-8"))
        assert hz == {"status": "ok", "mode": "gui", "version": __version__, "allow_write": False}

        # gui_list_runs
        st, body = _rpc_post(port, csrf, "gui_list_runs", {})
        assert st == 200 and body["ok"] is True
        run_ids = [r["run_id"] for r in body["result"]["runs"]]
        assert "demo-current" in run_ids
        assert body["result"]["allow_write"] is False
        assert body["result"]["has_assets_path"] is True
        assert body["result"]["has_decisions_path"] is True

        # vpp_run_overview
        st, body = _rpc_post(port, csrf, "vpp_run_overview", {"run_id": "demo-current"})
        assert st == 200 and body["ok"] is True
        assert body["result"]["run_id"] == "demo-current"
        assert body["result"]["summary"]["total_findings"] >= 2

        # vpp_query_findings
        st, body = _rpc_post(port, csrf, "vpp_query_findings", {"run_id": "demo-current", "limit": 10})
        assert st == 200 and body["ok"] is True
        findings = body["result"]["findings"]
        assert len(findings) >= 2
        first_fid = findings[0]["finding_id"]

        # vpp_explain_finding
        st, body = _rpc_post(port, csrf, "vpp_explain_finding", {"run_id": "demo-current", "finding_id": first_fid})
        assert st == 200 and body["ok"] is True
        assert body["result"]["finding"]["finding_id"] == first_fid
        assert "score_trace" in body["result"]

        # vpp_remediation_plan
        st, body = _rpc_post(port, csrf, "vpp_remediation_plan", {"run_id": "demo-current", "limit": 20})
        assert st == 200 and body["ok"] is True
        actions = body["result"]["actions"]
        assert len(actions) >= 1
        first_aid = actions[0]["action_id"]

        # vpp_simulate_remediation
        st, body = _rpc_post(
            port,
            csrf,
            "vpp_simulate_remediation",
            {"run_id": "demo-current", "action_ids": [first_aid]},
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["findings_resolved"] >= 1
        assert body["result"]["risk_reduced"] >= 0.0

        # vpp_diff_and_drift
        st, body = _rpc_post(
            port,
            csrf,
            "vpp_diff_and_drift",
            {"base_run_id": "demo-baseline", "target_run_id": "demo-current"},
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["base_run_id"] == "demo-baseline"
        assert body["result"]["target_run_id"] == "demo-current"

        # gui_assets_overview
        st, body = _rpc_post(port, csrf, "gui_assets_overview", {"run_id": "demo-current"})
        assert st == 200 and body["ok"] is True
        assert body["result"]["shadow_assets_count"] >= 1
        assert body["result"]["stale_rule_count"] >= 1

        # gui_render_export (dossier-html + simulator-html, strictly in-memory!)
        for fmt in ("dossier-html", "dossier-md", "roadmap-html", "remediation-md", "remediation-json", "simulator-html"):
            st, body = _rpc_post(port, csrf, "gui_render_export", {"run_id": "demo-current", "format": fmt})
            assert st == 200 and body["ok"] is True, f"Export {fmt} failed: {body}"
            res = body["result"]
            assert res["filename"]
            assert res["mime_type"]
            assert len(res["content"]) > 50
            if fmt == "simulator-html":
                assert 'name="vpp-gui-mode" content="static-simulator"' in res["content"]
                assert "connect-src 'none'" in res["content"]
                assert 'id="vpp-sim-snapshot"' in res["content"]

    # Read-only GUI operations must NEVER write any files to workspace disk
    ws_files_after = sorted(p.relative_to(db_path.parent) for p in db_path.parent.rglob("*"))
    assert ws_files_after == ws_files_before

    # serve_gui(open_browser=False) must NOT launch browser
    opened: List[str] = []
    monkeypatch.setattr("vulnparse_pin.ui.gui_server.webbrowser.open", lambda u: opened.append(u))
    monkeypatch.setattr(VppGuiHttpServer, "serve_forever", lambda self: None)
    assert serve_gui(cfg, host="127.0.0.1", port=0, open_browser=False) == 0
    assert opened == []


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Concurrency & 3-Mode Contracts)
# ------------------------------------------------------------------


def test_pillar2_concurrent_readonly_requests_and_workbench_mode_invariants(tmp_path: Path) -> None:
    db_path, seeded_assets, _, _ = _seed_gui_workspace(tmp_path)
    seeded_assets.unlink()
    # Test without any assets.yaml present (clean None fallback) and concurrent HTTP traffic over read-only DB
    cfg = GuiServerConfig(db_path=db_path, allow_write=False, assets_path=None)

    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        csrf = srv.csrf_token

        tasks = [
            ("gui_list_runs", {}),
            ("vpp_run_overview", {"run_id": "demo-current"}),
            ("vpp_query_findings", {"run_id": "demo-current", "limit": 15}),
            ("vpp_remediation_plan", {"run_id": "demo-current", "limit": 10}),
            ("gui_assets_overview", {"run_id": "demo-current"}),
            ("gui_render_export", {"run_id": "demo-current", "format": "simulator-html"}),
        ] * 4  # 24 concurrent HTTP requests

        def _worker(item: Tuple[str, Dict[str, Any]]) -> Tuple[str, int, bool]:
            m, p = item
            st, body = _rpc_post(port, csrf, m, p)
            return m, st, bool(body.get("ok"))

        with cf.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, tasks))
        assert all(st == 200 and ok for _, st, ok in results), f"Concurrent failures: {results}"

        # assets_path=None fallback returns clean empty stale_rules
        st, ao = _rpc_post(port, csrf, "gui_assets_overview", {"run_id": "demo-current"})
        assert st == 200 and ao["ok"] is True
        assert ao["result"]["assets_path"] is None
        assert ao["result"]["stale_rules"] == []

    # Default MCP mode invariants
    mcp_html = render_workbench_html()
    assert len(mcp_html.encode("utf-8")) < 200_000
    assert "innerHTML" not in mcp_html
    assert "innerhtml" not in mcp_html.lower()
    assert "http://" not in mcp_html and "https://" not in mcp_html
    assert "connect-src 'none'" in mcp_html
    for required_token in (
        "ui/initialize",
        "ui/notifications/tool-result",
        "vpp_simulate_remediation",
        "Object.create(null)",
        "hasOwn(pendingCalls",
        "hasVerifiedHostOrigin",
        "RPC_TIMEOUT_MS",
        "res.isError === true",
        'vLow.indexOf("url(")',
        "Number.isFinite(rawContrib)",
        "getPostTargetOrigin()",
        "event.source !== window.parent",
        "event.origin !== hostOrigin",
    ):
        assert required_token in mcp_html, f"Missing required MCP UI guard: {required_token}"

    # Static-simulator mode embeds escaped snapshot with connect-src 'none'
    snap_json = json.dumps({"run_id": "demo-current", "findings": [], "actions": []})
    static_html = render_workbench_html(
        mode="static-simulator",
        embedded_snapshot_json=snap_json,
        initial_run_id="demo-current",
    )
    assert "connect-src 'none'" in static_html
    assert '<meta name="vpp-gui-mode" content="static-simulator">' in static_html
    assert '<script id="vpp-sim-snapshot" type="application/json">' in static_html

    with pytest.raises(ValueError, match="Unsupported workbench mode"):
        render_workbench_html(mode="invalid-mode")


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (--allow-write & Hash-Chained Ledger)
# ------------------------------------------------------------------


def test_pillar3_write_gated_deferral_and_shadow_asset_promotion_ledger_chain(tmp_path: Path) -> None:
    db_path, assets_path, decisions_path, _ = _seed_gui_workspace(tmp_path)
    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )
    future_date = (date.today() + timedelta(days=90)).isoformat()

    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        status, _, raw_html = _http_call(port, "GET", "/")
        assert status == 200
        doc = raw_html.decode("utf-8")
        assert _extract_meta(doc, "vpp-allow-write") == "true"
        csrf = _extract_meta(doc, "vpp-csrf")
        assert csrf == srv.csrf_token

        # 1. gui_propose_deferral requires valid falsifiable assumptions & future expiry
        st_bad, bad_body = _rpc_post(
            port,
            csrf,
            "gui_propose_deferral",
            {
                "run_id": "demo-current",
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-99999",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_date,
                "rationale": "Missing assumptions should fail",
                "assumptions": {},
            },
        )
        assert st_bad == 400 and bad_body["ok"] is False

        # Valid deferral writes decisions.yaml + hash-chained GUI_DEFERRAL_RECORDED event
        st_ok, def_body = _rpc_post(
            port,
            csrf,
            "gui_propose_deferral",
            {
                "run_id": "demo-current",
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-55555",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_date,
                "rationale": "Compensating WAF rule verified until next maintenance window",
                "assumptions": {"in_kev": False, "max_epss": 0.35},
            },
        )
        assert st_ok == 200 and def_body["ok"] is True
        assert def_body["result"]["ledger_event_type"] == "GUI_DEFERRAL_RECORDED"
        assert def_body["result"]["ledger_events_appended"] >= 1

        reg = DecisionsRegistry.from_file(decisions_path)
        assert any(e.cve_or_rule_id == "CVE-2024-55555" for e in reg.entries)

        # 2. gui_promote_shadow_asset writes schema-valid rule to assets.yaml + hash-chained GUI_ASSET_RULE_PROMOTED
        st_ao, ao_body = _rpc_post(port, csrf, "gui_assets_overview", {"run_id": "demo-current"})
        assert st_ao == 200 and ao_body["ok"] is True
        shadow = ao_body["result"]["shadow_assets"][0]

        st_promo, promo_body = _rpc_post(
            port,
            csrf,
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "rule_id": "promoted-shadow-cache",
                "asset_id": shadow["asset_id"],
                "ip_address": shadow.get("ip_address") or "10.99.42.7",
                "hostname": shadow.get("hostname") or "rogue-cache.internal.test",
                "criticality": "high",
                "internet_facing": False,
                "owner": "platform-infra@acme.test",
                "env": ["prod", "internal"],
            },
        )
        assert st_promo == 200 and promo_body["ok"] is True
        assert promo_body["result"]["rule_id"] == "promoted-shadow-cache"
        assert promo_body["result"]["ledger_event_type"] == "GUI_ASSET_RULE_PROMOTED"
        assert promo_body["result"]["ledger_events_appended"] >= 1

        # Verify assets.yaml validates cleanly against assets.schema.json and matches the promoted asset
        matcher = AssetContextMatcher.from_file(assets_path)
        assert any(r.rule_id == "promoted-shadow-cache" for r in matcher.rules)
        resolved = matcher.resolve(
            ip=shadow.get("ip_address") or "10.99.42.7",
            hostname=shadow.get("hostname") or "rogue-cache.internal.test",
        )
        assert resolved.inventory_status == "matched"
        assert resolved.matched_rule_id == "promoted-shadow-cache"
        assert resolved.declared_criticality == "high"
        assert resolved.owner == "platform-infra@acme.test"

    # Verify cryptographic hash chain integrity of ALL ledger_events including both GUI events
    events = _verify_ledger_chain(db_path, "demo-current")
    assert "GUI_DEFERRAL_RECORDED" in events
    assert "GUI_ASSET_RULE_PROMOTED" in events


# ------------------------------------------------------------------
# Pillar 4: Adversarial Security Gates
# ------------------------------------------------------------------


def test_pillar4_adversarial_csrf_rebinding_origin_ct_write_gate_and_xss_escape(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path, assets_path, decisions_path, _ = _seed_gui_workspace(tmp_path)
    orig_assets_bytes = assets_path.read_bytes()
    orig_decisions_bytes = decisions_path.read_bytes()

    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=False,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )

    # 1. Non-loopback bind 0.0.0.0 without --auth-token-env must fail closed with ValueError
    with pytest.raises(ValueError, match="Refusing non-loopback HTTP bind"):
        create_gui_http_server(cfg, host="0.0.0.0", port=0, auth_token_env=None)

    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        csrf = srv.csrf_token
        rpc_body = json.dumps({"method": "gui_list_runs", "params": {}}).encode("utf-8")

        # 2. Missing X-VPP-CSRF -> 403
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "application/json"},
            body=rpc_body,
        )
        assert st == 403

        # 3. Wrong X-VPP-CSRF -> 403
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "application/json", "X-VPP-CSRF": "forged-token"},
            body=rpc_body,
        )
        assert st == 403

        # 4. Spoofed Host header (DNS rebinding) -> 403
        st, _, _ = _http_call(
            port,
            "GET",
            "/",
            headers={"Host": "evil.rebind.test"},
        )
        assert st == 403
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={
                "Host": "evil.rebind.test",
                "Content-Type": "application/json",
                "X-VPP-CSRF": csrf,
            },
            body=rpc_body,
        )
        assert st == 403

        # 5. Spoofed Origin header -> 403
        for bad_origin in ("http://evil.example", "null"):
            st, _, _ = _http_call(
                port,
                "POST",
                "/api/rpc",
                headers={
                    "Origin": bad_origin,
                    "Content-Type": "application/json",
                    "X-VPP-CSRF": csrf,
                },
                body=rpc_body,
            )
            assert st == 403

        # 6. Wrong Content-Type: text/plain -> 415
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "text/plain", "X-VPP-CSRF": csrf},
            body=rpc_body,
        )
        assert st == 415

        # 7. Transfer-Encoding: chunked -> 501
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={
                "Content-Type": "application/json",
                "X-VPP-CSRF": csrf,
                "Transfer-Encoding": "chunked",
            },
            body=b"0\r\n\r\n",
        )
        assert st == 501

        # 8. Duplicate X-VPP-CSRF header -> 400 (using raw socket to emit duplicate header cleanly)
        raw_req = (
            f"POST /api/rpc HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Type: application/json\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"X-VPP-CSRF: {csrf}\r\n"
            f"Content-Length: {len(rpc_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + rpc_body
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(raw_req)
            resp_raw = sock.recv(4096)
        assert resp_raw.startswith(b"HTTP/1.1 400 ")

        # 9. Write-gated RPCs without --allow-write -> 403 (and files untouched!)
        future_date = (date.today() + timedelta(days=30)).isoformat()
        st_def, body_def = _rpc_post(
            port,
            csrf,
            "gui_propose_deferral",
            {
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-77777",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_date,
                "rationale": "Should be blocked without allow_write",
                "assumptions": {"in_kev": False},
            },
        )
        assert st_def == 403 and body_def["ok"] is False

        st_pro, body_pro = _rpc_post(
            port,
            csrf,
            "gui_promote_shadow_asset",
            {
                "rule_id": "blocked-shadow",
                "ip_address": "10.99.42.7",
                "criticality": "high",
            },
        )
        assert st_pro == 403 and body_pro["ok"] is False
        assert assets_path.read_bytes() == orig_assets_bytes
        assert decisions_path.read_bytes() == orig_decisions_bytes

        # 10. Deep JSON nesting -> 400
        deep_body = ("[" * 1000 + "]" * 1000).encode("ascii")
        st_deep, _, _ = _http_call(
            port,
            "POST",
            "/api/rpc",
            headers={"Content-Type": "application/json", "X-VPP-CSRF": csrf},
            body=deep_body,
        )
        assert st_deep == 400

        # 11. Unexpected internal error -> sanitized 500 (no path or traceback leaked)
        def _boom(_method: str, _params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            raise KeyError("/secret/internal/leak/vpp.db")

        monkeypatch.setattr(srv.gui_app, "dispatch", _boom)
        st_500, body_500 = _rpc_post(port, csrf, "gui_list_runs", {})
        assert st_500 == 500 and body_500["ok"] is False
        assert "/secret/internal" not in body_500["error"]

    # 12. Optional Bearer auth gate -> 401 without token, 200 with valid Bearer token
    monkeypatch.setenv("VPP_TEST_GUI_TOKEN", "super-secret-gui-bearer-token-2026")
    with _running_gui_server(cfg, host="127.0.0.1", port=0, auth_token_env="VPP_TEST_GUI_TOKEN") as auth_srv:
        st_unauth, hdrs_unauth, _ = _http_call(auth_srv.server_port, "GET", "/healthz")
        assert st_unauth == 401
        assert hdrs_unauth.get("www-authenticate") == "Bearer"

        st_auth, _, _ = _http_call(
            auth_srv.server_port,
            "GET",
            "/healthz",
            headers={"Authorization": "Bearer super-secret-gui-bearer-token-2026"},
        )
        assert st_auth == 200

    # 13. </script> XSS injection inside embedded_snapshot_json is defensively escaped
    malicious_snapshot = json.dumps({"title": "</script><script>alert(1)</script>&<img src=x>"})
    rendered = render_workbench_html(mode="static-simulator", embedded_snapshot_json=malicious_snapshot)
    assert "</script><script>alert(1)" not in rendered
    assert "\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e\\u0026\\u003cimg" in rendered


def test_gui_fv02_fv03_fv04_promotion_refresh_rollback_and_static_presets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import vulnparse_pin.ui.gui_server as gui_mod
    from vulnparse_pin.storage.db import VppDatabase

    # 1. Verify UI JS fixes for FV-02 (blank rule_id -> undefined, full reload) and FV-04 (static preset actionTypeFilter)
    html_loop = render_workbench_html(mode="loopback", csrf_token="tok", allow_write=True)
    assert 'document.getElementById("vpp-promo-id").value.trim() || undefined' in html_loop
    assert "var filteredActs = acts;" in html_loop

    # 2. FV-02: Launch GUI with assets_path=None; promote a shadow asset with omitted rule_id (auto-ID)
    db_path, _, decisions_path, _ = _seed_gui_workspace(tmp_path)
    run_id = "demo-current"
    default_assets_path = db_path.parent / "assets.yaml"
    if default_assets_path.exists():
        default_assets_path.unlink()

    cfg = GuiServerConfig(
        db_path=db_path,
        run_id=run_id,
        allow_write=True,
        assets_path=None,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )
    app = gui_mod.VppGuiApp(cfg)

    runs_before = app.dispatch("gui_list_runs", {})
    assert runs_before["has_assets_path"] is False
    ov_before = app.dispatch("vpp_run_overview", {"run_id": run_id})
    assets_before = app.dispatch("gui_assets_overview", {"run_id": run_id})
    shadow_list = assets_before["shadow_assets"]
    assert len(shadow_list) >= 1
    target_shadow = shadow_list[0]
    shadow_aid = target_shadow["asset_id"]
    shadow_count_before = int(ov_before["summary"]["shadow_assets"])
    assert shadow_count_before >= 1

    # Promote with rule_id omitted -> auto-generated promoted-* ID
    promo_res = app.dispatch(
        "gui_promote_shadow_asset",
        {
            "run_id": run_id,
            "asset_id": shadow_aid,
            "criticality": "high",
            "internet_facing": True,
            "owner": "secops-auto",
        },
    )
    assert promo_res["rule_id"].startswith("promoted-")
    assert default_assets_path.is_file()

    # gui_list_runs and gui_assets_overview now see <db_dir>/assets.yaml automatically
    runs_after = app.dispatch("gui_list_runs", {})
    assert runs_after["has_assets_path"] is True
    assets_after = app.dispatch("gui_assets_overview", {"run_id": run_id})
    assert assets_after["assets_path"] is not None
    assert Path(assets_after["assets_path"]).resolve() == default_assets_path.resolve()

    # DuckDB Overview and Findings immediately reflect the promoted asset as matched (not stale shadow)
    ov_after = app.dispatch("vpp_run_overview", {"run_id": run_id})
    assert int(ov_after["summary"]["shadow_assets"]) < shadow_count_before
    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute(
            "SELECT inventory_status, matched_rule_id FROM assets WHERE run_id = ? AND asset_id = ?",
            [run_id, shadow_aid],
        ).fetchone()
    assert row is not None and row[0] == "matched" and row[1] == promo_res["rule_id"]

    # 3. FV-03: Fault injection during gui_propose_deferral & gui_promote_shadow_asset rolls back YAML + DuckDB cleanly
    orig_dec_bytes = decisions_path.read_bytes()
    orig_assets_bytes = default_assets_path.read_bytes()
    with VppDatabase(db_path, read_only=True) as db:
        orig_ledger_count = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", [run_id]
        ).fetchone()[0]
        orig_matched_count = db.execute(
            "SELECT COUNT(*) FROM assets WHERE run_id = ? AND inventory_status = 'matched'", [run_id]
        ).fetchone()[0]

    def _boom_pass(_self: Any, _ctx: Any) -> Any:
        raise RuntimeError("injected mid-refresh crash")

    monkeypatch.setattr(gui_mod.RemediationPass, "run", _boom_pass)

    future_date = (date.today() + timedelta(days=45)).isoformat()
    with pytest.raises(RuntimeError, match="injected mid-refresh crash"):
        app.dispatch(
            "gui_propose_deferral",
            {
                "run_id": run_id,
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-99991",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_date,
                "rationale": "Must roll back atomically on DB pass crash",
                "assumptions": {"in_kev": False},
            },
        )
    assert decisions_path.read_bytes() == orig_dec_bytes

    with pytest.raises(RuntimeError, match="injected mid-refresh crash"):
        app.dispatch(
            "gui_promote_shadow_asset",
            {
                "run_id": run_id,
                "rule_id": "must-rollback-rule",
                "ip_address": "198.51.100.88",
                "criticality": "critical",
                "internet_facing": True,
                "owner": "secops",
            },
        )
    assert default_assets_path.read_bytes() == orig_assets_bytes
    with VppDatabase(db_path, read_only=True) as db:
        after_ledger_count = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", [run_id]
        ).fetchone()[0]
        after_matched_count = db.execute(
            "SELECT COUNT(*) FROM assets WHERE run_id = ? AND inventory_status = 'matched'", [run_id]
        ).fetchone()[0]
    assert after_ledger_count == orig_ledger_count
    assert after_matched_count == orig_matched_count


def test_gui_server_imports_cleanly_without_textual_or_rich() -> None:
    import subprocess
    import sys

    probe = "\n".join(
        [
            "import sys",
            "sys.modules['textual'] = None",
            "sys.modules['rich'] = None",
            "sys.modules['rich.text'] = None",
            "import vulnparse_pin.ui as ui",
            "assert dir(ui) == sorted(ui.__all__)",
            "assert 'VppApp' not in ui.__all__",
            "assert 'DeferralModal' not in ui.__all__",
            "ns = {}",
            "exec('from vulnparse_pin.ui import *', ns)",
            "assert 'serve_gui' in ns and 'create_gui_http_server' in ns",
            "try:",
            "    _ = ui.VppApp",
            "    raise AssertionError('Expected ImportError for VppApp')",
            "except ImportError as exc:",
            "    assert 'vulnparse-pin[ui]' in str(exc), str(exc)",
            "try:",
            "    _ = ui.nonexistent_attr_xyz",
            "    raise AssertionError('Expected AttributeError')",
            "except AttributeError:",
            "    pass",
            "from vulnparse_pin.ui.gui_server import create_gui_http_server, serve_gui",
            "print('GUI_ZERO_EXTRA_OK')",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"GUI import failed without [ui] extras: {proc.stderr}"
    assert "GUI_ZERO_EXTRA_OK" in proc.stdout

    # Spec-less synthetic stub module (__spec__ is None) must not crash import
    stub_probe = "\n".join(
        [
            "import sys, types",
            "stub = types.ModuleType('textual')",
            "stub.__spec__ = None",
            "sys.modules['textual'] = stub",
            "import vulnparse_pin.ui as ui",
            "assert 'VppApp' not in ui.__all__",
            "assert 'DeferralModal' not in ui.__all__",
            "assert 'serve_gui' in ui.__all__",
            "print('GUI_SPECLESS_STUB_OK')",
        ]
    )
    stub_proc = subprocess.run(
        [sys.executable, "-c", stub_probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert stub_proc.returncode == 0, f"GUI import crashed on spec-less stub: {stub_proc.stderr}"
    assert "GUI_SPECLESS_STUB_OK" in stub_proc.stdout


def test_val01_simulator_html_strips_and_escapes_hostile_run_id(tmp_path: Path) -> None:
    import re

    from vulnparse_pin.reporting.renderer import render_simulator_html

    db_path, _, _, _ = _seed_gui_workspace(tmp_path)
    hostile_run_id = "run-x\"'</script><svg/onload=alert(1)>\x1b[31m\n\u2028${7*7}"
    with VppDatabase(db_path) as db:
        db.execute(
            """
            INSERT INTO runs (run_id, created_at_utc, vpp_version, profile)
            VALUES (?, '2026-12-02T00:00:00Z', '2.1.0', 'default')
            """,
            [hostile_run_id],
        )
    with VppDatabase(db_path, read_only=True) as db:
        rendered = render_simulator_html(db, hostile_run_id)
    assert "\x1b[31m" not in rendered
    assert "\u2028" not in rendered
    assert "<svg/onload=alert(1)>" not in rendered
    assert 'content="run-x"' not in rendered
    assert 'name="vpp-initial-run"' in rendered
    assert "&quot;&#x27;&lt;/script&gt;&lt;svg/onload=alert(1)&gt;" in rendered

    snapshot = json.loads(_extract_sim_snapshot_body(rendered))
    assert "\x1b" not in snapshot["run_id"]
    assert "\n" not in snapshot["run_id"]
    assert snapshot["run_id"].startswith("run-x\"'</script><svg/onload=alert(1)>")


def test_gui_deferrals_overview_inline_tags_and_decision_status_filters(tmp_path: Path) -> None:
    """Verify gui_deferrals_overview, decision_status filters, and post-deferral tagging."""
    db_path, assets_path, decisions_path, _ = _seed_gui_workspace(tmp_path)
    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_path,
        decisions_path=decisions_path,
        workspace_root=db_path.parent,
    )

    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        _, _, raw_html = _http_call(port, "GET", "/")
        doc = raw_html.decode("utf-8")
        csrf = _extract_meta(doc, "vpp-csrf")
        assert csrf is not None
        assert 'id="vpp-tab-deferrals"' in doc
        assert 'data-ffilter="deferred"' in doc
        assert 'data-ffilter="invalidated"' in doc
        assert 'data-ffilter="active"' in doc
        assert "--vpp-bg-elevated" in doc
        assert "vpp-kv-grid" in doc
        assert "vpp-kv-cell" in doc
        assert "vpp-kv-inline" in doc

        # Reject unknown param on gui_deferrals_overview fail-closed
        st_bad, body_bad = _rpc_post(port, csrf, "gui_deferrals_overview", {"unexpected": True})
        assert st_bad == 400 and body_bad["ok"] is False

        # Reject invalid decision_status filter fail-closed
        st_bad_ds, body_bad_ds = _rpc_post(
            port, csrf, "vpp_query_findings", {"run_id": "demo-current", "decision_status": "bogus_status"}
        )
        assert st_bad_ds == 400 and body_bad_ds["ok"] is False

        # Fetch an active finding and record a valid deferral without in_kev=false assumption
        st_act, body_act = _rpc_post(
            port, csrf, "vpp_query_findings", {"run_id": "demo-current", "decision_status": "active", "limit": 20}
        )
        assert st_act == 200 and body_act["ok"] is True
        # Reject empty assumptions fail-closed (every deferral requires a falsifiable predicate)
        active_rows = body_act["result"]["findings"]
        assert active_rows
        target = next((r for r in active_rows if r.get("primary_cve") and not r.get("in_kev")), active_rows[0])
        target_cve = str(target.get("primary_cve") or target["finding_id"])
        target_asset = str(target.get("hostname") or target.get("ip_address") or target["asset_id"])

        st_empty_asm, body_empty_asm = _rpc_post(
            port,
            csrf,
            "gui_propose_deferral",
            {
                "run_id": "demo-current",
                "asset_pattern": target_asset,
                "cve_or_rule_id": target_cve,
                "status": "deferred",
                "owner": "ux-review@acme.test",
                "expires_at": "2028-06-01",
                "rationale": "Empty assumptions must fail closed.",
                "assumptions": {},
            },
        )
        assert st_empty_asm == 400 and body_empty_asm["ok"] is False

        valid_assumptions = {"in_kev": False} if not target.get("in_kev") else {"max_epss": 1.0}
        st_def, body_def = _rpc_post(
            port,
            csrf,
            "gui_propose_deferral",
            {
                "run_id": "demo-current",
                "asset_pattern": target_asset,
                "cve_or_rule_id": target_cve,
                "status": "deferred",
                "owner": "ux-review@acme.test",
                "expires_at": "2028-06-01",
                "rationale": "Tracked under scheduled maintenance window.",
                "assumptions": valid_assumptions,
            },
        )
        assert st_def == 200 and body_def["ok"] is True
        def_res = body_def["result"]
        dec_id = def_res["decision"]["id"]
        assert def_res["matched_findings_count"] >= 1
        assert def_res["effective_statuses"].get("deferred_valid", 0) >= 1

        # vpp_query_findings(decision_status="waived") now returns the tagged finding
        st_w, body_w = _rpc_post(
            port, csrf, "vpp_query_findings", {"run_id": "demo-current", "decision_status": "waived", "limit": 50}
        )
        assert st_w == 200 and body_w["ok"] is True
        waived_rows = body_w["result"]["findings"]
        assert any(r["finding_id"] == target["finding_id"] and r["decision_status"] == "deferred_valid" for r in waived_rows)

        # gui_deferrals_overview lists BOTH the tagged finding and the registry rule with matched count
        st_ov, body_ov = _rpc_post(port, csrf, "gui_deferrals_overview", {"run_id": "demo-current"})
        assert st_ov == 200 and body_ov["ok"] is True
        ov = body_ov["result"]
        assert ov["summary"]["deferred_valid_count"] >= 1
        assert ov["summary"]["waived_total"] >= 1
        assert ov["summary"]["registry_rule_count"] >= 1
        assert any(
            f["finding_id"] == target["finding_id"]
            and f["decision_id"] == dec_id
            and f["owner"] == "ux-review@acme.test"
            for f in ov["findings"]
        )
        assert any(
            r["id"] == dec_id and r["matched_findings_count"] >= 1
            for r in ov["rules"]
        )

        # Static simulator-html export embeds deferred_findings for offline Tab 5
        st_exp, body_exp = _rpc_post(
            port, csrf, "gui_render_export", {"run_id": "demo-current", "format": "simulator-html"}
        )
        assert st_exp == 200 and body_exp["ok"] is True
        sim_html = body_exp["result"]["content"]
        snap = json.loads(_extract_sim_snapshot_body(sim_html))
        assert isinstance(snap.get("deferred_findings"), list)
        assert any(item["finding_id"] == target["finding_id"] and item["decision_status"] == "deferred_valid" for item in snap["deferred_findings"])
