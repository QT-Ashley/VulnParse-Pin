# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Operational v2.1 multi-scanner lab suite (offline captured 6-scanner corpus)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import threading
import urllib.error
import urllib.request

import pytest

from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.server import VppMcpServer, create_http_server, validate_http_security
from vulnparse_pin.mcp.tools import McpServerConfig
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    get_finding_detail,
    get_run_summary_counts,
    ingest_normalized_batches,
    query_findings_page,
)
from vulnparse_pin.ui.app import VppApp
from vulnparse_pin.utils.runmanifest import verify_runmanifest_file

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_DIR = REPO_ROOT / "samples" / "operational_v21"


@pytest.fixture(autouse=True)
def _isolated_lab_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for env_key, sub in (
        ("HOME", "home"),
        ("XDG_DATA_HOME", "xdg_data"),
        ("XDG_CONFIG_HOME", "xdg_config"),
        ("XDG_CACHE_HOME", "xdg_cache"),
        ("TMPDIR", "tmp"),
    ):
        d = tmp_path / sub
        d.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(env_key, str(d))


def _scan_wave1_args(
    sample_root: Path,
    *,
    db_path: Path,
    run_id: str,
    decisions_path: Path,
    dossier_base: Path | None = None,
    manifest_path: Path | None = None,
    ml_mode: str | None = None,
) -> list[str]:
    intel = sample_root / "intel_wave1"
    args = [
        "scan",
        "--portable",
        "--offline",
        "--run-id",
        run_id,
        "--profile",
        "bod-26-04",
        "--db",
        str(db_path),
        "--nmap",
        str(sample_root / "nmap_lab_targets.xml"),
        "--assets",
        str(sample_root / "assets.lab.yaml"),
        "--decisions",
        str(decisions_path),
        "--kev-feed",
        str(intel / "kev.json"),
        "--epss-feed",
        str(intel / "epss.csv"),
        "--nvd",
        str(intel / "nvd.json"),
        "--exploit-db",
        str(intel / "exploitdb.csv"),
        "--ghsa",
        str(intel / "ghsa"),
    ]
    if ml_mode:
        args.extend(["--ml-mode", ml_mode])
    if dossier_base:
        args.extend(["--output-dossier", str(dossier_base)])
    if manifest_path:
        args.extend(["--output-runmanifest", str(manifest_path)])
    args.extend(
        [
            str(sample_root / "trivy_edge_api.sarif"),
            str(sample_root / "grype_edge_api.sarif"),
            str(sample_root / "trivy_internal_svc.sarif"),
            str(sample_root / "trivy_juice_shop.sarif"),
            str(sample_root / "opengrep_edge_sast.sarif"),
            str(sample_root / "openvas_lab_targets.xml"),
            str(sample_root / "nuclei_wave1.jsonl"),
        ]
    )
    return args


def _http_post(url: str, payload: dict, *, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8")
        return err.code, (json.loads(body) if body else {})


def _stdio_rpc(server: VppMcpServer, messages: list[dict]) -> list[dict]:
    import io

    in_buf = io.BytesIO(b"".join((json.dumps(m).encode("utf-8") + b"\n") for m in messages))
    out_buf = io.BytesIO()
    server.serve_stdio(stdin_stream=in_buf, stdout_stream=out_buf)
    return [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]


# ------------------------------------------------------------------
# Pillar 1 & 2: Multi-Scanner Corpus Ingestion, Dedup, SSVC & Guardrails
# ------------------------------------------------------------------


def test_operational_v21_corpus_ingest_dedup_nmap_shadow_and_bod_26_04(tmp_path: Path) -> None:
    assert CORPUS_DIR.is_dir(), f"Missing operational sample corpus at {CORPUS_DIR}"
    db_path = tmp_path / "op_wave1.vpp.db"
    decisions_copy = tmp_path / "decisions.lab.yaml"
    shutil.copy2(CORPUS_DIR / "decisions.lab.yaml", decisions_copy)
    dossier_base = tmp_path / "out" / "dossier"
    rm_path = tmp_path / "out" / "runmanifest.json"

    rc = cli_main(
        _scan_wave1_args(
            CORPUS_DIR,
            db_path=db_path,
            run_id="op-wave1",
            decisions_path=decisions_copy,
            dossier_base=dossier_base,
            manifest_path=rm_path,
        )
    )
    assert rc == 0
    assert (tmp_path / "out" / "dossier.html").is_file()
    assert (tmp_path / "out" / "dossier.md").is_file()
    assert rm_path.is_file()
    assert cli_main(["verify", "--portable", str(rm_path)]) == 0

    with VppDatabase(db_path, read_only=True) as db:
        summary = get_run_summary_counts(db, "op-wave1")
        assert summary["total_findings"] >= 150
        assert summary["deduplicated_findings"] >= 10
        assert summary["kev_findings"] >= 1
        assert summary["shadow_assets"] == 2

        # Cross-scanner evidence preserved for Log4j CVE (Trivy + Grype + Nuclei) unified onto edge-api
        ev_rows = db.execute(
            """
            SELECT f.finding_id, a.ip_address, COUNT(DISTINCT fe.source_format) AS fmt_cnt, COUNT(fe.evidence_idx) AS ev_cnt
            FROM findings f
            JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            JOIN finding_evidence fe ON fe.run_id = f.run_id AND fe.finding_id = f.finding_id
            WHERE f.run_id = 'op-wave1' AND f.primary_cve = 'CVE-2021-44228'
            GROUP BY f.finding_id, a.ip_address
            """
        ).fetchall()
        assert len(ev_rows) == 1
        assert str(ev_rows[0][1]) == "172.28.10.10"
        assert int(ev_rows[0][2]) == 2
        assert int(ev_rows[0][3]) >= 3

        # OpenVAS XML 6th scanner ingestion across all 5 live targets
        ov_rows = db.execute(
            """
            SELECT a.ip_address, fe.scanner_sig, f.scanner_severity
            FROM findings f
            JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            JOIN finding_evidence fe ON fe.run_id = f.run_id AND fe.finding_id = f.finding_id
            WHERE f.run_id = 'op-wave1' AND fe.source_format = 'openvas-xml'
            """
        ).fetchall()
        assert len(ov_rows) >= 10
        assert all(str(r[1]).startswith("openvas:1.3.6.1.4.1.25623.") for r in ov_rows)
        assert {"172.28.10.10", "172.28.20.20", "172.28.99.99", "172.28.30.10", "172.28.30.20"}.issubset(
            {str(r[0]) for r in ov_rows}
        )

        # Nmap open ports reconciled onto canonical assets (zero 'unknown' or malformed ':///' keys)
        asset_rows = db.execute(
            "SELECT canonical_key, ip_address, inventory_status, internet_facing, open_ports_json FROM assets WHERE run_id = 'op-wave1'"
        ).fetchall()
        assert len(asset_rows) == 5
        assert all(str(r[0]) != "unknown" and ":///" not in str(r[0]) for r in asset_rows)
        assert all(r[3] is not None for r in asset_rows)
        by_ip = {str(r[1]): r for r in asset_rows if r[1]}
        assert {r[1] for r in asset_rows if r[2] == "matched"} == {"172.28.10.10", "172.28.20.20", "172.28.30.10"}
        assert {r[1] for r in asset_rows if r[2] == "unmatched_shadow"} == {"172.28.99.99", "172.28.30.20"}
        assert by_ip["172.28.10.10"][2] == "matched"
        assert by_ip["172.28.10.10"][3] is True
        raw_ports = json.loads(by_ip["172.28.10.10"][4] or "[]")
        edge_ports = {
            int(p.get("port")) if isinstance(p, dict) else int(p)
            for p in raw_ports
            if (isinstance(p, dict) and p.get("port") is not None) or isinstance(p, (int, str))
        }
        assert {8080, 8081}.issubset(edge_ports)

        assert by_ip["172.28.99.99"][2] == "unmatched_shadow"

        # Dual-track coverage: Track A (cve_threat) & Track B (exposure_weakness)
        tracks = {
            r[0]
            for r in db.execute(
                "SELECT DISTINCT scoring_track FROM findings WHERE run_id = 'op-wave1'"
            ).fetchall()
        }
        assert {"cve_threat", "exposure_weakness"}.issubset(tracks)

        # Opengrep static_sast P1-cap guardrail on unified internet-facing edge-api:
        # reliability <= 0.60 blocks 3-day active escalation; Medium/non-automatable rules stay capped at P2 (60-day),
        # while corroborated internet-facing CWE-78 command injection escalates to P1 (14-day).
        sast_rows = db.execute(
            """
            SELECT DISTINCT fe.scanner_sig, td.priority_tier, td.sla_bucket, f.signal_reliability
            FROM findings f
            JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            JOIN finding_evidence fe ON fe.run_id = f.run_id AND fe.finding_id = f.finding_id
            WHERE f.run_id = 'op-wave1'
              AND (f.detection_mode = 'static_sast' OR fe.scanner_sig LIKE '%vpp-python-%')
            """
        ).fetchall()
        assert len(sast_rows) == 3
        assert all(float(r[3]) <= 0.60 for r in sast_rows)
        assert all(str(r[2]) != "3-day + Forensic Triage" for r in sast_rows)
        sast_by_sig = {str(r[0]): (str(r[1]), str(r[2])) for r in sast_rows}
        assert any("hardcoded-secret" in k and v == ("P2", "60-day") for k, v in sast_by_sig.items())
        assert any("sqli-fstring" in k and v == ("P2", "60-day") for k, v in sast_by_sig.items())
        assert any("shell-injection" in k and v == ("P1", "14-day") for k, v in sast_by_sig.items())

        # Wave 1 deferred CVE-2021-33503 honors decision_status separately on edge-api & internal-svc
        deferred_rows = db.execute(
            """
            SELECT a.ip_address, a.internet_facing, td.decision_status
            FROM findings f
            JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            WHERE f.run_id = 'op-wave1' AND f.primary_cve = 'CVE-2021-33503'
            """
        ).fetchall()
        by_def_ip = {str(r[0]): (r[1], str(r[2])) for r in deferred_rows}
        assert by_def_ip == {
            "172.28.10.10": (True, "deferred_valid"),
            "172.28.20.20": (False, "deferred_valid"),
        }


# ------------------------------------------------------------------
# Pillar 3: Two-Wave Operational Drift, Stale-Assumption, Pre-KEV & ML
# ------------------------------------------------------------------


def test_operational_two_wave_diff_pre_kev_ml_and_remediation(tmp_path: Path) -> None:
    db_path = tmp_path / "op_two_wave.vpp.db"
    decisions_copy = tmp_path / "decisions.lab.yaml"
    shutil.copy2(CORPUS_DIR / "decisions.lab.yaml", decisions_copy)
    out_dir = tmp_path / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Wave 1 baseline scan + CLI deferral upsert
    assert (
        cli_main(
            _scan_wave1_args(
                CORPUS_DIR,
                db_path=db_path,
                run_id="wave-1",
                decisions_path=decisions_copy,
                ml_mode="shadow",
            )
        )
        == 0
    )
    assert (
        cli_main(
            [
                "defer",
                "--portable",
                "--asset",
                "*172.28.10.10*",
                "--id",
                "vpp-lab-debug-vars",
                "--status",
                "mitigated",
                "--rationale",
                "Restricted debug endpoint via edge WAF ACL during Wave 1 triage.",
                "--owner",
                "platform-sec@vpp.lab",
                "--expires",
                "2027-06-01",
                "--internet-facing",
                "true",
                "--decisions",
                str(decisions_copy),
                "--db",
                str(db_path),
            ]
        )
        == 0
    )

    # Intermediate EPSS point to establish 7d/30d EPSS velocity curve
    assert (
        cli_main(
            [
                "intel",
                "sync",
                "--portable",
                "--feed",
                "epss",
                "--epss-feed",
                str(CORPUS_DIR / "intel_wave1" / "epss_mid.csv"),
                "--refresh",
            ]
        )
        == 0
    )

    # Wave 2 scan with updated intel (CVE-2021-33503 enters KEV; CVE-2023-43804 EPSS surges)
    w2 = CORPUS_DIR / "intel_wave2"
    w2_rm = out_dir / "wave2_runmanifest.json"
    assert (
        cli_main(
            [
                "scan",
                "--portable",
                "--offline",
                "--run-id",
                "wave-2",
                "--baseline-run-id",
                "wave-1",
                "--profile",
                "bod-26-04",
                "--ml-mode",
                "active",
                "--db",
                str(db_path),
                "--nmap",
                str(CORPUS_DIR / "nmap_lab_targets.xml"),
                "--assets",
                str(CORPUS_DIR / "assets.lab.yaml"),
                "--decisions",
                str(decisions_copy),
                "--kev-feed",
                str(w2 / "kev.json"),
                "--epss-feed",
                str(w2 / "epss.csv"),
                "--nvd",
                str(w2 / "nvd.json"),
                "--exploit-db",
                str(w2 / "exploitdb.csv"),
                "--ghsa",
                str(w2 / "ghsa"),
                "--output-dossier",
                str(out_dir / "wave2_dossier"),
                "--output-runmanifest",
                str(w2_rm),
                str(CORPUS_DIR / "trivy_edge_api.sarif"),
                str(CORPUS_DIR / "grype_edge_api.sarif"),
                str(CORPUS_DIR / "trivy_internal_svc.sarif"),
                str(CORPUS_DIR / "trivy_juice_shop.sarif"),
                str(CORPUS_DIR / "opengrep_edge_sast.sarif"),
                str(CORPUS_DIR / "openvas_lab_targets.xml"),
                str(CORPUS_DIR / "nuclei_wave2.jsonl"),
            ]
        )
        == 0
    )

    with VppDatabase(db_path, read_only=True) as db:
        w2_summary = get_run_summary_counts(db, "wave-2")
        assert w2_summary["shadow_assets"] == 2
        w2_ov_cnt = db.execute(
            "SELECT COUNT(*) FROM findings WHERE run_id = 'wave-2' AND source_format = 'openvas-xml'"
        ).fetchone()[0]
        assert int(w2_ov_cnt) >= 10
        w2_assets = db.execute(
            "SELECT ip_address, inventory_status, internet_facing FROM assets WHERE run_id = 'wave-2'"
        ).fetchall()
        assert len(w2_assets) == 5
        assert all(r[2] is not None for r in w2_assets)

    # Stale-assumption fail gate MUST exit 2 because CVE-2021-33503 flipped KEV & max_epss
    diff_md = out_dir / "diff_stale.md"
    diff_json = out_dir / "diff_stale.json"
    rc_stale = cli_main(
        [
            "diff",
            "--portable",
            "wave-1",
            "wave-2",
            "--db",
            str(db_path),
            "--decisions",
            str(decisions_copy),
            "--fail-on",
            "stale-assumption",
            "--output-md",
            str(diff_md),
            "--output-json",
            str(diff_json),
        ]
    )
    assert rc_stale == 2
    diff_payload = json.loads(diff_json.read_text(encoding="utf-8"))
    assert diff_payload["summary"]["invalidated_assumptions"] >= 2

    # Wave 2 exposure-differentiated SLA on invalidated CVE-2021-33503 (edge-api vs internal-svc)
    with VppDatabase(db_path, read_only=True) as db:
        w2_urllib3 = db.execute(
            """
            SELECT a.ip_address, td.decision_status, td.sla_bucket
            FROM findings f
            JOIN assets a ON a.run_id = f.run_id AND a.asset_id = f.asset_id
            JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            WHERE f.run_id = 'wave-2' AND f.primary_cve = 'CVE-2021-33503'
            """
        ).fetchall()
        assert {str(r[0]): (str(r[1]), str(r[2])) for r in w2_urllib3} == {
            "172.28.10.10": ("deferred_invalidated", "3-day + Forensic Triage"),
            "172.28.20.20": ("deferred_invalidated", "14-day"),
        }

    # Pre-KEV breakout fail gate MUST exit 2 for surging non-KEV CVE-2023-43804
    rc_pre_kev = cli_main(
        [
            "diff",
            "--portable",
            "wave-1",
            "wave-2",
            "--db",
            str(db_path),
            "--decisions",
            str(decisions_copy),
            "--fail-on",
            "pre-kev",
        ]
    )
    assert rc_pre_kev == 2

    # ML status & RunManifest ml_governance verification
    rc_ml = cli_main(["ml", "status", "--portable", "--db", str(db_path), "--run-id", "wave-2", "--json"])
    assert rc_ml == 0
    manifest = json.loads(w2_rm.read_text(encoding="utf-8"))
    assert manifest["ml_governance"]["ml_mode"] == "active"
    assert cli_main(["verify", "--portable", str(w2_rm)]) == 0

    # Remediation@1.0 + zero-CDN HTML exports
    rem_json_path = out_dir / "remediation.json"
    rem_md_path = out_dir / "remediation.md"
    roadmap_html_path = out_dir / "roadmap.html"
    assert (
        cli_main(
            [
                "export",
                "--portable",
                "--db",
                str(db_path),
                "--run-id",
                "wave-2",
                "--format",
                "remediation-json",
                "--output",
                str(rem_json_path),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "export",
                "--portable",
                "--db",
                str(db_path),
                "--run-id",
                "wave-2",
                "--format",
                "remediation-md",
                "--output",
                str(rem_md_path),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "export",
                "--portable",
                "--db",
                str(db_path),
                "--run-id",
                "wave-2",
                "--format",
                "roadmap-html",
                "--output",
                str(roadmap_html_path),
            ]
        )
        == 0
    )

    rem_data = json.loads(rem_json_path.read_text(encoding="utf-8"))
    action_types = {a["action_type"] for a in rem_data["actions"]}
    assert "fix_code_location" in action_types
    assert action_types.intersection({"upgrade_package", "rebuild_image", "remediate_service"})

    for html_path in (out_dir / "wave2_dossier.html", roadmap_html_path):
        html = html_path.read_text(encoding="utf-8")
        assert not re.search(r"<(script|link)\b[^>]+https?://", html, re.IGNORECASE)


# ------------------------------------------------------------------
# Pillar 4: Adversarial Security Gates, MCP Hardening & Textual TUI
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_operational_adversarial_tamper_mcp_and_textual_tui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "op_sec.vpp.db"
    decisions_copy = tmp_path / "decisions.lab.yaml"
    shutil.copy2(CORPUS_DIR / "decisions.lab.yaml", decisions_copy)
    rm_path = tmp_path / "runmanifest.json"
    export_dir = tmp_path / "tui_exports"
    export_dir.mkdir(parents=True, exist_ok=True)

    assert (
        cli_main(
            _scan_wave1_args(
                CORPUS_DIR,
                db_path=db_path,
                run_id="op-sec",
                decisions_path=decisions_copy,
                manifest_path=rm_path,
            )
        )
        == 0
    )

    # 1. Adversarial RunManifest tampering MUST fail closed
    tampered = json.loads(rm_path.read_text(encoding="utf-8"))
    tampered["enrichment_summary"]["stats"]["kev_hits"] = 9999
    tampered_path = tmp_path / "runmanifest.tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="digest"):
        verify_runmanifest_file(tampered_path)
    assert cli_main(["verify", "--portable", str(tampered_path)]) != 0

    # 2. MCP stdio read-only + write tools + HTTP bearer / DNS-rebinding rejection
    cfg_rw = McpServerConfig(
        db_path=db_path,
        allow_write=True,
        decisions_path=decisions_copy,
        workspace_root=tmp_path,
    )
    srv = VppMcpServer(cfg_rw)
    with VppDatabase(db_path, read_only=True) as db:
        rem_rows = db.execute(
            "SELECT action_id FROM remediation_actions WHERE run_id = 'op-sec' ORDER BY rank LIMIT 1"
        ).fetchall()
        assert rem_rows
        action_id = str(rem_rows[0][0])

    rpc_res = _stdio_rpc(
        srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "vpp_simulate_remediation", "arguments": {"action_ids": [action_id]}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": "172.28.10.10",
                        "cve_or_rule_id": "vpp-lab-actuator-env",
                        "status": "deferred",
                        "rationale": "Protected behind mTLS ingress gateway during rollout.",
                        "owner": "platform-sec@vpp.lab",
                        "expires_at": "2027-06-01",
                        "assumptions": {"internet_facing": True},
                    },
                },
            },
        ],
    )
    by_id = {r["id"]: r for r in rpc_res}
    assert by_id[2]["result"]["isError"] is False
    assert by_id[3]["result"]["isError"] is False

    with VppDatabase(db_path, read_only=True) as db:
        ledger_types = {
            r[0]
            for r in db.execute(
                "SELECT event_type FROM ledger_events WHERE run_id = 'op-sec'"
            ).fetchall()
        }
        assert "MCP_DEFERRAL_PROPOSED" in ledger_types

    with pytest.raises(ValueError, match="auth-token-env"):
        validate_http_security(host="0.0.0.0", port=8765, auth_token_env=None)

    secret = "vpp-operational-lab-mcp-token-2026"
    monkeypatch.setenv("VPP_LAB_MCP_TOKEN", secret)
    http_srv = create_http_server(
        McpServerConfig(db_path=db_path, allow_write=False),
        host="127.0.0.1",
        port=0,
        auth_token_env="VPP_LAB_MCP_TOKEN",
    )
    thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = http_srv.server_port
        url = f"http://127.0.0.1:{port}/mcp"
        st_unauth, _ = _http_post(url, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers={"Host": f"127.0.0.1:{port}"})
        assert st_unauth == 401
        st_rebind, _ = _http_post(
            url,
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            headers={"Host": f"evil.rebind.test:{port}", "Authorization": f"Bearer {secret}"},
        )
        assert st_rebind == 403
        st_ok, ok_body = _http_post(
            url,
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
            headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {secret}"},
        )
        assert st_ok == 200 and ok_body["id"] == 3
    finally:
        http_srv.shutdown()
        http_srv.server_close()

    # 3. Headless Textual TUI Pilot against operational DuckDB workspace
    app = VppApp(
        db_path=db_path,
        run_id="op-sec",
        decisions_path=decisions_copy,
        output_dir=export_dir,
        page_size=5,
    )
    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()
        await pilot.press("k")
        await pilot.pause()
        assert app.filter_kev is True and app.current_rows
        assert all(bool(r["in_kev"]) for r in app.current_rows)
        await pilot.press("k")
        await pilot.pause()

        await pilot.press("u")
        await pilot.pause()
        assert app.filter_inventory == "unmatched_shadow" and app.current_rows
        await pilot.press("u")
        await pilot.pause()

        await pilot.press("e")
        await pilot.pause()
        assert any(export_dir.glob("*.html"))


# ------------------------------------------------------------------
# Pillar 3: Multi-Scanner Shadow-IP Coalescing & Exposure Propagation
# ------------------------------------------------------------------


def _shadow_finding(
    *,
    ip: str,
    hostname: str | None,
    sig: str,
    title: str,
    port: int,
) -> dict:
    return {
        "ip_address": ip,
        "hostname": hostname,
        "scanner_sig": sig,
        "title": title,
        "affected_port": port,
        "protocol": "tcp",
        "severity": "medium",
        "source_format": "openvas-xml" if sig.startswith("openvas:") else "nuclei-jsonl",
        "cves": [],
        "cwes": [],
        "ghsa_ids": [],
        "references": [],
        "tags": [],
    }


def test_shadow_ip_ptr_coalescing_and_distinct_vhost_preservation(tmp_path: Path) -> None:
    from vulnparse_pin.core.passes.Nmap.nmap_adapter_pass import NmapAdapterPass

    # Order 1: PTR+IP first, then IP-only on same shadow IP -> coalesce to 1 asset
    db_order1 = tmp_path / "coalesce_1.vpp.db"
    with VppDatabase(db_order1) as db:
        ingest_normalized_batches(
            db,
            "run-ptr-first",
            [[
                _shadow_finding(
                    ip="172.28.99.99",
                    hostname="shadow-ptr.lab.local",
                    sig="openvas:1.3.6.1.4.1.25623.1.0.100",
                    title="PTR shadow finding",
                    port=8888,
                ),
                _shadow_finding(
                    ip="172.28.99.99",
                    hostname=None,
                    sig="nuclei:shadow-probe",
                    title="IP-only shadow finding",
                    port=8888,
                ),
            ]],
        )
        rows1 = db.execute(
            "SELECT asset_id, hostname, inventory_status FROM assets WHERE run_id = 'run-ptr-first'"
        ).fetchall()
        assert len(rows1) == 1
        assert rows1[0][1] == "shadow-ptr.lab.local"
        assert rows1[0][2] == "unmatched_shadow"

    # Order 2: IP-only first, then PTR+IP -> coalesce to 1 asset and upgrade IP-echo hostname
    db_order2 = tmp_path / "coalesce_2.vpp.db"
    with VppDatabase(db_order2) as db:
        ingest_normalized_batches(
            db,
            "run-ip-first",
            [[
                _shadow_finding(
                    ip="172.28.99.99",
                    hostname="172.28.99.99",
                    sig="nuclei:shadow-probe",
                    title="IP-only shadow finding",
                    port=8888,
                ),
                _shadow_finding(
                    ip="172.28.99.99",
                    hostname="shadow-ptr.lab.local",
                    sig="openvas:1.3.6.1.4.1.25623.1.0.100",
                    title="PTR shadow finding",
                    port=8888,
                ),
            ]],
        )
        rows2 = db.execute(
            "SELECT asset_id, hostname, inventory_status FROM assets WHERE run_id = 'run-ip-first'"
        ).fetchall()
        assert len(rows2) == 1
        assert rows2[0][1] == "shadow-ptr.lab.local"
        assert rows2[0][2] == "unmatched_shadow"

    # Distinct virtual hosts on same shadow IP stay separate and both receive Nmap exposure inference
    db_vhosts = tmp_path / "vhosts.vpp.db"
    nmap_xml = tmp_path / "shadow_nmap.xml"
    nmap_xml.write_text(
        """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="172.28.99.99" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="8888"><state state="open"/></port></ports>
  </host>
</nmaprun>
""",
        encoding="utf-8",
    )
    with VppDatabase(db_vhosts) as db:
        ingest_normalized_batches(
            db,
            "run-vhosts",
            [[
                _shadow_finding(
                    ip="172.28.99.99",
                    hostname="vhost-a.shadow.local",
                    sig="openvas:1.3.6.1.4.1.25623.1.0.201",
                    title="VHost A finding",
                    port=8888,
                ),
                _shadow_finding(
                    ip="172.28.99.99",
                    hostname="vhost-b.shadow.local",
                    sig="openvas:1.3.6.1.4.1.25623.1.0.202",
                    title="VHost B finding",
                    port=8888,
                ),
            ]],
        )
        from lxml import etree

        nmap_pass = NmapAdapterPass()
        root_nmap = etree.fromstring(nmap_xml.read_bytes())
        parsed_hosts = [
            rec
            for h in root_nmap.findall("./host")
            if (rec := nmap_pass._extract_host_record(h)) is not None
        ]
        nmap_pass._reconcile_duckdb_hosts(
            conn=db.conn,
            run_id="run-vhosts",
            parsed_hosts=parsed_hosts,
            asset_matcher=None,
        )
        vhost_rows = db.execute(
            "SELECT hostname, inventory_status, internet_facing, open_ports_json FROM assets WHERE run_id = 'run-vhosts' ORDER BY hostname"
        ).fetchall()
        assert len(vhost_rows) == 2
        assert [r[0] for r in vhost_rows] == ["vhost-a.shadow.local", "vhost-b.shadow.local"]
        assert all(r[1] == "unmatched_shadow" for r in vhost_rows)
        assert all(r[2] is False for r in vhost_rows)
        assert all(8888 in json.loads(r[3]) for r in vhost_rows)

    # 3-file incremental multi-vhost persistence: File 1 (IP-only), File 2 (vhost-a + vhost-b), File 3 (vhost-a + vhost-b)
    db_3file = tmp_path / "inc3.vpp.db"
    with VppDatabase(db_3file) as db:
        ingest_normalized_batches(
            db,
            "run-3file",
            [[_shadow_finding(ip="172.28.99.99", hostname="172.28.99.99", sig="nuclei:s1", title="B1", port=8888)]],
        )
        ingest_normalized_batches(
            db,
            "run-3file",
            [[
                _shadow_finding(ip="172.28.99.99", hostname="vhost-a.shadow.local", sig="openvas:1.3.6.1.4.1.25623.1.0.211", title="VA1", port=8888),
                _shadow_finding(ip="172.28.99.99", hostname="vhost-b.shadow.local", sig="openvas:1.3.6.1.4.1.25623.1.0.212", title="VB1", port=8888),
            ]],
        )
        ingest_normalized_batches(
            db,
            "run-3file",
            [[
                _shadow_finding(ip="172.28.99.99", hostname="vhost-a.shadow.local", sig="nuclei:va2", title="VA2", port=8888),
                _shadow_finding(ip="172.28.99.99", hostname="vhost-b.shadow.local", sig="nuclei:vb2", title="VB2", port=8888),
            ]],
        )
        rows_3file = db.execute(
            "SELECT hostname, inventory_status FROM assets WHERE run_id = 'run-3file' ORDER BY hostname"
        ).fetchall()
        assert rows_3file == [
            ("vhost-a.shadow.local", "unmatched_shadow"),
            ("vhost-b.shadow.local", "unmatched_shadow"),
        ]

    # IPv6 non-canonical IP-echo coalescing + hostname upgrade
    db_v6 = tmp_path / "ipv6.vpp.db"
    with VppDatabase(db_v6) as db:
        ingest_normalized_batches(
            db,
            "run-ipv6",
            [[_shadow_finding(ip="2001:db8::1", hostname="2001:0db8::1", sig="nuclei:v6", title="V6 echo", port=80)]],
        )
        ingest_normalized_batches(
            db,
            "run-ipv6",
            [[_shadow_finding(ip="2001:db8::1", hostname="ipv6-ptr.shadow.local", sig="openvas:1.3.6.1.4.1.25623.1.0.301", title="V6 PTR", port=80)]],
        )
        rows_v6 = db.execute(
            "SELECT hostname, ip_address, inventory_status FROM assets WHERE run_id = 'run-ipv6'"
        ).fetchall()
        assert rows_v6 == [("ipv6-ptr.shadow.local", "2001:db8::1", "unmatched_shadow")]

    # Nmap PTR upgrade on IP-echo shadow asset
    db_nmap_up = tmp_path / "nmap_ptr_upgrade.vpp.db"
    nmap_ptr_xml = tmp_path / "shadow_nmap_ptr.xml"
    nmap_ptr_xml.write_text(
        """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="172.28.99.99" addrtype="ipv4"/>
    <hostnames><hostname name="nmap-ptr.shadow.local" type="PTR"/></hostnames>
    <ports><port protocol="tcp" portid="8888"><state state="open"/></port></ports>
  </host>
</nmaprun>
""",
        encoding="utf-8",
    )
    with VppDatabase(db_nmap_up) as db:
        ingest_normalized_batches(
            db,
            "run-nmap-ptr",
            [[_shadow_finding(ip="172.28.99.99", hostname="172.28.99.99", sig="nuclei:ip-echo", title="IP echo", port=8888)]],
        )
        nmap_pass2 = NmapAdapterPass()
        root_ptr = etree.fromstring(nmap_ptr_xml.read_bytes())
        parsed_ptr = [
            rec for h in root_ptr.findall("./host") if (rec := nmap_pass2._extract_host_record(h)) is not None
        ]
        nmap_pass2._reconcile_duckdb_hosts(
            conn=db.conn,
            run_id="run-nmap-ptr",
            parsed_hosts=parsed_ptr,
            asset_matcher=None,
        )
        up_rows = db.execute(
            "SELECT hostname, internet_facing, inventory_status FROM assets WHERE run_id = 'run-nmap-ptr'"
        ).fetchall()
        assert up_rows == [("nmap-ptr.shadow.local", False, "unmatched_shadow")]
