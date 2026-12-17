# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, adversarial, OCC, and E2E tests for Milestone 5A GitOps Overlays & Fragment Export."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from datetime import date, timedelta
import hashlib
import http.client
from importlib import resources
import io
import json
import logging
import os
from pathlib import Path
import re
import shutil
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest

from vulnparse_pin.cli.commands import _load_assets_target, _load_decisions_target
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core import assets_context
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    compute_yaml_target_sha256,
    discover_yaml_overlay_files,
    read_regular_yaml_bytes_safe,
    render_decision_fragment_yaml,
    upsert_decision_in_directory,
    validate_safe_fragment_id,
)
from vulnparse_pin.core.classes.execution_manifest import (
    EMPTY_LEDGER_ROOT,
    _canonical_json,
    _sha256_text,
)
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.deferral_tx import (
    DeferralOccConflictError,
    DeferralTxRequest,
    execute_transactional_deferral,
)
from vulnparse_pin.core.inventory_compiler import promote_shadow_asset_rule
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.server import VppMcpServer
from vulnparse_pin.mcp.tools import McpServerConfig
from vulnparse_pin.mcp.ui_app import render_workbench_html
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.ui.gui_server import (
    GuiServerConfig,
    VppGuiApp,
    VppGuiHttpServer,
    create_gui_http_server,
)
from vulnparse_pin.utils.runmanifest import verify_runmanifest_file


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _future_iso_date(days: int = 180) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def _make_null_logger(name: str = "vulnparse_pin.test.gitops") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return logger


def _make_pfh(
    root: Path,
    *,
    forbid_symlinks_read: bool = True,
    forbid_symlinks_write: bool = True,
    enforce_roots_on_read: bool = True,
    enforce_roots_on_write: bool = True,
) -> PermFileHandler:
    return PermFileHandler(
        logger=_make_null_logger(),
        root_dir=root,
        allowed_roots=[root],
        forbid_symlinks_read=forbid_symlinks_read,
        forbid_symlinks_write=forbid_symlinks_write,
        enforce_roots_on_read=enforce_roots_on_read,
        enforce_roots_on_write=enforce_roots_on_write,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _snapshot_tree_hashes(root: Path) -> Dict[str, str]:
    """Capture a deterministic {relative_path: sha256_hex} map of regular files under `root`."""
    snap: Dict[str, str] = {}
    if not root.exists():
        return snap
    for item in sorted(root.rglob("*")):
        if item.is_file() and not item.is_symlink():
            rel = item.relative_to(root).as_posix()
            snap[rel] = hashlib.sha256(item.read_bytes()).hexdigest()
    return snap


def _snapshot_overlay_yaml_bytes(overlay_dir: Path) -> Dict[str, bytes]:
    """Capture exact bytes of all non-hidden .yaml/.yml files inside an overlay directory."""
    snap: Dict[str, bytes] = {}
    for item in sorted(overlay_dir.iterdir(), key=lambda p: p.name):
        if item.name.startswith("."):
            continue
        if item.is_file() and item.suffix.lower() in (".yaml", ".yml"):
            snap[item.name] = item.read_bytes()
    return snap


def _copy_demo_bundle(dest_dir: Path) -> Tuple[Path, Path]:
    """Copy demo.nessus and intel_snapshot into `dest_dir` for zero-network offline scans."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    scan_copy = dest_dir / "demo.nessus"
    intel_dest = dest_dir / "intel_snapshot"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "demo.nessus", scan_copy)
        shutil.copytree(demo_dir / "intel_snapshot", intel_dest, dirs_exist_ok=True)
    return scan_copy, intel_dest


def _seed_overlay_workspace(tmp_path: Path) -> Tuple[Path, Path, Path, Path]:
    """Create a populated DuckDB workspace with `assets.d/`, `decisions.d/`, and a shadow asset."""
    ws_dir = tmp_path / "ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    db_path = ws_dir / "vpp_overlay.db"
    out_dir = ws_dir / "demo_out"
    assets_dir = ws_dir / "assets.d"
    decisions_dir = ws_dir / "decisions.d"
    assets_dir.mkdir(parents=True, exist_ok=True)
    decisions_dir.mkdir(parents=True, exist_ok=True)

    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "assets.yaml", assets_dir / "01-base.yaml")

    future_exp = _future_iso_date(180)
    (decisions_dir / "01-base.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-base-curl\n"
            "    asset_pattern: \"*10.20.1.50*\"\n"
            "    cve_or_rule_id: CVE-2023-38545\n"
            "    status: deferred\n"
            "    rationale: \"Base internal deferral behind mTLS.\"\n"
            "    owner: core-infra@acme.test\n"
            "    created_at: \"2026-10-01\"\n"
            f"    expires_at: \"{future_exp}\"\n"
            "    assumptions:\n"
            "      in_kev: false\n"
            "      max_epss: 0.25\n"
            "      internet_facing: false\n"
        ),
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
        existing_shadow = db.execute(
            "SELECT 1 FROM assets WHERE run_id = ? AND asset_id = ?",
            ["demo-current", "ast_shadow_demo_01"],
        ).fetchone()
        if existing_shadow is None:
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

    return ws_dir, db_path, assets_dir, decisions_dir


def _rpc_stdio_exchange(server: VppMcpServer, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    in_buf = io.BytesIO(
        b"".join((json.dumps(m).encode("utf-8") + b"\n") for m in messages)
    )
    out_buf = io.BytesIO()
    server.serve_stdio(stdin_stream=in_buf, stdout_stream=out_buf)
    lines = [ln for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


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


def _rpc_post_with_headers(
    port: int,
    csrf_token: str,
    method: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
    body = json.dumps({"method": method, "params": params or {}}).encode("utf-8")
    hdrs: Dict[str, str] = {
        "Content-Type": "application/json",
        "X-VPP-CSRF": csrf_token,
    }
    if extra_headers:
        hdrs.update(extra_headers)
    status, resp_headers, raw = _http_call(port, "POST", "/api/rpc", headers=hdrs, body=body)
    return status, resp_headers, json.loads(raw.decode("utf-8"))


def _verify_ledger_chain(db_path: Path, run_id: str) -> List[str]:
    """Verify unbroken SHA-256 hash chain across all ledger_events for `run_id`."""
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


def _count_ledger_events(db_path: Path, run_id: str) -> int:
    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute("SELECT COUNT(*) FROM ledger_events WHERE run_id = ?", [run_id]).fetchone()
        return int((row[0] if row else 0) or 0)


# ------------------------------------------------------------------
# Pillar 1: Positive / Happy Path
# ------------------------------------------------------------------


def test_pillar1_overlay_directory_discovery_lexicographic_order_sha256_and_empty_dir(
    tmp_path: Path,
) -> None:
    future_exp = _future_iso_date(120)

    assets_dir = tmp_path / "assets.d"
    assets_dir.mkdir()
    base_asset_yaml = (
        "version: v2\n"
        "defaults:\n"
        "  criticality: low\n"
        "  owner: base-ops@acme.test\n"
        "rules:\n"
        "  - id: base-internal\n"
        "    cidrs:\n"
        "      - \"10.10.0.0/16\"\n"
        "    internet_facing: false\n"
    )
    team_asset_yml = (
        "version: v2\n"
        "rules:\n"
        "  - id: team-edge-api\n"
        "    hostnames:\n"
        "      - \"edge-api.acme.test\"\n"
        "    criticality: critical\n"
        "    internet_facing: true\n"
        "    owner: edge-sec@acme.test\n"
    )
    # Write out of lexicographic order + include README.md and hidden dotfiles
    (assets_dir / "02-team.yml").write_text(team_asset_yml, encoding="utf-8")
    (assets_dir / "01-base.yaml").write_text(base_asset_yaml, encoding="utf-8")
    (assets_dir / "README.md").write_text("# Overlay documentation\n", encoding="utf-8")
    (assets_dir / ".gitkeep").write_text("", encoding="utf-8")
    (assets_dir / ".vpp.lock").write_text("", encoding="utf-8")

    is_dir, discovered_assets = discover_yaml_overlay_files(assets_dir, label="Assets Config")
    assert is_dir is True
    assert [p.name for p in discovered_assets] == ["01-base.yaml", "02-team.yml"]

    matcher = AssetContextMatcher.from_file(assets_dir)
    assert [r.rule_id for r in matcher.rules] == ["base-internal", "team-edge-api"]
    edge_ctx = matcher.resolve(hostname="edge-api.acme.test")
    assert edge_ctx.inventory_status == "matched"
    assert edge_ctx.matched_rule_id == "team-edge-api"
    assert edge_ctx.declared_criticality == "critical"
    assert edge_ctx.internet_facing is True
    base_ctx = matcher.resolve(ip="10.10.5.9")
    assert base_ctx.matched_rule_id == "base-internal"
    assert base_ctx.owner == "base-ops@acme.test"

    # decisions.d/ lexicographic loading + deterministic aggregate SHA-256 independent of creation order
    dec_a = tmp_path / "decisions_a.d"
    dec_b = tmp_path / "decisions_b.d"
    dec_a.mkdir()
    dec_b.mkdir()
    frag_01 = (
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-base-01\n"
        "    asset_pattern: \"*10.10.*\"\n"
        "    cve_or_rule_id: CVE-2023-38545\n"
        "    status: deferred\n"
        "    rationale: \"Base team waiver\"\n"
        "    owner: base-ops@acme.test\n"
        f"    expires_at: \"{future_exp}\"\n"
        "    assumptions:\n"
        "      in_kev: false\n"
    )
    frag_02 = (
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-team-02\n"
        "    asset_pattern: \"*edge-api*\"\n"
        "    cve_or_rule_id: CVE-2025-99001\n"
        "    status: accepted\n"
        "    rationale: \"Team service waiver\"\n"
        "    owner: edge-sec@acme.test\n"
        f"    expires_at: \"{future_exp}\"\n"
        "    assumptions:\n"
        "      in_kev: false\n"
        "      max_epss: 0.2\n"
    )
    (dec_a / "01-base.yaml").write_text(frag_01, encoding="utf-8")
    (dec_a / "02-team.yml").write_text(frag_02, encoding="utf-8")

    # Reverse creation order + add ignored README.md and dotfiles in dec_b
    (dec_b / "02-team.yml").write_text(frag_02, encoding="utf-8")
    (dec_b / "01-base.yaml").write_text(frag_01, encoding="utf-8")
    (dec_b / "README.md").write_text("Ignored non-YAML file\n", encoding="utf-8")
    (dec_b / ".gitkeep").write_text("", encoding="utf-8")
    (dec_b / ".vpp.lock").write_text("lock", encoding="utf-8")

    reg = DecisionsRegistry.from_file(dec_b)
    assert [e.id for e in reg.entries] == ["dec-base-01", "dec-team-02"]

    sha_a_pref = compute_yaml_target_sha256(dec_a, label="Decisions Config", prefixed=True)
    sha_b_pref = compute_yaml_target_sha256(dec_b, label="Decisions Config", prefixed=True)
    sha_b_hex = compute_yaml_target_sha256(dec_b, label="Decisions Config", prefixed=False)
    assert sha_a_pref == sha_b_pref
    assert sha_b_pref == f"sha256:{sha_b_hex}"

    h1 = hashlib.sha256(frag_01.encode("utf-8")).hexdigest()
    h2 = hashlib.sha256(frag_02.encode("utf-8")).hexdigest()
    expected_canonical = json.dumps(
        [["01-base.yaml", h1], ["02-team.yml", h2]],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    assert sha_b_hex == hashlib.sha256(expected_canonical).hexdigest()

    # 1-byte content mutation rotates aggregate SHA-256
    (dec_b / "02-team.yml").write_text(frag_02 + "\n", encoding="utf-8")
    assert compute_yaml_target_sha256(dec_b, label="Decisions Config", prefixed=True) != sha_a_pref

    # Empty overlay directories (with optional dotfiles / README) remain valid
    empty_assets = tmp_path / "empty_assets.d"
    empty_decisions = tmp_path / "empty_decisions.d"
    empty_assets.mkdir()
    empty_decisions.mkdir()
    (empty_assets / ".gitkeep").write_text("", encoding="utf-8")
    (empty_decisions / "README.md").write_text("empty\n", encoding="utf-8")

    assert discover_yaml_overlay_files(empty_assets, label="Assets Config") == (True, ())
    assert discover_yaml_overlay_files(empty_decisions, label="Decisions Config") == (True, ())
    assert AssetContextMatcher.from_file(empty_assets).rules == []
    assert DecisionsRegistry.from_file(empty_decisions).entries == []
    empty_expected_sha = f"sha256:{hashlib.sha256(b'[]').hexdigest()}"
    assert compute_yaml_target_sha256(empty_assets, prefixed=True) == empty_expected_sha
    assert compute_yaml_target_sha256(empty_decisions, prefixed=True) == empty_expected_sha


def test_pillar1_scan_with_overlay_dirs_applies_context_deferrals_and_records_hashes(
    tmp_path: Path,
) -> None:
    scan_copy, intel_dir = _copy_demo_bundle(tmp_path / "inputs")
    ws_dir = tmp_path / "ws"
    assets_dir = ws_dir / "assets.d"
    decisions_dir = ws_dir / "decisions.d"
    assets_dir.mkdir(parents=True)
    decisions_dir.mkdir(parents=True)
    future_exp = _future_iso_date(180)

    (assets_dir / "01-edge.yaml").write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: edge-api\n"
            "    aliases:\n"
            "      - \"203.0.113.10\"\n"
            "      - \"edge-api.acme.test\"\n"
            "    internet_facing: true\n"
            "    criticality: critical\n"
            "    owner: platform-sec@acme.test\n"
        ),
        encoding="utf-8",
    )
    (assets_dir / "02-internal.yml").write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: internal-legacy-net\n"
            "    cidrs:\n"
            "      - \"10.20.0.0/16\"\n"
            "    internet_facing: false\n"
            "    criticality: medium\n"
            "    owner: core-infra@acme.test\n"
        ),
        encoding="utf-8",
    )
    (decisions_dir / "01-curl-defer.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-overlay-curl-01\n"
            "    asset_pattern: \"*10.20.1.50*\"\n"
            "    cve_or_rule_id: CVE-2023-38545\n"
            "    status: deferred\n"
            "    rationale: \"Internal batch host without outbound SOCKS5.\"\n"
            "    owner: core-infra@acme.test\n"
            f"    expires_at: \"{future_exp}\"\n"
            "    assumptions:\n"
            "      in_kev: false\n"
            "      max_epss: 0.25\n"
            "      internet_facing: false\n"
        ),
        encoding="utf-8",
    )

    exp_assets_sha = compute_yaml_target_sha256(assets_dir, label="Assets Config", prefixed=True)
    exp_decisions_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)
    db_path = ws_dir / "overlay_scan.vpp.db"
    rm_path = ws_dir / "overlay_runmanifest.json"

    rc = cli_main(
        [
            "scan",
            str(scan_copy),
            "--db",
            str(db_path),
            "--assets",
            str(assets_dir),
            "--decisions",
            str(decisions_dir),
            "--offline",
            "--no-exploit",
            "--epss-feed",
            str(intel_dir / "epss.csv"),
            "--kev-feed",
            str(intel_dir / "kev.json"),
            "--nvd-source",
            str(intel_dir / "nvd.json"),
            "--run-id",
            "overlay-scan-01",
            "--output-runmanifest",
            str(rm_path),
        ]
    )
    assert rc == 0
    assert rm_path.is_file()

    manifest = verify_runmanifest_file(rm_path)
    assert manifest["assets_sha256"] == exp_assets_sha
    assert manifest["decisions_sha256"] == exp_decisions_sha
    assert manifest["config_hashes"]["assets_sha256"] == exp_assets_sha
    assert manifest["config_hashes"]["decisions_sha256"] == exp_decisions_sha

    with VppDatabase(db_path, read_only=True) as db:
        run_row = db.execute(
            "SELECT assets_sha256, decisions_sha256 FROM runs WHERE run_id = ?",
            ["overlay-scan-01"],
        ).fetchone()
        assert run_row is not None
        assert run_row[0] == exp_assets_sha
        assert run_row[1] == exp_decisions_sha

        asset_rows = db.execute(
            """
            SELECT ip_address, inventory_status, matched_rule_id, internet_facing, owner
            FROM assets
            WHERE run_id = ?
            """,
            ["overlay-scan-01"],
        ).fetchall()
        by_ip = {str(r[0]): r for r in asset_rows if r[0]}
        assert by_ip["203.0.113.10"][1] == "matched"
        assert by_ip["203.0.113.10"][2] == "edge-api"
        assert by_ip["203.0.113.10"][3] is True
        assert by_ip["10.20.1.50"][1] == "matched"
        assert by_ip["10.20.1.50"][2] == "internal-legacy-net"
        assert by_ip["10.20.1.50"][3] is False
        assert by_ip["10.20.1.50"][4] == "core-infra@acme.test"

        curl_td = db.execute(
            """
            SELECT td.decision_id, LOWER(TRIM(COALESCE(td.decision_status, 'active')))
            FROM findings f
            JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            WHERE f.run_id = ? AND UPPER(f.primary_cve) = 'CVE-2023-38545'
            """,
            ["overlay-scan-01"],
        ).fetchone()
        assert curl_td is not None
        assert curl_td[0] == "dec-overlay-curl-01"
        assert curl_td[1] == "deferred_valid"


def test_pillar1_cli_defer_zero_db_write_fragment_export_file_and_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws_dir = tmp_path / "gitops_ws"
    ws_dir.mkdir()
    monolithic_decisions = ws_dir / "decisions.yaml"
    sentinel_text = "version: v2\ndecisions: []\n# sentinel-untouched\n"
    monolithic_decisions.write_text(sentinel_text, encoding="utf-8")
    sentinel_bytes = monolithic_decisions.read_bytes()
    future_exp = _future_iso_date(150)

    out_frag = ws_dir / "exports" / "custom-waiver.yaml"
    rc_file = cli_main(
        [
            "defer",
            "--decisions",
            str(monolithic_decisions),
            "--output-fragment",
            str(out_frag),
            "--decision-id",
            "dec-pr-file-01",
            "--asset",
            "*10.20.1.50*",
            "--id",
            "CVE-2023-38545",
            "--status",
            "deferred",
            "--rationale",
            "Zero-DB file fragment export for PR review",
            "--owner",
            "secops@acme.test",
            "--expires",
            future_exp,
            "--in-kev",
            "false",
            "--max-epss",
            "0.15",
        ]
    )
    assert rc_file == 0
    stdout_file = capsys.readouterr().out
    assert out_frag.is_file()
    frag_bytes = out_frag.read_bytes()
    frag_hex = hashlib.sha256(frag_bytes).hexdigest()
    assert f"sha256:{frag_hex}" in stdout_file
    assert "version: v2" in frag_bytes.decode("utf-8")
    reg_file = DecisionsRegistry.from_file(out_frag)
    assert len(reg_file.entries) == 1
    assert reg_file.entries[0].id == "dec-pr-file-01"
    assert reg_file.entries[0].assumptions == {"in_kev": False, "max_epss": 0.15}
    assert monolithic_decisions.read_bytes() == sentinel_bytes

    frag_dir = ws_dir / "decisions.d"
    rc_dir = cli_main(
        [
            "defer",
            "--decisions",
            str(monolithic_decisions),
            "--fragment-dir",
            str(frag_dir),
            "--decision-id",
            "dec-pr-dir-02",
            "--asset",
            "*edge-api*",
            "--id",
            "CVE-2025-99001",
            "--status",
            "accepted",
            "--rationale",
            "Zero-DB directory fragment export for PR review",
            "--owner",
            "appsec@acme.test",
            "--expires",
            future_exp,
            "--in-kev",
            "false",
            "--max-cvss",
            "7.5",
        ]
    )
    assert rc_dir == 0
    stdout_dir = capsys.readouterr().out
    dir_frag_path = frag_dir / "dec-pr-dir-02.yaml"
    assert dir_frag_path.is_file()
    dir_frag_hex = hashlib.sha256(dir_frag_path.read_bytes()).hexdigest()
    assert f"sha256:{dir_frag_hex}" in stdout_dir
    assert "version: v2" in dir_frag_path.read_text(encoding="utf-8")
    reg_dir = DecisionsRegistry.from_file(frag_dir)
    assert [e.id for e in reg_dir.entries] == ["dec-pr-dir-02"]
    assert monolithic_decisions.read_bytes() == sentinel_bytes
    assert not list(ws_dir.rglob("*.db"))


def test_pillar1_mcp_propose_deferral_fragment_modes_and_directory_upsert(
    tmp_path: Path,
) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    future_exp = _future_iso_date(180)
    ledger_before = _count_ledger_events(db_path, "demo-current")
    dec_dir_snap_before = _snapshot_overlay_yaml_bytes(decisions_dir)
    with VppDatabase(db_path, read_only=True) as db:
        orig_db_dec_sha = db.execute(
            "SELECT decisions_sha256 FROM runs WHERE run_id = ?",
            ["demo-current"],
        ).fetchone()[0]

    srv = VppMcpServer(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=assets_dir,
            decisions_path=decisions_dir,
            workspace_root=ws_dir,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )

    frag_file_target = ws_dir / "pr_staging" / "waiver-single.yaml"
    frag_dir_target = ws_dir / "pr_staging_dir"
    resps = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": "*10.20.1.50*",
                        "cve_or_rule_id": "CVE-2023-38545",
                        "status": "deferred",
                        "rationale": "MCP output_fragment zero-DB export",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "assumptions": {"in_kev": False, "max_epss": 0.2},
                        "output_fragment": str(frag_file_target),
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "asset_pattern": "*edge-api*",
                        "cve_or_rule_id": "CVE-2025-99001",
                        "status": "accepted",
                        "rationale": "MCP fragment_dir zero-DB export",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "assumptions": {"in_kev": False, "max_epss": 0.3},
                        "fragment_dir": str(frag_dir_target),
                    },
                },
            },
        ],
    )
    by_id = {r["id"]: r for r in resps}

    sc1 = by_id[1]["result"]["structuredContent"]
    assert by_id[1]["result"]["isError"] is False
    assert sc1["status"] == "fragment_written"
    assert sc1["db_mutated"] is False
    written_1 = Path(sc1["fragment_path"])
    assert written_1.resolve() == frag_file_target.resolve()
    assert sc1["sha256"] == f"sha256:{hashlib.sha256(written_1.read_bytes()).hexdigest()}"
    assert len(DecisionsRegistry.from_file(written_1).entries) == 1

    sc2 = by_id[2]["result"]["structuredContent"]
    assert by_id[2]["result"]["isError"] is False
    assert sc2["status"] == "fragment_written"
    assert sc2["db_mutated"] is False
    written_2 = Path(sc2["fragment_path"])
    assert written_2.parent.resolve() == frag_dir_target.resolve()
    assert written_2.name == f"{sc2['decision']['id']}.yaml"
    assert len(DecisionsRegistry.from_file(frag_dir_target).entries) == 1

    # Neither fragment call touched DuckDB or decisions.d/
    assert _count_ledger_events(db_path, "demo-current") == ledger_before
    assert _snapshot_overlay_yaml_bytes(decisions_dir) == dec_dir_snap_before
    with VppDatabase(db_path, read_only=True) as db:
        cur_db_dec_sha = db.execute(
            "SELECT decisions_sha256 FROM runs WHERE run_id = ?",
            ["demo-current"],
        ).fetchone()[0]
    assert cur_db_dec_sha == orig_db_dec_sha

    # Direct decisions.d/ directory upsert mutates directory + DuckDB atomically
    upsert_resp = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "run_id": "demo-current",
                        "asset_pattern": "198.51.100.77",
                        "cve_or_rule_id": "CVE-2025-99001",
                        "status": "deferred",
                        "rationale": "Direct decisions.d/ directory upsert via MCP",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "assumptions": {"in_kev": False, "max_epss": 0.25},
                    },
                },
            }
        ],
    )[0]["result"]
    assert upsert_resp["isError"] is False
    sc3 = upsert_resp["structuredContent"]
    assert sc3["ledger_event_type"] == "MCP_DEFERRAL_PROPOSED"
    assert sc3["ledger_events_appended"] >= 1
    written_frag = Path(sc3["written_fragment_path"])
    assert written_frag.is_file()
    assert written_frag.parent.resolve() == decisions_dir.resolve()
    assert written_frag.name == f"{sc3['decision']['id']}.yaml"
    expected_agg_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)
    assert sc3["decisions_sha256"] == expected_agg_sha
    assert (decisions_dir / "01-base.yaml").read_bytes() == dec_dir_snap_before["01-base.yaml"]
    events = _verify_ledger_chain(db_path, "demo-current")
    assert "MCP_DEFERRAL_PROPOSED" in events


def test_pillar1_gui_readonly_decision_fragment_and_assets_dir_shadow_promotion(
    tmp_path: Path,
) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    future_exp = _future_iso_date(180)
    tree_before = _snapshot_tree_hashes(ws_dir)
    ledger_before = _count_ledger_events(db_path, "demo-current")

    ro_cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=False,
        assets_path=assets_dir,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(ro_cfg) as srv:
        st, _, body = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_render_decision_fragment",
            {
                "decision_id": "dec-ro-gitops-01",
                "asset_pattern": "*10.99.42.7*",
                "cve_or_rule_id": "CVE-2025-99001",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "rationale": "Read-only GitOps fragment generation without disk mutation",
                "assumptions": {"in_kev": False, "max_epss": 0.25},
            },
        )
        assert st == 200 and body["ok"] is True
        res = body["result"]
        assert res["persisted"] is False
        assert res["version"] == "v2"
        assert res["suggested_filename"] == "dec-ro-gitops-01.yaml"
        assert res["filename"] == "decisions.d/dec-ro-gitops-01.yaml"
        expected_sha = f"sha256:{hashlib.sha256(res['fragment_yaml'].encode('utf-8')).hexdigest()}"
        assert res["sha256"] == expected_sha
        parsed_reg = DecisionsRegistry.from_yaml_text(res["fragment_yaml"])
        assert [e.id for e in parsed_reg.entries] == ["dec-ro-gitops-01"]

    # Zero disk or DB writes in read-only mode
    assert _snapshot_tree_hashes(ws_dir) == tree_before
    assert _count_ledger_events(db_path, "demo-current") == ledger_before

    # Write-enabled GUI promotes shadow asset into assets.d/<rule_id>.yaml and updates aggregate ETag
    rw_cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_dir,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(rw_cfg) as srv:
        st_ov, hdrs_ov, ov_body = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_assets_overview",
            {"run_id": "demo-current"},
        )
        assert st_ov == 200 and ov_body["ok"] is True
        sha_before = ov_body["result"]["assets_sha256"]
        assert sha_before == compute_yaml_target_sha256(assets_dir, label="Assets Config", prefixed=True)
        assert hdrs_ov["etag"] == f'"{sha_before}"'

        st_pr, hdrs_pr, pr_body = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "rule_id": "promoted-rogue-cache",
                "asset_id": "ast_shadow_demo_01",
                "ip_address": "10.99.42.7",
                "hostname": "rogue-cache.internal.test",
                "criticality": "high",
                "internet_facing": False,
                "owner": "platform-infra@acme.test",
                "env": ["prod", "internal"],
            },
            extra_headers={"If-Match": hdrs_ov["etag"]},
        )
        assert st_pr == 200 and pr_body["ok"] is True
        pr_res = pr_body["result"]
        written_frag = Path(pr_res["written_fragment_path"])
        assert written_frag.resolve() == (assets_dir / "promoted-rogue-cache.yaml").resolve()
        assert written_frag.is_file()

        sha_after = pr_res["assets_sha256"]
        assert sha_after != sha_before
        assert sha_after == compute_yaml_target_sha256(assets_dir, label="Assets Config", prefixed=True)
        assert hdrs_pr["etag"] == f'"{sha_after}"'

        matcher = AssetContextMatcher.from_file(assets_dir)
        resolved = matcher.resolve(ip="10.99.42.7", hostname="rogue-cache.internal.test")
        assert resolved.inventory_status == "matched"
        assert resolved.matched_rule_id == "promoted-rogue-cache"
        assert resolved.owner == "platform-infra@acme.test"

    events = _verify_ledger_chain(db_path, "demo-current")
    assert "GUI_ASSET_RULE_PROMOTED" in events


# ------------------------------------------------------------------
# Pillar 2: Negative & Fail-Closed Boundaries
# ------------------------------------------------------------------


def test_pillar2_decisions_dir_conflicting_duplicate_fails_closed_while_identical_deduplicates(
    tmp_path: Path,
) -> None:
    future_exp = _future_iso_date(180)

    # 1. Conflicting duplicate decision_id fails closed naming both filenames and decision_id
    conflict_dir = tmp_path / "conflict_decisions.d"
    conflict_dir.mkdir()
    (conflict_dir / "01-team-a.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-shared-01\n"
            "    asset_pattern: \"*10.20.*\"\n"
            "    cve_or_rule_id: CVE-2023-38545\n"
            "    status: deferred\n"
            "    rationale: \"Team A rationale\"\n"
            "    owner: team-a@acme.test\n"
            f"    expires_at: \"{future_exp}\"\n"
            "    assumptions:\n"
            "      in_kev: false\n"
            "      max_epss: 0.1\n"
        ),
        encoding="utf-8",
    )
    (conflict_dir / "02-team-b.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-shared-01\n"
            "    asset_pattern: \"*10.20.*\"\n"
            "    cve_or_rule_id: CVE-2023-38545\n"
            "    status: accepted\n"
            "    rationale: \"Team B conflicting rationale\"\n"
            "    owner: team-b@acme.test\n"
            f"    expires_at: \"{future_exp}\"\n"
            "    assumptions:\n"
            "      in_kev: false\n"
            "      max_epss: 0.5\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as exc_info:
        DecisionsRegistry.from_file(conflict_dir)
    err_msg = str(exc_info.value)
    assert "dec-shared-01" in err_msg
    assert "01-team-a.yaml" in err_msg
    assert "02-team-b.yaml" in err_msg

    # 2. Identical normalized duplicates deduplicate cleanly on load
    dedup_dir = tmp_path / "dedup_decisions.d"
    dedup_dir.mkdir()
    (dedup_dir / "01-dup-a.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-ident-01\n"
            "    asset_pattern: \"*10.20.*\"\n"
            "    cve_or_rule_id: CVE-2023-38545\n"
            "    status: deferred\n"
            "    rationale: \"Identical waiver\"\n"
            "    owner: secops@acme.test\n"
            f"    expires_at: \"{future_exp}\"\n"
            "    assumptions:\n"
            "      max_epss: 0.2\n"
            "      in_kev: false\n"
        ),
        encoding="utf-8",
    )
    (dedup_dir / "02-dup-b.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-ident-01\n"
            "    asset_pattern: \"*10.20.*\"\n"
            "    cve_or_rule_id: CVE-2023-38545\n"
            "    status: deferred\n"
            "    rationale: \"Identical waiver\"\n"
            "    owner: secops@acme.test\n"
            f"    expires_at: \"{future_exp}\"\n"
            "    assumptions:\n"
            "      in_kev: false\n"
            "      max_epss: 0.20\n"
        ),
        encoding="utf-8",
    )
    reg = DecisionsRegistry.from_file(dedup_dir)
    assert [e.id for e in reg.entries] == ["dec-ident-01"]

    # Upserting an ID present across >1 fragments fails closed rather than guessing owner fragment
    with pytest.raises(ValueError) as dup_upsert_exc:
        upsert_decision_in_directory(
            dedup_dir,
            {
                "id": "dec-ident-01",
                "asset_pattern": "*10.20.*",
                "cve_or_rule_id": "CVE-2023-38545",
                "status": "deferred",
                "rationale": "Updated waiver",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "assumptions": {"in_kev": False},
            },
        )
    upsert_msg = str(dup_upsert_exc.value)
    assert "dec-ident-01" in upsert_msg
    assert "01-dup-a.yaml" in upsert_msg
    assert "02-dup-b.yaml" in upsert_msg


def test_pillar2_assets_dir_conflicts_fail_closed_for_rules_defaults_and_inline_decisions(
    tmp_path: Path,
) -> None:
    future_exp = _future_iso_date(180)

    # 1. Conflicting duplicate rule id (case-insensitive)
    rule_conflict_dir = tmp_path / "rule_conflict.d"
    rule_conflict_dir.mkdir()
    (rule_conflict_dir / "01-alpha.yaml").write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: Edge-API\n"
            "    hostnames: [\"edge.acme.test\"]\n"
            "    criticality: critical\n"
            "    internet_facing: true\n"
        ),
        encoding="utf-8",
    )
    (rule_conflict_dir / "02-beta.yaml").write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: edge-api\n"
            "    hostnames: [\"edge.acme.test\"]\n"
            "    criticality: low\n"
            "    internet_facing: false\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as rule_exc:
        AssetContextMatcher.from_file(rule_conflict_dir)
    rule_msg = str(rule_exc.value)
    assert "edge-api" in rule_msg.lower()
    assert "01-alpha.yaml" in rule_msg
    assert "02-beta.yaml" in rule_msg

    # Identical normalized rule deduplicates cleanly
    rule_dedup_dir = tmp_path / "rule_dedup.d"
    rule_dedup_dir.mkdir()
    same_rule = (
        "version: v2\n"
        "rules:\n"
        "  - id: edge-api\n"
        "    hostnames: [\"edge.acme.test\"]\n"
        "    criticality: critical\n"
        "    internet_facing: true\n"
    )
    (rule_dedup_dir / "01-a.yaml").write_text(same_rule, encoding="utf-8")
    (rule_dedup_dir / "02-b.yaml").write_text(same_rule, encoding="utf-8")
    assert len(AssetContextMatcher.from_file(rule_dedup_dir).rules) == 1

    # 2a. Conflicting scalar defaults key
    defaults_conflict_dir = tmp_path / "defaults_conflict.d"
    defaults_conflict_dir.mkdir()
    (defaults_conflict_dir / "01-def-a.yaml").write_text(
        "version: v2\ndefaults:\n  criticality: low\n",
        encoding="utf-8",
    )
    (defaults_conflict_dir / "02-def-b.yaml").write_text(
        "version: v2\ndefaults:\n  criticality: high\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as def_exc:
        AssetContextMatcher.from_file(defaults_conflict_dir)
    def_msg = str(def_exc.value)
    assert "criticality" in def_msg
    assert "01-def-a.yaml" in def_msg
    assert "02-def-b.yaml" in def_msg

    # 2b. Conflicting defaults.tags key
    tags_conflict_dir = tmp_path / "tags_conflict.d"
    tags_conflict_dir.mkdir()
    (tags_conflict_dir / "01-tag-a.yaml").write_text(
        "version: v2\ndefaults:\n  tags:\n    region: us-east\n",
        encoding="utf-8",
    )
    (tags_conflict_dir / "02-tag-b.yaml").write_text(
        "version: v2\ndefaults:\n  tags:\n    region: eu-west\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as tag_exc:
        AssetContextMatcher.from_file(tags_conflict_dir)
    tag_msg = str(tag_exc.value)
    assert "tags.region" in tag_msg
    assert "01-tag-a.yaml" in tag_msg
    assert "02-tag-b.yaml" in tag_msg

    # 3. Conflicting inline decision id
    inline_conflict_dir = tmp_path / "inline_conflict.d"
    inline_conflict_dir.mkdir()
    (inline_conflict_dir / "01-inl-a.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-inline-01\n"
            "    asset_pattern: \"*edge*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: deferred\n"
            "    rationale: \"Inline rationale A\"\n"
            f"    expires_at: \"{future_exp}\"\n"
        ),
        encoding="utf-8",
    )
    (inline_conflict_dir / "02-inl-b.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-inline-01\n"
            "    asset_pattern: \"*edge*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: mitigated\n"
            "    rationale: \"Inline rationale B\"\n"
            f"    expires_at: \"{future_exp}\"\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError) as inl_exc:
        AssetContextMatcher.from_file(inline_conflict_dir)
    inl_msg = str(inl_exc.value)
    assert "dec-inline-01" in inl_msg
    assert "01-inl-a.yaml" in inl_msg
    assert "02-inl-b.yaml" in inl_msg


def test_pillar2_symlink_and_non_regular_file_defense_even_with_allow_symlinks_read(
    tmp_path: Path,
) -> None:
    scan_copy, _ = _copy_demo_bundle(tmp_path / "inputs")
    permissive_pfh = _make_pfh(
        tmp_path,
        forbid_symlinks_read=False,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )

    real_assets_dir = tmp_path / "real_assets.d"
    real_assets_dir.mkdir()
    (real_assets_dir / "01-good.yaml").write_text(
        "version: v2\nrules:\n  - id: good-host\n    hostnames: [\"good.acme.test\"]\n",
        encoding="utf-8",
    )
    real_decisions_dir = tmp_path / "real_decisions.d"
    real_decisions_dir.mkdir()
    (real_decisions_dir / "01-good.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-good-01\n"
            "    asset_pattern: \"*good*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: deferred\n"
            "    rationale: \"Valid baseline fragment\"\n"
        ),
        encoding="utf-8",
    )

    # 1. Symlinked decisions.d/ directory rejected even with --allow-symlinks-read
    sym_decisions_dir = tmp_path / "sym_decisions.d"
    sym_decisions_dir.symlink_to(real_decisions_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        discover_yaml_overlay_files(sym_decisions_dir, label="Decisions Config", pfh=permissive_pfh)
    with pytest.raises(VppError):
        _load_decisions_target(permissive_pfh, sym_decisions_dir)
    rc_sym_dec = cli_main(
        [
            "scan",
            str(scan_copy),
            "--db",
            str(tmp_path / "sym_dec.db"),
            "--decisions",
            str(sym_decisions_dir),
            "--allow-symlinks-read",
            "--offline",
            "--no-nvd",
            "--no-kev",
            "--no-epss",
            "--no-exploit",
        ]
    )
    assert rc_sym_dec != 0

    # 2. Symlinked assets.d/ directory rejected even with --allow-symlinks-read
    sym_assets_dir = tmp_path / "sym_assets.d"
    sym_assets_dir.symlink_to(real_assets_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        discover_yaml_overlay_files(sym_assets_dir, label="Assets Config", pfh=permissive_pfh)
    with pytest.raises(VppError):
        _load_assets_target(permissive_pfh, sym_assets_dir, read_only=True)
    rc_sym_assets = cli_main(
        [
            "scan",
            str(scan_copy),
            "--db",
            str(tmp_path / "sym_assets.db"),
            "--assets",
            str(sym_assets_dir),
            "--allow-symlinks-read",
            "--offline",
            "--no-nvd",
            "--no-kev",
            "--no-epss",
            "--no-exploit",
        ]
    )
    assert rc_sym_assets != 0

    # 3. Symlinked .yaml fragment inside assets.d/ and decisions.d/ rejected even with --allow-symlinks-read
    assets_with_sym = tmp_path / "assets_sym_frag.d"
    assets_with_sym.mkdir()
    (assets_with_sym / "02-sym.yaml").symlink_to(real_assets_dir / "01-good.yaml")
    with pytest.raises(ValueError, match="symlink"):
        AssetContextMatcher.from_file(assets_with_sym, pfh=permissive_pfh)
    assert (
        cli_main(
            [
                "scan",
                str(scan_copy),
                "--db",
                str(tmp_path / "sym_afrag.db"),
                "--assets",
                str(assets_with_sym),
                "--allow-symlinks-read",
                "--offline",
                "--no-nvd",
                "--no-kev",
                "--no-epss",
                "--no-exploit",
            ]
        )
        != 0
    )

    decisions_with_sym = tmp_path / "decisions_sym_frag.d"
    decisions_with_sym.mkdir()
    (decisions_with_sym / "02-sym.yaml").symlink_to(real_decisions_dir / "01-good.yaml")
    with pytest.raises(ValueError, match="symlink"):
        DecisionsRegistry.from_file(decisions_with_sym, pfh=permissive_pfh)
    assert (
        cli_main(
            [
                "scan",
                str(scan_copy),
                "--db",
                str(tmp_path / "sym_dfrag.db"),
                "--decisions",
                str(decisions_with_sym),
                "--allow-symlinks-read",
                "--offline",
                "--no-nvd",
                "--no-kev",
                "--no-epss",
                "--no-exploit",
            ]
        )
        != 0
    )

    # 4. Non-regular directory named evil.yaml and POSIX FIFO named evil.yaml rejected fail-closed
    dir_named_yaml = tmp_path / "dir_evil.d"
    dir_named_yaml.mkdir()
    (dir_named_yaml / "evil.yaml").mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        discover_yaml_overlay_files(dir_named_yaml, label="Assets Config", pfh=permissive_pfh)

    if hasattr(os, "mkfifo"):
        fifo_dir = tmp_path / "fifo_evil.d"
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / "evil.yaml")
        with pytest.raises(ValueError, match="non-regular"):
            discover_yaml_overlay_files(fifo_dir, label="Decisions Config", pfh=permissive_pfh)

    # 5. Hidden dotfiles (.vpp.lock, .gitkeep, .hidden-ignored.yaml) are ignored cleanly
    (real_decisions_dir / ".vpp.lock").write_text("", encoding="utf-8")
    (real_decisions_dir / ".gitkeep").write_text("", encoding="utf-8")
    (real_decisions_dir / ".hidden-ignored.yaml").write_text("not: [valid: yaml", encoding="utf-8")
    is_dir_ok, clean_files = discover_yaml_overlay_files(
        real_decisions_dir, label="Decisions Config", pfh=permissive_pfh
    )
    assert is_dir_ok is True
    assert [p.name for p in clean_files] == ["01-good.yaml"]
    assert [e.id for e in DecisionsRegistry.from_file(real_decisions_dir, pfh=permissive_pfh).entries] == [
        "dec-good-01"
    ]


def test_pillar2_cli_and_mcp_fragment_guardrails_and_unsafe_ids(
    tmp_path: Path,
) -> None:
    ws_dir, db_path, assets_dir, _ = _seed_overlay_workspace(tmp_path)
    monolithic_decisions = ws_dir / "decisions.yaml"
    monolithic_decisions.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    orig_monolithic_bytes = monolithic_decisions.read_bytes()
    orig_db_size = db_path.stat().st_size
    future_exp = _future_iso_date(180)
    valid_sha_hex = "a" * 64

    base_defer_args = [
        "defer",
        "--asset",
        "*10.20.1.50*",
        "--id",
        "CVE-2023-38545",
        "--status",
        "deferred",
        "--rationale",
        "Guardrail validation test",
        "--owner",
        "secops@acme.test",
        "--expires",
        future_exp,
        "--in-kev",
        "false",
    ]

    # 1. CLI mutual exclusion of --output-fragment and --fragment-dir
    assert (
        cli_main(
            base_defer_args
            + [
                "--output-fragment",
                str(ws_dir / "a.yaml"),
                "--fragment-dir",
                str(ws_dir / "frags"),
            ]
        )
        == 2
    )

    # 2. CLI rejection of --db or --expected-sha256 alongside fragment-only export
    for extra in (
        ["--output-fragment", str(ws_dir / "f1.yaml"), "--db", str(db_path)],
        ["--fragment-dir", str(ws_dir / "d1"), "--db", str(db_path)],
        ["--output-fragment", str(ws_dir / "f2.yaml"), "--expected-sha256", valid_sha_hex],
        ["--fragment-dir", str(ws_dir / "d2"), "--expected-sha256", f"sha256:{valid_sha_hex}"],
    ):
        assert cli_main(base_defer_args + extra) == 2

    # 3. Unsafe/traversal decision_id rejection in validate_safe_fragment_id and CLI --fragment-dir
    unsafe_ids = ("../escape", "a/b", ".hidden", "nested\\path", "bad id", "a..b")
    frag_dir = ws_dir / "unsafe_frags"
    for bad_id in unsafe_ids:
        with pytest.raises(ValueError):
            validate_safe_fragment_id(bad_id)
        rc_bad = cli_main(
            base_defer_args
            + [
                "--fragment-dir",
                str(frag_dir),
                "--decision-id",
                bad_id,
            ]
        )
        assert rc_bad != 0
    assert not (ws_dir / "escape.yaml").exists()
    assert not frag_dir.exists()

    # 4. MCP argument guardrails & protected target refusal
    srv = VppMcpServer(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=assets_dir,
            decisions_path=monolithic_decisions,
            workspace_root=ws_dir,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )
    base_mcp_payload: Dict[str, Any] = {
        "asset_pattern": "*10.20.1.50*",
        "cve_or_rule_id": "CVE-2023-38545",
        "status": "deferred",
        "rationale": "MCP guardrail check",
        "owner": "secops@acme.test",
        "expires_at": future_exp,
        "assumptions": {"in_kev": False},
    }
    bad_mcp_cases = [
        # Mutual exclusion
        {**base_mcp_payload, "output_fragment": str(ws_dir / "x.yaml"), "fragment_dir": str(ws_dir / "frags")},
        # OCC forbidden alongside fragment export
        {**base_mcp_payload, "output_fragment": str(ws_dir / "x.yaml"), "expected_decisions_sha256": f"sha256:{valid_sha_hex}"},
        {**base_mcp_payload, "fragment_dir": str(ws_dir / "frags"), "expected_sha256": valid_sha_hex},
        # Protected DB target
        {**base_mcp_payload, "output_fragment": str(db_path)},
        # Protected monolithic decisions.yaml target
        {**base_mcp_payload, "output_fragment": str(monolithic_decisions)},
        # Protected assets.d/ directory target
        {**base_mcp_payload, "output_fragment": str(assets_dir / "sneaky.yaml")},
        # Hidden dotfile / non-YAML suffix / outside workspace_root
        {**base_mcp_payload, "output_fragment": str(ws_dir / ".hidden.yaml")},
        {**base_mcp_payload, "output_fragment": str(ws_dir / "wrong.txt")},
        {**base_mcp_payload, "output_fragment": str(tmp_path / "escaped.yaml")},
    ]
    mcp_resps = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "tools/call",
                "params": {"name": "vpp_propose_deferral", "arguments": payload},
            }
            for idx, payload in enumerate(bad_mcp_cases)
        ],
    )
    for resp in mcp_resps:
        assert resp["result"]["isError"] is True, f"Expected error for response: {resp}"

    assert monolithic_decisions.read_bytes() == orig_monolithic_bytes
    assert db_path.stat().st_size == orig_db_size
    assert not (assets_dir / "sneaky.yaml").exists()
    assert not (ws_dir / ".hidden.yaml").exists()
    assert not (tmp_path / "escaped.yaml").exists()


def test_pillar2_byte_cap_enforcement_single_fragment_and_aggregate_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify real production byte caps (32 MiB single file / 64 MiB aggregate directory) before monkeypatching
    assert assets_context._MAX_YAML_CONFIG_BYTES == 32 * 1024 * 1024
    assert assets_context.MAX_YAML_OVERLAY_DIR_BYTES == 64 * 1024 * 1024

    monkeypatch.setattr(assets_context, "_MAX_YAML_CONFIG_BYTES", 512)
    monkeypatch.setattr(assets_context, "MAX_YAML_OVERLAY_DIR_BYTES", 900)

    # 1. Single fragment exceeding per-file cap (> 512 bytes) fails closed
    big_rationale = "R" * 480
    big_decision_yaml = (
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-oversized-01\n"
        "    asset_pattern: \"*10.0.*\"\n"
        "    cve_or_rule_id: CVE-2025-99001\n"
        "    status: deferred\n"
        f"    rationale: \"{big_rationale}\"\n"
    )
    assert len(big_decision_yaml.encode("utf-8")) > 512

    single_big_file = tmp_path / "single_big.yaml"
    single_big_file.write_text(big_decision_yaml, encoding="utf-8")
    with pytest.raises(ValueError, match="byte limit"):
        discover_yaml_overlay_files(single_big_file, label="Decisions Config")

    big_dec_dir = tmp_path / "big_dec.d"
    big_dec_dir.mkdir()
    (big_dec_dir / "01-big.yaml").write_text(big_decision_yaml, encoding="utf-8")
    with pytest.raises(ValueError, match="byte limit"):
        DecisionsRegistry.from_file(big_dec_dir)

    big_assets_dir = tmp_path / "big_assets.d"
    big_assets_dir.mkdir()
    big_assets_yaml = (
        "version: v2\n"
        "rules:\n"
        "  - id: big-rule-01\n"
        "    hostnames: [\"big.acme.test\"]\n"
        f"    owner: \"{'o' * 480}@acme.test\"\n"
    )
    assert len(big_assets_yaml.encode("utf-8")) > 512
    (big_assets_dir / "01-big.yaml").write_text(big_assets_yaml, encoding="utf-8")
    with pytest.raises(ValueError, match="byte limit"):
        AssetContextMatcher.from_file(big_assets_dir)

    # 2. Aggregate directory cap (> 900 bytes total while each fragment <= 512 bytes) fails closed
    agg_dec_dir = tmp_path / "agg_dec.d"
    agg_dec_dir.mkdir()
    agg_assets_dir = tmp_path / "agg_assets.d"
    agg_assets_dir.mkdir()
    pad_dec = "D" * 200
    pad_asset = "A" * 250
    for idx in range(1, 3):
        dec_txt = (
            "version: v2\n"
            "decisions:\n"
            f"  - id: dec-agg-{idx:02d}\n"
            "    asset_pattern: \"*10.0.*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: deferred\n"
            f"    rationale: \"{pad_dec}\"\n"
        )
        assert 300 <= len(dec_txt.encode("utf-8")) <= 450
        (agg_dec_dir / f"{idx:02d}-frag.yaml").write_text(dec_txt, encoding="utf-8")

        ast_txt = (
            "version: v2\n"
            "rules:\n"
            f"  - id: rule-agg-{idx:02d}\n"
            f"    hostnames: [\"h{idx}.acme.test\"]\n"
            f"    owner: \"{pad_asset}@acme.test\"\n"
        )
        assert 300 <= len(ast_txt.encode("utf-8")) <= 450
        (agg_assets_dir / f"{idx:02d}-frag.yaml").write_text(ast_txt, encoding="utf-8")

    # Under aggregate cap (2 fragments <= 900 bytes): passes cleanly
    assert len(DecisionsRegistry.from_file(agg_dec_dir).entries) == 2
    assert len(AssetContextMatcher.from_file(agg_assets_dir).rules) == 2

    # Adding 3rd fragment pushes aggregate > 900 bytes -> rejected fail-closed
    (agg_dec_dir / "03-frag.yaml").write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-agg-03\n"
            "    asset_pattern: \"*10.0.*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: deferred\n"
            f"    rationale: \"{pad_dec}\"\n"
        ),
        encoding="utf-8",
    )
    (agg_assets_dir / "03-frag.yaml").write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: rule-agg-03\n"
            "    hostnames: [\"h3.acme.test\"]\n"
            f"    owner: \"{pad_asset}@acme.test\"\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="aggregate limit"):
        discover_yaml_overlay_files(agg_dec_dir, label="Decisions Config")
    with pytest.raises(ValueError, match="aggregate limit"):
        compute_yaml_target_sha256(agg_dec_dir, label="Decisions Config")
    with pytest.raises(ValueError, match="aggregate limit"):
        DecisionsRegistry.from_file(agg_dec_dir)
    with pytest.raises(ValueError, match="aggregate limit"):
        AssetContextMatcher.from_file(agg_assets_dir)


# ------------------------------------------------------------------
# Pillar 3: Adversarial & OCC Concurrency
# ------------------------------------------------------------------


def test_pillar3_gui_http_occ_decisions_dir_and_single_file(tmp_path: Path) -> None:
    future_exp = _future_iso_date(180)

    for mode_name in ("directory", "single_file"):
        case_root = tmp_path / mode_name
        ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(case_root)
        if mode_name == "single_file":
            decisions_target = ws_dir / "decisions.yaml"
            decisions_target.write_bytes((decisions_dir / "01-base.yaml").read_bytes())
        else:
            decisions_target = decisions_dir

        cfg = GuiServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=assets_dir,
            decisions_path=decisions_target,
            workspace_root=ws_dir,
        )
        with _running_gui_server(cfg) as srv:
            st_ov, hdrs_ov, ov_body = _rpc_post_with_headers(
                srv.server_port,
                srv.csrf_token,
                "gui_deferrals_overview",
                {"run_id": "demo-current"},
            )
            assert st_ov == 200 and ov_body["ok"] is True
            sha_v1 = ov_body["result"]["decisions_sha256"]
            assert sha_v1 == compute_yaml_target_sha256(decisions_target, label="Decisions Config", prefixed=True)
            assert hdrs_ov["etag"] == f'"{sha_v1}"'

            ledger_before = _count_ledger_events(db_path, "demo-current")
            disk_before = (
                _snapshot_overlay_yaml_bytes(decisions_target)
                if mode_name == "directory"
                else decisions_target.read_bytes()
            )

            stale_sha = f"sha256:{'0' * 64}"
            base_params = {
                "run_id": "demo-current",
                "asset_pattern": "edge-api.acme.test",
                "cve_or_rule_id": "CVE-2024-55555",
                "status": "deferred",
                "owner": "secops@acme.test",
                "expires_at": future_exp,
                "rationale": f"OCC {mode_name} deferral check",
                "assumptions": {"in_kev": False, "max_epss": 0.35},
            }

            # Stale If-Match header -> 409 Conflict + current ETag, zero mutation
            st_hdr, hdrs_hdr, body_hdr = _rpc_post_with_headers(
                srv.server_port,
                srv.csrf_token,
                "gui_propose_deferral",
                base_params,
                extra_headers={"If-Match": f'"{stale_sha}"'},
            )
            assert st_hdr == 409 and body_hdr["ok"] is False
            assert body_hdr["current_sha256"] == sha_v1
            assert hdrs_hdr["etag"] == f'"{sha_v1}"'
            assert _count_ledger_events(db_path, "demo-current") == ledger_before
            if mode_name == "directory":
                assert _snapshot_overlay_yaml_bytes(decisions_target) == disk_before
            else:
                assert decisions_target.read_bytes() == disk_before

            # Stale expected_decisions_sha256 body param -> 409 Conflict + current ETag, zero mutation
            st_body, hdrs_body, body_err = _rpc_post_with_headers(
                srv.server_port,
                srv.csrf_token,
                "gui_propose_deferral",
                {**base_params, "expected_decisions_sha256": f"sha256:{'b' * 64}"},
            )
            assert st_body == 409 and body_err["ok"] is False
            assert body_err["current_sha256"] == sha_v1
            assert hdrs_body["etag"] == f'"{sha_v1}"'
            assert _count_ledger_events(db_path, "demo-current") == ledger_before
            if mode_name == "directory":
                assert _snapshot_overlay_yaml_bytes(decisions_target) == disk_before
            else:
                assert decisions_target.read_bytes() == disk_before

            # Matching If-Match -> 200 OK and rotates ETag
            st_ok, hdrs_ok, body_ok = _rpc_post_with_headers(
                srv.server_port,
                srv.csrf_token,
                "gui_propose_deferral",
                base_params,
                extra_headers={"If-Match": f'"{sha_v1}"'},
            )
            assert st_ok == 200 and body_ok["ok"] is True
            sha_v2 = body_ok["result"]["decisions_sha256"]
            assert sha_v2 != sha_v1
            assert sha_v2 == compute_yaml_target_sha256(decisions_target, label="Decisions Config", prefixed=True)
            assert hdrs_ok["etag"] == f'"{sha_v2}"'
            if mode_name == "directory":
                assert Path(body_ok["result"]["written_fragment_path"]).parent.resolve() == decisions_target.resolve()

            # Replaying old sha_v1 now returns 409 with rotated ETag sha_v2
            st_replay, hdrs_replay, body_replay = _rpc_post_with_headers(
                srv.server_port,
                srv.csrf_token,
                "gui_propose_deferral",
                {**base_params, "cve_or_rule_id": "CVE-2024-66666"},
                extra_headers={"If-Match": f'"{sha_v1}"'},
            )
            assert st_replay == 409 and body_replay["ok"] is False
            assert body_replay["current_sha256"] == sha_v2
            assert hdrs_replay["etag"] == f'"{sha_v2}"'


def test_pillar3_gui_http_occ_assets_dir_shadow_promotion(tmp_path: Path) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_dir,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )

    with _running_gui_server(cfg) as srv:
        st_ov, hdrs_ov, ov_body = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_assets_overview",
            {"run_id": "demo-current"},
        )
        assert st_ov == 200 and ov_body["ok"] is True
        sha_v1 = ov_body["result"]["assets_sha256"]
        assert sha_v1 == compute_yaml_target_sha256(assets_dir, label="Assets Config", prefixed=True)
        assert hdrs_ov["etag"] == f'"{sha_v1}"'

        disk_before = _snapshot_overlay_yaml_bytes(assets_dir)
        ledger_before = _count_ledger_events(db_path, "demo-current")
        promo_params = {
            "run_id": "demo-current",
            "rule_id": "promoted-occ-cache",
            "asset_id": "ast_shadow_demo_01",
            "ip_address": "10.99.42.7",
            "hostname": "rogue-cache.internal.test",
            "criticality": "high",
            "internet_facing": False,
            "owner": "infra@acme.test",
        }

        # Stale If-Match -> 409 Conflict + current ETag + zero mutation
        st_stale_hdr, hdrs_stale_hdr, body_stale_hdr = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_promote_shadow_asset",
            promo_params,
            extra_headers={"If-Match": f'"sha256:{"f" * 64}"'},
        )
        assert st_stale_hdr == 409 and body_stale_hdr["ok"] is False
        assert body_stale_hdr["current_sha256"] == sha_v1
        assert hdrs_stale_hdr["etag"] == f'"{sha_v1}"'
        assert _snapshot_overlay_yaml_bytes(assets_dir) == disk_before
        assert _count_ledger_events(db_path, "demo-current") == ledger_before

        # Stale expected_assets_sha256 -> 409 Conflict + current ETag + zero mutation
        st_stale_body, hdrs_stale_body, body_stale_body = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_promote_shadow_asset",
            {**promo_params, "expected_assets_sha256": f"sha256:{'c' * 64}"},
        )
        assert st_stale_body == 409 and body_stale_body["ok"] is False
        assert body_stale_body["current_sha256"] == sha_v1
        assert hdrs_stale_body["etag"] == f'"{sha_v1}"'
        assert _snapshot_overlay_yaml_bytes(assets_dir) == disk_before
        assert _count_ledger_events(db_path, "demo-current") == ledger_before

        # Matching If-Match -> 200 OK + writes assets.d/<rule_id>.yaml + rotates aggregate ETag
        st_ok, hdrs_ok, body_ok = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_promote_shadow_asset",
            promo_params,
            extra_headers={"If-Match": f'"{sha_v1}"'},
        )
        assert st_ok == 200 and body_ok["ok"] is True
        sha_v2 = body_ok["result"]["assets_sha256"]
        assert sha_v2 != sha_v1
        assert sha_v2 == compute_yaml_target_sha256(assets_dir, label="Assets Config", prefixed=True)
        assert hdrs_ok["etag"] == f'"{sha_v2}"'
        assert (assets_dir / "promoted-occ-cache.yaml").is_file()

        # Replaying old sha_v1 fails with 409 and rotated ETag sha_v2
        st_replay, hdrs_replay, body_replay = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_promote_shadow_asset",
            {**promo_params, "rule_id": "promoted-occ-cache-2"},
            extra_headers={"If-Match": f'"{sha_v1}"'},
        )
        assert st_replay == 409 and body_replay["ok"] is False
        assert body_replay["current_sha256"] == sha_v2
        assert hdrs_replay["etag"] == f'"{sha_v2}"'
        assert not (assets_dir / "promoted-occ-cache-2.yaml").exists()


def test_pillar3_mcp_and_cli_defer_occ_mismatch_fails_closed_without_mutation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    future_exp = _future_iso_date(180)
    sha_v1 = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)
    stale_sha = f"sha256:{'0' * 64}" if sha_v1 != f"sha256:{'0' * 64}" else f"sha256:{'1' * 64}"

    disk_before = _snapshot_overlay_yaml_bytes(decisions_dir)
    ledger_before = _count_ledger_events(db_path, "demo-current")

    srv = VppMcpServer(
        McpServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=assets_dir,
            decisions_path=decisions_dir,
            workspace_root=ws_dir,
            enforce_root_read=True,
            enforce_root_write=True,
        )
    )

    # 1. MCP stale expected_decisions_sha256 -> structured 409 conflict, zero mutation
    mcp_conflict = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "run_id": "demo-current",
                        "asset_pattern": "198.51.100.77",
                        "cve_or_rule_id": "CVE-2025-99001",
                        "status": "deferred",
                        "rationale": "Stale MCP OCC attempt",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "assumptions": {"in_kev": False},
                        "expected_decisions_sha256": stale_sha,
                    },
                },
            }
        ],
    )[0]["result"]
    assert mcp_conflict["isError"] is True
    sc_err = mcp_conflict["structuredContent"]
    assert sc_err["http_status"] == 409
    assert sc_err["status"] == "conflict"
    assert sc_err["expected_sha256"] == stale_sha
    assert sc_err["current_sha256"] == sha_v1
    assert _snapshot_overlay_yaml_bytes(decisions_dir) == disk_before
    assert _count_ledger_events(db_path, "demo-current") == ledger_before

    # 2. CLI stale --expected-sha256 -> non-zero exit code, zero mutation
    rc_stale = cli_main(
        [
            "defer",
            "--decisions",
            str(decisions_dir),
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--expected-sha256",
            stale_sha,
            "--decision-id",
            "dec-cli-occ-stale",
            "--asset",
            "198.51.100.77",
            "--id",
            "CVE-2025-99001",
            "--status",
            "deferred",
            "--rationale",
            "Stale CLI OCC attempt",
            "--owner",
            "secops@acme.test",
            "--expires",
            future_exp,
            "--in-kev",
            "false",
        ]
    )
    assert rc_stale != 0
    stderr_stale = capsys.readouterr().err.lower()
    assert "conflict" in stderr_stale
    assert _snapshot_overlay_yaml_bytes(decisions_dir) == disk_before
    assert _count_ledger_events(db_path, "demo-current") == ledger_before

    # 3. Positive control: matching digest succeeds in CLI, rotated digest succeeds in MCP
    rc_ok = cli_main(
        [
            "defer",
            "--decisions",
            str(decisions_dir),
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--expected-sha256",
            sha_v1,
            "--decision-id",
            "dec-cli-occ-ok",
            "--asset",
            "198.51.100.77",
            "--id",
            "CVE-2025-99001",
            "--status",
            "deferred",
            "--rationale",
            "Matching CLI OCC update",
            "--owner",
            "secops@acme.test",
            "--expires",
            future_exp,
            "--in-kev",
            "false",
        ]
    )
    assert rc_ok == 0
    assert (decisions_dir / "dec-cli-occ-ok.yaml").is_file()
    sha_v2 = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)
    assert sha_v2 != sha_v1

    mcp_ok = _rpc_stdio_exchange(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vpp_propose_deferral",
                    "arguments": {
                        "run_id": "demo-current",
                        "asset_pattern": "edge-api.acme.test",
                        "cve_or_rule_id": "CVE-2024-55555",
                        "status": "deferred",
                        "rationale": "Matching MCP OCC update",
                        "owner": "secops@acme.test",
                        "expires_at": future_exp,
                        "assumptions": {"in_kev": False, "max_epss": 0.5},
                        "expected_decisions_sha256": sha_v2,
                    },
                },
            }
        ],
    )[0]["result"]
    assert mcp_ok["isError"] is False
    assert mcp_ok["structuredContent"]["decisions_sha256"] != sha_v2


def test_pillar3_transactional_rollback_on_decisions_dir_and_assets_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    future_exp = _future_iso_date(180)
    pfh = _make_pfh(ws_dir)
    bundle = ConfigProjector.load_packaged_default_bundle()
    paths = AppPaths.resolve(portable=False)

    def _snapshot_db_tables() -> Tuple[Any, List[Tuple[Any, ...]], List[Tuple[Any, ...]], List[Tuple[Any, ...]]]:
        with VppDatabase(db_path, read_only=True) as db:
            run_row = db.execute(
                "SELECT assets_sha256, decisions_sha256, manifest_digest FROM runs WHERE run_id = ?",
                ["demo-current"],
            ).fetchone()
            triage_rows = db.execute(
                "SELECT finding_id, decision_id, decision_status FROM triage_decisions WHERE run_id = ? ORDER BY finding_id",
                ["demo-current"],
            ).fetchall()
            asset_rows = db.execute(
                "SELECT asset_id, inventory_status, matched_rule_id, owner FROM assets WHERE run_id = ? ORDER BY asset_id",
                ["demo-current"],
            ).fetchall()
            ledger_rows = db.execute(
                "SELECT seq, event_type, entry_hash FROM ledger_events WHERE run_id = ? ORDER BY seq",
                ["demo-current"],
            ).fetchall()
        return run_row, triage_rows, asset_rows, ledger_rows

    def _boom_ledger(_db: Any, _run_id: str, _ctx: Any) -> int:
        raise RuntimeError("simulated DuckDB ledger failure")

    orig_dec_bytes = (decisions_dir / "01-base.yaml").read_bytes()
    db_before = _snapshot_db_tables()

    # 1. decisions.d/ NEW fragment rollback -> newly created fragment unlinked + DB restored
    with pytest.raises(RuntimeError, match="simulated DuckDB ledger failure"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_dir,
                entry={
                    "id": "dec-rb-new-01",
                    "asset_pattern": "198.51.100.77",
                    "cve_or_rule_id": "CVE-2025-99001",
                    "status": "deferred",
                    "rationale": "Should be rolled back cleanly",
                    "owner": "secops@acme.test",
                    "expires_at": future_exp,
                    "assumptions": {"in_kev": False},
                },
                decisions_pfh=pfh,
                ctx_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id="demo-current",
                bundle=bundle,
                paths=paths,
                ledger_append_fn=_boom_ledger,
            )
        )
    assert not (decisions_dir / "dec-rb-new-01.yaml").exists()
    assert (decisions_dir / "01-base.yaml").read_bytes() == orig_dec_bytes
    assert _snapshot_db_tables() == db_before

    # 2. decisions.d/ PRE-EXISTING fragment rollback -> exact original bytes restored + DB restored
    with pytest.raises(RuntimeError, match="simulated DuckDB ledger failure"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=decisions_dir,
                entry={
                    "id": "dec-base-curl",
                    "asset_pattern": "*10.20.1.50*",
                    "cve_or_rule_id": "CVE-2023-38545",
                    "status": "accepted",
                    "rationale": "Modified rationale that must roll back",
                    "owner": "tampered@acme.test",
                    "expires_at": future_exp,
                    "assumptions": {"in_kev": False, "max_epss": 0.99},
                },
                decisions_pfh=pfh,
                ctx_pfh=pfh,
                db_opener=lambda: VppDatabase(db_path, read_only=False),
                requested_run_id="demo-current",
                bundle=bundle,
                paths=paths,
                ledger_append_fn=_boom_ledger,
            )
        )
    assert (decisions_dir / "01-base.yaml").read_bytes() == orig_dec_bytes
    assert _snapshot_db_tables() == db_before

    # 3 & 4. assets.d/ NEW fragment unlink rollback & PRE-EXISTING fragment exact-byte rollback
    orig_assets_bytes = (assets_dir / "01-base.yaml").read_bytes()
    monkeypatch.setattr(
        "vulnparse_pin.ui.gui_server._append_rechained_ledger_events_to_db",
        _boom_ledger,
    )
    gui_app = VppGuiApp(
        GuiServerConfig(
            db_path=db_path,
            allow_write=True,
            assets_path=assets_dir,
            decisions_path=decisions_dir,
            workspace_root=ws_dir,
        )
    )

    # 3. assets.d/ NEW fragment rollback
    with pytest.raises(RuntimeError, match="simulated DuckDB ledger failure"):
        gui_app.dispatch(
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "rule_id": "rb-new-shadow",
                "asset_id": "ast_shadow_demo_01",
                "ip_address": "10.99.42.7",
                "hostname": "rogue-cache.internal.test",
                "criticality": "high",
                "internet_facing": False,
                "owner": "ops@acme.test",
            },
        )
    assert not (assets_dir / "rb-new-shadow.yaml").exists()
    assert (assets_dir / "01-base.yaml").read_bytes() == orig_assets_bytes
    assert _snapshot_db_tables() == db_before

    # 4. assets.d/ PRE-EXISTING fragment rollback (updates rule 'edge-api' in 01-base.yaml, then crashes)
    with pytest.raises(RuntimeError, match="simulated DuckDB ledger failure"):
        gui_app.dispatch(
            "gui_promote_shadow_asset",
            {
                "run_id": "demo-current",
                "rule_id": "edge-api",
                "ip_address": "203.0.113.10",
                "hostname": "edge-api.acme.test",
                "criticality": "low",
                "internet_facing": False,
                "owner": "rollback-test@acme.test",
            },
        )
    assert (assets_dir / "01-base.yaml").read_bytes() == orig_assets_bytes
    assert _snapshot_db_tables() == db_before


def test_pillar3_workbench_html_invariants_across_all_4_modes() -> None:
    snap_json = json.dumps({"run_id": "demo-current", "findings": [], "actions": []})
    rendered_modes = [
        ("mcp", render_workbench_html(mode="mcp")),
        ("loopback-ro", render_workbench_html(mode="loopback", csrf_token="tok-ro", allow_write=False)),
        ("loopback-rw", render_workbench_html(mode="loopback", csrf_token="tok-rw", allow_write=True)),
        (
            "static-simulator",
            render_workbench_html(
                mode="static-simulator",
                embedded_snapshot_json=snap_json,
                initial_run_id="demo-current",
            ),
        ),
    ]

    btn_tag_re = re.compile(r'<button\b[^>]*\bid="vpp-def-fragment-btn"[^>]*>')
    for label, html_doc in rendered_modes:
        size_bytes = len(html_doc.encode("utf-8"))
        assert size_bytes < 200_000, f"{label} HTML exceeded 200,000 bytes: {size_bytes}"
        low = html_doc.lower()
        for forbidden in ("innerhtml", "outerhtml", "document.write", "http://", "https://"):
            assert forbidden not in low, f"Forbidden token '{forbidden}' found in {label} workbench HTML"

        btn_match = btn_tag_re.search(html_doc)
        assert btn_match is not None, f"#vpp-def-fragment-btn missing in {label}"
        btn_tag = btn_match.group(0)
        if label in ("loopback-ro", "loopback-rw"):
            assert "vpp-hidden" not in btn_tag, f"#vpp-def-fragment-btn must be visible in {label}"
            assert " disabled" not in btn_tag, f"#vpp-def-fragment-btn must be enabled in {label}"
            assert "connect-src 'self'" in html_doc
        else:
            assert "vpp-hidden" in btn_tag
            assert " disabled" in btn_tag
            assert "connect-src 'none'" in html_doc


# ------------------------------------------------------------------
# Pillar 4: End-to-End Round-Trip Parity & Concurrency
# ------------------------------------------------------------------


def test_pillar4_e2e_gitops_pr_roundtrip_parity(tmp_path: Path) -> None:
    scan_copy, intel_dir = _copy_demo_bundle(tmp_path / "inputs")
    ws_dir = tmp_path / "gitops_rt"
    assets_dir = ws_dir / "assets.d"
    decisions_dir = ws_dir / "decisions.d"
    assets_dir.mkdir(parents=True)
    decisions_dir.mkdir(parents=True)
    future_exp = _future_iso_date(180)

    # Initial repo state: 203.0.113.10 + 10.20.0.0/16 known, 198.51.100.77 is an unmatched shadow host
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        shutil.copy2(demo_dir / "assets.yaml", assets_dir / "01-base.yaml")
    (decisions_dir / "01-base.yaml").write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    # 1. Pre-PR scan establishes shadow host 198.51.100.77 and active CVE-2025-99001
    seed_db = ws_dir / "seed.vpp.db"
    rc_seed = cli_main(
        [
            "scan",
            str(scan_copy),
            "--db",
            str(seed_db),
            "--assets",
            str(assets_dir),
            "--decisions",
            str(decisions_dir),
            "--offline",
            "--no-exploit",
            "--epss-feed",
            str(intel_dir / "epss.csv"),
            "--kev-feed",
            str(intel_dir / "kev.json"),
            "--nvd-source",
            str(intel_dir / "nvd.json"),
            "--run-id",
            "pre-pr",
        ]
    )
    assert rc_seed == 0
    with VppDatabase(seed_db, read_only=True) as db:
        pre_asset = db.execute(
            "SELECT inventory_status, matched_rule_id FROM assets WHERE run_id = ? AND ip_address = ?",
            ["pre-pr", "198.51.100.77"],
        ).fetchone()
        assert pre_asset is not None and pre_asset[0] == "unmatched_shadow"

    # 2. Operator exports deferral fragment via zero-DB `vpp defer --fragment-dir decisions.d/`
    rc_frag = cli_main(
        [
            "defer",
            "--fragment-dir",
            str(decisions_dir),
            "--decision-id",
            "dec-pr-shadow-99001",
            "--asset",
            "*198.51.100.77*",
            "--id",
            "CVE-2025-99001",
            "--status",
            "deferred",
            "--rationale",
            "Legacy banner advisory accepted via GitOps PR workflow",
            "--owner",
            "windows-sec@acme.test",
            "--expires",
            future_exp,
            "--in-kev",
            "false",
            "--max-epss",
            "0.25",
            "--internet-facing",
            "false",
        ]
    )
    assert rc_frag == 0
    assert (decisions_dir / "dec-pr-shadow-99001.yaml").is_file()

    # 3. Operator renders Shadow-IT asset fragment via read-only GUI `gui_render_asset_fragment` & commits into assets.d/
    ro_cfg = GuiServerConfig(
        db_path=seed_db,
        run_id="pre-pr",
        allow_write=False,
        assets_path=assets_dir,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(ro_cfg) as srv:
        st_af, _, af_body = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_render_asset_fragment",
            {
                "run_id": "pre-pr",
                "rule_id": "pr-shadow-win-198",
                "ip_address": "198.51.100.77",
                "criticality": "high",
                "internet_facing": False,
                "owner": "windows-ops@acme.test",
                "env": ["prod", "windows"],
            },
        )
        assert st_af == 200 and af_body["ok"] is True
        af_res = af_body["result"]
        assert af_res["persisted"] is False
        assert af_res["version"] == "v2"
        asset_frag_name = Path(af_res["suggested_filename"]).name
        assert asset_frag_name == "pr-shadow-win-198.yaml"
        (assets_dir / asset_frag_name).write_text(af_res["yaml"], encoding="utf-8")

    # 4. Subsequent CI scan applies BOTH overlay directories and seals RunManifest
    exp_assets_sha = compute_yaml_target_sha256(assets_dir, label="Assets Config", prefixed=True)
    exp_decisions_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)
    ci_db = ws_dir / "ci_post_pr.vpp.db"
    rm_path = ws_dir / "post_pr_runmanifest.json"

    rc_ci = cli_main(
        [
            "scan",
            str(scan_copy),
            "--db",
            str(ci_db),
            "--assets",
            str(assets_dir),
            "--decisions",
            str(decisions_dir),
            "--offline",
            "--no-exploit",
            "--epss-feed",
            str(intel_dir / "epss.csv"),
            "--kev-feed",
            str(intel_dir / "kev.json"),
            "--nvd-source",
            str(intel_dir / "nvd.json"),
            "--run-id",
            "post-gitops-pr",
            "--output-runmanifest",
            str(rm_path),
        ]
    )
    assert rc_ci == 0
    assert rm_path.is_file()

    # 5. Full cryptographic & behavioral parity across RunManifest and DuckDB
    manifest = verify_runmanifest_file(rm_path)
    assert manifest["assets_sha256"] == exp_assets_sha
    assert manifest["decisions_sha256"] == exp_decisions_sha
    assert manifest["config_hashes"]["assets_sha256"] == exp_assets_sha
    assert manifest["config_hashes"]["decisions_sha256"] == exp_decisions_sha

    with VppDatabase(ci_db, read_only=True) as db:
        run_row = db.execute(
            "SELECT assets_sha256, decisions_sha256 FROM runs WHERE run_id = ?",
            ["post-gitops-pr"],
        ).fetchone()
        assert run_row is not None
        assert run_row[0] == exp_assets_sha
        assert run_row[1] == exp_decisions_sha

        post_asset = db.execute(
            """
            SELECT inventory_status, matched_rule_id, declared_criticality, internet_facing, owner
            FROM assets
            WHERE run_id = ? AND ip_address = ?
            """,
            ["post-gitops-pr", "198.51.100.77"],
        ).fetchone()
        assert post_asset is not None
        assert post_asset[0] == "matched"
        assert post_asset[1] == "pr-shadow-win-198"
        assert post_asset[2] == "high"
        assert post_asset[3] is False
        assert post_asset[4] == "windows-ops@acme.test"

        post_td = db.execute(
            """
            SELECT td.decision_id, LOWER(TRIM(COALESCE(td.decision_status, 'active')))
            FROM findings f
            JOIN triage_decisions td ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            WHERE f.run_id = ? AND UPPER(f.primary_cve) = 'CVE-2025-99001'
            """,
            ["post-gitops-pr"],
        ).fetchone()
        assert post_td is not None
        assert post_td[0] == "dec-pr-shadow-99001"
        assert post_td[1] == "deferred_valid"


def test_pillar4_concurrent_thread_contention_occ_on_decisions_dir(tmp_path: Path) -> None:
    ws_dir = tmp_path / "occ_race_ws"
    decisions_dir = ws_dir / "decisions.d"
    decisions_dir.mkdir(parents=True)
    future_exp = _future_iso_date(180)

    _, base_yaml = render_decision_fragment_yaml(
        {
            "id": "dec-race-base",
            "asset_pattern": "*10.0.0.1*",
            "cve_or_rule_id": "CVE-2023-38545",
            "status": "deferred",
            "rationale": "Initial base fragment before thread race",
            "owner": "base@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": False},
        }
    )
    (decisions_dir / "01-base.yaml").write_text(base_yaml, encoding="utf-8")
    initial_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)

    barrier = threading.Barrier(2)
    results_lock = threading.Lock()
    successes: List[Any] = []
    conflicts: List[DeferralOccConflictError] = []
    unexpected_errors: List[BaseException] = []

    def _contender(worker_tag: str, cve_id: str) -> None:
        worker_pfh = _make_pfh(ws_dir)
        entry = {
            "id": f"dec-race-{worker_tag}",
            "asset_pattern": f"*{worker_tag}.acme.test*",
            "cve_or_rule_id": cve_id,
            "status": "deferred",
            "rationale": f"Concurrent contender {worker_tag}",
            "owner": f"{worker_tag}@acme.test",
            "expires_at": future_exp,
            "assumptions": {"in_kev": False, "max_epss": 0.25},
        }
        try:
            barrier.wait(timeout=10)
            res = execute_transactional_deferral(
                DeferralTxRequest(
                    decisions_path=decisions_dir,
                    entry=entry,
                    decisions_pfh=worker_pfh,
                    ctx_pfh=worker_pfh,
                    db_opener=None,
                    expected_decisions_sha256=initial_sha,
                )
            )
            with results_lock:
                successes.append(res)
        except DeferralOccConflictError as occ_exc:
            with results_lock:
                conflicts.append(occ_exc)
        except BaseException as exc:
            with results_lock:
                unexpected_errors.append(exc)

    t1 = threading.Thread(target=_contender, args=("alpha", "CVE-2024-55551"))
    t2 = threading.Thread(target=_contender, args=("beta", "CVE-2024-55552"))
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)
    assert not t1.is_alive() and not t2.is_alive()

    assert unexpected_errors == [], f"Unexpected thread failures: {unexpected_errors}"
    assert len(successes) == 1
    assert len(conflicts) == 1

    winner = successes[0]
    loser_exc = conflicts[0]
    assert winner.written_fragment_path is not None and winner.written_fragment_path.is_file()
    final_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", prefixed=True)
    assert winner.decisions_sha256 == final_sha
    assert final_sha != initial_sha
    assert loser_exc.expected_sha256 == initial_sha
    assert loser_exc.current_sha256 == final_sha

    # Directory parses cleanly with zero corruption, zero partial temp files, and exactly base + winner
    final_reg = DecisionsRegistry.from_file(decisions_dir)
    final_ids = sorted(e.id for e in final_reg.entries)
    assert final_ids == sorted(["dec-race-base", winner.decision["id"]])
    assert not any(p.name.endswith(".tmp") for p in decisions_dir.iterdir())


# ------------------------------------------------------------------
# Adversarial Audit Regressions (F1 - F4)
# ------------------------------------------------------------------


def test_adv_f1_if_match_conflict_with_body_occ_fails_closed(tmp_path: Path) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    future_exp = _future_iso_date(180)
    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=True,
        assets_path=assets_dir,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )

    with _running_gui_server(cfg) as srv:
        st_d, _, body_d = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_deferrals_overview",
            {"run_id": "demo-current"},
        )
        assert st_d == 200 and body_d["ok"] is True
        fresh_dec_sha = body_d["result"]["decisions_sha256"]

        st_a, _, body_a = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_assets_overview",
            {"run_id": "demo-current"},
        )
        assert st_a == 200 and body_a["ok"] is True
        fresh_ast_sha = body_a["result"]["assets_sha256"]

        dec_before = _snapshot_overlay_yaml_bytes(decisions_dir)
        ast_before = _snapshot_overlay_yaml_bytes(assets_dir)
        ledger_before = _count_ledger_events(db_path, "demo-current")
        stale_sha = f"sha256:{'0' * 64}"
        if stale_sha in (fresh_dec_sha, fresh_ast_sha):
            stale_sha = f"sha256:{'1' * 64}"

        def_base = {
            "run_id": "demo-current",
            "asset_pattern": "edge-api.acme.test",
            "cve_or_rule_id": "CVE-2024-55555",
            "status": "deferred",
            "owner": "secops@acme.test",
            "expires_at": future_exp,
            "rationale": "F1 conflicting If-Match and body OCC digest must fail closed",
            "assumptions": {"in_kev": False, "max_epss": 0.35},
        }
        promo_base = {
            "run_id": "demo-current",
            "rule_id": "f1-conflict-shadow",
            "asset_id": "ast_shadow_demo_01",
            "ip_address": "10.99.42.7",
            "hostname": "rogue-cache.internal.test",
            "criticality": "high",
            "internet_facing": False,
            "owner": "infra@acme.test",
        }

        conflict_cases = [
            ("gui_propose_deferral", {**def_base, "expected_decisions_sha256": fresh_dec_sha}),
            ("gui_propose_deferral", {**def_base, "expected_sha256": fresh_dec_sha}),
            ("gui_promote_shadow_asset", {**promo_base, "expected_assets_sha256": fresh_ast_sha}),
            ("gui_promote_shadow_asset", {**promo_base, "expected_sha256": fresh_ast_sha}),
        ]
        for method_name, params in conflict_cases:
            st, _, resp_body = _rpc_post_with_headers(
                srv.server_port,
                srv.csrf_token,
                method_name,
                params,
                extra_headers={"If-Match": f'"{stale_sha}"'},
            )
            assert st == 400, f"Expected HTTP 400 for {method_name}, got {st}: {resp_body}"
            assert resp_body["ok"] is False
            assert "Conflicting If-Match" in str(resp_body.get("error") or "")

        assert _snapshot_overlay_yaml_bytes(decisions_dir) == dec_before
        assert _snapshot_overlay_yaml_bytes(assets_dir) == ast_before
        assert _count_ledger_events(db_path, "demo-current") == ledger_before


def test_adv_f2_cli_output_fragment_and_fragment_dir_protected_target_guards(
    tmp_path: Path,
) -> None:
    ws_dir = tmp_path / "f2_cli_prot"
    assets_dir = ws_dir / "assets.d"
    assets_dir.mkdir(parents=True)
    future_exp = _future_iso_date(180)

    protected_files = {
        ws_dir / "decisions.yaml": b"version: v2\ndecisions: []\n# sentinel-decisions\n",
        ws_dir / "workspace.vpp.db": b"SENTINEL_DUCKDB_BYTES",
        ws_dir / "assets.yaml": b"version: v2\nrules: []\n# sentinel-assets\n",
        ws_dir / "config.yaml": b"sentinel: config\n",
        assets_dir / "01.yaml": b"version: v2\nrules: []\n# sentinel-assets-d\n",
        ws_dir / ".hidden.yaml": b"sentinel: hidden\n",
        ws_dir / "frag.txt": b"sentinel: txt\n",
    }
    for path, content in protected_files.items():
        path.write_bytes(content)

    base_args = [
        "defer",
        "--decision-id",
        "dec-f2-guard-01",
        "--asset",
        "*10.20.1.50*",
        "--id",
        "CVE-2023-38545",
        "--status",
        "deferred",
        "--rationale",
        "F2 protected target CLI guardrail test",
        "--owner",
        "secops@acme.test",
        "--expires",
        future_exp,
        "--in-kev",
        "false",
    ]

    for target_path in protected_files:
        rc = cli_main(base_args + ["--output-fragment", str(target_path)])
        assert rc != 0, f"Expected non-zero exit for protected --output-fragment {target_path}"

    rc_assets_dir = cli_main(base_args + ["--fragment-dir", str(assets_dir)])
    assert rc_assets_dir != 0

    for target_path, expected_bytes in protected_files.items():
        assert target_path.read_bytes() == expected_bytes
    assert sorted(p.name for p in assets_dir.iterdir()) == ["01.yaml"]


def test_adv_f3_allow_symlinks_read_nofollow_and_32mib_cap_enforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir = tmp_path / "f3_ws"
    ws_dir.mkdir()
    future_exp = _future_iso_date(180)

    permissive_pfh = _make_pfh(
        ws_dir,
        forbid_symlinks_read=False,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )

    real_dec = ws_dir / "real_dec.yaml"
    real_dec.write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-f3-01\n"
            "    asset_pattern: \"*10.0.*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: deferred\n"
            "    rationale: \"Legitimate baseline decision\"\n"
        ),
        encoding="utf-8",
    )
    real_ast = ws_dir / "real_ast.yaml"
    real_ast.write_text(
        "version: v2\nrules:\n  - id: rule-f3-01\n    hostnames: [\"f3.acme.test\"]\n",
        encoding="utf-8",
    )

    # (a) Under forbid_symlinks_read=False: direct symlinks, overlay-dir symlinks, and TOCTOU swaps all fail closed
    sym_direct = ws_dir / "sym_direct.yaml"
    sym_direct.symlink_to(real_dec)
    with pytest.raises(ValueError, match="symlink"):
        read_regular_yaml_bytes_safe(sym_direct, label="Decisions Config", pfh=permissive_pfh)
    with pytest.raises(ValueError, match="symlink"):
        discover_yaml_overlay_files(sym_direct, label="Decisions Config", pfh=permissive_pfh)

    dec_dir = ws_dir / "decisions.d"
    dec_dir.mkdir()
    (dec_dir / "01-sym.yaml").symlink_to(real_dec)
    with pytest.raises(ValueError, match="symlink"):
        discover_yaml_overlay_files(dec_dir, label="Decisions Config", pfh=permissive_pfh)

    ast_dir = ws_dir / "assets.d"
    ast_dir.mkdir()
    (ast_dir / "01-sym.yaml").symlink_to(real_ast)
    with pytest.raises(ValueError, match="symlink"):
        discover_yaml_overlay_files(ast_dir, label="Assets Config", pfh=permissive_pfh)

    # TOCTOU swap #1: target replaced with symlink during permissive PFH ensure_readable_file
    secret_target = ws_dir / "secret_target.yaml"
    secret_target.write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    class _SwappingPermissivePfh(PermFileHandler):
        def __init__(self, target_to_swap: Path, link_dest: Path) -> None:
            super().__init__(
                logger=_make_null_logger("vulnparse_pin.test.f3.swap"),
                root_dir=ws_dir,
                allowed_roots=[ws_dir],
                forbid_symlinks_read=False,
                forbid_symlinks_write=True,
                enforce_roots_on_read=False,
                enforce_roots_on_write=True,
                file_mode=0o600,
                dir_mode=0o700,
            )
            self._target_to_swap = target_to_swap
            self._link_dest = link_dest

        def ensure_readable_file(self, path: Any, *, label: str = "file", log: bool = True) -> Path:
            p = Path(path)
            if p == self._target_to_swap and p.exists() and not p.is_symlink():
                p.unlink()
                p.symlink_to(self._link_dest)
            return super().ensure_readable_file(path, label=label, log=log)

    swap_for_read = ws_dir / "swap_read.yaml"
    swap_for_read.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="(?i)symlink|redirection|replacement"):
        read_regular_yaml_bytes_safe(
            swap_for_read,
            label="Decisions Config",
            pfh=_SwappingPermissivePfh(swap_for_read, secret_target),
        )

    swap_for_discover = ws_dir / "swap_discover.yaml"
    swap_for_discover.write_text("version: v2\nrules: []\n", encoding="utf-8")
    with pytest.raises(ValueError, match="(?i)symlink|redirection|replacement"):
        discover_yaml_overlay_files(
            swap_for_discover,
            label="Assets Config",
            pfh=_SwappingPermissivePfh(swap_for_discover, secret_target),
        )

    # TOCTOU swap #2: target replaced with symlink immediately before O_NOFOLLOW os.open
    swap_before_open = ws_dir / "swap_nofollow.yaml"
    swap_before_open.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    real_inode_check = assets_context._assert_same_inode_non_symlink

    def _swap_after_inode_check(
        checked_path: Path,
        expected_st: os.stat_result,
        *,
        expect_dir: bool,
        label: str,
        raw_path: Path,
    ) -> None:
        real_inode_check(
            checked_path,
            expected_st,
            expect_dir=expect_dir,
            label=label,
            raw_path=raw_path,
        )
        if raw_path == swap_before_open and not raw_path.is_symlink():
            raw_path.unlink()
            raw_path.symlink_to(secret_target)

    monkeypatch.setattr(assets_context, "_assert_same_inode_non_symlink", _swap_after_inode_check)
    with pytest.raises(ValueError, match="symlink"):
        read_regular_yaml_bytes_safe(swap_before_open, label="Decisions Config", pfh=permissive_pfh)
    monkeypatch.setattr(assets_context, "_assert_same_inode_non_symlink", real_inode_check)

    # (b) Oversized YAML (>32 MiB cap via monkeypatched _MAX_YAML_CONFIG_BYTES) fails closed in deferral_tx & promote
    assert assets_context._MAX_YAML_CONFIG_BYTES == 32 * 1024 * 1024
    monkeypatch.setattr(assets_context, "_MAX_YAML_CONFIG_BYTES", 512)
    strict_pfh = _make_pfh(ws_dir)

    oversized_dec = ws_dir / "oversized_decisions.yaml"
    oversized_dec.write_text(
        (
            "version: v2\n"
            "decisions:\n"
            "  - id: dec-big-existing\n"
            "    asset_pattern: \"*10.0.*\"\n"
            "    cve_or_rule_id: CVE-2025-99001\n"
            "    status: deferred\n"
            f"    rationale: \"{'X' * 480}\"\n"
        ),
        encoding="utf-8",
    )
    orig_dec_bytes = oversized_dec.read_bytes()
    assert len(orig_dec_bytes) > 512

    with pytest.raises(ValueError, match="byte limit"):
        execute_transactional_deferral(
            DeferralTxRequest(
                decisions_path=oversized_dec,
                entry={
                    "id": "dec-new-tx",
                    "asset_pattern": "*10.0.*",
                    "cve_or_rule_id": "CVE-2025-99002",
                    "status": "deferred",
                    "rationale": "Must fail before write due to oversized rollback snapshot",
                    "owner": "secops@acme.test",
                    "expires_at": future_exp,
                    "assumptions": {"in_kev": False},
                },
                decisions_pfh=strict_pfh,
                ctx_pfh=strict_pfh,
                db_opener=None,
            )
        )
    assert oversized_dec.read_bytes() == orig_dec_bytes

    oversized_ast = ws_dir / "oversized_assets.yaml"
    oversized_ast.write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: big-existing-rule\n"
            "    hostnames: [\"big.acme.test\"]\n"
            f"    owner: \"{'Y' * 480}@acme.test\"\n"
        ),
        encoding="utf-8",
    )
    orig_ast_bytes = oversized_ast.read_bytes()
    assert len(orig_ast_bytes) > 512

    with pytest.raises(ValueError, match="byte limit"):
        promote_shadow_asset_rule(
            oversized_ast,
            {
                "id": "new-promoted-rule",
                "hostnames": ["new.acme.test"],
                "criticality": "high",
                "internet_facing": False,
            },
            pfh=strict_pfh,
        )
    assert oversized_ast.read_bytes() == orig_ast_bytes


def test_adv_f4_single_pass_parse_and_hash_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_dir, db_path, assets_dir, decisions_dir = _seed_overlay_workspace(tmp_path)
    future_exp = _future_iso_date(180)
    pfh = _make_pfh(ws_dir)

    asset_frag_2 = assets_dir / "02-team.yml"
    dec_frag_2 = decisions_dir / "02-team.yml"

    asset_v1 = (
        "version: v2\n"
        "rules:\n"
        "  - id: stale-v1-rule\n"
        "    cidrs:\n"
        "      - \"192.0.2.0/24\"\n"
        "    criticality: high\n"
        "    internet_facing: false\n"
        "    owner: v1-owner@acme.test\n"
    ).encode("utf-8")
    asset_v2 = (
        "version: v2\n"
        "rules:\n"
        "  - id: stale-v2-swapped\n"
        "    cidrs:\n"
        "      - \"192.0.2.0/24\"\n"
        "    criticality: low\n"
        "    internet_facing: true\n"
        "    owner: v2-swapped@acme.test\n"
    ).encode("utf-8")

    dec_v1 = (
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-f4-parity\n"
        "    asset_pattern: \"*192.0.2.*\"\n"
        "    cve_or_rule_id: CVE-2025-99001\n"
        "    status: deferred\n"
        "    rationale: \"v1-parsed-rationale\"\n"
        "    owner: v1-owner@acme.test\n"
        f"    expires_at: \"{future_exp}\"\n"
        "    assumptions:\n"
        "      in_kev: false\n"
    ).encode("utf-8")
    dec_v2 = (
        "version: v2\n"
        "decisions:\n"
        "  - id: dec-f4-parity\n"
        "    asset_pattern: \"*192.0.2.*\"\n"
        "    cve_or_rule_id: CVE-2025-99001\n"
        "    status: accepted\n"
        "    rationale: \"v2-swapped-rationale\"\n"
        "    owner: v2-swapped@acme.test\n"
        f"    expires_at: \"{future_exp}\"\n"
        "    assumptions:\n"
        "      in_kev: false\n"
    ).encode("utf-8")

    asset_frag_2.write_bytes(asset_v1)
    dec_frag_2.write_bytes(dec_v1)
    v1_assets_sha = compute_yaml_target_sha256(assets_dir, label="Assets Config", pfh=pfh, prefixed=True)
    v1_decisions_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", pfh=pfh, prefixed=True)

    asset_frag_2.write_bytes(asset_v2)
    dec_frag_2.write_bytes(dec_v2)
    v2_assets_sha = compute_yaml_target_sha256(assets_dir, label="Assets Config", pfh=pfh, prefixed=True)
    v2_decisions_sha = compute_yaml_target_sha256(decisions_dir, label="Decisions Config", pfh=pfh, prefixed=True)
    assert v1_assets_sha != v2_assets_sha
    assert v1_decisions_sha != v2_decisions_sha

    real_read = assets_context.read_regular_yaml_bytes_safe
    read_counts: Dict[Path, int] = {}
    swap_map: Dict[Path, bytes] = {
        asset_frag_2.resolve(): asset_v2,
        dec_frag_2.resolve(): dec_v2,
    }

    def _counting_swap_read(path: Any, **kwargs: Any) -> bytes:
        resolved = Path(path).resolve()
        data = real_read(path, **kwargs)
        read_counts[resolved] = read_counts.get(resolved, 0) + 1
        if read_counts[resolved] == 1 and resolved in swap_map:
            resolved.write_bytes(swap_map[resolved])
        return data

    monkeypatch.setattr(assets_context, "read_regular_yaml_bytes_safe", _counting_swap_read)

    def _reset_v1() -> None:
        read_counts.clear()
        asset_frag_2.write_bytes(asset_v1)
        dec_frag_2.write_bytes(dec_v1)

    # 1. Direct AssetContextMatcher.from_file_with_sha256 & DecisionsRegistry.from_file_with_sha256
    _reset_v1()
    matcher, direct_ast_sha = AssetContextMatcher.from_file_with_sha256(assets_dir, pfh=pfh, prefixed=True)
    assert read_counts[assets_dir.joinpath("01-base.yaml").resolve()] == 1
    assert read_counts[asset_frag_2.resolve()] == 1
    assert direct_ast_sha == v1_assets_sha
    assert any(r.rule_id == "stale-v1-rule" and r.owner == "v1-owner@acme.test" for r in matcher.rules)
    assert not any(r.rule_id == "stale-v2-swapped" for r in matcher.rules)
    assert asset_frag_2.read_bytes() == asset_v2

    _reset_v1()
    reg, direct_dec_sha = DecisionsRegistry.from_file_with_sha256(decisions_dir, pfh=pfh, prefixed=True)
    assert read_counts[decisions_dir.joinpath("01-base.yaml").resolve()] == 1
    assert read_counts[dec_frag_2.resolve()] == 1
    assert direct_dec_sha == v1_decisions_sha
    f4_ent = next(e for e in reg.entries if e.id == "dec-f4-parity")
    assert f4_ent.rationale == "v1-parsed-rationale"
    assert dec_frag_2.read_bytes() == dec_v2

    # 2. CLI _load_assets_target & _load_decisions_target
    _reset_v1()
    cli_matcher, cli_ast_sha = _load_assets_target(pfh, assets_dir)
    assert read_counts[assets_dir.joinpath("01-base.yaml").resolve()] == 1
    assert read_counts[asset_frag_2.resolve()] == 1
    assert cli_ast_sha == v1_assets_sha
    assert any(r.rule_id == "stale-v1-rule" for r in cli_matcher.rules)

    _reset_v1()
    cli_reg, cli_dec_sha = _load_decisions_target(pfh, decisions_dir)
    assert read_counts[decisions_dir.joinpath("01-base.yaml").resolve()] == 1
    assert read_counts[dec_frag_2.resolve()] == 1
    assert cli_dec_sha == v1_decisions_sha
    assert next(e for e in cli_reg.entries if e.id == "dec-f4-parity").rationale == "v1-parsed-rationale"

    # 3. GUI loopback overview endpoints (gui_assets_overview & gui_deferrals_overview)
    cfg = GuiServerConfig(
        db_path=db_path,
        allow_write=False,
        assets_path=assets_dir,
        decisions_path=decisions_dir,
        workspace_root=ws_dir,
    )
    with _running_gui_server(cfg) as srv:
        _reset_v1()
        st_ao, hdrs_ao, body_ao = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_assets_overview",
            {"run_id": "demo-current"},
        )
        assert st_ao == 200 and body_ao["ok"] is True
        assert read_counts[assets_dir.joinpath("01-base.yaml").resolve()] == 1
        assert read_counts[asset_frag_2.resolve()] == 1
        assert body_ao["result"]["assets_sha256"] == v1_assets_sha
        assert hdrs_ao["etag"] == f'"{v1_assets_sha}"'
        stale_ids = {str(r.get("rule_id") or r.get("id") or "") for r in body_ao["result"]["stale_rules"]}
        assert "stale-v1-rule" in stale_ids
        assert "stale-v2-swapped" not in stale_ids

        _reset_v1()
        st_do, hdrs_do, body_do = _rpc_post_with_headers(
            srv.server_port,
            srv.csrf_token,
            "gui_deferrals_overview",
            {"run_id": "demo-current"},
        )
        assert st_do == 200 and body_do["ok"] is True
        assert read_counts[decisions_dir.joinpath("01-base.yaml").resolve()] == 1
        assert read_counts[dec_frag_2.resolve()] == 1
        assert body_do["result"]["decisions_sha256"] == v1_decisions_sha
        assert hdrs_do["etag"] == f'"{v1_decisions_sha}"'
        gui_f4_rule = next(r for r in body_do["result"]["rules"] if r["id"] == "dec-f4-parity")
        assert gui_f4_rule["rationale"] == "v1-parsed-rationale"
        assert dec_frag_2.read_bytes() == dec_v2
