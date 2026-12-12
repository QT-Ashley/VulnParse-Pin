# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 Adversarial Gate Tests (F-01 through F-08)."""

from __future__ import annotations

import argparse
from copy import deepcopy
from importlib import resources
import json
import os
from pathlib import Path
import socket
import stat
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import duckdb
import pytest
import requests

from vulnparse_pin.app.bootstrap import AppPaths
from vulnparse_pin.cli.args import parse_mode
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.config_source import ConfigFileSet, ConfigSource
from vulnparse_pin.core.config_validator import (
    ConfigValidator,
    is_disallowed_webhook_ip,
    validate_webhook_resolved_dns,
)
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.storage.db import VppDatabase, ensure_safe_dir_non_pfh, open_for_write_non_pfh
from vulnparse_pin.storage.repositories import ensure_run, ingest_normalized_batches
from vulnparse_pin.ui.app import VppApp
from vulnparse_pin.utils import webhook_delivery as wh_mod
from vulnparse_pin.utils.enricher import EPSSFeedCache
from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
from vulnparse_pin.utils.nvdcacher import NVDFeedCache
from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource
from vulnparse_pin.utils.runmanifest import (
    _compute_manifest_digest,
    build_runmanifest_from_db,
    verify_runmanifest,
    verify_runmanifest_file,
    verify_runmanifest_integrity,
    verify_runmanifest_outputs,
    write_runmanifest,
)


def _silent_logger():
    return SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        error=lambda *a, **k: None,
        exception=lambda *a, **k: None,
        phase=lambda *a, **k: None,
        print_info=lambda *a, **k: None,
        print_warning=lambda *a, **k: None,
        print_success=lambda *a, **k: None,
        print_error=lambda *a, **k: None,
    )


def _cache_ctx(root: Path, *, forbid_symlinks_read: bool = True) -> RunContext:
    cache_dir = root / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    paths = AppPaths(
        portable=True,
        base_dir=root,
        config_dir=root / "cfg",
        data_dir=root / "data",
        cache_dir=cache_dir,
        log_dir=root / "logs",
        output_dir=root / "out",
        nvd_dir=cache_dir / "nvd",
        nvd_feeds_dir=cache_dir / "nvd_feeds",
        kev_dir=cache_dir / "kev",
        epss_dir=cache_dir / "epss",
        exploitdb_dir=cache_dir / "exploitdb",
    )
    pfh = PermFileHandler(
        logger=_silent_logger(),
        root_dir=root,
        allowed_roots=[root, cache_dir],
        forbid_symlinks_read=forbid_symlinks_read,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )
    return RunContext(paths=paths, pfh=pfh, logger=pfh.logger)


# ------------------------------------------------------------------
# F-01: POSIX permission mode range validation (CLI, PFH, db helpers)
# ------------------------------------------------------------------

def test_f01_parse_mode_and_mode_bounds(tmp_path: Path) -> None:
    assert parse_mode("0o600") == 0o600
    assert parse_mode("600") == 0o600
    assert parse_mode("750") == 0o750
    assert parse_mode("0o000") == 0

    bad_inputs = [
        "-1",
        "-0o777",
        "-0",
        "+777",
        "0o7_7_7",
        "0o4777",
        "0o2777",
        "0o1777",
        "0o1000",
        "0x180",
        "0x200",
        "",
    ]
    for raw in bad_inputs:
        with pytest.raises(argparse.ArgumentTypeError):
            parse_mode(raw)

    for cli_argv in (
        ["scan", "--file-mode=-0o777", str(tmp_path)],
        ["scan", "--file-mode", "0o4777", str(tmp_path)],
        ["defer", "--dir-mode", "-1", "--db", str(tmp_path / "a.db"), "--asset", "*", "--id", "CVE-2025-0001", "--status", "deferred", "--rationale", "r", "--owner", "o", "--expires", "2027-01-01"],
        ["defer", "--dir-mode", "0o2755", "--db", str(tmp_path / "a.db"), "--asset", "*", "--id", "CVE-2025-0001", "--status", "deferred", "--rationale", "r", "--owner", "o", "--expires", "2027-01-01"],
    ):
        assert cli_main(cli_argv) == 2

    with pytest.raises(ValueError, match="Invalid POSIX file_mode"):
        PermFileHandler(logger=_silent_logger(), file_mode=-1)
    with pytest.raises(ValueError, match="Invalid POSIX dir_mode"):
        PermFileHandler(logger=_silent_logger(), dir_mode=0o4755)
    with pytest.raises(ValueError, match="Invalid POSIX dir_mode"):
        ensure_safe_dir_non_pfh(tmp_path / "d", dir_mode=-1)
    with pytest.raises(ValueError, match="Invalid POSIX file_mode"):
        with open_for_write_non_pfh(tmp_path / "f.txt", file_mode=0o4777):
            pass


# ------------------------------------------------------------------
# F-02: RunManifest output artifact confinement
# ------------------------------------------------------------------

def test_f02_runmanifest_output_confinement(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir(parents=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True)
    secret = outside_dir / "secret.json"
    secret.write_text('{"secret": true}\n', encoding="utf-8")

    with VppDatabase(":memory:") as db:
        ensure_run(db, "r-f02", created_at_utc="2026-02-01T00:00:00Z")
        manifest = build_runmanifest_from_db(db, "r-f02", outputs={"json": str(secret)})

    # Strip outputs_rel and set external output hash to dummy to test external file hash oracle
    manifest_external = deepcopy(manifest)
    manifest_external["outputs_rel"] = {}
    manifest_external["outputs"]["json"] = str(secret)
    manifest_external["output_hashes"]["json"] = "sha256:" + ("0" * 64)
    manifest_external["verification"]["manifest_digest"] = _compute_manifest_digest(manifest_external)
    rm_path = bundle_dir / "runmanifest.json"
    write_runmanifest(None, manifest_external, rm_path)

    with pytest.raises(ValueError, match="escapes manifest base directory"):
        verify_runmanifest_outputs(manifest_external, base_dir=bundle_dir)
    assert cli_main(["verify", "--portable", str(rm_path)]) == 1

    # base_dir=None must fail closed unless allow_external=True
    with pytest.raises(ValueError, match="requires base_dir"):
        verify_runmanifest(manifest_external, verify_outputs=True)

    # Traversal tokens inside outputs_rel must fail closed
    for bad_rel in ("..\\outside\\secret.json", "../outside/secret.json", "."):
        m_trav = deepcopy(manifest_external)
        m_trav["outputs_rel"] = {"json": bad_rel}
        with pytest.raises(ValueError, match="Unsafe relative output path"):
            verify_runmanifest_outputs(m_trav, base_dir=bundle_dir)

    # Internal symlink pointing outside base_dir must fail EVEN with --allow-symlinks-read / forbid_symlinks_read=False
    sym_inside = bundle_dir / "evil.json"
    sym_inside.symlink_to(secret)
    m_sym = deepcopy(manifest_external)
    m_sym["outputs"]["json"] = str(sym_inside)
    m_sym["outputs_rel"] = {"json": "evil.json"}
    m_sym["verification"]["manifest_digest"] = _compute_manifest_digest(m_sym)
    rm_sym = bundle_dir / "rm_sym.json"
    write_runmanifest(None, m_sym, rm_sym)

    pfh_allow_sym = PermFileHandler(
        logger=_silent_logger(),
        root_dir=bundle_dir,
        forbid_symlinks_read=False,
        enforce_roots_on_read=False,
    )
    with pytest.raises(ValueError, match="escapes manifest base directory"):
        verify_runmanifest_outputs(m_sym, base_dir=bundle_dir, pfh=pfh_allow_sym)
    assert cli_main(["verify", "--portable", "--allow-symlinks-read", str(rm_sym)]) == 1


# ------------------------------------------------------------------
# F-03: RunManifest symlink / FIFO / malformed-type guards
# ------------------------------------------------------------------

def test_f03_runmanifest_symlink_and_type_guards(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir(parents=True)
    with VppDatabase(":memory:") as db:
        ensure_run(db, "r-f03", created_at_utc="2026-02-01T00:00:00Z")
        manifest = build_runmanifest_from_db(db, "r-f03")

    rm_real = real_dir / "rm.json"
    write_runmanifest(None, manifest, rm_real)

    sym_rm = tmp_path / "sym_rm.json"
    sym_rm.symlink_to(rm_real)
    with pytest.raises(ValueError, match="symlink"):
        verify_runmanifest(sym_rm)

    sym_parent = tmp_path / "sym_dir"
    sym_parent.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        verify_runmanifest_file(sym_parent / "rm.json")

    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "rm.fifo"
        os.mkfifo(fifo_path)
        pfh_allow = PermFileHandler(logger=_silent_logger(), root_dir=tmp_path, forbid_symlinks_read=False)
        with pytest.raises(ValueError, match="non-regular|unable to read"):
            verify_runmanifest_file(fifo_path, pfh=pfh_allow)

    bad_cases: tuple[Any, ...] = (
        None,
        {**deepcopy(manifest), "verification": None},
        {**deepcopy(manifest), "verification": {"manifest_digest": 123}},
        {**deepcopy(manifest), "pass_summaries": None},
        {**deepcopy(manifest), "pass_summaries": [None]},
    )
    for bad_manifest in bad_cases:
        with pytest.raises(ValueError):
            verify_runmanifest_integrity(bad_manifest)


# ------------------------------------------------------------------
# F-04: Webhook SSRF DNS fail-close, NAT64, and adapter peer pinning
# ------------------------------------------------------------------

def test_f04_webhook_ssrf_dns_and_ip_pinning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VP_WEBHOOK_ALLOW_PRIVATE", raising=False)
    import ipaddress

    assert is_disallowed_webhook_ip(ipaddress.ip_address("64:ff9b::127.0.0.1")) is True
    assert is_disallowed_webhook_ip(ipaddress.ip_address("100.64.0.10")) is True
    assert is_disallowed_webhook_ip(ipaddress.ip_address("93.184.216.34")) is False

    monkeypatch.setattr(socket, "getaddrinfo", MagicMock(side_effect=socket.gaierror("NXDOMAIN")))
    with pytest.raises(RuntimeError, match="DNS resolution failed"):
        validate_webhook_resolved_dns("https://rebind.example.org/hook")

    monkeypatch.setattr(socket, "getaddrinfo", MagicMock(return_value=[]))
    with pytest.raises(RuntimeError, match="no usable addresses"):
        validate_webhook_resolved_dns("https://empty.example.org/hook")

    # _PinnedIPHTTPSAdapter must hook both get_connection and get_connection_with_tls_context
    # and reject if underlying socket reports unexpected/private peer IP
    adapter = wh_mod._PinnedIPHTTPSAdapter("93.184.216.34")
    req = requests.Request("POST", "https://hooks.example.org/vpp").prepare()
    pool_tls = adapter.get_connection_with_tls_context(req, verify=True)
    pool_legacy = adapter.get_connection("https://hooks.example.org/vpp")
    assert pool_tls.ConnectionCls.__name__ == "_PinnedHTTPSConnection"
    assert pool_legacy.ConnectionCls.__name__ == "_PinnedHTTPSConnection"

    conn = pool_legacy.ConnectionCls("hooks.example.org", 443)
    # R3-23: TLS SNI hostname must stay intact at rest and switch to pinned IP strictly inside super()._new_conn().
    assert conn._dns_host == "hooks.example.org"

    dialed_dns_hosts: list[str] = []
    fake_bad_sock = MagicMock()
    fake_bad_sock.getpeername.return_value = ("127.0.0.1", 443)

    def _bad_new_conn(self):
        dialed_dns_hosts.append(self._dns_host)
        return fake_bad_sock

    monkeypatch.setattr(wh_mod.HTTPSConnection, "_new_conn", _bad_new_conn)
    with pytest.raises(ValueError, match="unexpected IP"):
        conn._new_conn()
    fake_bad_sock.close.assert_called_once()
    assert dialed_dns_hosts == ["93.184.216.34"]
    assert conn._dns_host == "hooks.example.org"

    fake_good_sock = MagicMock()
    fake_good_sock.getpeername.return_value = ("93.184.216.34", 443)

    def _good_new_conn(self):
        dialed_dns_hosts.append(self._dns_host)
        return fake_good_sock

    monkeypatch.setattr(wh_mod.HTTPSConnection, "_new_conn", _good_new_conn)
    assert conn._new_conn() is fake_good_sock
    assert dialed_dns_hosts == ["93.184.216.34", "93.184.216.34"]
    assert conn._dns_host == "hooks.example.org"


# ------------------------------------------------------------------
# F-05: TUI _on_defer_saved uses active config bundle & policy
# ------------------------------------------------------------------

def test_f05_tui_defer_uses_active_config_bundle(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True)
    res_pkg = resources.files("vulnparse_pin.resources")

    # Customize config: disable static_sast_p1_cap & default profile to bod_26_04
    cfg_text = res_pkg.joinpath("config.yaml").read_text(encoding="utf-8")
    cfg_text = cfg_text.replace("static_sast_p1_cap: true", "static_sast_p1_cap: false")
    cfg_text = cfg_text.replace("default_profile: default", "default_profile: bod_26_04")
    (ws / "config.yaml").write_text(cfg_text, encoding="utf-8")
    (ws / "scoring.json").write_text(res_pkg.joinpath("scoring.json").read_text(encoding="utf-8"), encoding="utf-8")
    (ws / "tn_triage.json").write_text(res_pkg.joinpath("tn_triage.json").read_text(encoding="utf-8"), encoding="utf-8")

    db_path = ws / "vpp.db"
    run_id = "run-f05"
    with VppDatabase(db_path) as db:
        ensure_run(db, run_id, vpp_version="2.0.1", profile="bod-26-04")
        ingest_normalized_batches(
            db,
            run_id,
            [[
                {
                    "ip_address": "10.9.9.10",
                    "hostname": "app.internal",
                    "source_format": "sarif",
                    "scanner_sig": "semgrep:sql-inj",
                    "title": "SQL injection sink",
                    "severity": "Critical",
                    "cves": ["CVE-2025-4444"],
                    "cwes": ["CWE-200"],
                    "location_uri": "app/db.py",
                    "detection_mode": "static_sast",
                    "ingestion_confidence": 0.95,
                },
            ]],
        )
        db.execute(
            "UPDATE assets SET internet_facing = TRUE, declared_criticality = 'critical' WHERE run_id = ?",
            [run_id],
        )
        db.execute(
            """
            INSERT INTO enrichment_snapshots (run_id, cve_id, cvss_score, epss_score, epss_percentile, in_kev, verified_exploit)
            VALUES (?, 'CVE-2025-4444', 9.8, 0.95, 0.99, TRUE, TRUE)
            """,
            [run_id],
        )
        # Seed initial scores/decisions using active workspace config (without SAST P1 cap)
        pfh_w = PermFileHandler(logger=_silent_logger(), root_dir=ws, enforce_roots_on_write=True)
        paths_w = AppPaths(
            portable=True,
            base_dir=ws,
            config_dir=ws,
            data_dir=ws,
            cache_dir=ws,
            log_dir=ws,
            output_dir=ws,
            nvd_dir=ws,
            nvd_feeds_dir=ws,
            kev_dir=ws,
            epss_dir=ws,
            exploitdb_dir=ws,
        )
        ctx_w = RunContext(paths=paths_w, pfh=pfh_w, logger=pfh_w.logger, db=db, run_id=run_id)
        bundle_w = ConfigProjector.project(
            ConfigValidator.validate(
                ctx_w,
                ConfigSource.read_payloads(
                    ctx_w,
                    ConfigFileSet(ws / "config.yaml", ws / "scoring.json", ws / "tn_triage.json"),
                ),
            )
        )
        trace_payload = json.dumps({
            "in_kev": True,
            "verified_exploit": True,
            "epss_score": 0.95,
            "epss_percentile": 0.99,
            "primary_cve": "CVE-2025-4444",
        })
        db.execute(
            """
            INSERT INTO scores (run_id, finding_id, asset_id, scoring_track, raw_risk_score, operational_score, risk_band, score_trace_json)
            SELECT ?, finding_id, asset_id, scoring_track, 12.0, 9.0, 'Critical', ?
            FROM findings WHERE run_id = ?
            """,
            [run_id, trace_payload, run_id],
        )
        TriageDecisionPass(bundle_w.triage_policy, profile="bod-26-04").run(ctx_w)
        before_tier = db.execute("SELECT priority_tier FROM triage_decisions WHERE run_id = ?", [run_id]).fetchone()[0]
        assert before_tier == "P1"

    app = VppApp(db_path=db_path, run_id=run_id, decisions_path=ws / "decisions.yaml", output_dir=ws)
    app.active_run_meta = None  # Verifies fallback to custom config default_profile ('bod_26_04')
    setattr(app, "_reload_all", lambda: None)
    setattr(app, "_set_status", lambda msg: setattr(app, "last_status_message", msg))

    # Defer an unrelated CVE so TriageDecisionPass re-runs for our SAST finding under workspace config
    app._on_defer_saved(
        {
            "asset_pattern": "unrelated.host",
            "cve_or_rule_id": "CVE-2025-9999",
            "status": "deferred",
            "rationale": "Verified not applicable",
            "owner": "secops",
            "expires_at": "2027-06-01",
        }
    )
    assert "[OK]" in app.last_status_message
    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute("SELECT priority_tier, profile FROM triage_decisions WHERE run_id = ?", [run_id]).fetchone()
    assert row[0] == "P1"
    assert row[1] == "bod-26-04"

    # Symlinked workspace config.yaml must fail closed without falling back
    (ws / "other.yaml").write_text(cfg_text, encoding="utf-8")
    (ws / "config.yaml").unlink()
    (ws / "config.yaml").symlink_to(ws / "other.yaml")
    with pytest.raises(Exception, match="symlink|Refusing"):
        app._resolve_active_config_bundle_and_paths(app._ensure_pfh())


# ------------------------------------------------------------------
# F-06: Config validator & loader reject NaN / Inf / bool numbers
# ------------------------------------------------------------------

def test_f06_config_rejects_nan_inf_bool(tmp_path: Path) -> None:
    defaults = ConfigSource.load_packaged_defaults()

    # Direct _validate_scoring_semantics probes
    bad_nan = deepcopy(defaults.scoring_config)
    bad_nan["epss"]["breakpoints"] = [[0.0, 0.0], [float("nan"), 3.0]]
    with pytest.raises(RuntimeError, match="finite number"):
        ConfigValidator._validate_scoring_semantics(bad_nan)

    bad_inf = deepcopy(defaults.scoring_config)
    bad_inf["bands"] = {"critical": float("inf")}
    with pytest.raises(RuntimeError, match="finite number"):
        ConfigValidator._validate_scoring_semantics(bad_inf)

    bad_decay = deepcopy(defaults.scoring_config)
    bad_decay["aggregation"]["finding_cve_decay"] = True
    with pytest.raises(RuntimeError, match="must be numeric"):
        ConfigValidator._validate_scoring_semantics(bad_decay)

    bad_exp = deepcopy(defaults.scoring_config)
    bad_exp["exposure_track"] = {"bonus": float("-inf")}
    with pytest.raises(RuntimeError, match="finite number"):
        ConfigValidator._validate_scoring_semantics(bad_exp)

    # Full read_payloads YAML .nan / JSON NaN probe
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir()
    res_pkg = resources.files("vulnparse_pin.resources")
    (cfg_dir / "config.yaml").write_text(
        res_pkg.joinpath("config.yaml").read_text(encoding="utf-8") + "\nnmap_ctx:\n  port_tiebreak_enabled: true\n  scoring_port_bonus: .nan\n",
        encoding="utf-8",
    )
    (cfg_dir / "scoring.json").write_text(res_pkg.joinpath("scoring.json").read_text(encoding="utf-8"), encoding="utf-8")
    (cfg_dir / "tn_triage.json").write_text(res_pkg.joinpath("tn_triage.json").read_text(encoding="utf-8"), encoding="utf-8")
    ctx = _cache_ctx(tmp_path)
    with pytest.raises(RuntimeError, match="Could not parse yaml|finite number"):
        ConfigSource.read_payloads(ctx, ConfigFileSet(cfg_dir / "config.yaml", cfg_dir / "scoring.json", cfg_dir / "tn_triage.json"))

    (cfg_dir / "config.yaml").write_text(res_pkg.joinpath("config.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    (cfg_dir / "scoring.json").write_text(
        res_pkg.joinpath("scoring.json").read_text(encoding="utf-8").replace("16.0", "NaN"),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="Could not load json|finite"):
        ConfigSource.read_payloads(ctx, ConfigFileSet(cfg_dir / "config.yaml", cfg_dir / "scoring.json", cfg_dir / "tn_triage.json"))


# ------------------------------------------------------------------
# F-07: In-memory DuckDB read_only=True & Path(":memory:") guard
# ------------------------------------------------------------------

def test_f07_memory_db_readonly_and_path_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="read_only=True"):
        VppDatabase(":memory:", read_only=True)
    with pytest.raises(ValueError, match="read_only=True"):
        VppDatabase(Path(":memory:"), read_only=True)

    with VppDatabase(Path(":memory:"), read_only=False) as db_mem:
        assert str(db_mem.db_path) == ":memory:"
    assert not (tmp_path / ":memory:").exists()

    disk_db = tmp_path / "disk.vpp.db"
    with VppDatabase(disk_db):
        pass
    with VppDatabase(disk_db, read_only=True) as ro_db:
        with pytest.raises(duckdb.InvalidInputException):
            ro_db.execute("CREATE TABLE evil (x INT)")


# ------------------------------------------------------------------
# F-08: All 4 SQLite caches reject 0o666/symlinks before chmod & isolate umask
# ------------------------------------------------------------------

@pytest.mark.parametrize(
    ("cls", "filename"),
    [
        (EPSSFeedCache, "epss_cache.sqlite3"),
        (NVDFeedCache, "nvd_cache.sqlite3"),
        (GHSAEnrichmentSource, "ghsa_cache.sqlite3"),
        (OSVEnrichmentSource, "osv_cache.sqlite3"),
    ],
)
def test_f08_sqlite_caches_fail_closed_and_umask(tmp_path: Path, cls: type, filename: str) -> None:
    if os.name == "nt":
        return
    # 1. Creation under permissive umask 0o000 must still yield 0o600
    root_umask = tmp_path / "umask_case"
    ctx_u = _cache_ctx(root_umask, forbid_symlinks_read=True)
    old_umask = os.umask(0o000)
    try:
        inst = cls(ctx_u)
    finally:
        os.umask(old_umask)
    db_file = root_umask / "cache" / filename
    assert db_file.exists()
    assert (os.lstat(db_file).st_mode & 0o777) == 0o600
    del inst

    # 2. Pre-existing 0o666 world-writable DB fails closed WITHOUT masking mode to 0o600
    os.chmod(db_file, 0o666)
    with pytest.raises(PermissionError, match="world-writable"):
        cls(_cache_ctx(root_umask))
    assert (os.lstat(db_file).st_mode & 0o777) == 0o666

    # 3. Symlinked .sqlite3 fails closed EVEN when forbid_symlinks_read=False
    root_sym_db = tmp_path / "sym_db"
    ctx_s1 = _cache_ctx(root_sym_db, forbid_symlinks_read=False)
    decoy = tmp_path / "decoy.sqlite3"
    decoy.write_bytes(b"")
    os.chmod(decoy, 0o644)
    (root_sym_db / "cache" / filename).symlink_to(decoy)
    with pytest.raises(PermissionError, match="symlink"):
        cls(ctx_s1)
    assert (os.lstat(decoy).st_mode & 0o777) == 0o644

    # 4. Symlinked .sig.json fails closed EVEN when forbid_symlinks_read=False
    root_sym_sig = tmp_path / "sym_sig"
    cls(_cache_ctx(root_sym_sig, forbid_symlinks_read=True))
    sig_path = root_sym_sig / "cache" / f"{filename}.sig.json"
    sig_target = tmp_path / "decoy_sig.json"
    sig_target.write_text('{"mode":"sha256"}', encoding="utf-8")
    os.chmod(sig_target, 0o644)
    sig_path.unlink()
    sig_path.symlink_to(sig_target)
    with pytest.raises(PermissionError, match="symlink"):
        cls(_cache_ctx(root_sym_sig, forbid_symlinks_read=False))
    assert (os.lstat(sig_target).st_mode & 0o777) == 0o644
