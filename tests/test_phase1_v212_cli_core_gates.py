# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1 v2.1.2 gate tests for F-001..F-010 and F-027 CLI confinement."""

from __future__ import annotations

import builtins
from copy import deepcopy
import gzip
import json
import logging
import os
from pathlib import Path
import stat
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vulnparse_pin.cli import commands as cmd_mod
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths, _assert_no_symlink_components, _harden_dir
from vulnparse_pin.core.assets_context import atomic_write_yaml_bytes
from vulnparse_pin.core.classes.dataclass import FeedCachePolicy, FeedSpec, RunContext, Services
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.diff_engine import (
    DiffReport,
    DiffSummary,
    InvalidatedAssumptionFinding,
    RunMetadataDelta,
    ShadowAssetsDelta,
    evaluate_fail_gate,
    resolve_run_ids,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.ml import calibrate_ml_model, load_signed_model, write_signed_model_artifact
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache


def _null_logger(name: str = "test.phase1.v212") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return logger


def _isolated_app_paths(root: Path) -> AppPaths:
    cache_dir = root / "cache"
    return AppPaths(
        portable=True,
        base_dir=root,
        config_dir=root / "config",
        data_dir=root / "data",
        cache_dir=cache_dir,
        log_dir=root / "logs",
        output_dir=root / "outputs",
        nvd_dir=cache_dir / "nvd",
        nvd_feeds_dir=cache_dir / "nvd" / "feeds",
        kev_dir=cache_dir / "kev",
        epss_dir=cache_dir / "epss",
        exploitdb_dir=cache_dir / "exploit_db",
    )


def _make_runtime_and_ctx(
    tmp_path: Path,
    *,
    forbid_symlinks_read: bool = True,
) -> tuple[RunContext, SimpleNamespace]:
    paths = _isolated_app_paths(tmp_path / "app")
    paths.ensure_dirs()
    logger = LoggerWrapper(log_file=str(paths.log_dir / "test.log"))
    pfh = PermFileHandler(
        logger=logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=forbid_symlinks_read,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )
    specs = {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
    }
    policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 6, "kev": 24, "exploit_db": 24})
    fc = FeedCacheManager(
        cache_dir=paths.cache_dir,
        pfh=pfh,
        logger=logger,
        specs=specs,
        policy=policy,
        nvd_feeds_dir=paths.nvd_feeds_dir,
    )
    ctx = RunContext(
        paths=paths,
        pfh=pfh,
        logger=logger,
        services=Services(feed_cache=fc, global_config={}),
    )
    runtime = SimpleNamespace(
        paths=paths,
        pfh=pfh,
        ctx=ctx,
        cfg_yaml={},
        feed_cache=fc,
        nvd_cache=None,
        nvd_status="Disabled",
    )
    return ctx, runtime


# ---------------------------------------------------------------------------
# F-001: Symlink loop raises FilePathError (never raw RuntimeError) & verify exits 1
# ---------------------------------------------------------------------------


def test_inspect_raw_symlinks_loop_raises_filepath_error_and_verify_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX symlink loop test")

    monkeypatch.chdir(tmp_path)
    link_a = tmp_path / "loop_a.json"
    link_b = tmp_path / "loop_b.json"
    link_a.symlink_to(link_b)
    link_b.symlink_to(link_a)

    pfh_strict = PermFileHandler(
        logger=_null_logger("test.f001.strict"),
        root_dir=tmp_path,
        forbid_symlinks_read=True,
    )
    with pytest.raises(FilePathError) as exc_info:
        pfh_strict._inspect_raw_symlinks(link_a, label="RunManifest", op="read", raise_on_error=True)
    assert type(exc_info.value) is FilePathError

    with pytest.raises(FilePathError) as exc_strict_read:
        pfh_strict.ensure_readable_file(link_a, label="RunManifest")
    assert type(exc_strict_read.value) is FilePathError

    pfh_allow = PermFileHandler(
        logger=_null_logger("test.f001.allow"),
        root_dir=tmp_path,
        forbid_symlinks_read=False,
    )
    with pytest.raises(FilePathError) as exc_allow_read:
        pfh_allow.ensure_readable_file(link_a, label="RunManifest")
    assert type(exc_allow_read.value) is FilePathError

    assert cli_main(["verify", "--portable", str(link_a)]) == 1
    assert cli_main(["verify", "--portable", "--allow-symlinks-read", str(link_a)]) == 1


# ---------------------------------------------------------------------------
# F-002: _load_duckdb_sources offline URL / plaintext HTTP / tampered cache gates
# ---------------------------------------------------------------------------


def test_duckdb_sources_rejects_http_in_offline_and_plaintext_in_online(tmp_path: Path) -> None:
    ctx, runtime = _make_runtime_and_ctx(tmp_path)
    db_path = tmp_path / "sources.db"

    with VppDatabase(db_path) as db:
        ensure_run(db, "r1")

        # 1. Offline per-feed mode rejects http:// and https:// even when --offline is False
        for bad_args in (
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=False,
                no_epss=True,
                kev_source="offline",
                kev_feed="http://example.test/kev.json",
            ),
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=False,
                no_epss=True,
                kev_source="offline",
                kev_feed="HTTPS://example.test/kev.json",
            ),
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=True,
                no_epss=False,
                epss_source="offline",
                epss_feed="HTTP://example.test/epss.csv.gz",
            ),
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=True,
                no_epss=False,
                epss_source="offline",
                epss_feed="https://example.test/epss.csv.gz",
            ),
        ):
            with pytest.raises(VppError) as exc_off:
                cmd_mod._load_duckdb_sources(ctx, db, "r1", bad_args, runtime)
            assert exc_off.value.exit_code == 2

        # 2. Online mode rejects plaintext http:// and non-HTTPS schemes (ftp://, file://)
        for bad_online in (
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=False,
                no_epss=True,
                kev_source="online",
                kev_feed="http://example.test/kev.json",
            ),
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=False,
                no_epss=True,
                kev_source="online",
                kev_feed="ftp://example.test/kev.json",
            ),
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=True,
                no_epss=False,
                epss_source="online",
                epss_feed="http://example.test/epss.csv.gz",
            ),
            SimpleNamespace(
                offline=False,
                no_exploit=True,
                no_nvd=True,
                no_kev=True,
                no_epss=False,
                epss_source="online",
                epss_feed="file:///etc/passwd",
            ),
        ):
            with pytest.raises(VppError) as exc_on:
                cmd_mod._load_duckdb_sources(ctx, db, "r1", bad_online, runtime)
            assert exc_on.value.exit_code == 2

        # 3. Missing explicit --kev-feed local file fails closed with VppError
        missing_args = SimpleNamespace(
            offline=True,
            no_exploit=True,
            no_nvd=True,
            no_kev=False,
            no_epss=True,
            kev_source="offline",
            kev_feed=str(tmp_path / "does_not_exist_kev.json"),
        )
        with pytest.raises(VppError) as exc_missing:
            cmd_mod._load_duckdb_sources(ctx, db, "r1", missing_args, runtime)
        assert exc_missing.value.exit_code == 1

        # 4. HITL A1: --offline with unprimed default caches remains graceful (returns empty dicts)
        offline_empty_args = SimpleNamespace(
            offline=True,
            no_exploit=False,
            no_nvd=True,
            no_kev=False,
            no_epss=False,
            kev_source="online",
            epss_source="online",
            exploit_source="online",
        )
        loaded_empty = cmd_mod._load_duckdb_sources(ctx, db, "r1", offline_empty_args, runtime)
        assert loaded_empty["kev_data"] == {}
        assert loaded_empty["epss_data"] == {}
        assert loaded_empty["exploit_data"] == {}

        # 5. Tampered local KEV cache fails closed with VppError under --offline
        kev_path = runtime.feed_cache.write_atomic(
            "kev",
            b'{"vulnerabilities": []}',
            source_url="https://example.test/kev.json",
            mode="Online",
            validated=False,
            checksum_src="Local",
        )
        kev_path.write_bytes(b'{"vulnerabilities": [{"cveID": "CVE-2025-9999"}]}')
        with pytest.raises(VppError) as exc_tamper:
            cmd_mod._load_duckdb_sources(ctx, db, "r1", offline_empty_args, runtime)
        assert exc_tamper.value.exit_code == 1


# ---------------------------------------------------------------------------
# F-003: AppPaths.ensure_dirs / _harden_dir & ConfigSource.ensure_files symlink rejection
# ---------------------------------------------------------------------------


def test_apppaths_and_config_source_reject_ancestor_dangling_and_existing_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX symlink/fchmod test")

    # 1. Ancestor symlink rejected by AppPaths.ensure_dirs() without chmodding real target
    real_base = tmp_path / "real_base"
    real_base.mkdir(mode=0o755)
    os.chmod(real_base, 0o755)
    link_base = tmp_path / "link_base"
    link_base.symlink_to(real_base)

    ancestor_paths = _isolated_app_paths(link_base / "nested")
    with pytest.raises(ValueError, match="symlink"):
        ancestor_paths.ensure_dirs()
    assert stat.S_IMODE(os.lstat(real_base).st_mode) == 0o755

    # 2. Target symlink rejected by _harden_dir without chmodding target
    real_target_dir = tmp_path / "real_target_dir"
    real_target_dir.mkdir(mode=0o755)
    os.chmod(real_target_dir, 0o755)
    sym_target_dir = tmp_path / "sym_target_dir"
    sym_target_dir.symlink_to(real_target_dir)
    with pytest.raises(ValueError, match="symlink"):
        _harden_dir(sym_target_dir, 0o700)
    assert stat.S_IMODE(os.lstat(real_target_dir).st_mode) == 0o755

    # 2b. Non-directory rejected by _harden_dir
    reg_file = tmp_path / "not_a_dir"
    reg_file.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="non-directory|symlink"):
        _harden_dir(reg_file, 0o700)

    # 3. ConfigSource.ensure_files() rejects existing symlink and leaves target untouched
    paths_existing = _isolated_app_paths(tmp_path / "cfg_existing_sym")
    paths_existing.ensure_dirs()
    victim = tmp_path / "victim.yaml"
    victim.write_text("sentinel: untouched\n", encoding="utf-8")
    paths_existing.config_path_yaml().symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        ConfigSource.ensure_files(paths_existing)
    assert victim.read_text(encoding="utf-8") == "sentinel: untouched\n"

    # 4. ConfigSource.ensure_files() rejects dangling symlink and never creates target
    paths_dangling = _isolated_app_paths(tmp_path / "cfg_dangling_sym")
    paths_dangling.ensure_dirs()
    ghost_target = tmp_path / "ghost_scoring.json"
    paths_dangling.config_path_scoring().symlink_to(ghost_target)
    with pytest.raises(ValueError, match="symlink"):
        ConfigSource.ensure_files(paths_dangling)
    assert not ghost_target.exists()

    # 5. Clean provisioning creates files atomically at 0o600 and validates cleanly on re-run
    paths_clean = _isolated_app_paths(tmp_path / "cfg_clean")
    fset = ConfigSource.ensure_files(paths_clean)
    for fpath in (fset.global_yaml, fset.scoring_json, fset.topn_json):
        st = os.lstat(fpath)
        assert stat.S_ISREG(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o600
    assert ConfigSource.ensure_files(paths_clean) == fset

    # 6. Darwin SSV exemption parity: non-Darwin rejects /var symlink
    monkeypatch.setattr("vulnparse_pin.io.pfhandler.sys.platform", "linux")
    orig_lstat = os.lstat
    root_lnk_st = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    def _fake_lstat(p: object, *a: object, **kw: object) -> os.stat_result:
        if Path(str(p)).as_posix() == "/var":
            return root_lnk_st
        return orig_lstat(str(p))

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    with pytest.raises(ValueError, match="symlink"):
        _assert_no_symlink_components(Path("/var/folders/test/cfg"))


# ---------------------------------------------------------------------------
# F-004: atomic_write_yaml_bytes preserves file_mode=0o000
# ---------------------------------------------------------------------------


def test_atomic_write_yaml_bytes_preserves_zero_file_mode(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX file_mode=0o000 test")

    pfh_zero = PermFileHandler(
        logger=_null_logger("test.f004"),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        file_mode=0o000,
        dir_mode=0o700,
    )
    out_file = tmp_path / "zero_mode.yaml"
    try:
        written = atomic_write_yaml_bytes(out_file, b"version: v2\nrules: []\n", pfh=pfh_zero)
        assert written == out_file.resolve()
        st = os.lstat(written)
        assert stat.S_ISREG(st.st_mode)
        assert stat.S_IMODE(st.st_mode) == 0o000
    finally:
        if os.path.lexists(str(out_file)):
            os.chmod(out_file, 0o600)

    # Reject bool or out-of-range file_mode on a mock PFH object
    for bad_mode in (True, -1, 0o1000):
        bad_pfh = SimpleNamespace(
            file_mode=bad_mode,
            ensure_writable_file=lambda p, **_kw: Path(p),
        )
        with pytest.raises(ValueError, match="Invalid POSIX file_mode"):
            atomic_write_yaml_bytes(tmp_path / "bad_mode.yaml", b"version: v2\n", pfh=bad_pfh)


# ---------------------------------------------------------------------------
# F-005: --allow-symlinks-read blocks FIFO reads and allow_write config symlinks
# ---------------------------------------------------------------------------


def test_allow_symlinks_read_blocks_fifo_read_and_allow_write_config_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX FIFO/symlink test")

    monkeypatch.chdir(tmp_path)

    # 1. FIFO and symlink-to-FIFO MUST fail closed with FilePathError even when forbid_symlinks_read=False
    fifo_path = tmp_path / "evil.fifo"
    os.mkfifo(fifo_path)
    sym_fifo = tmp_path / "sym_evil.fifo"
    sym_fifo.symlink_to(fifo_path)

    pfh_allow = PermFileHandler(
        logger=_null_logger("test.f005"),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=False,
        forbid_symlinks_write=True,
    )
    with pytest.raises(FilePathError):
        pfh_allow.open_for_read(fifo_path, mode="r", label="FIFO Test")
    with pytest.raises(FilePathError):
        pfh_allow.open_for_read(sym_fifo, mode="r", label="Symlink FIFO Test")

    # Simulate TOCTOU race past ensure_readable_file directly into _safe_read_opener
    monkeypatch.setattr(pfh_allow, "ensure_readable_file", lambda p, **_kw: Path(p))
    with pytest.raises(FilePathError, match="not a regular file"):
        pfh_allow.open_for_read(fifo_path, mode="rb", label="TOCTOU FIFO")

    # 2. vpp mcp & vpp gui with --allow-write --allow-symlinks-read MUST reject symlinked --decisions / --assets
    db_path = tmp_path / "ws.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "r1")
    real_assets = tmp_path / "real_assets.yaml"
    real_assets.write_text("version: v2\nrules: []\n", encoding="utf-8")
    sym_assets = tmp_path / "sym_assets.yaml"
    sym_assets.symlink_to(real_assets)

    real_dec = tmp_path / "real_decisions.yaml"
    real_dec.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    sym_dec = tmp_path / "sym_decisions.yaml"
    sym_dec.symlink_to(real_dec)

    assert (
        cli_main(
            [
                "mcp",
                "--portable",
                "--allow-write",
                "--allow-symlinks-read",
                "--db",
                str(db_path),
                "--decisions",
                str(sym_dec),
            ]
        )
        == 1
    )
    assert (
        cli_main(
            [
                "mcp",
                "--portable",
                "--allow-write",
                "--allow-symlinks-read",
                "--db",
                str(db_path),
                "--assets",
                str(sym_assets),
            ]
        )
        == 1
    )
    assert (
        cli_main(
            [
                "gui",
                "--portable",
                "--no-open",
                "--allow-write",
                "--allow-symlinks-read",
                "--db",
                str(db_path),
                "--decisions",
                str(sym_dec),
            ]
        )
        == 1
    )
    assert (
        cli_main(
            [
                "gui",
                "--portable",
                "--no-open",
                "--allow-write",
                "--allow-symlinks-read",
                "--db",
                str(db_path),
                "--assets",
                str(sym_assets),
            ]
        )
        == 1
    )

    # 3. Read-only --allow-symlinks-read honors symlinked NVD local JSON feed
    nvd_real = tmp_path / "real_nvd.json"
    nvd_real.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-1111",
                            "descriptions": [{"lang": "en", "value": "Test NVD"}],
                            "metrics": {},
                        }
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    nvd_sym = tmp_path / "sym_nvd.json"
    nvd_sym.symlink_to(nvd_real)

    ctx_strict, _ = _make_runtime_and_ctx(tmp_path / "strict_nvd", forbid_symlinks_read=True)
    cache_strict = NVDFeedCache(ctx_strict)
    with pytest.raises((ValueError, FilePathError)):
        cmd_mod._load_local_nvd_into_cache(ctx_strict, cache_strict, nvd_sym)

    ctx_allow, _ = _make_runtime_and_ctx(tmp_path / "allow_nvd", forbid_symlinks_read=False)
    cache_allow = NVDFeedCache(ctx_allow)
    assert cmd_mod._load_local_nvd_into_cache(ctx_allow, cache_allow, nvd_sym) == 1
    assert "CVE-2025-1111" in cache_allow.lookup


# ---------------------------------------------------------------------------
# F-006: vpp ml custom signed artifact, tampered rejection, --model-dir, --db/--run-id
# ---------------------------------------------------------------------------


def test_vpp_ml_eval_custom_signed_artifact_and_tampered_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    # Create a custom signed ACI model artifact
    base_aci = load_signed_model("aci_v3_core", provider="core")
    custom_payload = deepcopy(base_aci.payload)
    custom_payload["model_id"] = "aci_v3_custom_signed"
    model_dir = tmp_path / "models_dir"
    model_dir.mkdir()
    custom_model_path = model_dir / "aci_v3_custom_signed.json"
    write_signed_model_artifact(custom_model_path, custom_payload)
    verified_art = load_signed_model(custom_model_path, provider="core")

    corpus_path = tmp_path / "aci_corpus.json"
    corpus_path.write_text(
        json.dumps(
            [
                {
                    "title": "Unauthenticated Remote Code Execution",
                    "description": "Arbitrary command execution via unsafe deserialization",
                    "cwes": ["CWE-94"],
                    "tags": ["rce"],
                    "labels": {"remote_execution": True},
                    "text": "remote code execution arbitrary command",
                },
                {
                    "title": "TLS certificate expires soon",
                    "description": "Informational banner check",
                    "cwes": [],
                    "tags": ["info"],
                    "labels": {"remote_execution": False},
                    "text": "informational certificate banner",
                },
            ]
        ),
        encoding="utf-8",
    )

    # 1. Missing --corpus still fails closed with exit 2
    assert cli_main(["ml", "eval", "--portable"]) == 2
    capsys.readouterr()

    # 2. Custom signed artifact evaluates cleanly and reports custom model_id & sha256
    rc_eval = cli_main(
        [
            "ml",
            "eval",
            "--portable",
            "--model",
            str(custom_model_path),
            "--corpus",
            str(corpus_path),
            "--provider",
            "core",
            "--json",
        ]
    )
    assert rc_eval == 0
    eval_out = json.loads(capsys.readouterr().out)
    assert eval_out["model_id"] == "aci_v3_custom_signed"
    assert eval_out["model_sha256"] == verified_art.sha256

    # 3. Calibrate writing into --model-dir when --output is omitted
    cal_out_dir = tmp_path / "cal_out"
    rc_cal = cli_main(
        [
            "ml",
            "calibrate",
            "--portable",
            "--model",
            str(custom_model_path),
            "--corpus",
            str(corpus_path),
            "--model-dir",
            str(cal_out_dir),
            "--provider",
            "core",
            "--json",
        ]
    )
    assert rc_cal == 0
    cal_out = json.loads(capsys.readouterr().out)
    assert cal_out["output_path"] is not None
    assert Path(cal_out["output_path"]).parent == cal_out_dir.resolve()
    assert Path(cal_out["output_path"]).is_file()
    assert Path(f"{cal_out['output_path']}.sig.json").is_file()

    # 4. Train writing into --model-dir when --output is omitted
    train_corpus = tmp_path / "pk_train.json"
    train_corpus.write_text(
        json.dumps(
            [
                {"text": "active exploit poc metasploit zero-day", "labels": {"pre_kev": True}},
                {"text": "active ransomware exploitation in the wild", "labels": {"pre_kev": True}},
                {"text": "informational ssl version banner", "labels": {"pre_kev": False}},
                {"text": "minor documentation typo low risk", "labels": {"pre_kev": False}},
            ]
        ),
        encoding="utf-8",
    )
    train_out_dir = tmp_path / "train_out"
    rc_train = cli_main(
        [
            "ml",
            "train",
            "--portable",
            "--task",
            "pre_kev_breakout",
            "--corpus",
            str(train_corpus),
            "--model-dir",
            str(train_out_dir),
            "--json",
        ]
    )
    assert rc_train == 0
    train_out = json.loads(capsys.readouterr().out)
    assert train_out["output_path"] is not None
    assert Path(train_out["output_path"]).parent == train_out_dir.resolve()
    assert Path(f"{train_out['output_path']}.sig.json").is_file()

    # 5. Tampered custom artifact fails closed on eval
    tampered_path = model_dir / "tampered_aci.json"
    write_signed_model_artifact(tampered_path, custom_payload)
    tampered_path.write_text(tampered_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert (
        cli_main(
            [
                "ml",
                "eval",
                "--portable",
                "--model",
                str(tampered_path),
                "--corpus",
                str(corpus_path),
                "--provider",
                "core",
            ]
        )
        == 1
    )
    capsys.readouterr()

    # 6. status --model-dir lists and validates discovered artifacts (valid + tampered)
    rc_status_dir = cli_main(
        ["ml", "status", "--portable", "--model-dir", str(model_dir), "--provider", "core", "--json"]
    )
    assert rc_status_dir == 0
    status_dir_out = json.loads(capsys.readouterr().out)
    by_name = {Path(a["path"]).name: a for a in status_dir_out["model_dir_artifacts"]}
    assert by_name["aci_v3_custom_signed.json"]["signature_valid"] is True
    assert by_name["tampered_aci.json"]["signature_valid"] is False

    # 7. status --db / --run-id workspace telemetry + fail-closed on missing db/run
    db_path = tmp_path / "ml_ws.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-ml-1")
        db.execute(
            "INSERT INTO aci_signals (run_id, finding_id, asset_id, ml_capabilities_json, ml_attributions_json, ml_confidence, ml_model_id) "
            "VALUES ('run-ml-1', 'f1', 'a1', '{}', '[]', 0.8, 'aci_v3_core')"
        )
        db.execute(
            "INSERT INTO enrichment_snapshots (run_id, cve_id, pre_kev_flag, pre_kev_score) "
            "VALUES ('run-ml-1', 'CVE-2025-2222', TRUE, 0.91)"
        )
    assert (
        cli_main(["ml", "status", "--portable", "--db", str(db_path), "--run-id", "run-ml-1", "--json"])
        == 0
    )
    status_db_out = json.loads(capsys.readouterr().out)
    ws_sum = status_db_out["workspace_summary"]
    assert ws_sum["run_id"] == "run-ml-1"
    assert ws_sum["aci_signals_count"] == 1
    assert ws_sum["pre_kev_alert_count"] == 1
    assert isinstance(ws_sum["ml_governance"], dict)

    assert (
        cli_main(["ml", "status", "--portable", "--db", str(db_path), "--run-id", "missing-run", "--json"])
        == 1
    )
    assert (
        cli_main(["ml", "status", "--portable", "--db", str(tmp_path / "missing_ml.db"), "--json"])
        == 1
    )

    # 8. calibrate_ml_model rejects non-finite feature values fail-closed (F-019 sibling)
    with pytest.raises(ValueError, match="Non-finite"):
        calibrate_ml_model(
            "pre_kev_v1_core",
            [{"features": {"epss_score": float("nan")}, "labels": {"pre_kev": True}}],
            provider="core",
        )


# ---------------------------------------------------------------------------
# F-007: vpp intel sync missing required feed path / --no-nvd / load_offline() == False
# ---------------------------------------------------------------------------


def test_intel_sync_missing_feed_arg_or_false_load_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    # Missing required --ghsa / --osv when explicitly selecting that feed exits 2
    assert cli_main(["intel", "sync", "--portable", "--feed", "ghsa"]) == 2
    assert cli_main(["intel", "sync", "--portable", "--feed", "osv"]) == 2

    # Explicitly selecting --feed nvd with no_nvd=True raises VppError exit_code=2
    with pytest.raises(VppError) as exc_nvd:
        cmd_mod.run_intel_command(
            SimpleNamespace(
                action="sync",
                feed="nvd",
                no_nvd=True,
                portable=True,
                debug_path_policy=False,
                allow_regen=False,
                refresh=False,
            )
        )
    assert exc_nvd.value.exit_code == 2

    # False return from load_offline() fails closed with exit 1
    from vulnparse_pin.utils import ghsa_enrichment, osv_enrichment

    dummy_feed = tmp_path / "empty.json"
    dummy_feed.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(ghsa_enrichment.GHSAEnrichmentSource, "load_offline", lambda self, **_kw: False)
    assert cli_main(["intel", "sync", "--portable", "--feed", "ghsa", "--ghsa", str(dummy_feed)]) == 1

    monkeypatch.setattr(osv_enrichment.OSVEnrichmentSource, "load_offline", lambda self, **_kw: False)
    assert cli_main(["intel", "sync", "--portable", "--feed", "osv", "--osv", str(dummy_feed)]) == 1


# ---------------------------------------------------------------------------
# F-008: evaluate_fail_gate catches base-suppressed invalidated P1 and P2 findings
# ---------------------------------------------------------------------------


def _make_minimal_diff_report(invalidated: List[InvalidatedAssumptionFinding]) -> DiffReport:
    return DiffReport(
        diff_id="diff_test",
        base_run_id="base",
        target_run_id="target",
        generated_at_utc="2026-02-01T00:00:00Z",
        newly_introduced_high_risk=[],
        newly_introduced_all=0,
        newly_introduced_active_kev_count=0,
        threat_intel_escalated=[],
        verified_remediated=[],
        invalidated_assumptions=invalidated,
        shadow_assets_delta=ShadowAssetsDelta(),
        metadata_delta=RunMetadataDelta(
            base_run_id="base",
            target_run_id="target",
            base_created_at_utc="2026-01-01T00:00:00Z",
            target_created_at_utc="2026-02-01T00:00:00Z",
            vpp_version_changed=False,
            profile_changed=False,
            config_changed=False,
            assets_changed=False,
            decisions_changed=False,
            manifest_changed=False,
            intel_changed=False,
            field_changes={},
            intel_changes={},
            base_intel_metadata={},
            target_intel_metadata={},
        ),
        summary=DiffSummary(
            base_run_id="base",
            target_run_id="target",
            base_total_findings=1,
            target_total_findings=1,
            persisting_findings=1,
            newly_introduced_all=0,
            newly_introduced_high_risk=0,
            threat_intel_escalated=0,
            verified_remediated=0,
            verified_remediated_confirmed=0,
            verified_remediated_asset_missing=0,
            invalidated_assumptions=len(invalidated),
            shadow_assets_new=0,
            shadow_assets_resolved=0,
        ),
    )


def test_evaluate_fail_gate_p1_and_p2_catch_base_suppressed_invalidated_finding() -> None:
    inv_p1_same_tier = InvalidatedAssumptionFinding(
        asset_id="a1",
        finding_id="f1",
        primary_cve="CVE-2025-1001",
        title="Expired P1 deferral",
        hostname="web-01",
        ip_address="10.0.0.1",
        invalidation_kind="explicit",
        decision_id="dec-1",
        decision_status="deferred_invalidated",
        violated_predicates=["expired"],
        reasons=["Deferral expired"],
        assumed_state={"expires_at": "2026-01-15"},
        target_state={"priority_tier": "P1"},
        base_priority_tier="P1",
        target_priority_tier="P1",
        base_sla_bucket="3-day + Forensic Triage",
        target_sla_bucket="3-day + Forensic Triage",
    )
    rep_p1 = _make_minimal_diff_report([inv_p1_same_tier])
    assert evaluate_fail_gate(rep_p1, "p1") == 2
    assert evaluate_fail_gate(rep_p1, "p2") == 2

    inv_p2_same_tier = InvalidatedAssumptionFinding(
        asset_id="a1",
        finding_id="f2",
        primary_cve="CVE-2025-1002",
        title="Expired P2 deferral",
        hostname="web-01",
        ip_address="10.0.0.1",
        invalidation_kind="explicit",
        decision_id="dec-2",
        decision_status="accepted_invalidated",
        violated_predicates=["expired"],
        reasons=["Acceptance expired"],
        assumed_state={"expires_at": "2026-01-15"},
        target_state={"priority_tier": "P2"},
        base_priority_tier="P2",
        target_priority_tier="P2",
        base_sla_bucket="60-day",
        target_sla_bucket="60-day",
    )
    rep_p2 = _make_minimal_diff_report([inv_p2_same_tier])
    assert evaluate_fail_gate(rep_p2, "p1") == 0
    assert evaluate_fail_gate(rep_p2, "p2") == 2

    # Implicit-only same-tier P2 stays non-breaching for p1/p2
    inv_implicit_p2 = InvalidatedAssumptionFinding(
        asset_id="a1",
        finding_id="f3",
        primary_cve="CVE-2025-1003",
        title="Implicit P2 drift",
        hostname="web-01",
        ip_address="10.0.0.1",
        invalidation_kind="implicit",
        decision_id=None,
        decision_status="active",
        violated_predicates=["epss_increased"],
        reasons=["EPSS increased"],
        assumed_state={},
        target_state={"priority_tier": "P2"},
        base_priority_tier="P2",
        target_priority_tier="P2",
        base_sla_bucket="60-day",
        target_sla_bucket="60-day",
    )
    rep_imp = _make_minimal_diff_report([inv_implicit_p2])
    assert evaluate_fail_gate(rep_imp, "p1") == 0
    assert evaluate_fail_gate(rep_imp, "p2") == 0


# ---------------------------------------------------------------------------
# F-009: _copy_db_to_temp_for_re_enrich FD hygiene + multi-file NVD counts & "en" fallback
# ---------------------------------------------------------------------------


def test_copy_db_temp_closes_fd_on_error_and_nvd_multi_file_counts_en(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify _copy_db_to_temp_for_re_enrich does not leak FD or leave temp files on error
    src_db = tmp_path / "src.db"
    src_db.write_bytes(b"duckdb-bytes")
    tmp_dir = tmp_path / "copy_tmp"
    tmp_dir.mkdir()

    pfh = PermFileHandler(
        logger=_null_logger("test.f009"),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
    )

    # Case 1a: pfh.open_for_read fails -> temp file is never created
    with pytest.raises(FilePathError):
        cmd_mod._copy_db_to_temp_for_re_enrich(pfh, tmp_path / "missing.db", tmp_dir)
    assert list(tmp_dir.iterdir()) == []

    # Case 1b: os.fdopen raises after os.open -> fd is closed and temp file is unlinked
    opened_fds: List[int] = []
    closed_fds: List[int] = []
    orig_os_open = os.open
    orig_os_close = os.close

    def _track_open(path_arg: Any, flags: int, mode: int = 0o777) -> int:
        fd = orig_os_open(path_arg, flags, mode)
        if str(tmp_dir) in str(path_arg):
            opened_fds.append(fd)
        return fd

    def _track_close(fd: int) -> None:
        if fd in opened_fds:
            closed_fds.append(fd)
        orig_os_close(fd)

    monkeypatch.setattr(os, "open", _track_open)
    monkeypatch.setattr(os, "close", _track_close)
    monkeypatch.setattr(os, "fdopen", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("injected fdopen failure")))

    with pytest.raises(OSError, match="injected fdopen failure"):
        cmd_mod._copy_db_to_temp_for_re_enrich(pfh, src_db, tmp_dir)

    assert opened_fds and opened_fds == closed_fds
    assert list(tmp_dir.iterdir()) == []

    # Restore os.open/os.close/os.fdopen before NVD checks
    monkeypatch.undo()

    # 2. Multi-file .json.gz NVD directory counts delta per file (not cumulative len(lookup))
    ctx, _ = _make_runtime_and_ctx(tmp_path / "nvd_multi")
    nvd_cache = NVDFeedCache(ctx)
    nvd_dir = tmp_path / "nvd_feeds_multi"
    nvd_dir.mkdir()

    def _write_gz(fpath: Path, cve_ids: List[str]) -> None:
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": cid,
                        "descriptions": [{"lang": "en", "value": f"Desc for {cid}"}],
                        "metrics": {},
                    }
                }
                for cid in cve_ids
            ]
        }
        with gzip.open(fpath, "wb") as gz:
            gz.write(json.dumps(payload).encode("utf-8"))

    _write_gz(nvd_dir / "nvdcve-2.0-2024.json.gz", ["CVE-2024-0001", "CVE-2024-0002"])
    _write_gz(nvd_dir / "nvdcve-2.0-2025.json.gz", ["CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"])
    loaded_total = cmd_mod._load_local_nvd_into_cache(ctx, nvd_cache, nvd_dir)
    assert loaded_total == 5
    assert len(nvd_cache.lookup) == 5

    # 3. Non-ijson json.loads fallback prefers lang == "en" description over first non-English entry
    ctx_fallback, _ = _make_runtime_and_ctx(tmp_path / "nvd_fallback")
    nvd_cache_fb = NVDFeedCache(ctx_fallback)
    plain_nvd = tmp_path / "plain_nvd.json"
    plain_nvd.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-7777",
                            "descriptions": [
                                {"lang": "es", "value": "Descripcion en espanol"},
                                {"lang": "en", "value": "Authoritative English description"},
                            ],
                            "metrics": {},
                        }
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    real_import = builtins.__import__

    def _block_ijson(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "ijson":
            raise ImportError("simulated missing ijson")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_ijson)
    loaded_fb = cmd_mod._load_local_nvd_into_cache(ctx_fallback, nvd_cache_fb, plain_nvd)
    assert loaded_fb == 1
    assert nvd_cache_fb.lookup["CVE-2025-7777"]["description"] == "Authoritative English description"


# ---------------------------------------------------------------------------
# F-010: resolve_run_ids rejects oldest target without baseline & base == target
# ---------------------------------------------------------------------------


def test_resolve_run_ids_rejects_oldest_target_and_same_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "runs.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-1", created_at_utc="2026-01-01T00:00:00Z")
        # Implicit resolution on a 1-run DB MUST fail closed
        with pytest.raises(ValueError, match="At least 2 runs"):
            resolve_run_ids(db)
        with pytest.raises(ValueError, match="At least 2 runs"):
            resolve_run_ids(db, target_run_id="run-1")
        # Explicit same-run self-diff remains supported (zero-delta & --re-enrich contract)
        assert resolve_run_ids(db, base_run_id="run-1", target_run_id="run-1") == ("run-1", "run-1")

        ensure_run(db, "run-2", created_at_utc="2026-02-01T00:00:00Z")

        # Oldest target without a distinct preceding baseline MUST raise ValueError (never invert to newest!)
        with pytest.raises(ValueError, match="oldest"):
            resolve_run_ids(db, target_run_id="run-1")

        # Even if oldest run carries a self-pointing baseline_run_id, implicit resolution MUST NOT self-match or invert
        db.execute("UPDATE runs SET baseline_run_id = 'run-1' WHERE run_id = 'run-1'")
        with pytest.raises(ValueError, match="oldest"):
            resolve_run_ids(db, target_run_id="run-1")

        # Normal resolution still works
        assert resolve_run_ids(db, target_run_id="run-2") == ("run-1", "run-2")
        assert resolve_run_ids(db) == ("run-1", "run-2")

    # CLI export handles oldest run gracefully when diff is optional
    out_json = tmp_path / "oldest_export.json"
    assert (
        cli_main(
            [
                "export",
                "--portable",
                "--db",
                str(db_path),
                "--run-id",
                "run-1",
                "--format",
                "json",
                "--output",
                str(out_json),
            ]
        )
        == 0
    )


# ---------------------------------------------------------------------------
# F-027 CLI Contract: --workspace-root enforces read confinement & excludes external parents
# ---------------------------------------------------------------------------


def test_cli_mcp_and_gui_workspace_root_confines_allowed_roots_and_enforces_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vulnparse_pin.mcp.server as mcp_srv_mod
    import vulnparse_pin.ui.gui_server as gui_srv_mod

    monkeypatch.chdir(tmp_path)
    ws_dir = tmp_path / "confined_ws"
    ws_dir.mkdir()
    ext_dir = tmp_path / "external_dir"
    ext_dir.mkdir()

    db_path = ext_dir / "ext.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "r1")
    assets_path = ext_dir / "assets.yaml"
    assets_path.write_text("version: v2\nrules: []\n", encoding="utf-8")
    decisions_path = ext_dir / "decisions.yaml"
    decisions_path.write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    captured_mcp: Dict[str, Any] = {}

    class _FakeMcpServer:
        def __init__(self, cfg: Any) -> None:
            captured_mcp["cfg"] = cfg

        def serve_stdio(self) -> int:
            return 0

    monkeypatch.setattr(mcp_srv_mod, "VppMcpServer", _FakeMcpServer)

    assert (
        cli_main(
            [
                "mcp",
                "--portable",
                "--db",
                str(db_path),
                "--assets",
                str(assets_path),
                "--decisions",
                str(decisions_path),
                "--workspace-root",
                str(ws_dir),
            ]
        )
        == 0
    )
    mcp_cfg = captured_mcp["cfg"]
    assert mcp_cfg.enforce_root_read is True
    assert mcp_cfg.pfh.enforce_roots_on_read is True
    assert mcp_cfg.pfh.allowed_roots == [ws_dir.resolve()]

    # Without --workspace-root, default enforce_root_read=False is preserved
    captured_mcp.clear()
    assert cli_main(["mcp", "--portable", "--db", str(db_path)]) == 0
    assert captured_mcp["cfg"].enforce_root_read is False
    assert captured_mcp["cfg"].pfh.enforce_roots_on_read is False

    # GUI server CLI confinement check
    captured_gui: Dict[str, Any] = {}

    def _fake_serve_gui(cfg: Any, **_kw: Any) -> int:
        captured_gui["cfg"] = cfg
        return 0

    monkeypatch.setattr(gui_srv_mod, "serve_gui", _fake_serve_gui)

    assert (
        cli_main(
            [
                "gui",
                "--portable",
                "--no-open",
                "--db",
                str(db_path),
                "--assets",
                str(assets_path),
                "--decisions",
                str(decisions_path),
                "--workspace-root",
                str(ws_dir),
            ]
        )
        == 0
    )
    gui_cfg = captured_gui["cfg"]
    assert gui_cfg.enforce_root_read is True
    assert gui_cfg.pfh.enforce_roots_on_read is True
    assert gui_cfg.pfh.allowed_roots == [ws_dir.resolve()]

    # Without --workspace-root, default enforce_root_read=False is preserved
    captured_gui.clear()
    assert cli_main(["gui", "--portable", "--no-open", "--db", str(db_path)]) == 0
    assert captured_gui["cfg"].enforce_root_read is False
    assert captured_gui["cfg"].pfh.enforce_roots_on_read is False
