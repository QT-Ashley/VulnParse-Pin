# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 2 Phase 1.4 adversarial gate tests for Slice A (CLI, Bootstrap, Schema, Normalization, Assets, CLI Assets)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import inspect
import json
import logging
import math
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vulnparse_pin.app import bootstrap as bootstrap_mod
from vulnparse_pin.app.bootstrap import _StderrOnlyLogger, initialize_runtime
from vulnparse_pin.app import normalization as norm_mod
from vulnparse_pin.app.normalization import (
    _coerce_ingestion_confidence,
    _collect_ingestion_stats,
    enforce_batch_ingestion_gates,
    normalize_input,
)
from vulnparse_pin.cli import commands as cmd_mod
from vulnparse_pin.cli.args import build_parser, get_args
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import (
    DecisionsRegistry,
    atomic_write_yaml_bytes,
    locked_yaml_file,
)
from vulnparse_pin.core.classes.dataclass import Asset, Finding, ScanMetaData, ScanResult
from vulnparse_pin.core.config_source import ConfigSource
from vulnparse_pin.core.config_validator import ConfigValidator
from vulnparse_pin.core.deferral_tx import acquire_decisions_lock
from vulnparse_pin.core.id import normalize_image_or_repo
from vulnparse_pin.core.inventory_compiler import (
    _read_bytes_safe,
    _rule_exact_keys,
    merge_compiled_rules,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run
from vulnparse_pin.utils.feed_cache import FeedCacheManager


REPO_ROOT = Path(__file__).resolve().parents[1]


def _null_logger(name: str = "test.r2.phase1.slice_a") -> logging.Logger:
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


def _make_stub_ctx(root: Path) -> SimpleNamespace:
    events: List[Dict[str, Any]] = []
    errors: List[str] = []

    class _StubLedger:
        def append_event(self, **kwargs: Any) -> None:
            events.append(kwargs)

    class _StubLogger:
        def phase(self, _name: str) -> None:
            pass

        def print_info(self, _msg: str, label: str | None = None) -> None:
            pass

        def print_success(self, _msg: str, label: str | None = None) -> None:
            pass

        def print_warning(self, _msg: str, label: str | None = None) -> None:
            pass

        def print_error(self, msg: str, label: str | None = None) -> None:
            errors.append(msg)

        def debug(self, *_args: Any, **_kwargs: Any) -> None:
            pass

    logger = _StubLogger()
    pfh = PermFileHandler(
        logger=_null_logger("test.r2.slice_a.pfh"),
        root_dir=root,
        allowed_roots=[root],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )
    return SimpleNamespace(
        logger=logger,
        pfh=pfh,
        services=SimpleNamespace(ledger=_StubLedger()),
        _events=events,
        _errors=errors,
    )


# ---------------------------------------------------------------------------
# R2A-001: normalize_image_or_repo digest separation, userinfo stripping, idempotency
# ---------------------------------------------------------------------------


def test_normalize_image_or_repo_digest_userinfo_and_idempotency() -> None:
    assert normalize_image_or_repo("nginx@sha256:deadbeef") == "nginx@sha256:deadbeef"
    assert normalize_image_or_repo("nginx@SHA256:DEADBEEF") == "nginx@sha256:deadbeef"
    assert normalize_image_or_repo("user:secret@nginx@sha256:deadbeef") == "nginx@sha256:deadbeef"
    assert normalize_image_or_repo("user:secret@nginx:1.25@sha256:deadbeef") == "nginx:1.25@sha256:deadbeef"
    assert normalize_image_or_repo("user:pass@localhost:5000") == "localhost:5000"
    assert normalize_image_or_repo("user@localhost:5000") == "localhost:5000"
    assert normalize_image_or_repo("alice@corp.example:secret@localhost:5000") == "localhost:5000"
    assert normalize_image_or_repo("user:pass@127.0.0.1:5000") == "127.0.0.1:5000"
    assert (
        normalize_image_or_repo("user:pass@ghcr.io/Org/App@SHA256:ABCDEF0123")
        == "ghcr.io/org/app@sha256:abcdef0123"
    )

    once = normalize_image_or_repo("docker.io/library/nginx@sha256:deadbeef")
    twice = normalize_image_or_repo(once)
    assert once == "nginx@sha256:deadbeef"
    assert twice == "nginx@sha256:deadbeef"

    assert normalize_image_or_repo("index.docker.io/library/nginx@sha256:deadbeef") == "nginx@sha256:deadbeef"
    assert normalize_image_or_repo("registry-1.docker.io/library/nginx@sha256:deadbeef") == "nginx@sha256:deadbeef"
    assert normalize_image_or_repo("nginx@sha256:deadbeef") != normalize_image_or_repo("redis@sha256:deadbeef")

    # Empty image name before digest must return None rather than leaking a bare digest
    assert normalize_image_or_repo("@sha256:deadbeef") is None
    assert normalize_image_or_repo("docker.io/library/@sha256:deadbeef") is None
    assert normalize_image_or_repo("user:pass@@sha256:deadbeef") is None


# ---------------------------------------------------------------------------
# R2A-002 & R2C-007 CLI sibling: run_defer_command tx delegation & run_export_command decisions_registry
# ---------------------------------------------------------------------------


def _seed_demo_plus_empty_run(tmp_path: Path) -> Path:
    db_path = tmp_path / "defer_tx.vpp.db"
    out_dir = tmp_path / "demo_out"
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
    # Append a newer empty run (finding_count == 0) so runs[0] is empty while runs[1] is 'demo-current'
    with VppDatabase(db_path) as db:
        ensure_run(
            db,
            "run-empty",
            created_at_utc="2099-01-01T00:00:00Z",
            vpp_version="2.1.2",
            profile="default",
            input_files=["empty.json"],
            overwrite=True,
        )
    return db_path


def test_run_defer_command_delegates_tx_skips_empty_run_and_rolls_back(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src = inspect.getsource(cmd_mod.run_defer_command)
    assert "execute_transactional_deferral" in src
    assert "db_record_fn=record_deferral_db_update" in src
    assert ".unlink(" not in src

    xdg_data = tmp_path / "xdg_data"
    xdg_data.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
    monkeypatch.delenv("VULNPARSE_PIN_PORTABLE", raising=False)

    db_path = _seed_demo_plus_empty_run(tmp_path)

    def _make_defer_args(decisions_path: Path, *, run_id: str | None = None) -> SimpleNamespace:
        return SimpleNamespace(
            command="defer",
            portable=False,
            log_level="INFO",
            log_file="vulnparse_pin.log",
            debug_path_policy=False,
            forbid_symlinks_read=True,
            forbid_symlinks_write=True,
            enforce_root_read=False,
            enforce_root_write=True,
            file_mode=0o600,
            dir_mode=0o700,
            no_nvd=True,
            _suppress_nvd_warning=True,
            db=str(db_path),
            run_id=run_id,
            decisions=str(decisions_path),
            decision_id=None,
            asset_pattern="*",
            cve_or_rule_id="CVE-2021-44228",
            status="deferred",
            rationale="Verified compensating WAF control",
            owner="secops@example.test",
            expires_at="2028-01-01",
            in_kev=None,
            max_epss=None,
            max_epss_percentile=None,
            internet_facing=None,
            max_cvss=None,
        )

    # 1. Non-existent explicit --run-id fails closed BEFORE mutating/creating YAML
    missing_dec = tmp_path / "should_not_create.yaml"
    with pytest.raises(VppError) as exc_missing:
        cmd_mod.run_defer_command(_make_defer_args(missing_dec, run_id="no-such-run"))
    assert exc_missing.value.exit_code == 1
    assert not missing_dec.exists()

    # 2. Omitted --run-id skips empty newest run ('run-empty') and updates 'demo-current'
    dec_path = tmp_path / "decisions.yaml"
    capsys.readouterr()
    rc = cmd_mod.run_defer_command(_make_defer_args(dec_path, run_id=None))
    out = capsys.readouterr().out
    assert rc == 0
    assert "[OK] Upserted decision" in out
    assert "demo-current" in out
    assert "run-empty" not in out
    assert dec_path.is_file()

    with VppDatabase(db_path, read_only=True) as db:
        empty_row = db.execute(
            "SELECT decisions_sha256 FROM runs WHERE run_id = 'run-empty'"
        ).fetchone()
        led_cnt = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'demo-current' AND event_type = 'DECISION_UPSERT'"
        ).fetchone()[0]
    assert empty_row is not None and empty_row[0] is None
    assert led_cnt >= 1

    # 3. Explicit --run-id targeting 0-finding run preserves skip_passes_if_no_findings=False parity
    triage_calls: List[str] = []
    orig_triage_run = cmd_mod.TriageDecisionPass.run

    def _spy_triage_run(self: Any, ctx: Any) -> Any:
        triage_calls.append(str(ctx.run_id))
        return orig_triage_run(self, ctx)

    with monkeypatch.context() as mp:
        mp.setattr(cmd_mod.TriageDecisionPass, "run", _spy_triage_run)
        assert cmd_mod.run_defer_command(_make_defer_args(dec_path, run_id="run-empty")) == 0
    assert "run-empty" in triage_calls

    # 4. Mid-pass RuntimeError rolls back BOTH DuckDB and decisions.yaml (existing + brand-new)
    orig_yaml_bytes = dec_path.read_bytes()
    with VppDatabase(db_path, read_only=True) as db:
        before_ledger_cnt = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'demo-current'"
        ).fetchone()[0]

    def _boom_remediation(_self: Any, _ctx: Any) -> Any:
        raise RuntimeError("injected deferral failure")

    with monkeypatch.context() as mp:
        mp.setattr(cmd_mod.RemediationPass, "run", _boom_remediation)

        with pytest.raises(VppError) as exc_rb:
            args_rb = _make_defer_args(dec_path, run_id="demo-current")
            args_rb.rationale = "Must roll back existing YAML"
            cmd_mod.run_defer_command(args_rb)
        assert exc_rb.value.exit_code == 1
        assert dec_path.read_bytes() == orig_yaml_bytes
        with VppDatabase(db_path, read_only=True) as db:
            after_ledger_cnt = db.execute(
                "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'demo-current'"
            ).fetchone()[0]
        assert after_ledger_cnt == before_ledger_cnt

        new_dec_rb = tmp_path / "new_decisions_rollback.yaml"
        with pytest.raises(VppError) as exc_rb_new:
            cmd_mod.run_defer_command(_make_defer_args(new_dec_rb, run_id="demo-current"))
        assert exc_rb_new.value.exit_code == 1
        assert not new_dec_rb.exists()

    # 5. R2C-007 CLI sibling: run_export_command passes merged decisions_registry (--decisions + --assets) to DiffEngine
    assets_path = tmp_path / "assets.yaml"
    assets_path.write_text(
        (
            "version: v2\n"
            "rules:\n"
            "  - id: web-rule\n"
            "    hostnames: ['edge-api.acme.test']\n"
            "decisions:\n"
            "  - id: dec-inline-asset\n"
            "    asset_pattern: 'edge-api.acme.test'\n"
            "    cve_or_rule_id: 'CVE-2024-88888'\n"
            "    status: accepted\n"
            "    rationale: 'Inline waiver from assets.yaml'\n"
            "    owner: 'appsec@example.test'\n"
        ),
        encoding="utf-8",
    )
    parsed_export = get_args(
        [
            "export",
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--format",
            "dossier-md",
            "--decisions",
            str(dec_path),
            "--assets",
            str(assets_path),
        ]
    )
    assert parsed_export.decisions == dec_path
    assert parsed_export.assets == assets_path

    captured_registries: List[Any] = []
    orig_diff_engine = cmd_mod.DiffEngine

    class _SpyDiffEngine(orig_diff_engine):  # type: ignore[misc,valid-type]
        def __init__(self, db: Any, *a: Any, decisions_registry: Any = None, **kw: Any) -> None:
            captured_registries.append(decisions_registry)
            super().__init__(db, *a, decisions_registry=decisions_registry, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(cmd_mod, "DiffEngine", _SpyDiffEngine)
        out_md = tmp_path / "export_dossier.md"
        parsed_export.output = str(out_md)
        assert cmd_mod.run_export_command(parsed_export) == 0

    assert out_md.is_file()
    assert len(captured_registries) == 1
    merged_reg = captured_registries[0]
    assert isinstance(merged_reg, DecisionsRegistry)
    merged_ids = {str(e.id) for e in merged_reg.entries}
    assert "dec-inline-asset" in merged_ids
    assert any(str(e.cve_or_rule_id) == "CVE-2021-44228" for e in merged_reg.entries)


# ---------------------------------------------------------------------------
# R2A-003: config.schema.json accepts both bod_26_04 and bod-26-04 and rejects unknown
# ---------------------------------------------------------------------------


def test_config_schema_accepts_both_bod2604_profiles_and_rejects_unknown(tmp_path: Path) -> None:
    schema_path = REPO_ROOT / "src" / "vulnparse_pin" / "core" / "schemas" / "config.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    profile_enum = schema["properties"]["profile"]["enum"]
    triage_enum = schema["properties"]["triage"]["properties"]["default_profile"]["enum"]
    assert "bod-26-04" in profile_enum
    assert "bod_26_04" in profile_enum
    assert "bod-22-01" not in profile_enum
    assert None in profile_enum
    assert {v for v in profile_enum if v is not None} == set(triage_enum)

    ctx = _make_stub_ctx(tmp_path)
    base_payloads = ConfigSource.load_packaged_defaults()

    for valid_profile in ("bod-26-04", "bod_26_04", "default", "ssvc", "legacy_oal", "oal", None):
        g_cfg = json.loads(json.dumps(base_payloads.global_config))
        g_cfg["profile"] = valid_profile
        res = ConfigValidator.validate(
            ctx,
            type(base_payloads)(
                global_config=g_cfg,
                scoring_config=base_payloads.scoring_config,
                topn_config=base_payloads.topn_config,
            ),
        )
        assert res.ok is True

    for invalid_profile in ("bod-22-01", "bod_22_01", "unknown_profile", ""):
        g_cfg = json.loads(json.dumps(base_payloads.global_config))
        g_cfg["profile"] = invalid_profile
        with pytest.raises(RuntimeError):
            ConfigValidator.validate(
                ctx,
                type(base_payloads)(
                    global_config=g_cfg,
                    scoring_config=base_payloads.scoring_config,
                    topn_config=base_payloads.topn_config,
                ),
            )


# ---------------------------------------------------------------------------
# R2A-004: merge_compiled_rules indexes normalized non-glob uris/images/repo-only repos
# ---------------------------------------------------------------------------


def test_merge_compiled_rules_indexes_uris_images_without_glob_or_digest_collisions() -> None:
    existing_doc: Dict[str, Any] = {
        "version": "v2",
        "rules": [
            {
                "id": "manual-api",
                "uris": ["https://API.Example.COM:443/v1/"],
                "owner": "platform-sec",
                "criticality": "critical",
                "internet_facing": True,
                "tags": {"compliance": "soc2"},
            },
            {
                "id": "manual-img",
                "images": ["docker.io/library/nginx@sha256:deadbeef"],
                "owner": "infra-sec",
                "criticality": "high",
            },
            {
                "id": "glob-uri-rule",
                "uris": ["https://*.example.com/*"],
                "owner": "wildcard-owner",
            },
            {
                "id": "glob-img-rule",
                "images": ["ghcr.io/org/*"],
                "owner": "wildcard-img-owner",
            },
            {
                "id": "mono-svc-a",
                "uris": ["https://svc-a.example.com"],
                "repos": ["https://github.com/org/monorepo.git"],
                "owner": "team-a",
            },
            {
                "id": "standalone-repo",
                "repos": ["https://github.com/org/standalone-lib.git"],
                "owner": "lib-team",
                "criticality": "medium",
            },
        ],
    }

    # Verify _rule_exact_keys does not index globs and does not index repos when narrower selectors exist
    assert _rule_exact_keys(existing_doc["rules"][2])["uri"] == set()
    assert _rule_exact_keys(existing_doc["rules"][3])["image"] == set()
    assert _rule_exact_keys(existing_doc["rules"][4])["repo"] == set()
    assert _rule_exact_keys(existing_doc["rules"][5])["repo"] == {"https://github.com/org/standalone-lib"}

    compiled_rules: List[Dict[str, Any]] = [
        # Matches manual-api via normalized URI
        {
            "id": "compiled-api",
            "uris": ["https://api.example.com/v1"],
            "owner": "auto-sync",
            "criticality": "low",
            "internet_facing": False,
            "tags": {"vpp_source": "csv"},
        },
        # Matches manual-img via normalized image digest (R2A-001 + R2A-004)
        {
            "id": "compiled-img",
            "images": ["nginx@SHA256:DEADBEEF"],
            "owner": "auto-sync",
            "criticality": "low",
            "tags": {"vpp_source": "csv"},
        },
        # Must NOT collide with manual-img: different digest
        {
            "id": "compiled-img-other-digest",
            "images": ["nginx@sha256:cafebabe"],
            "tags": {"vpp_source": "csv"},
        },
        # Must NOT collide with manual-img: different repo with identical digest
        {
            "id": "compiled-redis-same-digest",
            "images": ["redis@sha256:deadbeef"],
            "tags": {"vpp_source": "csv"},
        },
        # Must NOT collide with glob-uri-rule or glob-img-rule
        {
            "id": "compiled-glob-uri",
            "uris": ["https://*.example.com/*"],
            "tags": {"vpp_source": "csv"},
        },
        {
            "id": "compiled-glob-img",
            "images": ["ghcr.io/org/*"],
            "tags": {"vpp_source": "csv"},
        },
        # Must NOT collide with mono-svc-a even though it shares the same monorepo
        {
            "id": "mono-svc-b",
            "uris": ["https://svc-b.example.com"],
            "repos": ["https://github.com/org/monorepo"],
            "owner": "team-b",
            "tags": {"vpp_source": "csv"},
        },
        # Must NOT collide with mono-svc-a even with a glob narrower image selector
        {
            "id": "mono-svc-c",
            "images": ["ghcr.io/org/svc-c:*"],
            "repos": ["https://github.com/org/monorepo"],
            "owner": "team-c",
            "tags": {"vpp_source": "csv"},
        },
        # Repo-only rule matches standalone-repo via normalized repo key
        {
            "id": "compiled-standalone",
            "repos": ["https://GITHUB.COM/org/standalone-lib"],
            "owner": "auto-sync",
            "criticality": "low",
            "tags": {"vpp_source": "csv"},
        },
    ]

    merged, stats = merge_compiled_rules(existing_doc, compiled_rules, overwrite_pinned=False)
    by_id = {r["id"]: r for r in merged["rules"]}

    assert stats["updated"] == 3
    assert stats["added"] == 6
    assert stats["preserved_hand_authored"] == 6

    # Hand-authored rules merged cleanly with pinned overrides preserved and vpp_source stripped
    assert by_id["manual-api"]["owner"] == "platform-sec"
    assert by_id["manual-api"]["criticality"] == "critical"
    assert by_id["manual-api"]["internet_facing"] is True
    assert by_id["manual-api"]["tags"]["compliance"] == "soc2"
    assert "vpp_source" not in by_id["manual-api"].get("tags", {})

    assert by_id["manual-img"]["owner"] == "infra-sec"
    assert by_id["manual-img"]["criticality"] == "high"
    assert "vpp_source" not in by_id["manual-img"].get("tags", {})

    assert by_id["standalone-repo"]["owner"] == "lib-team"
    assert by_id["standalone-repo"]["criticality"] == "medium"

    # Distinct images, globs, and monorepo microservices were NOT falsely merged
    assert "compiled-img-other-digest" in by_id
    assert "compiled-redis-same-digest" in by_id
    assert "compiled-glob-uri" in by_id
    assert "compiled-glob-img" in by_id
    assert "mono-svc-a" in by_id and "mono-svc-b" in by_id and "mono-svc-c" in by_id

    # Repeated merge of exact rules stays idempotent
    merged2, stats2 = merge_compiled_rules(
        merged,
        [compiled_rules[0], compiled_rules[1], compiled_rules[8]],
        overwrite_pinned=False,
    )
    assert merged2 == merged
    assert stats2["added"] == 0


# ---------------------------------------------------------------------------
# R2A-005: normalization rejects NaN/Inf/bool/out-of-range confidence & threshold
# ---------------------------------------------------------------------------


def test_normalization_rejects_nan_inf_bool_confidence_and_threshold(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Direct helper checks
    assert _coerce_ingestion_confidence(None, is_degraded=False) == 1.0
    assert _coerce_ingestion_confidence(None, is_degraded=True) == 0.0
    assert _coerce_ingestion_confidence(0.0) == 0.0
    assert _coerce_ingestion_confidence(0.75) == 0.75
    assert _coerce_ingestion_confidence(1.0) == 1.0
    assert _coerce_ingestion_confidence("0.5") == 0.5

    hostile_values: List[Any] = [
        True,
        False,
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.01,
        1.01,
        "nan",
        "inf",
        "-inf",
        "invalid",
    ]
    for bad_val in hostile_values:
        assert _coerce_ingestion_confidence(bad_val) == 0.0, f"Expected fail-closed 0.0 for {bad_val!r}"

    # 2. _collect_ingestion_stats never produces NaN/Inf or out-of-range averages
    now_dt = datetime.now(timezone.utc)
    bad_findings = [
        Finding(
            finding_id=f"fid-{idx}",
            vuln_id=f"v-{idx}",
            title="t",
            description="d",
            severity="high",
            cves=[],
            ingestion_confidence=bad_val,  # type: ignore[arg-type]
        )
        for idx, bad_val in enumerate(hostile_values)
    ]
    sr = ScanResult(
        scan_metadata=ScanMetaData(
            source="test",
            scan_date=now_dt,
            asset_count=1,
            vulnerability_count=len(bad_findings),
        ),
        assets=[Asset(hostname="h1", ip_address="10.0.0.1", findings=bad_findings)],
    )
    stats = _collect_ingestion_stats(sr)
    assert math.isfinite(stats["avg_conf"])
    assert stats["avg_conf"] == 0.0

    # 3. enforce_batch_ingestion_gates fails closed on hostile record confidences
    ctx = _make_stub_ctx(tmp_path)
    for bad_val in (float("nan"), float("inf"), float("-inf"), True, False, -0.5, 1.5):
        with pytest.raises(VppError) as exc_rec:
            list(
                enforce_batch_ingestion_gates(
                    ctx,
                    [[{"fidelity_tier": "full", "degraded_input": False, "ingestion_confidence": bad_val}]],
                    min_ingestion_confidence=0.5,
                )
            )
        assert exc_rec.value.exit_code == 1

    # 4. enforce_batch_ingestion_gates fails closed on hostile threshold itself (even with empty batches)
    for bad_thresh in (float("nan"), float("inf"), float("-inf"), True, False, -0.1, 1.1, "nan"):
        with pytest.raises(VppError) as exc_thr:
            enforce_batch_ingestion_gates(ctx, [], min_ingestion_confidence=bad_thresh)  # type: ignore[arg-type]
        assert exc_thr.value.exit_code == 1

    # 5. normalize_input rejects both hostile finding confidence and hostile threshold
    scan_file = tmp_path / "sample.xml"
    scan_file.write_text("<scan/>", encoding="utf-8")

    class _ValidationStub:
        def __init__(self, _ctx: Any, path: Path, **_kw: Any) -> None:
            self._path = path

        def validate(self) -> Path:
            return self._path

    class _FakeParser:
        def __init__(self, _ctx: Any, _path: Path) -> None:
            pass

        def parse(self) -> ScanResult:
            return ScanResult(
                scan_metadata=ScanMetaData(
                    source="fake",
                    scan_date=now_dt,
                    asset_count=1,
                    vulnerability_count=1,
                ),
                assets=[
                    Asset(
                        hostname="host-a",
                        ip_address="10.0.0.2",
                        findings=[
                            Finding(
                                finding_id="fid-nan",
                                vuln_id="f-nan",
                                title="NaN conf",
                                description="desc",
                                severity="high",
                                cves=[],
                                ingestion_confidence=float("nan"),
                            )
                        ],
                    )
                ],
            )

    class _FakeDetector:
        def select(self, _ctx: Any, _path: Path) -> Any:
            return SimpleNamespace(parser_cls=_FakeParser)

    monkeypatch.setattr(norm_mod, "FileInputValidator", _ValidationStub)
    monkeypatch.setattr(norm_mod, "validate_scan_result_schema", lambda _sr: None)

    for bad_thresh in (float("nan"), float("inf"), float("-inf"), True, False, -0.2, 1.2):
        with pytest.raises(VppError) as exc_norm_thr:
            normalize_input(
                ctx,
                _FakeDetector(),
                scan_file,
                allow_large=False,
                min_ingestion_confidence=bad_thresh,  # type: ignore[arg-type]
            )
        assert exc_norm_thr.value.exit_code == 1

    with pytest.raises(VppError) as exc_norm_conf:
        normalize_input(
            ctx,
            _FakeDetector(),
            scan_file,
            allow_large=False,
            min_ingestion_confidence=0.5,
        )
    assert exc_norm_conf.value.exit_code == 1


# ---------------------------------------------------------------------------
# R2A-006: CLI rejects empty and whitespace-only --ghsa / --osv / --nvd flags
# ---------------------------------------------------------------------------


def test_cli_rejects_empty_and_whitespace_ghsa_flag(tmp_path: Path) -> None:
    scan_file = tmp_path / "scan.json"
    scan_file.write_text("{}", encoding="utf-8")
    ghsa_file = tmp_path / "ghsa.json"
    ghsa_file.write_text("[]", encoding="utf-8")

    # Preserve omitted -> None, bare --ghsa -> "online", literal "online" -> "online", valid path -> Path
    assert get_args(["scan", str(scan_file)]).ghsa is None
    assert get_args(["scan", str(scan_file), "--ghsa"]).ghsa == "online"
    assert get_args(["scan", str(scan_file), "--ghsa", "online"]).ghsa == "online"
    assert get_args(["scan", str(scan_file), "--ghsa", "ONLINE"]).ghsa == "online"
    assert get_args(["scan", str(scan_file), "--ghsa", str(ghsa_file)]).ghsa == ghsa_file

    bad_argvs = [
        ["scan", str(scan_file), "--ghsa", ""],
        ["scan", str(scan_file), "--ghsa="],
        ["scan", str(scan_file), "--ghsa", "   "],
        ["scan", str(scan_file), "--ghsa=   "],
        ["scan", str(scan_file), "--osv", ""],
        ["scan", str(scan_file), "--osv", "   "],
        ["scan", str(scan_file), "--nvd", ""],
        ["scan", str(scan_file), "--nvd-source", "   "],
        ["intel", "sync", "--feed", "ghsa", "--ghsa", ""],
        ["intel", "sync", "--feed", "ghsa", "--ghsa", "   "],
        ["intel", "sync", "--feed", "osv", "--osv", ""],
        ["intel", "sync", "--feed", "osv", "--osv", "   "],
        ["intel", "sync", "--feed", "nvd", "--nvd", ""],
        ["intel", "sync", "--feed", "nvd", "--nvd", "   "],
    ]
    for argv in bad_argvs:
        with pytest.raises(SystemExit) as exc:
            get_args(argv)
        assert exc.value.code == 2, f"Expected exit 2 for argv={argv!r}, got {exc.value.code!r}"

    # Defense-in-depth in commands.py when called directly bypassing argparse
    with pytest.raises(VppError) as exc_cmd:
        cmd_mod.run_intel_command(
            SimpleNamespace(
                command="intel",
                action="sync",
                feed="ghsa",
                ghsa="   ",
                osv=None,
                nvd_source=None,
                no_nvd=True,
                portable=True,
                debug_path_policy=False,
                allow_regen=False,
                refresh=False,
            )
        )
    assert exc_cmd.value.exit_code == 2


# ---------------------------------------------------------------------------
# R2A-007: Read-only subcommand fallback & --debug-path-policy without masking symlinks/corrupt YAML
# ---------------------------------------------------------------------------


def test_bootstrap_readonly_subcommands_and_debug_policy_preserve_symlink_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VULNPARSE_PIN_PORTABLE", raising=False)

    # 1. --debug-path-policy short-circuits BEFORE any filesystem writes
    dbg_root = tmp_path / "debug_no_writes"
    dbg_paths = _isolated_app_paths(dbg_root)

    def _forbid_fs(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Filesystem write helper must not be invoked during --debug-path-policy")

    with monkeypatch.context() as mp:
        mp.setattr(ConfigSource, "ensure_files", staticmethod(_forbid_fs))
        mp.setattr(bootstrap_mod, "LoggerWrapper", _forbid_fs)
        mp.setattr(FeedCacheManager, "from_ctx", classmethod(_forbid_fs))
        dbg_state = initialize_runtime(
            SimpleNamespace(command="scan", debug_path_policy=True, portable=True, log_level="INFO"),
            quiet_banner=True,
            paths_override=dbg_paths,
        )
    assert dbg_state.debug_path_policy_only is True
    assert isinstance(dbg_state.logger, _StderrOnlyLogger)
    assert not dbg_root.exists()

    # CLI verify and demo --debug-path-policy also perform zero writes in XDG_DATA_HOME
    xdg_ro = tmp_path / "xdg_debug_ro"
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_ro))
    assert cli_main(["verify", "--debug-path-policy"]) == 0
    assert cli_main(["demo", "--debug-path-policy"]) == 0
    assert not xdg_ro.exists()

    # 2. Read-only subcommands fall back cleanly to packaged defaults + stderr logging on EROFS/EACCES
    def _raise_erofs(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError(errno.EROFS, "Read-only file system")

    readonly_specs = [
        ("export", None),
        ("diff", None),
        ("simulate", None),
        ("verify", None),
        ("assets", "audit"),
        ("intel", "status"),
        ("ml", "status"),
    ]
    for cmd, action in readonly_specs:
        ro_paths = _isolated_app_paths(tmp_path / f"ro_{cmd}_{action or 'default'}")
        with monkeypatch.context() as mp:
            mp.setattr(ConfigSource, "ensure_files", staticmethod(_raise_erofs))
            mp.setattr(bootstrap_mod, "LoggerWrapper", _raise_erofs)
            mp.setattr(FeedCacheManager, "from_ctx", classmethod(_raise_erofs))
            ro_args = SimpleNamespace(
                command=cmd,
                action=action,
                portable=True,
                log_level="INFO",
                log_file="vulnparse_pin.log",
                no_nvd=True,
                _suppress_nvd_warning=True,
                debug_path_policy=False,
            )
            state = initialize_runtime(ro_args, quiet_banner=True, paths_override=ro_paths)
        assert state.config_bundle is not None
        assert state.cfg_yaml.get("version") == "v2"
        assert isinstance(state.logger, _StderrOnlyLogger)
        assert not ro_paths.base_dir.exists()

    # Real POSIX 0o500 check when running as non-root
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
        chmod_root = tmp_path / "posix_ro_root"
        chmod_root.mkdir(mode=0o700)
        os.chmod(chmod_root, 0o500)
        try:
            chmod_paths = _isolated_app_paths(chmod_root / "sub")
            state_ro = initialize_runtime(
                SimpleNamespace(
                    command="export",
                    portable=True,
                    log_level="INFO",
                    log_file="vulnparse_pin.log",
                    no_nvd=True,
                    _suppress_nvd_warning=True,
                    debug_path_policy=False,
                ),
                quiet_banner=True,
                paths_override=chmod_paths,
            )
            assert state_ro.config_bundle is not None
            assert isinstance(state_ro.logger, _StderrOnlyLogger)
        finally:
            os.chmod(chmod_root, 0o700)

    # 3. Write subcommands keep strict fail-closed write behavior on EROFS/PermissionError
    write_specs = [
        ("scan", None),
        ("defer", None),
        ("intel", "sync"),
        ("ml", "train"),
        ("assets", "compile"),
    ]
    for cmd, action in write_specs:
        wr_paths = _isolated_app_paths(tmp_path / f"wr_{cmd}_{action or 'default'}")
        with monkeypatch.context() as mp:
            mp.setattr(ConfigSource, "ensure_files", staticmethod(_raise_erofs))
            with pytest.raises(OSError) as exc_wr:
                initialize_runtime(
                    SimpleNamespace(
                        command=cmd,
                        action=action,
                        portable=True,
                        log_level="INFO",
                        log_file="vulnparse_pin.log",
                        no_nvd=True,
                        _suppress_nvd_warning=True,
                        debug_path_policy=False,
                    ),
                    quiet_banner=True,
                    paths_override=wr_paths,
                )
            assert exc_wr.value.errno == errno.EROFS

    # 4. Symlink config_dir, symlink config.yaml, symlink log_dir, and corrupt YAML are NEVER masked
    # 4a. Symlink config_dir
    sym_cfg_root = tmp_path / "sym_cfg_root"
    sym_cfg_root.mkdir()
    real_dir = tmp_path / "real_target_dir"
    real_dir.mkdir()
    (sym_cfg_root / "config").symlink_to(real_dir)
    sym_cfg_paths = _isolated_app_paths(sym_cfg_root)
    with pytest.raises((ValueError, FilePathError)):
        initialize_runtime(
            SimpleNamespace(command="export", portable=True, log_level="INFO", no_nvd=True, _suppress_nvd_warning=True),
            quiet_banner=True,
            paths_override=sym_cfg_paths,
        )

    # 4b. Symlink config.yaml even when ensure_files fails with EROFS
    sym_file_root = tmp_path / "sym_file_root"
    sym_file_paths = _isolated_app_paths(sym_file_root)
    sym_file_paths.config_dir.mkdir(parents=True)
    real_yaml = tmp_path / "outside.yaml"
    real_yaml.write_text("version: v2\n", encoding="utf-8")
    sym_file_paths.config_path_yaml().symlink_to(real_yaml)
    with monkeypatch.context() as mp:
        mp.setattr(ConfigSource, "ensure_files", staticmethod(_raise_erofs))
        mp.setattr(bootstrap_mod, "LoggerWrapper", _raise_erofs)
        with pytest.raises((ValueError, FilePathError)):
            initialize_runtime(
                SimpleNamespace(command="export", portable=True, log_level="INFO", no_nvd=True, _suppress_nvd_warning=True),
                quiet_banner=True,
                paths_override=sym_file_paths,
            )

    # 4c. Symlink log_dir even when ensure_files fails with EROFS
    sym_log_root = tmp_path / "sym_log_root"
    sym_log_root.mkdir()
    (sym_log_root / "logs").symlink_to(real_dir)
    sym_log_paths = _isolated_app_paths(sym_log_root)
    with monkeypatch.context() as mp:
        mp.setattr(ConfigSource, "ensure_files", staticmethod(_raise_erofs))
        with pytest.raises((ValueError, FilePathError)):
            initialize_runtime(
                SimpleNamespace(command="export", portable=True, log_level="INFO", no_nvd=True, _suppress_nvd_warning=True),
                quiet_banner=True,
                paths_override=sym_log_paths,
            )

    # 4d. Corrupt config.yaml even when ensure_files fails with EROFS
    corrupt_root = tmp_path / "corrupt_yaml_root"
    corrupt_paths = _isolated_app_paths(corrupt_root)
    corrupt_paths.config_dir.mkdir(parents=True)
    corrupt_paths.config_path_yaml().write_text("version: [unterminated\n", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(ConfigSource, "ensure_files", staticmethod(_raise_erofs))
        mp.setattr(bootstrap_mod, "LoggerWrapper", _raise_erofs)
        with pytest.raises(RuntimeError, match="yaml"):
            initialize_runtime(
                SimpleNamespace(command="export", portable=True, log_level="INFO", no_nvd=True, _suppress_nvd_warning=True),
                quiet_banner=True,
                paths_override=corrupt_paths,
            )


# ---------------------------------------------------------------------------
# R2A-009: PFH.open_for_read rejects 'x' mode; None paths fail closed without touching CWD
# ---------------------------------------------------------------------------


def test_pfh_open_for_read_rejects_x_mode_and_none_paths_never_touch_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cwd_dir = tmp_path / "clean_cwd"
    cwd_dir.mkdir()
    monkeypatch.chdir(cwd_dir)

    read_target = tmp_path / "readable.txt"
    read_target.write_text("hello", encoding="utf-8")

    pfh = PermFileHandler(
        logger=_null_logger("test.r2.pfh_xmode"),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
    )

    for bad_mode in ("x", "xb", "xt", "x+", "rx", "w", "wb", "a", "ab", "r+", "rb+"):
        with pytest.raises(ValueError):
            pfh.open_for_read(cwd_dir / f"should_not_create_{bad_mode.replace('+', 'p')}.txt", mode=bad_mode)

    # Valid read modes continue working
    with pfh.open_for_read(read_target, mode="r") as fh:
        assert fh.read() == "hello"
    with pfh.open_for_read(read_target, mode="rb") as fh_b:
        assert fh_b.read() == b"hello"

    # None path rejected with ValueError before str(path)/Path(path) across all 4 helpers
    with pytest.raises(ValueError, match="None"):
        with acquire_decisions_lock(None):  # type: ignore[arg-type]
            pass

    with pytest.raises(ValueError, match="None"):
        with locked_yaml_file(None):  # type: ignore[arg-type]
            pass

    with pytest.raises(ValueError, match="None"):
        atomic_write_yaml_bytes(None, b"version: v2\n")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="None"):
        _read_bytes_safe(None)  # type: ignore[arg-type]

    # CWD must remain completely untouched (no "None" or ".None.lock" files!)
    assert list(cwd_dir.iterdir()) == []


# ---------------------------------------------------------------------------
# R2C-009: packaging/generate_cli_assets.py _is_path_option precision & feed flags
# ---------------------------------------------------------------------------


def test_generate_cli_assets_is_path_option_precision_and_feed_flags() -> None:
    pkg_dir = str(REPO_ROOT / "packaging")
    if pkg_dir not in sys.path:
        sys.path.insert(0, pkg_dir)
    import generate_cli_assets as gca

    def _check_opt(option_strings: List[str], *, metavar: str = "VALUE") -> tuple[bool, bool]:
        dummy_parser = argparse.ArgumentParser()
        action = dummy_parser.add_argument(*option_strings, default=None, metavar=metavar)
        return gca._is_path_option(action, metavar)

    # Non-path mode flags must return False
    for non_path_opt in ("--file-mode", "--dir-mode", "--overlay-mode", "--runmanifest-mode"):
        is_path, is_dir = _check_opt([non_path_opt], metavar="MODE")
        assert is_path is False and is_dir is False, f"{non_path_opt} must not be classified as a path option"

    # File / feed / output flags must return True (is_dir=False)
    for file_opt in (
        "--file",
        "--kev-feed",
        "--kev",
        "--epss-feed",
        "--epss",
        "--verify-runmanifest",
        "--output",
        "--output-json",
        "--output-csv",
        "--output-md",
        "--output-md-technical",
        "--output-dossier",
        "--output-html",
        "--output-runmanifest",
        "--output-pr-comment",
        "--output-all",
    ):
        is_path, is_dir = _check_opt([file_opt], metavar="ARG")
        assert is_path is True and is_dir is False, f"{file_opt} must be classified as a file path option"

    # Directory flags must return (True, True)
    for dir_opt in ("--output-dir", "--template-dir", "--model-dir", "--workspace-root"):
        is_path, is_dir = _check_opt([dir_opt], metavar="ARG")
        assert is_path is True and is_dir is True, f"{dir_opt} must be classified as a directory option"

    # Verify against the real CLI parser specs too
    parser, _subs = build_parser()
    spec = gca.extract_cli_spec(parser, version="2.1.2")
    sub_map = {sc.name: sc for sc in spec.subcommands}
    scan_opts = {opt: ospec for ospec in sub_map["scan"].options for opt in ospec.option_strings}
    assert scan_opts["--file-mode"].is_path is False
    assert scan_opts["--dir-mode"].is_path is False
    assert scan_opts["--overlay-mode"].is_path is False
    assert scan_opts["--runmanifest-mode"].is_path is False
    assert scan_opts["--file"].is_path is True
    assert scan_opts["--kev-feed"].is_path is True
    assert scan_opts["--kev"].is_path is True
    assert scan_opts["--epss-feed"].is_path is True
    assert scan_opts["--epss"].is_path is True
    assert scan_opts["--output-csv"].is_path is True
    assert scan_opts["--output-runmanifest"].is_path is True
