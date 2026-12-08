# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 2 v2.1.2 4-pillar unit & adversarial tests (P2-WU2: F-011, F-012, F-022, F-025, F-026, F-030 CLI)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import MagicMock, Mock

import pytest

from vulnparse_pin.app.bootstrap import initialize_runtime
from vulnparse_pin.app.io_resolution import (
    has_url_scheme,
    is_http_url,
    resolve_io_paths_and_modes,
    validate_feed_override_url_policy,
)
from vulnparse_pin.app.output import (
    _json_payload_for_output,
    export_v2_outputs,
    run_output_and_summary,
)
from vulnparse_pin.cli import args as args_mod
from vulnparse_pin.cli import commands as cmd_mod
from vulnparse_pin.cli.args import build_parser, get_args
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher
from vulnparse_pin.core.classes.dataclass import (
    Asset,
    FeedCachePolicy,
    FeedSpec,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
    TriageConfig,
    WebhookEndpointConfig,
    WebhookRuntimeConfig,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import DerivedContext, DerivedPassResult, PassMeta
from vulnparse_pin.core.passes.types import ScoredFinding
from vulnparse_pin.core.passes.TopN.topn_pass import RankedAssetRef, RankedFindingRef
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.parsers.base_parser import is_ip_address, normalize_cvss_vector
from vulnparse_pin.parsers.nessusXML_parser import (
    _is_ip as nessus_xml_is_ip,
    _normalize_cvss_vector as nessus_xml_norm_cvss,
)
from vulnparse_pin.parsers.nessus_csv_parser import (
    _is_ip as nessus_csv_is_ip,
    _normalize_cvss_vector as nessus_csv_norm_cvss,
)
from vulnparse_pin.parsers.nessus_parser import NessusParser
from vulnparse_pin.parsers.nmap_parser import (
    _is_ip as nmap_is_ip,
    _normalize_cvss_vector as nmap_norm_cvss,
)
from vulnparse_pin.parsers.nuclei_jsonl_parser import (
    _is_ip as nuclei_is_ip,
    _normalize_cvss_vector as nuclei_norm_cvss,
)
from vulnparse_pin.parsers.openvasXML_parser import (
    _is_ip as openvas_xml_is_ip,
    _normalize_cvss_vector as openvas_xml_norm_cvss,
)
from vulnparse_pin.parsers.openvas_parser import OpenVASParser
from vulnparse_pin.parsers.qualys_csv_parser import (
    _is_ip as qualys_csv_is_ip,
    _normalize_cvss_vector as qualys_csv_norm_cvss,
)
from vulnparse_pin.parsers.qualys_parser import (
    _is_ip as qualys_xml_is_ip,
    _normalize_cvss_vector as qualys_xml_norm_cvss,
)
from vulnparse_pin.parsers.sarif_parser import (
    _is_ip as sarif_is_ip,
    _normalize_cvss_vector as sarif_norm_cvss,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    ingest_normalized_batches,
    upsert_scores,
    upsert_triage_decisions,
)
from vulnparse_pin.utils.csv_exporter import export_duckdb_csv, export_to_csv
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.markdown_report import (
    _generate_executive_report,
    _generate_technical_report,
    _resolve_derived_pass,
    generate_markdown_report,
)
from vulnparse_pin.utils.normalizer import coerce_list
from vulnparse_pin.utils.runmanifest import verify_runmanifest_file
from vulnparse_pin.utils.triage_priority_helper import determine_triage_priority
from vulnparse_pin.utils.webhook_delivery import emit_configured_webhooks


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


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


def _make_pfh_ctx(
    tmp_path: Path,
    *,
    webhook_cfg: WebhookRuntimeConfig | None = None,
    forbid_symlinks_read: bool = True,
    db: Any = None,
    run_id: str | None = None,
) -> tuple[RunContext, SimpleNamespace]:
    paths = _isolated_app_paths(tmp_path / "app")
    paths.ensure_dirs()
    (paths.config_dir / "config.yaml").write_text("summary: {}\n", encoding="utf-8")
    (paths.config_dir / "scoring.json").write_text("{}\n", encoding="utf-8")
    (paths.config_dir / "tn_triage.json").write_text("{}\n", encoding="utf-8")
    logger = LoggerWrapper(log_file=str(paths.log_dir / "test.log"))
    pfh = PermFileHandler(
        logger=logger,
        root_dir=tmp_path,
        allowed_roots=[paths.config_dir, paths.cache_dir, paths.log_dir, paths.output_dir, tmp_path],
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
        nvd_feeds_dir=paths.nvd_feeds_dir,
        pfh=pfh,
        logger=logger,
        specs=specs,
        policy=policy,
    )
    services = Services(
        feed_cache=fc,
        ledger=LedgerService(),
        webhook_config=webhook_cfg or WebhookRuntimeConfig(enabled=False),
    )
    ctx = RunContext(paths=paths, pfh=pfh, logger=logger, services=services, db=db, run_id=run_id)
    runtime = SimpleNamespace(paths=paths, pfh=pfh, ctx=ctx, logger=logger, feed_cache=fc)
    return ctx, runtime


def _make_v3_scan(
    *,
    include_topn_v3: bool = True,
    include_aci_v3: bool = True,
    summary_version: str = "1.0",
) -> ScanResult:
    finding = Finding(
        finding_id="finding-v3-1",
        vuln_id="plugin-v3-1",
        title="Remote Code Execution in Exposed API",
        description="Remote code execution via unauthenticated endpoint",
        severity="Critical",
        cves=["CVE-2026-9001"],
        cvss_score=9.8,
        epss_score=0.91,
        exploit_available=True,
        cisa_kev=True,
        affected_port=443,
        protocol="tcp",
        asset_id="asset-v3-1",
    )
    asset = Asset(
        hostname="api-edge-01",
        ip_address="203.0.113.10",
        asset_id="asset-v3-1",
        findings=[finding],
    )
    derived = DerivedContext()
    ts = "2026-06-01T00:00:00Z"
    derived = derived.put(
        DerivedPassResult(
            meta=PassMeta(name="Scoring", version="3.0", created_at_utc=ts),
            data={
                "scored_findings": {
                    "finding-v3-1": ScoredFinding(
                        finding_id="finding-v3-1",
                        asset_id="asset-v3-1",
                        raw_score=11.8,
                        operational_score=9.6,
                        risk_band="Critical",
                        reason="cve_threat",
                        score_trace={"scoring_track": "cve_threat", "primary_cve": "CVE-2026-9001"},
                    )
                },
                "asset_criticality": {"asset-v3-1": "Critical"},
            },
        )
    )
    if include_topn_v3:
        derived = derived.put(
            DerivedPassResult(
                meta=PassMeta(name="TopN", version="3.0", created_at_utc=ts),
                data={
                    "rank_basis": "operational",
                    "assets": [
                        {
                            "asset_id": "asset-v3-1",
                            "rank": 1,
                            "score": 9.6,
                            "score_basis": "operational",
                            "inference": {
                                "externally_facing_inferred": True,
                                "public_service_ports_inferred": True,
                                "confidence": "high",
                            },
                        }
                    ],
                    "findings_by_asset": {
                        "asset-v3-1": [
                            {
                                "finding_id": "finding-v3-1",
                                "asset_id": "asset-v3-1",
                                "rank": 1,
                                # Intentionally omit score/risk_band to prove Scoring@3.0 fallback works
                            }
                        ]
                    },
                    "global_top_findings": [
                        {
                            "finding_id": "finding-v3-1",
                            "asset_id": "asset-v3-1",
                            "port": 443,
                            "proto": "tcp",
                        }
                    ],
                },
            )
        )
    if include_aci_v3:
        derived = derived.put(
            DerivedPassResult(
                meta=PassMeta(name="ACI", version="3.0", created_at_utc=ts),
                data={
                    "metrics": {
                        "total_findings": 1,
                        "inferred_findings": 1,
                        "coverage_ratio": 1.0,
                        "uplifted_findings": 1,
                        "capabilities_detected": {"remote_execution": 1},
                        "chain_candidates_detected": {"chain_rce_edge": 1},
                        "confidence_buckets": {"low": 0, "medium": 0, "high": 1},
                    },
                    "finding_semantics": {
                        "finding-v3-1": {
                            "capabilities": ["remote_execution"],
                            "chain_candidates": ["chain_rce_edge"],
                            "confidence": 0.94,
                        }
                    },
                },
            )
        )

    if summary_version == "1.0":
        summary_obj = SimpleNamespace(
            overview={
                "total_assets": 1,
                "total_findings": 1,
                "scored_findings": 1,
                "average_asset_risk": 9.6,
                "exploitable_findings": 1,
                "kev_listed_findings": 1,
                "scan_timestamp": ts,
            },
            risk_distribution={
                "by_risk_band": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
                "total_scored": 1,
            },
            top_risks=[
                {
                    "cve": "CVE-2026-9001",
                    "finding_risk_score": 11.8,
                    "risk_band": "Critical",
                    "exploit_available": True,
                    "kev_listed": True,
                    "epss_score": 0.91,
                    "cvss_base_score": 9.8,
                    "occurrence_count": 1,
                }
            ],
            remediation_priorities={
                "immediate_action": 1,
                "high_priority": 0,
                "medium_priority": 0,
                "immediate_cves": ["CVE-2026-9001"],
            },
            asset_summary={
                "total_assets": 1,
                "assets": [
                    {
                        "asset_id": "asset-v3-1",
                        "ip": "203.0.113.10",
                        "hostname": "api-edge-01",
                        "criticality": "Critical",
                        "total_findings": 1,
                        "risk_score": 9.6,
                        "critical_findings": 1,
                        "high_findings": 0,
                        "top_cve": "CVE-2026-9001",
                    }
                ],
            },
            finding_summary={
                "by_severity": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
                "total": 1,
            },
            enrichment_metrics={
                "total_findings": 1,
                "total_cves": 1,
                "enriched_findings": 1,
                "enrichment_coverage": 1.0,
            },
        )
        derived = derived.put(
            DerivedPassResult(meta=PassMeta(name="Summary", version="1.0", created_at_utc=ts), data=summary_obj)
        )
    elif summary_version == "2.0":
        derived = derived.put(
            DerivedPassResult(
                meta=PassMeta(name="Summary", version="2.0", created_at_utc=ts),
                data={
                    "overview": {
                        "total_assets": 1,
                        "total_findings": 1,
                        "scored_findings": 1,
                        "avg_operational_score": 9.6,
                    },
                    "asset_summary": {"total_assets": 1},
                    "finding_summary": {"total_findings": 1},
                    "risk_distribution": {"by_risk_band": {"Critical": 1}},
                    "top_risks": [
                        {
                            "finding_id": "finding-v3-1",
                            "asset_id": "asset-v3-1",
                            "operational_score": 9.6,
                            "raw_risk_score": 11.8,
                            "risk_band": "Critical",
                        }
                    ],
                    "enrichment_metrics": {},
                    "remediation_priorities": {"immediate_action": 1, "high_priority": 0},
                },
            )
        )

    return ScanResult(
        scan_metadata=ScanMetaData(
            source="nessus",
            scan_date=datetime(2026, 6, 1, tzinfo=timezone.utc),
            asset_count=1,
            vulnerability_count=1,
            source_file="v3_scan.nessus",
        ),
        assets=[asset],
        derived=derived,
    )


def _sample_record(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "ip_address": "10.20.0.10",
        "hostname": "edge-01.corp.local",
        "target_uri": None,
        "image_or_repo": None,
        "os": "Ubuntu 24.04",
        "asset_metadata": {"credentialed": True, "open_ports": [443]},
        "source_format": "nessus-xml",
        "scanner_sig": "nessus:9001",
        "title": "Critical Exposed RCE",
        "description": "Remote code execution vulnerability",
        "solution": "Upgrade component",
        "plugin_output": "Detected vulnerable version",
        "severity": "Critical",
        "cves": ["CVE-2026-0001"],
        "cwes": ["CWE-94"],
        "ghsa_ids": [],
        "affected_port": 443,
        "protocol": "tcp",
        "service_name": "https",
        "location_uri": None,
        "line_number": None,
        "package_purl": None,
        "scanner_cvss_score": 9.8,
        "scanner_cvss_vector": None,
        "detection_mode": "credentialed_host",
        "fidelity_tier": "high",
        "ingestion_confidence": 0.95,
        "missing_fields": [],
        "degraded_input": False,
        "references": [],
        "tags": [],
        "exploit_evidence": True,
        "raw_evidence_excerpt": "vulnerable",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# F-011: --allow-symlinks-read help default & --overlay-mode sentinel gate
# ---------------------------------------------------------------------------


def test_cli_allow_symlinks_read_help_and_overlay_mode_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pillar 1 (Erg) + Pillar 4 (Adv): accurate help text & symmetric --overlay-mode rejection."""
    _, subparsers = build_parser()
    for cmd_name in ("scan", "ui", "verify", "export"):
        help_text = subparsers[cmd_name].format_help()
        assert "--allow-symlinks-read" in help_text
        # Locate the option description block (rindex skips the usage: synopsis at top)
        idx = help_text.rindex("--allow-symlinks-read")
        snippet = " ".join(help_text[idx : idx + 220].split())
        assert "(default: disabled)" in snippet
        assert "(default: True)" not in snippet

        # Also verify --forbid-symlinks-read has no duplicate "(default: ...)" suffix
        forbid_idx = help_text.rindex("--forbid-symlinks-read")
        forbid_snip = " ".join(help_text[forbid_idx : forbid_idx + 220].split())
        assert "(default: enabled)" in forbid_snip
        assert forbid_snip.count("(default:") == 1

    scan_help = subparsers["scan"].format_help()
    ov_idx = scan_help.rindex("--overlay-mode")
    ov_snip = " ".join(scan_help[ov_idx : ov_idx + 180].split())
    assert "(default: flatten)" in ov_snip
    assert "(default: None)" not in ov_snip

    scan_file = tmp_path / "sample.xml"
    scan_file.write_text("<report/>", encoding="utf-8")

    # 1. Default scan without --overlay-mode normalizes overlay_mode to "flatten"
    parsed_default = get_args(["scan", str(scan_file)])
    assert parsed_default.presentation is False
    assert parsed_default.overlay_mode == "flatten"

    # 2. Explicit --overlay-mode flatten WITHOUT --presentation MUST fail closed (exit 2)
    with pytest.raises(SystemExit) as exc_flat:
        get_args(["scan", str(scan_file), "--overlay-mode", "flatten"])
    assert exc_flat.value.code == 2
    assert "--overlay-mode requires --presentation" in capsys.readouterr().err

    # 3. Explicit --overlay-mode namespace WITHOUT --presentation MUST fail closed (exit 2)
    with pytest.raises(SystemExit) as exc_ns:
        get_args(["scan", str(scan_file), "--overlay-mode", "namespace"])
    assert exc_ns.value.code == 2
    assert "--overlay-mode requires --presentation" in capsys.readouterr().err

    # 4. With --presentation, both flatten and namespace (and omitted default) succeed
    parsed_pres_default = get_args(["scan", str(scan_file), "--presentation"])
    assert parsed_pres_default.presentation is True
    assert parsed_pres_default.overlay_mode == "flatten"

    parsed_pres_flat = get_args(["scan", str(scan_file), "--presentation", "--overlay-mode", "flatten"])
    assert parsed_pres_flat.overlay_mode == "flatten"

    parsed_pres_ns = get_args(["scan", str(scan_file), "--presentation", "--overlay-mode", "namespace"])
    assert parsed_pres_ns.overlay_mode == "namespace"

    # 5. export subcommand keeps default="namespace" unaffected
    parsed_exp = get_args(["export", "--format", "json"])
    assert parsed_exp.overlay_mode == "namespace"


# ---------------------------------------------------------------------------
# F-012: Feed URL policy unification, single ensure_dirs, RunManifest auth before webhook
# ---------------------------------------------------------------------------


def test_bootstrap_initialize_runtime_calls_ensure_dirs_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pillar 2 (Ops): initialize_runtime deduplicates paths.ensure_dirs() to exactly 1 invocation."""
    paths = _isolated_app_paths(tmp_path / "boot_once")
    call_count = {"n": 0}
    orig_ensure_dirs = paths.ensure_dirs

    def _counting_ensure_dirs() -> None:
        call_count["n"] += 1
        orig_ensure_dirs()

    monkeypatch.setattr(paths, "ensure_dirs", _counting_ensure_dirs)
    args = SimpleNamespace(
        portable=True,
        log_level="INFO",
        log_file="boot_test.log",
        no_nvd=True,
        _suppress_nvd_warning=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_root_read=False,
        enforce_root_write=True,
        file_mode=0o600,
        dir_mode=0o700,
        debug_path_policy=False,
        runmanifest_mode="compact",
        nmap_ctx=None,
        ghsa=None,
        webhook_endpoint=None,
        webhook_oal_filter=None,
    )
    state = initialize_runtime(args, quiet_banner=True, paths_override=paths)
    assert call_count["n"] == 1
    assert state.cfg_yaml_path.is_file()
    assert state.cfg_score_path.is_file()
    assert state.cfg_topn_path.is_file()


def test_unified_feed_override_url_policy_v1_and_v2_parity(tmp_path: Path) -> None:
    """Pillar 3 (Bnd) + Pillar 4 (Adv): v1 io_resolution & v2 commands enforce identical feed URL policy."""
    ctx, runtime = _make_pfh_ctx(tmp_path)
    scan_file = tmp_path / "scan.json"
    scan_file.write_text("{}", encoding="utf-8")
    local_kev = tmp_path / "kev.json"
    local_kev.write_text("{}", encoding="utf-8")

    # Direct helper checks (including Windows-style drive path vs URL schemes)
    assert is_http_url("https://example.org/kev.json") is True
    assert has_url_scheme("ftp://example.org/kev.json") is True
    assert has_url_scheme("file:///etc/passwd") is True
    assert has_url_scheme("C:\\feeds\\kev.json") is False
    assert validate_feed_override_url_policy(
        "  HTTPS://example.org/kev.json  ",
        eff_mode="online",
        feed_name="KEV",
        source_flag="--kev-source",
        feed_flag="--kev-feed",
    ) == ("HTTPS://example.org/kev.json", True)

    # Hostile URL / mode combinations rejected identically in v1 (ValueError) and v2 (VppError exit 2)
    hostile_cases = [
        ("offline", "https://example.org/kev.json"),
        ("offline", "http://example.org/kev.json"),
        ("offline", "ftp://example.org/kev.json"),
        ("offline", "file:///etc/passwd"),
        ("online", "http://example.org/kev.json"),
        ("online", "ftp://example.org/kev.json"),
        ("online", "file:///etc/passwd"),
        ("online", "https:malformed.example"),
        ("online", "https://"),
        ("online", "   "),
        ("offline", ""),
    ]
    for mode, bad_val in hostile_cases:
        with pytest.raises(ValueError):
            validate_feed_override_url_policy(
                bad_val,
                eff_mode=mode,
                feed_name="KEV",
                source_flag="--kev-source",
                feed_flag="--kev-feed",
            )
        with pytest.raises(VppError) as v2_exc:
            cmd_mod._resolve_feed_override_source(
                ctx,
                bad_val,
                eff_mode=mode,
                feed_name="KEV",
                flag_name="--kev-feed",
            )
        assert v2_exc.value.exit_code == 2

        v1_args = SimpleNamespace(
            file=scan_file,
            output=None,
            output_csv=None,
            output_md=None,
            output_md_technical=None,
            output_runmanifest=None,
            no_csv_sanitize=False,
            no_exploit=True,
            no_kev=False,
            kev_source=mode,
            kev_feed=bad_val,
            no_epss=True,
            epss_source="online",
            epss_feed=None,
            offline=(mode == "offline"),
        )
        with pytest.raises(ValueError):
            resolve_io_paths_and_modes(
                v1_args, runtime, kev_feed="https://default/kev.json", epss_feed="https://default/epss.csv.gz"
            )

    # Valid local file override succeeds in both v1 and v2
    assert cmd_mod._resolve_feed_override_source(
        ctx, str(local_kev), eff_mode="offline", feed_name="KEV", flag_name="--kev-feed"
    ) == str(local_kev.resolve())
    v1_ok_args = SimpleNamespace(
        file=scan_file,
        output=None,
        output_csv=None,
        output_md=None,
        output_md_technical=None,
        output_runmanifest=None,
        no_csv_sanitize=False,
        no_exploit=True,
        no_kev=False,
        kev_source="online",
        kev_feed=str(local_kev),
        no_epss=True,
        epss_source="online",
        epss_feed=None,
        offline=False,
    )
    resolved_io = resolve_io_paths_and_modes(
        v1_ok_args, runtime, kev_feed="https://default/kev.json", epss_feed="https://default/epss.csv.gz"
    )
    assert resolved_io.kev_source == local_kev.resolve()


def test_webhook_fires_only_after_authorized_runmanifest_v1_and_v2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pillar 3 (Bnd) + Pillar 4 (Adv): Symlink/dir RunManifest blocks webhook POST in both v1 & v2; valid path captures webhook ledger events."""
    monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "test-hmac-secret-key")
    webhook_cfg = WebhookRuntimeConfig(
        enabled=True,
        endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/vpp", enabled=True, oal_filter="all"),),
    )

    post_calls: List[str] = []

    class _FakeResp:
        status_code = 202
        url = "https://hooks.example.org/vpp"

        def raise_for_status(self) -> None:
            return None

    def _spy_post(url, *args, **kwargs):
        post_calls.append(str(url))
        return _FakeResp()

    monkeypatch.setattr("vulnparse_pin.utils.webhook_delivery.requests.post", _spy_post)
    monkeypatch.setattr("vulnparse_pin.utils.webhook_delivery.validate_webhook_resolved_dns", lambda *a, **k: ["93.184.216.34"])

    # --- V1 PATH: run_output_and_summary ---
    ctx_v1, _ = _make_pfh_ctx(tmp_path / "v1", webhook_cfg=webhook_cfg)
    scan_v1 = _make_v3_scan()
    v1_args = SimpleNamespace(
        output=None,
        output_csv=None,
        output_all=None,
        presentation=False,
        overlay_mode="flatten",
        pretty_print=False,
        csv_profile="full",
    )

    # 1a. Symlink RunManifest target MUST fail closed BEFORE any webhook POST fires
    real_target = tmp_path / "v1" / "real_rm.json"
    real_target.write_text("{}", encoding="utf-8")
    sym_rm_v1 = tmp_path / "v1" / "sym_rm.json"
    sym_rm_v1.symlink_to(real_target)
    with pytest.raises(FilePathError):
        run_output_and_summary(
            args=v1_args,
            ctx=ctx_v1,
            scan_result=scan_v1,
            sources={"exploitdb": False, "kev": False, "epss": False, "nvd": "Disabled", "stats": {}},
            json_output=None,
            csv_output=None,
            md_output=None,
            md_tech_output=None,
            runmanifest_output=sym_rm_v1,
            scanner_input=Path("scan.nessus"),
            csv_sanitization_enabled=True,
            kev_source=None,
            epss_source=None,
            start_time=0.0,
            write_output_fn=lambda *a, **k: None,
            print_summary_banner_fn=lambda *a, **k: None,
            json_default_fn=str,
            format_runtime_fn=lambda _: "0s",
        )
    assert post_calls == []

    # 1b. Directory RunManifest target MUST fail closed BEFORE any webhook POST fires
    dir_rm_v1 = tmp_path / "v1" / "rm_dir"
    dir_rm_v1.mkdir(parents=True, exist_ok=True)
    with pytest.raises(FilePathError):
        run_output_and_summary(
            args=v1_args,
            ctx=ctx_v1,
            scan_result=scan_v1,
            sources={"exploitdb": False, "kev": False, "epss": False, "nvd": "Disabled", "stats": {}},
            json_output=None,
            csv_output=None,
            md_output=None,
            md_tech_output=None,
            runmanifest_output=dir_rm_v1,
            scanner_input=Path("scan.nessus"),
            csv_sanitization_enabled=True,
            kev_source=None,
            epss_source=None,
            start_time=0.0,
            write_output_fn=lambda *a, **k: None,
            print_summary_banner_fn=lambda *a, **k: None,
            json_default_fn=str,
            format_runtime_fn=lambda _: "0s",
        )
    assert post_calls == []

    # 1c. Valid RunManifest path fires webhook and captures WEBHOOK_EMIT_* events inside manifest
    valid_rm_v1 = tmp_path / "v1" / "valid_out" / "v1_runmanifest.json"
    rc = run_output_and_summary(
        args=v1_args,
        ctx=ctx_v1,
        scan_result=scan_v1,
        sources={"exploitdb": False, "kev": False, "epss": False, "nvd": "Disabled", "stats": {}},
        json_output=None,
        csv_output=None,
        md_output=None,
        md_tech_output=None,
        runmanifest_output=valid_rm_v1,
        scanner_input=Path("scan.nessus"),
        csv_sanitization_enabled=True,
        kev_source=None,
        epss_source=None,
        start_time=0.0,
        write_output_fn=lambda *a, **k: None,
        print_summary_banner_fn=lambda *a, **k: None,
        json_default_fn=str,
        format_runtime_fn=lambda _: "0s",
    )
    assert rc == 0
    assert len(post_calls) == 1
    manifest_v1 = verify_runmanifest_file(valid_rm_v1)
    v1_reasons = [e["why"]["reason_code"] for e in manifest_v1["decision_ledger"]["entries"]]
    assert "WEBHOOK_EMIT_STARTED" in v1_reasons
    assert "WEBHOOK_EMIT_SUCCEEDED" in v1_reasons

    # --- V2 PATH: export_v2_outputs ---
    post_calls.clear()
    db_path = tmp_path / "v2" / "wb.vpp.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    matcher = AssetContextMatcher(
        {"version": "v2", "rules": [{"id": "edge", "asset_id": "aid_1", "aliases": ["10.20.0.10"], "internet_facing": True}]}
    )
    with VppDatabase(db_path) as db:
        ensure_run(db, "r-wb", created_at_utc="2026-06-01T00:00:00Z", profile="default")
        ingest_normalized_batches(db, "r-wb", [[_sample_record()]], asset_matcher=matcher)
        fid, aid = db.execute("SELECT finding_id, asset_id FROM findings WHERE run_id = 'r-wb'").fetchone()
        upsert_scores(
            db,
            "r-wb",
            [{"finding_id": fid, "asset_id": aid, "scoring_track": "cve_threat", "raw_risk_score": 10.5, "operational_score": 9.4, "risk_band": "Critical"}],
        )
        upsert_triage_decisions(
            db,
            "r-wb",
            [{"finding_id": fid, "asset_id": aid, "priority_tier": "P1", "sla_bucket": "3-day", "ssvc_action": "Act", "decision_status": "active"}],
        )

        ctx_v2, _ = _make_pfh_ctx(tmp_path / "v2", webhook_cfg=webhook_cfg, db=db, run_id="r-wb")

        # 2a. Symlink --output-runmanifest MUST fail closed BEFORE JSON artifact write & BEFORE webhook POST
        real_v2 = tmp_path / "v2" / "real_v2_rm.json"
        real_v2.write_text("{}", encoding="utf-8")
        sym_rm_v2 = tmp_path / "v2" / "sym_v2_rm.json"
        sym_rm_v2.symlink_to(real_v2)
        orphan_json_v2 = tmp_path / "v2" / "out" / "should_not_exist.json"
        bad_v2_args = SimpleNamespace(
            output_all=None,
            output=str(orphan_json_v2),
            output_csv=None,
            output_md=None,
            output_md_technical=None,
            output_html=None,
            output_dossier=None,
            output_runmanifest=str(sym_rm_v2),
            template_dir=None,
            csv_profile="full",
            no_csv_sanitize=False,
            confirm_unsafe_csv=False,
            overlay_mode="namespace",
            pretty_print=False,
            runmanifest_mode="compact",
        )
        with pytest.raises(FilePathError):
            export_v2_outputs(ctx=ctx_v2, db=db, run_id="r-wb", args=bad_v2_args)
        assert post_calls == []
        assert not orphan_json_v2.exists()

        # 2b. Dangling parent symlink MUST also fail closed BEFORE webhook POST
        real_parent = tmp_path / "v2" / "real_parent"
        real_parent.mkdir(parents=True, exist_ok=True)
        sym_parent = tmp_path / "v2" / "sym_parent"
        sym_parent.symlink_to(real_parent)
        bad_parent_args = SimpleNamespace(**vars(bad_v2_args))
        bad_parent_args.output = None
        bad_parent_args.output_runmanifest = str(sym_parent / "v2_rm.json")
        with pytest.raises(FilePathError):
            export_v2_outputs(ctx=ctx_v2, db=db, run_id="r-wb", args=bad_parent_args)
        assert post_calls == []

        # 2c. Valid --output-runmanifest fires webhook and seals WEBHOOK_EMIT_* events into manifest
        valid_rm_v2 = tmp_path / "v2" / "out" / "v2_runmanifest.json"
        ok_v2_args = SimpleNamespace(**vars(bad_v2_args))
        ok_v2_args.output = None
        ok_v2_args.output_runmanifest = str(valid_rm_v2)
        written = export_v2_outputs(
            ctx=ctx_v2,
            db=db,
            run_id="r-wb",
            args=ok_v2_args,
            config_hashes={"config_sha256": "sha256:" + "a" * 64},
        )
        assert len(post_calls) == 1
        assert written["runmanifest"] == valid_rm_v2.resolve()
        manifest_v2 = verify_runmanifest_file(valid_rm_v2)
        v2_reasons = [e["why"]["reason_code"] for e in manifest_v2["decision_ledger"]["entries"]]
        assert "WEBHOOK_EMIT_STARTED" in v2_reasons
        assert "WEBHOOK_EMIT_SUCCEEDED" in v2_reasons


# ---------------------------------------------------------------------------
# F-022: export_to_csv accepts str | Path safely
# ---------------------------------------------------------------------------


def test_export_to_csv_accepts_str_path(tmp_path: Path) -> None:
    """Pillar 1 (Erg) + Pillar 2 (Ops) + Pillar 4 (Adv): str path succeeds; empty path fails closed."""
    ctx, _ = _make_pfh_ctx(tmp_path)
    scan = _make_v3_scan()
    str_csv_path = str(tmp_path / "out_str.csv")

    export_to_csv(ctx, scan, csv_path=str_csv_path, csv_sanitization=True, csv_profile="full")
    out_file = Path(str_csv_path)
    assert out_file.is_file()
    content = out_file.read_text(encoding="utf-8")
    assert "finding-v3-1" in content
    assert "9.6" in content  # confirms Scoring@3.0 score resolved in export_to_csv too

    # Empty / whitespace paths fail closed
    with pytest.raises(ValueError, match="non-empty"):
        export_to_csv(ctx, scan, csv_path="   ")
    with pytest.raises(ValueError, match="non-empty"):
        export_duckdb_csv(MagicMock(), "r1", "")


# ---------------------------------------------------------------------------
# F-025: Deprecated parser stubs, normalizer coerce_list, triage_priority_helper
# ---------------------------------------------------------------------------


def test_experimental_stubs_fail_with_runtime_error_and_normalizer_no_shared_default() -> None:
    """Pillar 1 (Erg) + Pillar 2 (Ops) + Pillar 4 (Adv): deterministic stub RuntimeError, isolated coerce_list, finite/bool triage guards."""
    # 1. Deprecated stubs instantiate cleanly with 0 args, positional args, or kwargs
    ov_default = OpenVASParser()
    ov_kw = OpenVASParser(ctx=None, filepath="dummy.json", data={"results": []})
    ns_default = NessusParser()
    ns_kw = NessusParser(ctx=None, filepath="dummy.json", allow_large=False)

    assert OpenVASParser.detect_file("dummy.json") is False
    assert OpenVASParser.detect({"results": []}) is False
    assert NessusParser.detect_file("dummy.json") is False
    assert NessusParser.detect({"scan": {}}) is False

    # PARSER_SPECS still registers both experimental specs cleanly
    spec_names = {s.name for s in PARSER_SPECS}
    assert "openvas-json" in spec_names
    assert "nessus-json" in spec_names

    for inst in (ov_default, ov_kw):
        with pytest.raises(RuntimeError, match=r"OpenVASParser \(openvas-json\) is deprecated and disabled; use OpenVASXMLParser \(openvas-xml\)\."):
            inst.parse()
        with pytest.raises(RuntimeError, match=r"OpenVASParser \(openvas-json\) is deprecated and disabled; use OpenVASXMLParser \(openvas-xml\)\."):
            list(inst.iter_batches())

    for inst in (ns_default, ns_kw):
        with pytest.raises(RuntimeError, match=r"NessusParser \(nessus-json\) is deprecated and disabled; use NessusXMLParser \(nessus-xml\) or NessusCSVParser \(nessus-csv\)\."):
            inst.parse()
        with pytest.raises(RuntimeError, match=r"NessusParser \(nessus-json\) is deprecated and disabled; use NessusXMLParser \(nessus-xml\) or NessusCSVParser \(nessus-csv\)\."):
            list(inst.iter_batches())

    # 2. normalizer.coerce_list has NO shared mutable default
    first = coerce_list("not-a-list")
    assert first == []
    first.append("mutated")
    second = coerce_list("still-not-a-list")
    assert second == []
    assert second is not first

    caller_default = ["seed"]
    out_custom = coerce_list("not-a-list", default=caller_default)
    assert out_custom == ["seed"]
    out_custom.append("extra")
    assert caller_default == ["seed"]
    assert coerce_list(None, default=caller_default) == ["seed"]
    assert coerce_list(["keep"]) == ["keep"]

    # 3. triage_priority_helper rejects bool and non-finite inputs fail-closed (even when cisa_kev=True!)
    cfg = TriageConfig(critical_score=9.0, high_epss_score=0.7, exploit_floor_score=7.5)
    assert determine_triage_priority(9.2, "High", 0.1, False, False, cfg) == "Critical"
    assert determine_triage_priority(0.0, "Medium", 0.1, False, True, cfg) == "High"
    assert determine_triage_priority(5.0, "High", 0.8, False, False, cfg) == "Critical"
    assert determine_triage_priority(5.0, "Medium", 0.1, False, False, cfg) == "Medium"
    assert determine_triage_priority(2.0, "Low", 0.05, False, False, cfg) == "Low"
    assert determine_triage_priority(2.0, "Low", 0.05, True, False, cfg) == "Critical"

    for bad in (float("nan"), float("inf"), float("-inf"), True, False, None, "9.0"):
        with pytest.raises(ValueError):
            determine_triage_priority(bad, "High", 0.5, True, True, cfg)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            determine_triage_priority(5.0, "High", bad, True, True, cfg)  # type: ignore[arg-type]

    for bad_cfg in (
        TriageConfig(critical_score=float("nan")),
        TriageConfig(high_epss_score=float("inf")),
        TriageConfig(exploit_floor_score=True),  # type: ignore[arg-type]
    ):
        with pytest.raises(ValueError):
            determine_triage_priority(5.0, "High", 0.2, False, False, bad_cfg)


# ---------------------------------------------------------------------------
# F-026: Centralized parser helpers & version-tolerant derived pass lookup
# ---------------------------------------------------------------------------


def test_centralized_parser_cvss_and_ip_helpers_aliased_across_all_active_parsers() -> None:
    """Pillar 2 (Ops) + Pillar 3 (Bnd): all 8 active parsers alias base_parser helpers without drift."""
    for alias in (
        nessus_xml_norm_cvss,
        nessus_csv_norm_cvss,
        openvas_xml_norm_cvss,
        nmap_norm_cvss,
        qualys_xml_norm_cvss,
        qualys_csv_norm_cvss,
        nuclei_norm_cvss,
        sarif_norm_cvss,
    ):
        assert alias is normalize_cvss_vector

    for alias in (
        nessus_xml_is_ip,
        nessus_csv_is_ip,
        openvas_xml_is_ip,
        nmap_is_ip,
        qualys_xml_is_ip,
        qualys_csv_is_ip,
        nuclei_is_ip,
        sarif_is_ip,
    ):
        assert alias is is_ip_address

    assert normalize_cvss_vector(None) is None
    assert normalize_cvss_vector("") is None
    assert normalize_cvss_vector("SENTINEL:No_Vector") is None
    assert normalize_cvss_vector("CVSS3#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert normalize_cvss_vector("CVSS2#(AV:N/AC:L/Au:N/C:P/I:P/A:P)") == "AV:N/AC:L/Au:N/C:P/I:P/A:P"
    assert normalize_cvss_vector("(CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)") == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )

    assert is_ip_address("192.0.2.1") is True
    assert is_ip_address("2001:db8::1") is True
    assert is_ip_address("web-01.example.internal") is False
    assert is_ip_address("") is False
    assert is_ip_address(None) is False
    assert is_ip_address(12345) is False  # type: ignore[arg-type]


def test_webhook_and_markdown_resolve_scoring_v3_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pillar 3 (Bnd) + Pillar 4 (Adv): Scoring@3.0 + TopN@3.0 + ACI@3.0 deliver webhooks & render populated Markdown scores."""
    # 1. Direct _resolve_derived_pass resolution across versions and shims
    derived_multi = {
        "Scoring@1.0": "s1",
        "Scoring@2.0": "s2",
        "Scoring@3.0": "s3",
        "TopN@1.0": "t1",
        "TopN@3.0": "t3",
        "TopN@4.0": "t4",
        "ACI@2.0": "a2",
        "ACI@3.0": "a3",
    }
    assert _resolve_derived_pass(derived_multi, "Scoring@") == "s3"
    assert _resolve_derived_pass(derived_multi, "Scoring") == "s3"
    assert _resolve_derived_pass(derived_multi, "TopN@", preferred_order=("3.0", "2.0", "1.0")) == "t3"
    assert _resolve_derived_pass({"TopN@4.0": "t4", "TopN@3.1": "t31"}, "TopN@") == "t4"
    assert _resolve_derived_pass({"Scoring@1.0": "s1"}, "Scoring@") == "s1"
    assert _resolve_derived_pass({"ACI@2.0": "a2"}, "ACI@") == "a2"
    assert _resolve_derived_pass(None, "Scoring@") is None

    # 2. Webhook delivery with Scoring@3.0 + TopN@3.0 + ACI@3.0 + Summary@2.0 MUST NOT silently skip!
    monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "v3-webhook-secret")
    webhook_cfg = WebhookRuntimeConfig(
        enabled=True,
        endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/v3", enabled=True, oal_filter="P1"),),
    )
    ctx, _ = _make_pfh_ctx(tmp_path, webhook_cfg=webhook_cfg)
    scan_v3 = _make_v3_scan(summary_version="2.0")

    captured: Dict[str, Any] = {}

    class _FakeResp:
        status_code = 200
        url = "https://hooks.example.org/v3"

        def raise_for_status(self) -> None:
            return None

    def _capture_post(url, data=None, headers=None, timeout=None, allow_redirects=None):
        captured["body"] = json.loads(data.decode("utf-8"))
        return _FakeResp()

    monkeypatch.setattr("vulnparse_pin.utils.webhook_delivery.requests.post", _capture_post)
    monkeypatch.setattr("vulnparse_pin.utils.webhook_delivery.validate_webhook_resolved_dns", lambda *a, **k: ["93.184.216.34"])

    res = emit_configured_webhooks(
        ctx=ctx,
        scan_result=scan_v3,
        scanner_input=Path("v3_scan.nessus"),
        output_paths={"json": tmp_path / "v3.json"},
    )
    assert res == {"sent": 1, "failed": 0, "spooled": 0, "skipped": 0}
    payload = captured["body"]
    assert payload["scored_count"] == 1
    assert len(payload["top_findings"]) == 1
    top_f = payload["top_findings"][0]
    assert top_f["finding_id"] == "finding-v3-1"
    assert top_f["score"] == pytest.approx(9.6)
    assert top_f["risk_band"] == "Critical"
    assert payload["aci_summary"]["inferred_findings"] == 1

    # 3. Markdown executive & technical reports render populated scores & ACI@3.0 metrics (for both Summary@1.0 and Summary@2.0)
    for sum_ver in ("1.0", "2.0"):
        scan_md = _make_v3_scan(summary_version=sum_ver)
        exec_out = tmp_path / f"exec_v{sum_ver}.md"
        tech_out = tmp_path / f"tech_v{sum_ver}.md"
        generate_markdown_report(ctx, scan_md, exec_out, report_type="executive")
        generate_markdown_report(ctx, scan_md, tech_out, report_type="technical")
        exec_text = exec_out.read_text(encoding="utf-8")
        tech_text = tech_out.read_text(encoding="utf-8")
        assert "finding-v3-1" in exec_text
        assert "9.60" in exec_text
        assert "remote_execution" in exec_text
        assert "ACI Available | Yes" in exec_text
        assert "finding-v3-1" in tech_text
        assert "9.60" in tech_text
        assert "chain_rce_edge" in tech_text

    # 4. Presentation JSON resolves Scoring@3.0 too
    pres = _json_payload_for_output(
        SimpleNamespace(presentation=True, overlay_mode="flatten"),
        scan_v3,
    )
    assert pres["assets"][0]["findings"][0]["risk_band"] == "Critical"

    # 5. Scoring@3.0 + dataclass TopN@2.0 (RankedAssetRef/RankedFindingRef) & Scoring@3.0-only webhook fallback
    scan_dc = _make_v3_scan(include_topn_v3=False, include_aci_v3=False, summary_version="2.0")
    scan_dc.derived = scan_dc.derived.put(
        DerivedPassResult(
            meta=PassMeta(name="TopN", version="2.0", created_at_utc="2026-06-01T00:00:00Z"),
            data={
                "rank_basis": "operational",
                "assets": (
                    RankedAssetRef(
                        asset_id="asset-v3-1",
                        rank=1,
                        score_basis="operational",
                        score=9.6,
                        top_scores=(9.6,),
                        scored_findings=1,
                    ),
                ),
                "findings_by_asset": {
                    "asset-v3-1": (
                        RankedFindingRef(
                            finding_id="finding-v3-1",
                            asset_id="asset-v3-1",
                            rank=1,
                            score_basis="operational",
                            score=9.6,
                            risk_band="Critical",
                            reasons=("tier=P1",),
                        ),
                    )
                },
                "global_top_findings": (
                    RankedFindingRef(
                        finding_id="finding-v3-1",
                        asset_id="asset-v3-1",
                        rank=1,
                        score_basis="operational",
                        score=9.6,
                        risk_band="Critical",
                        reasons=("tier=P1",),
                    ),
                ),
            },
        )
    )
    ctx_dc, _ = _make_pfh_ctx(
        tmp_path / "dc",
        webhook_cfg=WebhookRuntimeConfig(
            enabled=True,
            endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/v3", enabled=True, oal_filter="all"),),
        ),
    )
    captured.clear()
    res_dc = emit_configured_webhooks(
        ctx=ctx_dc,
        scan_result=scan_dc,
        scanner_input=Path("v3_dc.nessus"),
        output_paths={},
    )
    assert res_dc == {"sent": 1, "failed": 0, "spooled": 0, "skipped": 0}
    assert captured["body"]["top_findings"][0]["port"] == 443
    assert captured["body"]["top_findings"][0]["protocol"] == "tcp"

    # Markdown with TopN@2.0 dataclasses + Summary@2.0 populates asset summary table too
    md_dc = tmp_path / "dc" / "exec_dc.md"
    generate_markdown_report(ctx_dc, scan_dc, md_dc, report_type="executive")
    md_dc_text = md_dc.read_text(encoding="utf-8")
    assert "api-edge-01" in md_dc_text
    assert "9.60" in md_dc_text


# ---------------------------------------------------------------------------
# F-030 CLI part: vpp ui --assets, external parent authorization, symlink gates
# ---------------------------------------------------------------------------


def test_vpp_ui_cli_authorizes_external_db_decisions_assets_and_rejects_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pillar 1 (Erg) + Pillar 3 (Bnd) + Pillar 4 (Adv): vpp ui parses --assets, authorizes external DB/decisions parents, rejects write-target symlinks even with --allow-symlinks-read."""
    ext_db_dir = tmp_path / "external_db_dir"
    ext_dec_dir = tmp_path / "external_dec_dir"
    ext_assets_dir = tmp_path / "external_assets_dir"
    for d in (ext_db_dir, ext_dec_dir, ext_assets_dir):
        d.mkdir(parents=True, exist_ok=True)

    db_path = ext_db_dir / "workspace.vpp.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "r-ui", created_at_utc="2026-06-01T00:00:00Z", profile="default")

    dec_path = ext_dec_dir / "decisions.yaml"
    dec_path.write_text("version: v1\ndecisions: []\n", encoding="utf-8")

    assets_path = ext_assets_dir / "assets.yaml"
    assets_path.write_text(
        "version: v2\nrules:\n  - id: edge\n    aliases: ['10.20.0.10']\n    internet_facing: true\n",
        encoding="utf-8",
    )

    # 1. Argparse accepts --assets on vpp ui
    parsed = get_args(
        [
            "ui",
            "--portable",
            "--db",
            str(db_path),
            "--decisions",
            str(dec_path),
            "--assets",
            str(assets_path),
        ]
    )
    assert parsed.command == "ui"
    assert parsed.assets == assets_path
    assert parsed.decisions == dec_path
    assert parsed.db == str(db_path)

    # 2. Stub VppApp & run_ui_command in isolated cwd to inspect forwarded args & PFH roots
    run_cwd = tmp_path / "ui_cwd"
    run_cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(run_cwd)

    captured_app: Dict[str, Any] = {}

    class _StubVppApp:
        def __init__(self, *args, **kwargs):
            captured_app["args"] = args
            captured_app["kwargs"] = kwargs
            self._exception = None

        def run(self) -> None:
            captured_app["ran"] = True

    import sys

    fake_textual = SimpleNamespace()
    fake_ui_app = SimpleNamespace(VppApp=_StubVppApp)
    monkeypatch.setitem(sys.modules, "textual", fake_textual)
    monkeypatch.setitem(sys.modules, "vulnparse_pin.ui.app", fake_ui_app)

    rc = cmd_mod.run_ui_command(parsed)
    assert rc == 0
    assert captured_app.get("ran") is True
    kw = captured_app["kwargs"]
    assert kw["db_path"] == db_path.resolve()
    assert kw["decisions_path"] == dec_path.resolve()
    assert kw["assets_path"] == assets_path.resolve()

    pfh = kw["pfh"]
    assert pfh.enforce_roots_on_write is True
    assert ext_db_dir.resolve() in pfh.allowed_roots
    assert ext_dec_dir.resolve() in pfh.allowed_roots
    # Read-only assets parent must NOT unnecessarily widen write roots
    assert ext_assets_dir.resolve() not in pfh.allowed_roots

    # 3. Adversarial: symlinked --db MUST be rejected fail-closed EVEN with --allow-symlinks-read
    sym_db = tmp_path / "sym.vpp.db"
    sym_db.symlink_to(db_path)
    args_sym_db = get_args(["ui", "--portable", "--allow-symlinks-read", "--db", str(sym_db)])
    with pytest.raises(VppError) as exc_sym_db:
        cmd_mod.run_ui_command(args_sym_db)
    assert exc_sym_db.value.exit_code == 1

    # 4. Adversarial: symlinked --decisions MUST be rejected fail-closed EVEN with --allow-symlinks-read
    sym_dec = tmp_path / "sym_decisions.yaml"
    sym_dec.symlink_to(dec_path)
    args_sym_dec = get_args(
        ["ui", "--portable", "--allow-symlinks-read", "--db", str(db_path), "--decisions", str(sym_dec)]
    )
    with pytest.raises(VppError) as exc_sym_dec:
        cmd_mod.run_ui_command(args_sym_dec)
    assert exc_sym_dec.value.exit_code == 1

    # 4b. Adversarial: ancestor symlink on --decisions MUST be rejected fail-closed EVEN with --allow-symlinks-read
    sym_dec_dir = tmp_path / "sym_dec_dir"
    sym_dec_dir.symlink_to(ext_dec_dir)
    args_sym_dec_anc = get_args(
        [
            "ui",
            "--portable",
            "--allow-symlinks-read",
            "--db",
            str(db_path),
            "--decisions",
            str(sym_dec_dir / "decisions.yaml"),
        ]
    )
    with pytest.raises(VppError) as exc_sym_dec_anc:
        cmd_mod.run_ui_command(args_sym_dec_anc)
    assert exc_sym_dec_anc.value.exit_code == 1

    # 5. Adversarial: symlinked read-only --assets rejected by default, honored with --allow-symlinks-read
    sym_assets = tmp_path / "sym_assets.yaml"
    sym_assets.symlink_to(assets_path)
    args_sym_assets_default = get_args(
        ["ui", "--portable", "--db", str(db_path), "--assets", str(sym_assets)]
    )
    with pytest.raises(VppError) as exc_sym_assets:
        cmd_mod.run_ui_command(args_sym_assets_default)
    assert exc_sym_assets.value.exit_code == 1

    captured_app.clear()
    args_sym_assets_allow = get_args(
        ["ui", "--portable", "--allow-symlinks-read", "--db", str(db_path), "--assets", str(sym_assets)]
    )
    assert cmd_mod.run_ui_command(args_sym_assets_allow) == 0
    assert captured_app["kwargs"]["assets_path"] == assets_path.resolve()
