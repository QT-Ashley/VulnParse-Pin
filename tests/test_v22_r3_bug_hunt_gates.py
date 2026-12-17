# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 3 SSDLC 4-pillar adversarial gate test suite locking down R3-01 through R3-44.

4-Pillar Coverage:
  - Pillar 1 (Ergonomics): R3-01, R3-10, R3-11, R3-29, R3-30, R3-37
  - Pillar 2 (Operational Edge Cases): R3-02, R3-03, R3-04, R3-06, R3-07, R3-17,
    R3-18, R3-25, R3-27, R3-31
  - Pillar 3 (Cross-Component Boundaries): R3-05, R3-09, R3-13, R3-15, R3-16, R3-21,
    R3-24, R3-26, R3-38, R3-39, R3-40, R3-41
  - Pillar 4 (Adversarial Gate Tests): R3-08, R3-12, R3-14, R3-19, R3-20, R3-22,
    R3-23, R3-28, R3-32, R3-33, R3-34, R3-35, R3-36, R3-42, R3-43, R3-44
"""

from __future__ import annotations

import ast
from copy import deepcopy
from dataclasses import replace as dc_replace
from datetime import datetime, timezone
import errno
import gzip
import hashlib
import importlib.util
import json
import logging
import os
from pathlib import Path
import stat
import sys
from types import ModuleType, SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib3.util.connection

import duckdb
import pytest
import requests
from requests.adapters import HTTPAdapter
from ruamel.yaml import YAML

from vulnparse_pin import __version__
from vulnparse_pin.app import bootstrap as bootstrap_mod
from vulnparse_pin.app import enrichment as app_enrichment_mod
from vulnparse_pin.app.enrichment_source_loader import (
    EnrichmentSourceLoader,
    EnrichmentSourcePlan,
)
from vulnparse_pin.app.io_resolution import (
    resolve_io_paths_and_modes,
    validate_feed_override_url_policy,
)
from vulnparse_pin.cli import commands as cli_commands_mod
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher
from vulnparse_pin.core.classes.dataclass import (
    Asset,
    AssetObservation,
    FeedCachePolicy,
    FeedSpec,
    Finding,
    PostEnrichmentIndex,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
    WebhookEndpointConfig,
    WebhookRuntimeConfig,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import DerivedContext, DerivedPassResult, PassMeta
from vulnparse_pin.core.config_projector import (
    ConfigProjector,
    build_scoring_policy_v2,
)
from vulnparse_pin.core.config_source import ConfigSource, RawConfigPayloads
from vulnparse_pin.core.config_validator import (
    DEFAULT_SIGNAL_RELIABILITY_WEIGHTS,
    ConfigValidator,
)
from vulnparse_pin.core.diff_engine import DiffEngine, clone_run_for_re_enrichment
from vulnparse_pin.core import handoff as handoff_mod
from vulnparse_pin.core.handoff import (
    build_remediation_handoff,
    write_agent_pr_bundle,
)
from vulnparse_pin.core.inventory_compiler import _sniff_json_format
from vulnparse_pin.core.passes.TopN.TN_triage_config import _safe_fallback_config
from vulnparse_pin.core.passes.TopN.topn_pass import TopNPass
from vulnparse_pin.core.vex import (
    VexRegistry,
    VexStatement,
    evaluate_vex_for_finding,
    load_vex_registry_from_db,
    parse_vex_json_bytes,
)
from vulnparse_pin.io.pfhandler import FilePathError, FilePermissionError, PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
from vulnparse_pin.ml.corpus import load_corpus_file
from vulnparse_pin.parsers.nessusXML_parser import NessusXMLParser
from vulnparse_pin.parsers.nessus_csv_parser import NessusCSVParser
from vulnparse_pin.parsers.nmap_parser import NmapXMLParser
from vulnparse_pin.parsers.nuclei_jsonl_parser import NucleiJSONLParser
from vulnparse_pin.parsers.ocsf_parser import OcsfParser
from vulnparse_pin.parsers.openvasXML_parser import OpenVASXMLParser
from vulnparse_pin.parsers.qualys_csv_parser import QualysCSVParser
from vulnparse_pin.parsers.qualys_parser import QualysXMLParser
from vulnparse_pin.parsers.sarif_parser import SarifParser
from vulnparse_pin.reporting import renderer as renderer_mod
from vulnparse_pin.reporting.renderer import (
    _build_dossier_context,
    _build_roadmap_context,
    render_dossier_html,
    render_dossier_markdown,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    _safe_bool,
    ensure_run,
    ensure_v21_schema,
    ingest_normalized_batches,
    list_vex_statements,
    save_remediation_handoff,
    upsert_enrichment_snapshots,
    upsert_remediation_actions,
    upsert_scores,
    upsert_triage_decisions,
    upsert_vex_statements,
)
from vulnparse_pin.ui.app import DeferralModal, VppApp
from vulnparse_pin.ui.gui_server import GuiServerConfig, VppGuiApp
from vulnparse_pin.utils import feed_cache as feed_cache_mod
from vulnparse_pin.utils import ghsa_enrichment as ghsa_mod
from vulnparse_pin.utils import osv_enrichment as osv_mod
from vulnparse_pin.utils import vulncheck_euvd as vc_euvd_mod
from vulnparse_pin.utils import webhook_delivery as webhook_mod
from vulnparse_pin.utils.enricher import enrich_scan_results
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource
from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource
from vulnparse_pin.utils.validations import FileInputValidator, _validate_csv_head_bytes
from vulnparse_pin.utils.webhook_delivery import (
    _PinnedIPHTTPSAdapter,
    _post_pinned_https,
    emit_configured_webhooks,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture(autouse=True)
def _isolated_r3_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep XDG dirs and signing/auth env vars isolated across all Round 3 gate tests."""
    for env_name, sub in (
        ("XDG_DATA_HOME", "xdg_data"),
        ("XDG_CONFIG_HOME", "xdg_config"),
        ("XDG_CACHE_HOME", "xdg_cache"),
    ):
        d = tmp_path / sub
        d.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(env_name, str(d))
    for var in (
        "VP_SQLITE_HMAC_KEY",
        "VP_HANDOFF_HMAC_KEY",
        "VP_WEBHOOK_HMAC_KEY",
        "VP_WEBHOOK_ALLOW_PRIVATE",
        "VULNPARSE_PIN_PORTABLE",
        "GITHUB_TOKEN",
        "VULNCHECK_API_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)


# ---------------------------------------------------------------------------
# Shared Offline Helpers (Zero Network, Zero Sleeps, Root-Safe)
# ---------------------------------------------------------------------------


def _make_logger(name: str = "vulnparse_pin.test.v22_r3") -> Any:
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    if not hasattr(logger, "print_info"):
        logger.print_info = lambda msg, **_kw: logger.info(msg)
    if not hasattr(logger, "print_warning"):
        logger.print_warning = lambda msg, **_kw: logger.warning(msg)
    if not hasattr(logger, "print_success"):
        logger.print_success = lambda msg, **_kw: logger.info(msg)
    if not hasattr(logger, "print_error"):
        logger.print_error = lambda msg, **_kw: logger.error(msg)
    if not hasattr(logger, "phase"):
        logger.phase = lambda msg, **_kw: logger.info(msg)
    return logger


def _make_pfh(
    root: Path,
    *,
    enforce_read: bool = False,
    enforce_write: bool = True,
    allowed_roots: Optional[Sequence[Path]] = None,
) -> PermFileHandler:
    roots = list(allowed_roots) if allowed_roots is not None else [root]
    return PermFileHandler(
        logger=_make_logger(),
        root_dir=root,
        allowed_roots=roots,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=enforce_read,
        enforce_roots_on_write=enforce_write,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _make_run_ctx(
    root: Path,
    *,
    cache_dir: Optional[Path] = None,
    output_dir: Optional[Path] = None,
    with_feed_cache: bool = False,
    webhook_config: Optional[WebhookRuntimeConfig] = None,
    ledger: Optional[LedgerService] = None,
    pfh: Optional[PermFileHandler] = None,
    post_enrichment_index: Optional[PostEnrichmentIndex] = None,
    logger: Optional[Any] = None,
) -> RunContext:
    cdir = cache_dir if cache_dir is not None else (root / "cache")
    odir = output_dir if output_dir is not None else (root / "out")
    nvd_dir = cdir / "nvd"
    cfg_dir = root / "config"
    cdir.mkdir(parents=True, exist_ok=True)
    odir.mkdir(parents=True, exist_ok=True)
    nvd_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    eff_pfh = pfh if pfh is not None else _make_pfh(root, allowed_roots=[root, cdir, odir])
    eff_logger = logger if logger is not None else _make_logger()
    paths = SimpleNamespace(
        base_dir=root,
        config_dir=cfg_dir,
        cache_dir=cdir,
        output_dir=odir,
        nvd_feeds_dir=nvd_dir,
        log_dir=root / "logs",
        logs_dir=root / "logs",
    )
    fc = None
    if with_feed_cache:
        specs = {
            "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
            "epss": FeedSpec(key="epss", filename="epss_scores.csv.gz", label="EPSS"),
            "exploit_db": FeedSpec(key="exploit_db", filename="files_exploits.csv", label="Exploit-DB"),
        }
        policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={"kev": 24, "epss": 24, "exploit_db": 24})
        fc = FeedCacheManager(
            cache_dir=cdir,
            pfh=eff_pfh,
            logger=eff_logger,
            specs=specs,
            policy=policy,
            nvd_feeds_dir=nvd_dir,
        )
    services = Services(
        feed_cache=fc,
        ledger=ledger if ledger is not None else LedgerService(),
        webhook_config=webhook_config,
        post_enrichment_index=post_enrichment_index,
    )
    return RunContext(paths=paths, pfh=eff_pfh, logger=eff_logger, services=services)


def _chmod_restore(paths: Sequence[Path]) -> None:
    for p in paths:
        if os.path.lexists(str(p)):
            try:
                st = os.lstat(str(p))
                if stat.S_ISDIR(st.st_mode):
                    os.chmod(p, 0o700)
                elif stat.S_ISREG(st.st_mode):
                    os.chmod(p, 0o600)
            except OSError:
                pass


def _load_script_module(script_path: Path, module_name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _norm_rec(
    *,
    ip: Optional[str] = "10.10.1.10",
    hostname: Optional[str] = "web-prod.acme.test",
    cves: Sequence[str] = ("CVE-2024-1111",),
    scanner_sig: str = "nessus:1111",
    title: str = "Sample Vulnerability",
    severity: str = "High",
    scanner_cvss_score: Optional[float] = 8.5,
    package_purl: Optional[str] = None,
    image_or_repo: Optional[str] = None,
    affected_port: Optional[int] = 443,
    solution: str = "Upgrade affected package.",
) -> Dict[str, Any]:
    return {
        "ip_address": ip,
        "hostname": hostname,
        "target_uri": None,
        "image_or_repo": image_or_repo,
        "os": "Ubuntu 24.04",
        "asset_metadata": {"credentialed": True, "open_ports": [affected_port] if affected_port else []},
        "source_format": "nessus-xml",
        "scanner_sig": scanner_sig,
        "title": title,
        "description": f"Description for {title}",
        "solution": solution,
        "plugin_output": "Vulnerable component observed.",
        "severity": severity,
        "cves": list(cves),
        "cwes": ["CWE-94"],
        "ghsa_ids": [],
        "affected_port": affected_port,
        "protocol": "tcp",
        "service_name": "https",
        "location_uri": None,
        "line_number": None,
        "package_purl": package_purl,
        "scanner_cvss_score": scanner_cvss_score,
        "scanner_cvss_vector": None,
        "detection_mode": "credentialed_host",
        "fidelity_tier": "high",
        "ingestion_confidence": 0.95,
        "missing_fields": [],
        "degraded_input": False,
        "references": [],
        "tags": [],
        "exploit_evidence": False,
        "raw_evidence_excerpt": "version check",
    }


def _default_matcher() -> AssetContextMatcher:
    return AssetContextMatcher(
        {
            "version": "v2",
            "defaults": {"criticality": "medium", "internet_facing": False},
            "rules": [
                {
                    "id": "web-prod",
                    "asset_id": "aid_web_prod",
                    "aliases": ["10.10.1.10", "web-prod.acme.test"],
                    "criticality": "critical",
                    "internet_facing": True,
                },
                {
                    "id": "api-int",
                    "asset_id": "aid_api_int",
                    "aliases": ["10.10.2.20", "api-int.acme.test"],
                    "criticality": "high",
                    "internet_facing": False,
                },
            ],
        }
    )


def _seed_run(
    db: VppDatabase,
    run_id: str,
    *,
    created_at_utc: str,
    records: Sequence[Dict[str, Any]],
    snapshots: Sequence[Dict[str, Any]] = (),
    score_specs: Optional[Dict[str, Tuple[float, float, str, bool]]] = None,
    triage_specs: Optional[Dict[str, Tuple[str, str, int, str, str]]] = None,
    matcher: Optional[AssetContextMatcher] = None,
    profile: str = "bod-26-04",
    baseline_run_id: Optional[str] = None,
) -> Dict[str, Dict[str, str]]:
    ensure_run(
        db,
        run_id,
        created_at_utc=created_at_utc,
        vpp_version=__version__,
        profile=profile,
        manifest_digest=f"sha256:{hashlib.sha256(run_id.encode('utf-8')).hexdigest()}",
        input_files=[f"{run_id}.nessus"],
        baseline_run_id=baseline_run_id,
        overwrite=True,
    )
    if records:
        ingest_normalized_batches(
            db,
            run_id,
            [list(records)],
            asset_matcher=matcher if matcher is not None else _default_matcher(),
        )
    by_title: Dict[str, Dict[str, str]] = {}
    for fid, aid, cve, title in db.execute(
        "SELECT finding_id, asset_id, primary_cve, title FROM findings WHERE run_id = ?",
        [run_id],
    ).fetchall():
        by_title[str(title)] = {
            "finding_id": str(fid),
            "asset_id": str(aid),
            "primary_cve": str(cve or ""),
        }
    if snapshots:
        upsert_enrichment_snapshots(db, run_id, list(snapshots))
    if score_specs:
        score_rows: List[Dict[str, Any]] = []
        for title, info in by_title.items():
            if title not in score_specs:
                continue
            raw_s, op_s, band, in_kev_trace = score_specs[title]
            score_rows.append(
                {
                    "finding_id": info["finding_id"],
                    "asset_id": info["asset_id"],
                    "scoring_track": "cve_threat",
                    "raw_risk_score": raw_s,
                    "operational_score": op_s,
                    "risk_band": band,
                    "score_trace": {
                        "primary_cve": info["primary_cve"] or None,
                        "in_kev": in_kev_trace,
                    },
                }
            )
        if score_rows:
            upsert_scores(db, run_id, score_rows)
    if triage_specs:
        triage_rows: List[Dict[str, Any]] = []
        for title, info in by_title.items():
            if title not in triage_specs:
                continue
            tier, sla_bucket, sla_days, ssvc, dec_status = triage_specs[title]
            triage_rows.append(
                {
                    "finding_id": info["finding_id"],
                    "asset_id": info["asset_id"],
                    "profile": profile,
                    "priority_tier": tier,
                    "sla_bucket": sla_bucket,
                    "sla_days": sla_days,
                    "ssvc_decision": ssvc,
                    "decision_status": dec_status,
                    "decision_id": f"dec-{info['finding_id']}" if dec_status != "active" else None,
                    "rationale_summary": f"Seeded status={dec_status}",
                }
            )
        if triage_rows:
            upsert_triage_decisions(db, run_id, triage_rows)
    return by_title


def _seed_handoff_action(
    db: VppDatabase,
    run_id: str,
    finding_id: str,
    *,
    action_id: str = "rem-r3-001",
    title: str = "Upgrade OpenSSL to patched release",
    summary: str = "Closes critical KEV finding on web-prod.",
    target_key: str = "pkg:deb/debian/openssl@3.0.11",
    risk_reduced: float = 9.5,
) -> None:
    upsert_remediation_actions(
        db,
        run_id,
        [
            {
                "action_id": action_id,
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": target_key,
                "title": title,
                "summary": summary,
                "finding_count": 1,
                "asset_count": 1,
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": risk_reduced,
                "cumulative_risk_share": 100.0,
            }
        ],
        [{"action_id": action_id, "finding_id": finding_id, "is_primary_action": True}],
    )


def _make_topn_finding(
    finding_id: str,
    asset_id: str,
    *,
    port: Optional[int] = 443,
    title: str = "Test Finding",
    cves: Optional[List[str]] = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        asset_id=asset_id,
        vuln_id=f"plugin:{finding_id}",
        title=title,
        description="Synthetic finding for TopN parity validation",
        severity="High",
        cvss_score=8.0,
        affected_port=port,
        protocol="tcp" if port is not None else None,
        cves=list(cves) if cves is not None else ["CVE-2024-1000"],
    )


def _make_scan_metadata(
    name: str,
    *,
    asset_count: int = 1,
    vulnerability_count: int = 1,
) -> ScanMetaData:
    return ScanMetaData(
        source="test",
        scan_date=datetime(2026, 10, 1, tzinfo=timezone.utc),
        asset_count=asset_count,
        vulnerability_count=vulnerability_count,
        scan_name=name,
    )


# ===========================================================================
# PILLAR 1 — CONFIG, VALIDATION, PARSERS, INVENTORY & FUZZ (R3-01..R3-12, R3-38)
# ===========================================================================


def test_signal_reliability_scoring_json_precedence_and_enrichment_fallback(tmp_path: Path) -> None:
    """R3-01 [Ergonomics/Boundary]: signal_reliability respects defaults < scoring.json < enrichment.signal_reliability < root config.yaml."""
    ctx = _make_run_ctx(tmp_path)
    defaults = ConfigSource.load_packaged_defaults()

    # 1. scoring.json overrides built-in defaults when config.yaml omits signal_reliability
    g1 = deepcopy(defaults.global_config)
    g1.pop("signal_reliability", None)
    if isinstance(g1.get("enrichment"), dict):
        g1["enrichment"].pop("signal_reliability", None)
    s1 = deepcopy(defaults.scoring_config)
    s1["signal_reliability"] = {"enabled": False, "weights": {"static_sast": 0.42}}
    val1 = ConfigValidator.validate(ctx, RawConfigPayloads(g1, s1, deepcopy(defaults.topn_config)))
    b1 = ConfigProjector.project(val1)
    assert b1.signal_reliability is not None
    assert b1.signal_reliability.enabled is False
    assert b1.signal_reliability.weights["static_sast"] == pytest.approx(0.42)
    assert b1.signal_reliability.weights["active_dast"] == pytest.approx(
        DEFAULT_SIGNAL_RELIABILITY_WEIGHTS["active_dast"]
    )
    assert b1.scoring_policy is not None
    assert b1.scoring_policy.signal_reliability.enabled is False
    assert b1.scoring_policy.signal_reliability.weights["static_sast"] == pytest.approx(0.42)

    # 2. config.yaml enrichment.signal_reliability overrides scoring.json through full ConfigValidator -> ConfigProjector
    g2 = deepcopy(g1)
    g2.setdefault("enrichment", {})["signal_reliability"] = {
        "enabled": True,
        "weights": {"static_sast": 0.61, "cloud_cspm": 0.77},
    }
    val2 = ConfigValidator.validate(ctx, RawConfigPayloads(g2, s1, deepcopy(defaults.topn_config)))
    b2 = ConfigProjector.project(val2)
    assert b2.signal_reliability is not None
    assert b2.signal_reliability.enabled is True
    assert b2.signal_reliability.weights["static_sast"] == pytest.approx(0.61)
    assert b2.signal_reliability.weights["cloud_cspm"] == pytest.approx(0.77)

    # 3. config.yaml root signal_reliability wins over enrichment & scoring.json without clobbering unmentioned keys
    g3 = deepcopy(g2)
    g3["signal_reliability"] = {"weights": {"static_sast": 0.73}}
    val3 = ConfigValidator.validate(ctx, RawConfigPayloads(g3, s1, deepcopy(defaults.topn_config)))
    b3 = ConfigProjector.project(val3)
    assert b3.signal_reliability is not None
    assert b3.signal_reliability.enabled is True
    assert b3.signal_reliability.weights["static_sast"] == pytest.approx(0.73)
    assert b3.signal_reliability.weights["cloud_cspm"] == pytest.approx(0.77)

    # 4. scoring.json enabled=False is preserved when root config.yaml only overrides weights
    g4 = deepcopy(g1)
    g4["signal_reliability"] = {"weights": {"network_probe": 0.91}}
    val4 = ConfigValidator.validate(ctx, RawConfigPayloads(g4, s1, deepcopy(defaults.topn_config)))
    b4 = ConfigProjector.project(val4)
    assert b4.signal_reliability is not None
    assert b4.signal_reliability.enabled is False
    assert b4.signal_reliability.weights["network_probe"] == pytest.approx(0.91)
    assert b4.signal_reliability.weights["static_sast"] == pytest.approx(0.42)

    # 5. Adversarial: non-bool enabled, NaN/bool/out-of-range weight, and unknown keys fail closed in BOTH scoring & enrichment.signal_reliability
    s_bad = deepcopy(defaults.scoring_config)
    s_bad["signal_reliability"] = {"enabled": "yes"}
    with pytest.raises(RuntimeError):
        ConfigValidator.validate(ctx, RawConfigPayloads(deepcopy(g1), s_bad, deepcopy(defaults.topn_config)))

    s_nan = deepcopy(defaults.scoring_config)
    s_nan["signal_reliability"] = {"weights": {"static_sast": float("nan")}}
    with pytest.raises(RuntimeError):
        ConfigValidator.validate(ctx, RawConfigPayloads(deepcopy(g1), s_nan, deepcopy(defaults.topn_config)))

    for bad_enr_sig_rel in (
        {"enabled": "yes"},
        {"weights": {"active_dast": float("nan")}},
        {"weights": {"active_dast": True}},
        {"weights": {"active_dast": -0.1}},
        {"weights": {"active_dast": 2.5}},
        {"unexpected_key": True},
    ):
        g_bad = deepcopy(g1)
        g_bad.setdefault("enrichment", {})["signal_reliability"] = bad_enr_sig_rel
        with pytest.raises(RuntimeError):
            ConfigValidator.validate(ctx, RawConfigPayloads(g_bad, deepcopy(defaults.scoring_config), deepcopy(defaults.topn_config)))


def test_csv_validator_25_row_preamble_and_headerless_fail_closed(tmp_path: Path) -> None:
    """R3-02 [Operational/Adversarial]: CSV validator accepts 24-row preamble (header on row 25) and rejects row-26, headerless, prose, and NUL payloads."""
    ctx = _make_run_ctx(tmp_path)

    # Valid Qualys CSV with 24 metadata preamble rows -> header at row 25
    preamble_24 = [f'"Qualys Export Metadata Line {idx}"' for idx in range(1, 25)]
    header_line = "IP,DNS,QID,Title,Severity,CVSS3.1 Base,CVE ID"
    data_line = "10.10.1.10,web.acme.test,38173,TLS Weak Cipher,4,7.5,CVE-2024-1111"
    csv_25 = tmp_path / "qualys_24_preamble.csv"
    csv_25.write_text("\n".join([*preamble_24, header_line, data_line]) + "\n", encoding="utf-8")

    validator_ok = FileInputValidator(ctx, csv_25)
    assert validator_ok.is_valid_extension_structure() is True
    assert validator_ok.validate() == csv_25

    score, _ = QualysCSVParser.detect_file(csv_25, ctx=ctx)
    assert score >= 0.70
    parsed = QualysCSVParser(ctx, csv_25).parse()
    assert len(parsed.assets) == 1
    assert len(parsed.assets[0].findings) == 1

    # 25 single-column preamble rows push header to row 26 -> fail closed
    preamble_25 = [f'"Qualys Export Metadata Line {idx}"' for idx in range(1, 26)]
    csv_26 = tmp_path / "qualys_25_preamble.csv"
    csv_26.write_text("\n".join([*preamble_25, header_line, data_line]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="header"):
        _validate_csv_head_bytes(csv_26.read_bytes())
    with pytest.raises(SystemExit) as exc26:
        FileInputValidator(ctx, csv_26).validate()
    assert exc26.value.code == 1

    # Headerless / prose-only / single-column / NUL-byte / XML-opener fail closed
    hostile_payloads = [
        ("prose_only.csv", b"Date: Jan 1, 2026, Note: All clear\n"),
        ("single_col.csv", b"OnlyOneColumn\nValueOne\nValueTwo\n"),
        ("nul_byte.csv", b"IP,QID,Title\n10.0.0.1,100,Bad\x00Title\n"),
        ("xml_opener.csv", b"<?xml version='1.0'?><root/>\n"),
        ("empty.csv", b"   \n\n"),
    ]
    for fname, raw_bytes in hostile_payloads:
        bad_path = tmp_path / fname
        bad_path.write_bytes(raw_bytes)
        with pytest.raises(ValueError):
            _validate_csv_head_bytes(raw_bytes)
        with pytest.raises(SystemExit) as exc_bad:
            FileInputValidator(ctx, bad_path).validate()
        assert exc_bad.value.code == 1


def test_qualys_vmdr_host_list_preloads_trailing_glossary_with_xxe_guard(tmp_path: Path) -> None:
    """R3-03 [Operational/Adversarial]: Qualys HOST_LIST_VM_DETECTION_OUTPUT preloads trailing GLOSSARY and rejects XXE DOCTYPE."""
    ctx = _make_run_ctx(tmp_path)
    xml_path = tmp_path / "qualys_vmdr.xml"
    xml_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<HOST_LIST_VM_DETECTION_OUTPUT>
  <RESPONSE>
    <DATETIME>2026-10-01T12:00:00Z</DATETIME>
    <HOST_LIST>
      <HOST>
        <IP>10.50.1.25</IP>
        <DNS>vmdr-node.acme.test</DNS>
        <OS>Ubuntu 24.04</OS>
        <DETECTION_LIST>
          <DETECTION>
            <QID>38173</QID>
            <SEVERITY>4</SEVERITY>
            <PORT>443</PORT>
            <PROTOCOL>tcp</PROTOCOL>
            <RESULTS>Observed vulnerable OpenSSL banner.</RESULTS>
          </DETECTION>
        </DETECTION_LIST>
      </HOST>
    </HOST_LIST>
    <GLOSSARY>
      <VULN_DETAILS_LIST>
        <VULN_DETAILS id="qid_38173">
          <QID>38173</QID>
          <TITLE>Trailing Glossary OpenSSL RCE</TITLE>
          <SEVERITY>5</SEVERITY>
          <CVSS3_1_BASE>9.1</CVSS3_1_BASE>
          <CVSS3_1_VECTOR>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N</CVSS3_1_VECTOR>
          <CVE_ID_LIST>
            <CVE_ID><ID>CVE-2024-9901</ID></CVE_ID>
          </CVE_ID_LIST>
          <DIAGNOSIS>Detailed trailing glossary diagnosis.</DIAGNOSIS>
          <SOLUTION>Upgrade OpenSSL package immediately.</SOLUTION>
        </VULN_DETAILS>
      </VULN_DETAILS_LIST>
    </GLOSSARY>
  </RESPONSE>
</HOST_LIST_VM_DETECTION_OUTPUT>
""",
        encoding="utf-8",
    )

    score, _ = QualysXMLParser.detect_file(xml_path, ctx=ctx)
    assert score >= 0.70

    scan = QualysXMLParser(ctx, xml_path).parse()
    assert len(scan.assets) == 1
    assert len(scan.assets[0].findings) == 1
    f = scan.assets[0].findings[0]
    assert f.title == "Trailing Glossary OpenSSL RCE"
    assert "CVE-2024-9901" in f.cves
    assert f.cvss_score == pytest.approx(9.1)
    assert f.solution == "Upgrade OpenSSL package immediately."

    # Adversarial XXE guard must fail closed on DOCTYPE/ENTITY in HOST_LIST_VM_DETECTION_OUTPUT
    xxe_path = tmp_path / "qualys_vmdr_xxe.xml"
    xxe_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE HOST_LIST_VM_DETECTION_OUTPUT [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<HOST_LIST_VM_DETECTION_OUTPUT>
  <RESPONSE><HOST_LIST><HOST><IP>10.0.0.1</IP><DETECTION_LIST><DETECTION><QID>1</QID><RESULTS>&xxe;</RESULTS></DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE>
</HOST_LIST_VM_DETECTION_OUTPUT>
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        QualysXMLParser(ctx, xxe_path).parse()


def test_ocsf_non_dict_finding_info_without_top_timestamp(tmp_path: Path) -> None:
    """R3-04 [Operational]: OCSF events without top-level time/time_dt and non-dict finding_info never crash."""
    ctx = _make_run_ctx(tmp_path)
    events = [
        {
            "class_uid": 2002,
            "category_uid": 2,
            "severity_id": 4,
            "message": "Non-dict finding_info string",
            "finding_info": "raw-string-not-object",
            "resources": [{"uid": "res-str-1", "name": "host-a.acme.test", "ip": "10.0.1.1"}],
        },
        {
            "class_uid": 2002,
            "category_uid": 2,
            "severity_id": 3,
            "message": "Non-dict finding_info list",
            "finding_info": ["unexpected", "list"],
            "resources": [{"uid": "res-list-2", "name": "host-b.acme.test", "ip": "10.0.1.2"}],
        },
        {
            "class_uid": 2002,
            "category_uid": 2,
            "severity_id": 2,
            "message": "Non-dict finding_info int",
            "finding_info": 42,
            "resources": [{"uid": "res-int-3", "name": "host-c.acme.test", "ip": "10.0.1.3"}],
        },
        {
            "class_uid": 2002,
            "category_uid": 2,
            "severity_id": 2,
            "message": "Null finding_info",
            "finding_info": None,
            "resources": [{"uid": "res-null-4", "name": "host-d.acme.test", "ip": "10.0.1.4"}],
        },
    ]
    ocsf_path = tmp_path / "ocsf_non_dict_fi.json"
    ocsf_path.write_text(json.dumps(events), encoding="utf-8")

    scan = OcsfParser(ctx, ocsf_path).parse()
    findings = [f for a in scan.assets for f in a.findings]
    assert len(findings) == 4
    titles = {f.title for f in findings}
    assert "Non-dict finding_info string" in titles
    assert "Non-dict finding_info list" in titles


def test_ocsf_multi_resource_isolates_device_and_top_container(tmp_path: Path) -> None:
    """R3-05 [Boundary]: Multi-resource OCSF events isolate top-level device and container metadata strictly to matching resources."""
    ctx = _make_run_ctx(tmp_path)
    event = {
        "class_uid": 2002,
        "category_uid": 2,
        "severity_id": 4,
        "time_dt": "2026-10-01T10:00:00Z",
        "finding_info": {"uid": "f-multi-05", "title": "Multi-resource isolation check"},
        "device": {
            "instance_uid": "i-0aaa1111222233334",
            "hostname": "alpha-node.corp.test",
            "ip": "10.20.1.10",
        },
        "container": {
            "uid": "ctr-alpha-111",
            "name": "api-container",
            "image": {"name": "ghcr.io/acme/api:1.2.3"},
        },
        "resources": [
            {
                "uid": "ctr-alpha-111",
                "name": "api-container",
                "type": "Container",
            },
            {
                "uid": "arn:aws:ec2:us-east-1:123456789012:instance/i-0aaa1111222233334",
                "name": "alpha-ec2",
                "type": "AWS::EC2::Instance",
            },
            {
                "uid": "arn:aws:ec2:us-east-1:123456789012:instance/i-0bbb5555666677778",
                "name": "beta-ec2",
                "type": "AWS::EC2::Instance",
            },
        ],
    }
    path = tmp_path / "ocsf_multi_iso.json"
    path.write_text(json.dumps(event), encoding="utf-8")

    records = [rec for batch in OcsfParser(ctx, path).iter_batches() for rec in batch]
    assert len(records) == 3

    by_res_id = {rec["asset_metadata"].get("cloud_resource_id") or rec["hostname"] or rec["image_or_repo"]: rec for rec in records}
    ctr_rec = next(r for r in records if r["asset_metadata"].get("cloud_resource_id") == "ctr-alpha-111")
    alpha_rec = next(r for r in records if r["asset_metadata"].get("cloud_resource_id") == "i-0aaa1111222233334")
    beta_rec = next(r for r in records if r["asset_metadata"].get("cloud_resource_id") == "i-0bbb5555666677778")

    # Container resource gets top-level container image, NOT unrelated device IP
    assert ctr_rec["image_or_repo"] == "ghcr.io/acme/api:1.2.3"
    assert ctr_rec["ip_address"] is None

    # Matching EC2 resource gets device IP/hostname, NOT container image
    assert alpha_rec["ip_address"] == "10.20.1.10"
    assert alpha_rec["hostname"] == "alpha-node.corp.test"
    assert alpha_rec["image_or_repo"] is None

    # Unrelated EC2 resource gets NEITHER device IP/hostname NOR container image
    assert beta_rec["ip_address"] is None
    assert beta_rec["hostname"] != "alpha-node.corp.test"
    assert beta_rec["image_or_repo"] is None
    assert len(by_res_id) >= 2


def test_ocsf_multi_resource_does_not_leak_top_container_image_to_non_container_resources(
    tmp_path: Path,
) -> None:
    """R3-38 [Boundary/Adversarial]: Multi-resource OCSF with non-matching top-level container never leaks container image to EC2/S3 resources."""
    ctx = _make_run_ctx(tmp_path)
    event_mixed = {
        "class_uid": 2002,
        "category_uid": 2,
        "severity_id": 4,
        "time_dt": "2026-10-01T11:00:00Z",
        "finding_info": {"uid": "f-r3-38-mixed", "title": "Mixed resources with unmatched top container"},
        "vulnerabilities": [
            {
                "cve": {"uid": "CVE-2024-3801"},
                "affected_packages": [{"purl": "pkg:pypi/requests@2.31.0"}],
            }
        ],
        "container": {
            "uid": "ctr-unmatched-999",
            "name": "sidecar-other",
            "image": {"name": "registry.acme.test/app:9.9.9"},
        },
        "resources": [
            {"uid": "ctr-primary-1", "name": "web-pod", "type": "Container"},
            {
                "uid": "arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef0",
                "name": "app-vm",
                "type": "AWS::EC2::Instance",
            },
            {
                "uid": "arn:aws:s3:::acme-prod-bucket",
                "name": "acme-prod-bucket",
                "type": "AWS::S3::Bucket",
            },
        ],
    }
    event_all_non_container = {
        "class_uid": 2002,
        "category_uid": 2,
        "severity_id": 3,
        "time_dt": "2026-10-01T11:05:00Z",
        "finding_info": {"uid": "f-r3-38-nonctr", "title": "Two EC2 instances with stray top container"},
        "container": {
            "uid": "ctr-stray-777",
            "name": "stray-ctr",
            "image": {"name": "registry.acme.test/stray:1.0"},
        },
        "resources": [
            {
                "uid": "arn:aws:ec2:us-east-1:111122223333:instance/i-0aaaa111122223333",
                "type": "AWS::EC2::Instance",
            },
            {
                "uid": "arn:aws:ec2:us-east-1:111122223333:instance/i-0bbbb444455556666",
                "type": "AWS::EC2::Instance",
            },
        ],
    }

    p1 = tmp_path / "ocsf_r3_38_mixed.json"
    p1.write_text(json.dumps(event_mixed), encoding="utf-8")
    recs1 = [r for batch in OcsfParser(ctx, p1).iter_batches() for r in batch]
    assert len(recs1) == 3

    ec2_rec = next(r for r in recs1 if r["asset_metadata"].get("cloud_resource_id") == "i-0123456789abcdef0")
    s3_rec = next(r for r in recs1 if r["asset_metadata"].get("cloud_resource_id") == "acme-prod-bucket")
    assert ec2_rec["image_or_repo"] is None
    assert ec2_rec["detection_mode"] == "cloud_cspm"
    assert s3_rec["image_or_repo"] is None
    assert s3_rec["detection_mode"] == "cloud_cspm"

    p2 = tmp_path / "ocsf_r3_38_nonctr.json"
    p2.write_text(json.dumps(event_all_non_container), encoding="utf-8")
    recs2 = [r for batch in OcsfParser(ctx, p2).iter_batches() for r in batch]
    assert len(recs2) == 2
    assert all(r["image_or_repo"] is None for r in recs2)
    assert all(r["detection_mode"] == "cloud_cspm" for r in recs2)


def test_nuclei_matched_at_ip_url_with_hostname_host_url_and_reverse(tmp_path: Path) -> None:
    """R3-06 [Operational]: Nuclei preserves both IP and hostname when matched-at is an IP URL and host is a hostname URL, and in reverse."""
    ctx = _make_run_ctx(tmp_path)
    lines = [
        json.dumps(
            {
                "template-id": "cve-2024-0601",
                "host": "https://portal.acme.test",
                "matched-at": "https://203.0.113.10:8443/admin",
                "type": "http",
                "info": {"name": "Forward IP in matched-at", "severity": "high"},
            }
        ),
        json.dumps(
            {
                "template-id": "cve-2024-0602",
                "host": "https://203.0.113.20:9443",
                "matched-at": "https://api.acme.test/v1/health",
                "type": "http",
                "info": {"name": "Reverse hostname in matched-at", "severity": "medium"},
            }
        ),
        json.dumps(
            {
                "template-id": "cve-2024-0603",
                "host": "https://user:topsecret@edge.acme.test:8443",
                "matched-at": "https://user:topsecret@203.0.113.30:8443/login",
                "type": "http",
                "info": {"name": "Credential stripping", "severity": "low"},
            }
        ),
    ]
    jsonl_path = tmp_path / "nuclei_ip_host.jsonl"
    jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    records = [r for batch in NucleiJSONLParser(ctx, jsonl_path).iter_batches() for r in batch]
    assert len(records) == 3

    rec_fwd, rec_rev, rec_cred = records
    assert rec_fwd["ip_address"] == "203.0.113.10"
    assert rec_fwd["hostname"] == "portal.acme.test"
    assert rec_fwd["affected_port"] == 8443
    assert rec_fwd["target_uri"] == "https://203.0.113.10:8443/admin"

    assert rec_rev["ip_address"] == "203.0.113.20"
    assert rec_rev["hostname"] == "api.acme.test"
    assert rec_rev["affected_port"] == 9443
    assert rec_rev["target_uri"] == "https://api.acme.test/v1/health"

    assert rec_cred["ip_address"] == "203.0.113.30"
    assert rec_cred["hostname"] == "edge.acme.test"
    assert "topsecret" not in str(rec_cred["target_uri"])
    assert "topsecret" not in str(rec_cred["plugin_output"])


def test_json_and_json_gz_jsonl_over_head_buffer_valid_and_nan_rejected(tmp_path: Path) -> None:
    """R3-07 [Operational/Adversarial]: .json and .json.gz JSONL with line 1 > 64 KiB validate cleanly and reject NaN/Infinity fail-closed."""
    ctx = _make_run_ctx(tmp_path)
    big_pad = "A" * 72_000  # Exceeds _HEAD_CHECK_BYTES (65,536)
    line1 = json.dumps({"class_uid": 2002, "padding": big_pad, "id": 1}).encode("utf-8")
    line2_ok = json.dumps({"class_uid": 2002, "id": 2, "score": 7.5}).encode("utf-8")
    line2_nan = b'{"class_uid": 2002, "id": 2, "score": NaN}'
    line1_inf = b'{"class_uid": 2002, "padding": "' + (b"B" * 70_000) + b'", "score": Infinity}'

    valid_payload = line1 + b"\n" + line2_ok + b"\n"
    nan_line2_payload = line1 + b"\n" + line2_nan + b"\n"
    inf_line1_payload = line1_inf + b"\n" + line2_ok + b"\n"

    # Valid .json and .json.gz JSONL with >64 KiB line 1
    p_json_ok = tmp_path / "large_line1.json"
    p_json_ok.write_bytes(valid_payload)
    assert FileInputValidator(ctx, p_json_ok).validate() == p_json_ok

    p_gz_ok = tmp_path / "large_line1.json.gz"
    p_gz_ok.write_bytes(gzip.compress(valid_payload))
    assert FileInputValidator(ctx, p_gz_ok).validate() == p_gz_ok

    # NaN on line 2 rejected in both .json and .json.gz
    p_json_nan = tmp_path / "large_line1_nan.json"
    p_json_nan.write_bytes(nan_line2_payload)
    with pytest.raises(SystemExit) as exc_jn:
        FileInputValidator(ctx, p_json_nan).validate()
    assert exc_jn.value.code == 1

    p_gz_nan = tmp_path / "large_line1_nan.json.gz"
    p_gz_nan.write_bytes(gzip.compress(nan_line2_payload))
    with pytest.raises(SystemExit) as exc_gn:
        FileInputValidator(ctx, p_gz_nan).validate()
    assert exc_gn.value.code == 1

    # Infinity on line 1 rejected in both .json and .json.gz
    p_json_inf = tmp_path / "large_line1_inf.json"
    p_json_inf.write_bytes(inf_line1_payload)
    with pytest.raises(SystemExit) as exc_ji:
        FileInputValidator(ctx, p_json_inf).validate()
    assert exc_ji.value.code == 1

    p_gz_inf = tmp_path / "large_line1_inf.json.gz"
    p_gz_inf.write_bytes(gzip.compress(inf_line1_payload))
    with pytest.raises(SystemExit) as exc_gi:
        FileInputValidator(ctx, p_gz_inf).validate()
    assert exc_gi.value.code == 1


def test_scoring_exposure_track_rejects_bool_nan_and_bad_types(tmp_path: Path) -> None:
    """R3-08 [Adversarial]: scoring.schema.json, ConfigValidator, and ConfigProjector reject bool, NaN/Inf, negative, and bad-type exposure_track fields."""
    ctx = _make_run_ctx(tmp_path)
    defaults = ConfigSource.load_packaged_defaults()

    bad_exposure_tracks: List[Any] = [
        {"aci_high_impact_bonus": True},
        {"exposure_bonus": False},
        {"aci_chain_bonus": float("nan")},
        {"cwe_high_impact_bonus": float("inf")},
        {"aci_exposure_bonus": -0.5},
        {"exposure_bonus": "1.5"},
        {"severity_base": {"critical": True}},
        {"severity_base": {"high": "7.0"}},
        {"severity_base": {"medium": float("nan")}},
        {"severity_base": "not-an-object"},
        {"aci_high_impact_caps": "remote_execution"},
        {"aci_high_impact_caps": [""]},
        {"aci_high_impact_caps": [123]},
        {"unknown_bonus_field": 1.0},
        "not-a-dict",
    ]
    for bad_et in bad_exposure_tracks:
        s_bad = deepcopy(defaults.scoring_config)
        s_bad["exposure_track"] = bad_et
        with pytest.raises(RuntimeError):
            ConfigValidator.validate(
                ctx,
                RawConfigPayloads(
                    deepcopy(defaults.global_config),
                    s_bad,
                    deepcopy(defaults.topn_config),
                ),
            )
        with pytest.raises(ValueError):
            build_scoring_policy_v2(s_bad, defaults.global_config)

    # Valid custom exposure_track passes validation and projection cleanly
    s_good = deepcopy(defaults.scoring_config)
    s_good["exposure_track"] = {
        "severity_base": {"critical": 9.0, "high": 7.5},
        "aci_high_impact_caps": ["remote_execution", "auth_bypass"],
        "aci_high_impact_bonus": 3.0,
        "exposure_bonus": 1.25,
    }
    val_good = ConfigValidator.validate(
        ctx,
        RawConfigPayloads(deepcopy(defaults.global_config), s_good, deepcopy(defaults.topn_config)),
    )
    pol = ConfigProjector.project(val_good).scoring_policy
    assert pol is not None
    assert pol.exposure_track["severity_base"]["critical"] == pytest.approx(9.0)
    assert pol.exposure_track["aci_high_impact_caps"] == ("remote_execution", "auth_bypass")
    assert pol.exposure_track["aci_high_impact_bonus"] == pytest.approx(3.0)


def test_openvas_rejects_foreign_and_empty_xml_while_accepting_empty_report(tmp_path: Path) -> None:
    """R3-09 [Boundary/Adversarial]: OpenVASXMLParser rejects foreign XML roots and empty files fail-closed while accepting valid empty <report>."""
    ctx = _make_run_ctx(tmp_path)

    # Foreign XML roots fail closed
    for fname, content in (
        ("foreign_nessus.xml", '<?xml version="1.0"?><NessusClientData_v2><Report name="x"/></NessusClientData_v2>'),
        ("foreign_other.xml", '<?xml version="1.0"?><custom_feed><item>1</item></custom_feed>'),
        ("empty_doc.xml", "   \n  "),
    ):
        p = tmp_path / fname
        p.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError):
            OpenVASXMLParser(ctx, p).parse()

    # Valid empty OpenVAS <report> succeeds cleanly with 0 findings
    empty_rep = tmp_path / "openvas_empty_report.xml"
    empty_rep.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<report id="rep-empty-01"><creation_time>2026-10-01T00:00:00Z</creation_time><results/></report>\n',
        encoding="utf-8",
    )
    scan = OpenVASXMLParser(ctx, empty_rep).parse()
    assert scan.assets == []
    assert scan.scan_metadata.scan_name == "rep-empty-01"

    empty_gvm = tmp_path / "openvas_empty_get_reports.xml"
    empty_gvm.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<get_reports_response status="200"><report id="rep-empty-02"><results/></report></get_reports_response>\n',
        encoding="utf-8",
    )
    scan2 = OpenVASXMLParser(ctx, empty_gvm).parse()
    assert scan2.assets == []
    assert scan2.scan_metadata.scan_name == "rep-empty-02"


def test_qualys_csv_severity_zero_maps_informational_and_empty_dropped(tmp_path: Path) -> None:
    """R3-10 [Ergonomics/Operational]: Qualys CSV maps severity '0' to 'Informational' and drops empty/hostless rows cleanly."""
    ctx = _make_run_ctx(tmp_path)
    assert QualysCSVParser._map_severity("0", None) == "Informational"
    assert QualysCSVParser._map_severity(" 0 ", None) == "Informational"

    csv_path = tmp_path / "qualys_sev0.csv"
    csv_path.write_text(
        "IP,DNS,QID,Title,Severity,CVSS3.1 Base,CVE ID\n"
        "10.10.5.5,info-host.acme.test,45000,Banner Informational Notice,0,,\n"
        ",,,,,,\n"
        ",,45001,Missing Host Row,3,,\n",
        encoding="utf-8",
    )
    scan = QualysCSVParser(ctx, csv_path).parse()
    findings = [f for a in scan.assets for f in a.findings]
    assert len(findings) == 1
    assert findings[0].title == "Banner Informational Notice"
    assert findings[0].severity == "Informational"


def test_inventory_sniff_gcp_compute_machine_type_array_and_dict(tmp_path: Path) -> None:
    """R3-11 [Ergonomics/Boundary]: _sniff_json_format detects GCP Compute via machineType in dict/array/items without hijacking other formats."""
    fake_path = tmp_path / "inventory.json"

    # Single dict with machineType (no networkInterfaces)
    assert _sniff_json_format(
        {"name": "gce-web-1", "machineType": "zones/us-central1-a/machineTypes/n2-standard-4"},
        fake_path,
    ) == "gcp-compute"

    # Top-level list with machineType
    assert _sniff_json_format(
        [{"name": "gce-web-2", "machineType": "zones/us-central1-a/machineTypes/e2-medium"}],
        fake_path,
    ) == "gcp-compute"

    # items[] envelope with machineType
    assert _sniff_json_format(
        {"items": [{"name": "gce-web-3", "machineType": "zones/us-east1-b/machineTypes/n2-standard-2"}]},
        fake_path,
    ) == "gcp-compute"

    # Anti-hijack: Azure, NetBox, CrowdStrike, ServiceNow records carrying a machineType field must not be stolen by gcp-compute
    assert _sniff_json_format(
        {"vmId": "azure-vm-01", "machineType": "Standard_D2s_v3", "name": "az-node"},
        fake_path,
    ) == "azure-vm"
    assert _sniff_json_format(
        [{"primary_ip4": {"address": "10.0.0.5/24"}, "machineType": "rack-1u", "name": "nb-node"}],
        fake_path,
    ) == "netbox-json"
    assert _sniff_json_format(
        {"device_id": "cs-1234", "local_ip": "10.0.0.6", "machineType": "Server"},
        fake_path,
    ) == "crowdstrike-hosts-json"
    assert _sniff_json_format(
        {"sys_id": "sn-1234", "ip_address": "10.0.0.7", "machineType": "Virtual"},
        fake_path,
    ) == "servicenow-json"


def test_fuzz_targets_exercise_all_9_parsers_on_corpus_and_hostile_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-12 [Adversarial]: fuzz_one_input exercises all 9 streaming parsers, survives hostile bytes, and never swallows KeyError/IndexError/AttributeError."""
    from fuzz import targets as fuzz_targets_mod

    seen_parsers: set[type] = set()
    orig_drain = fuzz_targets_mod._drain_parser

    def _recording_drain(parser: Any) -> None:
        seen_parsers.add(type(parser))
        orig_drain(parser)

    monkeypatch.setattr(fuzz_targets_mod, "_drain_parser", _recording_drain)

    valid_samples = [
        # 1. SARIF
        b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"results":[{"ruleId":"CVE-2024-0001","message":{"text":"ok"}}]}]}',
        # 2. Nuclei JSONL
        b'{"template-id":"t1","host":"https://a.test","info":{"name":"N","severity":"low"}}\n',
        # 3. Nessus XML
        b'<?xml version="1.0"?><NessusClientData_v2><Report name="R"><ReportHost name="10.0.0.1"><ReportItem pluginID="1" pluginName="P" severity="2" port="80" protocol="tcp"/></ReportHost></Report></NessusClientData_v2>',
        # 4. OpenVAS XML
        b'<?xml version="1.0"?><report id="r1"><results><result><host>10.0.0.1</host><port>443/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>NVT</name></nvt></result></results></report>',
        # 5. Nmap XML
        b'<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>',
        # 6. OCSF JSON
        b'{"class_uid":2002,"category_uid":2,"severity_id":3,"finding_info":{"uid":"f1","title":"T"},"resources":[{"uid":"r1","ip":"10.0.0.1"}]}',
        # 7. OCSF Gzip
        gzip.compress(b'{"class_uid":2002,"category_uid":2,"severity_id":3,"finding_info":{"uid":"f2","title":"T2"},"resources":[{"uid":"r2","ip":"10.0.0.2"}]}'),
        # 8. Qualys XML
        b'<?xml version="1.0"?><ASSET_DATA_REPORT><HOST_LIST><HOST><IP>10.0.0.1</IP><VULN_INFO_LIST><VULN_INFO><QID>100</QID><SEVERITY>3</SEVERITY></VULN_INFO></VULN_INFO_LIST></HOST></HOST_LIST></ASSET_DATA_REPORT>',
        # 9. Qualys CSV & Nessus CSV
        b"IP,DNS,QID,Title,Severity\n10.0.0.1,h.test,100,T,3\n",
        b"Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name\n100,CVE-2024-0001,7.5,High,10.0.0.1,tcp,443,Demo\n",
    ]
    hostile_samples = [
        b"",
        b"\x00\xff\xfe\x80invalid-utf8",
        b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>',
        b'{"a": NaN, "b": Infinity}',
        b"[" * 400 + b"]" * 400,
        b"\x1f\x8b\x08\x00truncated-gzip",
    ]

    for payload in [*valid_samples, *hostile_samples]:
        fuzz_targets_mod.fuzz_one_input(payload)

    expected_9_parsers = {
        SarifParser,
        NucleiJSONLParser,
        NessusXMLParser,
        OpenVASXMLParser,
        NmapXMLParser,
        OcsfParser,
        QualysXMLParser,
        QualysCSVParser,
        NessusCSVParser,
    }
    assert seen_parsers == expected_9_parsers

    # _run_expected must NEVER swallow genuine programming errors
    for exc_cls in (KeyError, IndexError, AttributeError):
        with pytest.raises(exc_cls):
            fuzz_targets_mod._run_expected(lambda cls=exc_cls: (_ for _ in ()).throw(cls("boom")))


# ===========================================================================
# PILLAR 2 — VEX, ENRICHMENT, PURL/ECO, RO MOUNTS, TOPN PARITY, CACHE, ML
# (R3-13..R3-22, R3-39..R3-41)
# ===========================================================================


def test_vex_requires_subcomponent_purl_persists_through_db_migration_and_reenrich(tmp_path: Path) -> None:
    """R3-13 [Boundary/Operational]: OpenVEX subcomponent requires_subcomponent_purl persists in DB, loads back, and survives clone_run_for_re_enrichment."""
    openvex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://vendor.acme.test/vex/doc-r3-13",
        "author": "vendor-psirt",
        "timestamp": "2026-10-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-1301"},
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Vulnerable helper in requests is never invoked in this image.",
                "products": [
                    {
                        "@id": "pkg:oci/acme-app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?repository_url=ghcr.io/acme/app",
                        "subcomponents": [{"@id": "pkg:pypi/requests@2.31.0"}],
                    }
                ],
            }
        ],
    }
    stmts, doc_meta = parse_vex_json_bytes(
        json.dumps(openvex_doc).encode("utf-8"),
        source_name="vendor.openvex.json",
    )
    assert len(stmts) == 1
    assert stmts[0].requires_subcomponent_purl is True

    reg = VexRegistry(statements=tuple(stmts), documents=(doc_meta,), aggregate_sha256=doc_meta["document_sha256"])

    # In-memory check: subcomponent PURL suppresses; parent image without subcomponent PURL does NOT
    ev_sub = reg.evaluate_finding(
        cve_ids=["CVE-2024-1301"],
        package_purl="pkg:pypi/requests@2.31.0",
        image_or_repo="ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    assert ev_sub.suppress is True
    assert ev_sub.effective_status == "not_affected"

    ev_parent_none = reg.evaluate_finding(
        cve_ids=["CVE-2024-1301"],
        package_purl=None,
        image_or_repo="ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    assert ev_parent_none.matched is False
    assert ev_parent_none.suppress is False

    # Persist to DuckDB, reload, and clone for --re-enrich
    db_path = tmp_path / "vex_r3_13.db"
    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-r3-13",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-1301"], scanner_sig="trivy:1301", title="Subcomponent CVE")],
        )
        upsert_vex_statements(db, "run-r3-13", reg.to_db_rows("run-r3-13"))

        listed = list_vex_statements(db, "run-r3-13")
        assert len(listed) == 1
        assert listed[0]["requires_subcomponent_purl"] is True

        reloaded = load_vex_registry_from_db(db, "run-r3-13")
        assert reloaded is not None
        assert reloaded.statements[0].requires_subcomponent_purl is True
        assert reloaded.evaluate_finding(
            cve_ids=["CVE-2024-1301"],
            package_purl=None,
            image_or_repo="ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ).suppress is False

        clone_run_for_re_enrichment(db, "run-r3-13", "run-r3-13-re")
        reloaded_re = load_vex_registry_from_db(db, "run-r3-13-re")
        assert reloaded_re is not None
        assert reloaded_re.statements[0].requires_subcomponent_purl is True
        assert reloaded_re.evaluate_finding(
            cve_ids=["CVE-2024-1301"],
            package_purl="pkg:pypi/requests@2.31.0",
            image_or_repo="ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ).suppress is True
        assert reloaded_re.evaluate_finding(
            cve_ids=["CVE-2024-1301"],
            package_purl=None,
            image_or_repo="ghcr.io/acme/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ).suppress is False


def test_vex_subcomponent_flag_survives_legacy_db_migration_and_re_enrich(tmp_path: Path) -> None:
    """R3-39 [Boundary/Operational]: Pre-migration legacy vex_statements table (no requires_subcomponent_purl column) infers, migrates/backfills, and preserves flag through re-enrich."""
    db_path = tmp_path / "vex_legacy_r3_39.db"
    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-legacy-39",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-3901"], scanner_sig="trivy:3901", title="Legacy VEX Finding")],
        )
        # Simulate pre-R3 legacy schema without requires_subcomponent_purl column
        db.execute("DROP TABLE vex_statements")
        db.execute(
            """
            CREATE TABLE vex_statements (
                run_id VARCHAR NOT NULL,
                statement_id VARCHAR NOT NULL,
                source_format VARCHAR NOT NULL,
                document_id VARCHAR,
                document_sha256 VARCHAR NOT NULL,
                source_file VARCHAR,
                vuln_id VARCHAR NOT NULL,
                status VARCHAR NOT NULL,
                justification VARCHAR,
                impact_statement VARCHAR,
                action_statement VARCHAR,
                timestamp VARCHAR,
                product_purls_json VARCHAR DEFAULT '[]',
                product_refs_json VARCHAR DEFAULT '[]',
                asset_selectors_json VARCHAR DEFAULT '[]',
                author VARCHAR,
                valid_for_suppression BOOLEAN NOT NULL DEFAULT FALSE,
                validation_note VARCHAR,
                PRIMARY KEY (run_id, statement_id)
            )
            """
        )
        sha_a = "1" * 64
        # Row A: OpenVEX with both product_purls AND asset_selectors -> subcomponent-scoped
        db.execute(
            """
            INSERT INTO vex_statements VALUES (
                ?, 'stmt-sub', 'openvex', 'doc-a', ?, 'legacy.openvex.json',
                'CVE-2024-3901', 'not_affected', 'vulnerable_code_not_in_execute_path',
                'Subcomponent path unused.', NULL, '2026-10-01T00:00:00Z',
                '["pkg:pypi/urllib3@2.0.0"]', '["pkg:pypi/urllib3@2.0.0"]',
                '["ghcr.io/acme/web:1.0"]', 'psirt', TRUE, NULL
            )
            """,
            ["run-legacy-39", sha_a],
        )
        # Row B: OpenVEX with product_purls ONLY (no asset_selectors) -> NOT subcomponent-only
        db.execute(
            """
            INSERT INTO vex_statements VALUES (
                ?, 'stmt-pkg-only', 'openvex', 'doc-a', ?, 'legacy.openvex.json',
                'CVE-2024-3902', 'not_affected', 'component_not_present',
                'Package not bundled.', NULL, '2026-10-01T00:00:00Z',
                '["pkg:pypi/flask@3.0.0"]', '["pkg:pypi/flask@3.0.0"]',
                '[]', 'psirt', TRUE, NULL
            )
            """,
            ["run-legacy-39", sha_a],
        )

        # 1. Pre-migration RO compatibility check (column absent)
        pre_listed = {r["statement_id"]: r for r in list_vex_statements(db, "run-legacy-39")}
        assert pre_listed["stmt-sub"]["requires_subcomponent_purl"] is True
        assert pre_listed["stmt-pkg-only"]["requires_subcomponent_purl"] is False

        pre_reg = load_vex_registry_from_db(db, "run-legacy-39")
        assert pre_reg is not None
        assert pre_reg.evaluate_finding(
            cve_ids=["CVE-2024-3901"],
            package_purl=None,
            image_or_repo="ghcr.io/acme/web:1.0",
        ).suppress is False

        # 2. Schema migration adds column & backfills legacy rows accurately
        ensure_v21_schema(db.conn)
        post_listed = {r["statement_id"]: r for r in list_vex_statements(db, "run-legacy-39")}
        assert post_listed["stmt-sub"]["requires_subcomponent_purl"] is True
        assert post_listed["stmt-pkg-only"]["requires_subcomponent_purl"] is False

        # 3. Re-enrich clone preserves backfilled flag
        clone_run_for_re_enrichment(db, "run-legacy-39", "run-legacy-39-re")
        re_reg = load_vex_registry_from_db(db, "run-legacy-39-re")
        assert re_reg is not None
        by_sid = {s.statement_id: s for s in re_reg.statements}
        assert by_sid["stmt-sub"].requires_subcomponent_purl is True
        assert by_sid["stmt-pkg-only"].requires_subcomponent_purl is False
        assert re_reg.evaluate_finding(
            cve_ids=["CVE-2024-3901"],
            package_purl=None,
            image_or_repo="ghcr.io/acme/web:1.0",
        ).suppress is False
        assert re_reg.evaluate_finding(
            cve_ids=["CVE-2024-3901"],
            package_purl="pkg:pypi/urllib3@2.0.0",
            image_or_repo="ghcr.io/acme/web:1.0",
        ).suppress is True


def test_vex_multi_cve_suppression_requires_valid_not_affected_for_all_cves() -> None:
    """R3-14 [Adversarial]: Multi-CVE finding is suppressed ONLY when every CVE independently resolves to valid non-conflicting not_affected."""
    purl = "pkg:pypi/demo@1.0.0"
    sha = "2" * 64

    def _stmt(sid: str, cve: str, status: str, *, valid: bool = True) -> VexStatement:
        return VexStatement(
            statement_id=sid,
            source_format="openvex",
            document_id="doc-r3-14",
            document_sha256=sha,
            source_file="multi.openvex.json",
            vuln_id=cve,
            status=status,
            justification="code_not_reachable" if (status == "not_affected" and valid) else None,
            impact_statement="Unreachable code path." if (status == "not_affected" and valid) else None,
            action_statement=None,
            timestamp="2026-10-01T00:00:00Z",
            product_purls=(purl,),
            product_refs=(purl,),
            asset_selectors=(),
            author="psirt",
            valid_for_suppression=(status == "not_affected" and valid),
            validation_note=None,
            requires_subcomponent_purl=False,
        )

    reg = VexRegistry(
        statements=(
            _stmt("s1", "CVE-2024-1401", "not_affected", valid=True),
            _stmt("s2", "CVE-2024-1402", "not_affected", valid=True),
            _stmt("s3", "CVE-2024-1403", "affected", valid=False),
            _stmt("s4", "CVE-2024-1405", "not_affected", valid=False),
        ),
        documents=({"source_file": "multi.openvex.json", "document_sha256": sha},),
        aggregate_sha256=sha,
    )

    # All CVEs validly not_affected -> suppress=True
    ev_all = evaluate_vex_for_finding(reg, cve_ids=["CVE-2024-1401", "CVE-2024-1402"], package_purl=purl)
    assert ev_all.suppress is True
    assert ev_all.effective_status == "not_affected"

    # Partial coverage (CVE-2024-1404 uncovered) -> NEVER suppress
    ev_partial = evaluate_vex_for_finding(reg, cve_ids=["CVE-2024-1401", "CVE-2024-1404"], package_purl=purl)
    assert ev_partial.suppress is False
    assert ev_partial.effective_status == "advisory_incomplete"
    assert "CVE-2024-1404" in ev_partial.rationale

    # Mixed not_affected + affected -> blocked by affected
    ev_mixed = evaluate_vex_for_finding(reg, cve_ids=["CVE-2024-1401", "CVE-2024-1403"], package_purl=purl)
    assert ev_mixed.suppress is False
    assert ev_mixed.effective_status == "affected"

    # Mixed valid not_affected + incomplete not_affected -> blocked by advisory_incomplete
    ev_incomp = evaluate_vex_for_finding(reg, cve_ids=["CVE-2024-1401", "CVE-2024-1405"], package_purl=purl)
    assert ev_incomp.suppress is False
    assert ev_incomp.effective_status == "advisory_incomplete"

    # Conflict override (CISA KEV contradicts not_affected) -> preserved across multi-CVE
    ev_kev = evaluate_vex_for_finding(
        reg,
        cve_ids=["CVE-2024-1401", "CVE-2024-1402"],
        package_purl=purl,
        in_kev=True,
    )
    assert ev_kev.suppress is False
    assert ev_kev.conflict_override is True
    assert ev_kev.effective_status == "conflict_override"


def test_cve_scoped_purl_and_package_enrichment_rejects_unrelated_cves(tmp_path: Path) -> None:
    """R3-15 [Boundary/Adversarial]: populate_enrichment_snapshots PURL fallback filters GHSA/OSV advisories strictly by target CVE."""
    ctx = _make_run_ctx(tmp_path)
    db_path = tmp_path / "enrich_r3_15.db"
    purl = "pkg:pypi/requests@2.31.0"

    adv_unrelated = {
        "id": "GHSA-9999-aaaa-bbbb",
        "cve_id": "CVE-2024-9999",
        "aliases": ["CVE-2024-9999"],
        "cvss": {"score": 9.8, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    }
    adv_matching = {
        "id": "GHSA-5001-cccc-dddd",
        "cve_id": "CVE-2024-5001",
        "aliases": ["CVE-2024-5001"],
        "cvss": {"score": 5.3, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    }
    osv_unrelated = {
        "id": "PYSEC-2024-9999",
        "aliases": ["CVE-2024-9999"],
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }

    fake_ghsa = SimpleNamespace(lookup_by_purl=lambda p: [adv_unrelated, adv_matching] if p == purl else [])
    fake_osv = SimpleNamespace(
        lookup_by_cve=lambda _c: [],
        lookup_by_purl=lambda p: [osv_unrelated] if p == purl else [],
    )

    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-r3-15",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[
                _norm_rec(
                    cves=["CVE-2024-5001"],
                    scanner_sig="trivy:5001",
                    title="Target CVE Finding",
                    package_purl=purl,
                    scanner_cvss_score=None,
                ),
                _norm_rec(
                    cves=["CVE-2024-5002"],
                    scanner_sig="trivy:5002",
                    title="Uncovered CVE Same PURL",
                    package_purl=purl,
                    scanner_cvss_score=None,
                ),
            ],
        )
        app_enrichment_mod.populate_enrichment_snapshots(
            db,
            "run-r3-15",
            ctx,
            {"ghsa_source": fake_ghsa, "osv_source": fake_osv},
        )
        rows = {
            str(r[0]): (r[1], r[2])
            for r in db.execute(
                "SELECT cve_id, cvss_score, cvss_provenance FROM enrichment_snapshots WHERE run_id = ?",
                ["run-r3-15"],
            ).fetchall()
        }
        # CVE-2024-5001 receives ONLY its matching 5.3 advisory, NOT unrelated 9.8
        assert rows["CVE-2024-5001"][0] == pytest.approx(5.3)
        assert rows["CVE-2024-5001"][1] == "GHSA"
        # CVE-2024-5002 has NO matching advisory -> remains Missing (zero bleed from CVE-2024-9999 / CVE-2024-5001)
        assert rows["CVE-2024-5002"][0] is None
        assert rows["CVE-2024-5002"][1] == "Missing"


def test_package_fallback_enrichment_filters_by_finding_cves(tmp_path: Path) -> None:
    """R3-40 [Boundary/Adversarial]: enrich_scan_results, GHSAEnrichmentSource, and OSVEnrichmentSource filter package fallback advisories by finding.cves."""
    ctx = _make_run_ctx(tmp_path)

    adv_unrelated = {
        "id": "GHSA-xxxx-0001-0002",
        "cve_id": "CVE-2024-9998",
        "aliases": ["CVE-2024-9998"],
        "ecosystem": "npm",
        "package_name": "lodash",
        "severity": "critical",
        "references": [{"url": "https://github.com/advisories/GHSA-xxxx-0001-0002"}],
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}],
    }
    adv_matching = {
        "id": "GHSA-yyyy-0003-0004",
        "cve_id": "CVE-2024-6001",
        "aliases": ["CVE-2024-6001"],
        "ecosystem": "npm",
        "package_name": "lodash",
        "severity": "medium",
        "references": [{"url": "https://github.com/advisories/GHSA-yyyy-0003-0004"}],
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}],
    }

    # 1. enrich_scan_results rejects unrelated CVE package advisories and accepts matching or CVE-less findings
    f_unmatched = Finding(
        finding_id="f-unmatched",
        asset_id="a1",
        vuln_id="trivy:lodash-1",
        title="lodash issue",
        description="lodash",
        severity="Medium",
        cves=["CVE-2024-6002"],
    )
    f_unmatched.package_purl = "pkg:npm/lodash@4.17.20"
    f_matched = Finding(
        finding_id="f-matched",
        asset_id="a1",
        vuln_id="trivy:lodash-2",
        title="lodash issue",
        description="lodash",
        severity="Medium",
        cves=["CVE-2024-6001"],
    )
    f_matched.package_purl = "pkg:npm/lodash@4.17.20"
    f_no_cve = Finding(
        finding_id="f-nocve",
        asset_id="a1",
        vuln_id="trivy:lodash-3",
        title="lodash issue without CVE",
        description="lodash",
        severity="Medium",
        cves=[],
    )
    f_no_cve.package_purl = "pkg:npm/lodash@4.17.20"
    scan = ScanResult(
        scan_metadata=_make_scan_metadata("r3-40", asset_count=1, vulnerability_count=3),
        assets=[Asset(hostname="h1", ip_address="10.0.0.1", findings=[f_unmatched, f_matched, f_no_cve])],
    )
    enrich_scan_results(
        ctx,
        scan,
        ghsa_package_data={("npm", "lodash"): [adv_unrelated, adv_matching]},
        osv_package_data={("npm", "lodash"): [adv_unrelated, adv_matching]},
        offline_mode=True,
    )
    assert f_unmatched.enriched is False
    assert not any("GHSA-xxxx-0001-0002" in r for r in f_unmatched.references)
    assert f_matched.enriched is True
    assert any("GHSA-yyyy-0003-0004" in r for r in f_matched.references)
    assert not any("GHSA-xxxx-0001-0002" in r for r in f_matched.references)
    assert f_no_cve.enriched is True

    # 2. GHSAEnrichmentSource.enrich_finding(by_package=True) filters by finding.cves
    ghsa_dir = tmp_path / "ghsa_feed"
    ghsa_dir.mkdir(mode=0o700)
    ghsa_feed_file = ghsa_dir / "advisories.json"
    ghsa_feed_file.write_text(json.dumps([adv_unrelated, adv_matching]), encoding="utf-8")
    os.chmod(ghsa_feed_file, 0o600)
    ghsa_src = GHSAEnrichmentSource(ctx)
    assert ghsa_src.load_offline(db_path=str(ghsa_dir)) is True
    assert ghsa_src.enrich_finding(f_unmatched, by_cve=False, by_package=True) is None
    ghsa_hit = ghsa_src.enrich_finding(f_matched, by_cve=False, by_package=True)
    assert ghsa_hit is not None
    assert [a["id"] for a in ghsa_hit["advisories"]] == ["GHSA-yyyy-0003-0004"]

    # 3. OSVEnrichmentSource.enrich_finding(by_package=True) filters by finding.cves
    osv_dir = tmp_path / "osv_feed"
    osv_dir.mkdir(mode=0o700)
    osv_u_file = osv_dir / "osv_unrelated.json"
    osv_m_file = osv_dir / "osv_matching.json"
    osv_u_file.write_text(json.dumps(adv_unrelated), encoding="utf-8")
    osv_m_file.write_text(json.dumps(adv_matching), encoding="utf-8")
    os.chmod(osv_u_file, 0o600)
    os.chmod(osv_m_file, 0o600)
    osv_src = OSVEnrichmentSource(ctx)
    assert osv_src.load_offline(db_path=str(osv_dir)) is True
    assert osv_src.enrich_finding(f_unmatched, by_cve=False, by_ghsa=False, by_package=True) is None
    osv_hit = osv_src.enrich_finding(f_matched, by_cve=False, by_ghsa=False, by_package=True)
    assert osv_hit is not None
    assert osv_hit["advisory_ids"] == ["GHSA-yyyy-0003-0004"]


def test_purl_and_ecosystem_isolation_no_cross_ecosystem_fallback(tmp_path: Path) -> None:
    """R3-16 [Boundary/Adversarial]: GHSA and OSV PURL lookups enforce strict ecosystem isolation with zero cross-ecosystem fallback."""
    ctx = _make_run_ctx(tmp_path)
    npm_adv = {
        "id": "GHSA-npm1-2222-3333",
        "cve_id": "CVE-2024-1601",
        "aliases": ["CVE-2024-1601"],
        "ecosystem": "npm",
        "package_name": "requests",
        "affected": [{"package": {"ecosystem": "npm", "name": "requests"}}],
    }

    ghsa_dir = tmp_path / "ghsa_iso"
    ghsa_dir.mkdir(mode=0o700)
    ghsa_iso_f = ghsa_dir / "npm_requests.json"
    ghsa_iso_f.write_text(json.dumps([npm_adv]), encoding="utf-8")
    os.chmod(ghsa_iso_f, 0o600)
    ghsa_src = GHSAEnrichmentSource(ctx)
    assert ghsa_src.load_offline(db_path=str(ghsa_dir)) is True

    osv_dir = tmp_path / "osv_iso"
    osv_dir.mkdir(mode=0o700)
    osv_iso_f = osv_dir / "npm_requests.json"
    osv_iso_f.write_text(json.dumps(npm_adv), encoding="utf-8")
    os.chmod(osv_iso_f, 0o600)
    osv_src = OSVEnrichmentSource(ctx)
    assert osv_src.load_offline(db_path=str(osv_dir)) is True

    # In-memory lookup: pypi requests MUST NOT fall back to npm requests
    assert ghsa_src.lookup_by_purl("pkg:pypi/requests@2.31.0") == []
    assert osv_src.lookup_by_purl("pkg:pypi/requests@2.31.0") == []
    assert len(ghsa_src.lookup_by_purl("pkg:npm/requests@1.0.0")) == 1
    assert len(osv_src.lookup_by_purl("pkg:npm/requests@1.0.0")) == 1

    # Fresh instances hydrating from SQLite cache MUST preserve ecosystem isolation
    ghsa_warm = GHSAEnrichmentSource(ctx)
    osv_warm = OSVEnrichmentSource(ctx)
    assert ghsa_warm.lookup_by_purl("pkg:pypi/requests@2.31.0") == []
    assert osv_warm.lookup_by_purl("pkg:pypi/requests@2.31.0") == []
    assert len(ghsa_warm.lookup_by_purl("pkg:npm/requests@1.0.0")) == 1
    assert len(osv_warm.lookup_by_purl("pkg:npm/requests@1.0.0")) == 1


def test_ghsa_and_osv_package_lookup_respects_purl_or_explicit_ecosystem(tmp_path: Path) -> None:
    """R3-41 [Boundary]: GHSA, OSV, and enrich_scan_results respect explicit finding ecosystem/package_ecosystem and PURL ecosystem."""
    ctx = _make_run_ctx(tmp_path)
    npm_adv = {
        "id": "GHSA-eco1-4100-4101",
        "cve_id": "CVE-2024-4101",
        "aliases": ["CVE-2024-4101"],
        "ecosystem": "npm",
        "package_name": "lodash",
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}],
        "references": [{"url": "https://github.com/advisories/GHSA-eco1-4100-4101"}],
    }

    ghsa_dir = tmp_path / "ghsa_eco"
    ghsa_dir.mkdir(mode=0o700)
    ghsa_eco_f = ghsa_dir / "npm_lodash.json"
    ghsa_eco_f.write_text(json.dumps([npm_adv]), encoding="utf-8")
    os.chmod(ghsa_eco_f, 0o600)
    ghsa_src = GHSAEnrichmentSource(ctx)
    assert ghsa_src.load_offline(db_path=str(ghsa_dir)) is True

    osv_dir = tmp_path / "osv_eco"
    osv_dir.mkdir(mode=0o700)
    osv_eco_f = osv_dir / "npm_lodash.json"
    osv_eco_f.write_text(json.dumps(npm_adv), encoding="utf-8")
    os.chmod(osv_eco_f, 0o600)
    osv_src = OSVEnrichmentSource(ctx)
    assert osv_src.load_offline(db_path=str(osv_dir)) is True

    # Finding with explicit ecosystem='pypi' mentioning 'lodash' must NOT match npm lodash
    f_wrong_eco = Finding(
        finding_id="f-eco-pypi",
        asset_id="a1",
        vuln_id="trivy:lodash-eco-1",
        title="Vulnerable lodash helper",
        description="lodash detected",
        severity="Medium",
        cves=["CVE-2024-4101"],
    )
    f_wrong_eco.package_purl = None
    f_wrong_eco.ecosystem = "pypi"
    assert ghsa_src.enrich_finding(f_wrong_eco, by_cve=False, by_package=True) is None
    assert osv_src.enrich_finding(f_wrong_eco, by_cve=False, by_ghsa=False, by_package=True) is None

    scan_wrong = ScanResult(
        scan_metadata=_make_scan_metadata("eco-wrong", asset_count=1, vulnerability_count=1),
        assets=[Asset(hostname="h", ip_address="10.0.0.1", findings=[f_wrong_eco])],
    )
    enrich_scan_results(
        ctx,
        scan_wrong,
        ghsa_package_data={("npm", "lodash"): [npm_adv]},
        osv_package_data={("npm", "lodash"): [npm_adv]},
        offline_mode=True,
    )
    assert f_wrong_eco.enriched is False

    # Flipping explicit ecosystem to 'npm' matches cleanly across all three paths
    f_right_eco = Finding(
        finding_id="f-eco-npm",
        asset_id="a1",
        vuln_id="trivy:lodash-eco-2",
        title="Vulnerable lodash helper",
        description="lodash detected",
        severity="Medium",
        cves=["CVE-2024-4101"],
    )
    f_right_eco.package_purl = None
    f_right_eco.ecosystem = "npm"
    assert ghsa_src.enrich_finding(f_right_eco, by_cve=False, by_package=True) is not None
    assert osv_src.enrich_finding(f_right_eco, by_cve=False, by_ghsa=False, by_package=True) is not None

    scan_right = ScanResult(
        scan_metadata=_make_scan_metadata("eco-right", asset_count=1, vulnerability_count=1),
        assets=[Asset(hostname="h", ip_address="10.0.0.1", findings=[f_right_eco])],
    )
    enrich_scan_results(
        ctx,
        scan_right,
        ghsa_package_data={("npm", "lodash"): [npm_adv]},
        osv_package_data={("npm", "lodash"): [npm_adv]},
        offline_mode=True,
    )
    assert f_right_eco.enriched is True


def test_ghsa_osv_ro_mount_verified_cache_succeeds_and_tampered_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-17 [Operational/Adversarial]: Verified GHSA & OSV SQLite caches work on RO mounts (root-safe) and fail closed on tampered signatures."""
    cache_dir = tmp_path / "ro_cache"
    cache_dir.mkdir(mode=0o700)
    ctx = _make_run_ctx(tmp_path, cache_dir=cache_dir)

    adv = {
        "id": "GHSA-ro17-aaaa-bbbb",
        "cve_id": "CVE-2024-1701",
        "aliases": ["CVE-2024-1701"],
        "ecosystem": "pypi",
        "package_name": "urllib3",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "urllib3"}}],
    }
    feed_dir = tmp_path / "ro_feed_src"
    feed_dir.mkdir(mode=0o700)
    adv_file = feed_dir / "adv.json"
    adv_file.write_text(json.dumps([adv]), encoding="utf-8")
    os.chmod(adv_file, 0o600)

    ghsa_init = GHSAEnrichmentSource(ctx)
    assert ghsa_init.load_offline(db_path=str(feed_dir)) is True
    osv_init = OSVEnrichmentSource(ctx)
    assert osv_init.load_offline(db_path=str(feed_dir)) is True

    ghsa_db = cache_dir / "ghsa_cache.sqlite3"
    ghsa_sig = Path(f"{ghsa_db}.sig.json")
    osv_db = cache_dir / "osv_cache.sqlite3"
    osv_sig = Path(f"{osv_db}.sig.json")
    assert ghsa_db.is_file() and ghsa_sig.is_file()
    assert osv_db.is_file() and osv_sig.is_file()

    real_access = os.access
    cache_dir_resolved = cache_dir.resolve()

    def _ro_access(path: Any, mode: int, *args: Any, **kwargs: Any) -> bool:
        if mode & os.W_OK:
            try:
                p = Path(path).resolve()
                if p == cache_dir_resolved or cache_dir_resolved in p.parents:
                    return False
            except OSError:
                pass
        return real_access(path, mode, *args, **kwargs)

    # 1. Verified caches open read-only cleanly (both POSIX mode bits and simulated RO mount for UID 0)
    try:
        for p in (ghsa_db, ghsa_sig, osv_db, osv_sig):
            os.chmod(p, 0o444)
        os.chmod(cache_dir, 0o555)

        with monkeypatch.context() as mp:
            mp.setattr(os, "access", _ro_access)
            ghsa_ro = GHSAEnrichmentSource(ctx)
            osv_ro = OSVEnrichmentSource(ctx)

            assert ghsa_ro._sqlite_enabled is True
            assert ghsa_ro._sqlite_read_only is True
            assert osv_ro._sqlite_enabled is True
            assert osv_ro._sqlite_read_only is True

            assert len(ghsa_ro.lookup_by_purl("pkg:pypi/urllib3@2.0.0")) == 1
            assert len(osv_ro.lookup_by_cve("CVE-2024-1701")) == 1
            assert len(osv_ro.lookup_by_purl("pkg:pypi/urllib3@2.0.0")) == 1

            with pytest.raises(PermissionError):
                ghsa_ro._sqlite_write_signature()
            with pytest.raises(PermissionError):
                osv_ro._sqlite_write_signature()

        # 2. EROFS fallback branch when os.access reports writable (e.g., UID 0 on bind RO mount)
        def _raise_erofs(*_args: Any, **_kwargs: Any) -> None:
            raise OSError(errno.EROFS, "Read-only file system")

        with monkeypatch.context() as mp:
            mp.setattr(ghsa_mod, "harden_sqlite_permissions", _raise_erofs)
            mp.setattr(osv_mod, "harden_sqlite_permissions", _raise_erofs)
            ghsa_erofs = GHSAEnrichmentSource(ctx)
            osv_erofs = OSVEnrichmentSource(ctx)
            assert ghsa_erofs._sqlite_enabled is True and ghsa_erofs._sqlite_read_only is True
            assert osv_erofs._sqlite_enabled is True and osv_erofs._sqlite_read_only is True
    finally:
        _chmod_restore([cache_dir, ghsa_db, ghsa_sig, osv_db, osv_sig])

    # 3. Tampered signatures on RO mount MUST fail closed with PermissionError
    ghsa_sig_orig = ghsa_sig.read_text(encoding="utf-8")
    osv_sig_orig = osv_sig.read_text(encoding="utf-8")
    try:
        ghsa_sig.write_text(ghsa_sig_orig.replace('"digest": "', '"digest": "0'), encoding="utf-8")
        osv_sig.write_text(osv_sig_orig.replace('"digest": "', '"digest": "0'), encoding="utf-8")
        for p in (ghsa_db, ghsa_sig, osv_db, osv_sig):
            os.chmod(p, 0o444)
        os.chmod(cache_dir, 0o555)

        with monkeypatch.context() as mp:
            mp.setattr(os, "access", _ro_access)
            with pytest.raises(PermissionError, match="signature verification failed"):
                GHSAEnrichmentSource(ctx)
            with pytest.raises(PermissionError, match="signature verification failed"):
                OSVEnrichmentSource(ctx)
    finally:
        _chmod_restore([cache_dir, ghsa_db, ghsa_sig, osv_db, osv_sig])


def test_topn_parallel_vs_sequential_exact_parity_ties_kev_nmap_and_zero_max(tmp_path: Path) -> None:
    """R3-18 [Operational/Boundary]: Parallel TopN matches sequential exactly across ties, KEV/exploit/CVE counts, Nmap ports, and zero max limits."""
    warnings_seen: List[str] = []
    logger = _make_logger("vulnparse_pin.test.topn_r3_18")
    orig_warn = logger.warning
    logger.warning = lambda msg, *a, **kw: (warnings_seen.append(str(msg)), orig_warn(msg, *a, **kw))
    ctx = _make_run_ctx(tmp_path, logger=logger)

    a1 = Asset(
        hostname="host-a1",
        ip_address="10.0.0.1",
        findings=[
            _make_topn_finding("F-10", "A1", port=443),
            _make_topn_finding("F-02", "A1", port=8080),
            _make_topn_finding("F-01", "A1", port=22),
        ],
    )
    a1.asset_id = "A1"
    a1.criticality = "high"

    a2 = Asset(
        hostname="host-a2",
        ip_address="10.0.0.2",
        findings=[
            _make_topn_finding("F-20", "A2", port=443),
            _make_topn_finding("F-21", "A2", port=8443),
        ],
    )
    a2.asset_id = "A2"
    a2.criticality = "high"

    a3 = Asset(
        hostname="host-a3",
        ip_address="10.0.0.3",
        findings=[
            _make_topn_finding("F-30", "A3", port=443),
        ],
    )
    a3.asset_id = "A3"
    a3.criticality = "high"

    # Tied operational scores broken by exploit_count, kev_count, cve_count, nmap_hit, and finding_id
    scored_findings = {
        "F-10": {
            "raw_score": 8.0,
            "operational_score": 8.0,
            "risk_band": "High",
            "reason": "tied-score",
            "score_trace": {
                "cve_count": 2,
                "union_flags": {"exploit": True, "kev": True},
                "contributors": [
                    {"cve_id": "CVE-2024-1801", "exploit_available": True, "cisa_kev": True},
                    {"cve_id": "CVE-2024-1802", "exploit_available": False, "cisa_kev": False},
                ],
            },
        },
        "F-02": {
            "raw_score": 8.0,
            "operational_score": 8.0,
            "risk_band": "High",
            "reason": "tied-score-nmap",
            "score_trace": {
                "cve_count": 2,
                "union_flags": {"exploit": True, "kev": True},
                "contributors": [
                    {"cve_id": "CVE-2024-1803", "exploit_available": True, "cisa_kev": True},
                ],
            },
        },
        "F-01": {
            "raw_score": 8.0,
            "operational_score": 8.0,
            "risk_band": "High",
            "reason": "tied-score-lex",
            "score_trace": {
                "cve_count": 2,
                "union_flags": {"exploit": True, "kev": True},
                "contributors": [
                    {"cve_id": "CVE-2024-1804", "exploit_available": True, "cisa_kev": True},
                ],
            },
        },
        "F-20": {
            "raw_score": 8.0,
            "operational_score": 8.0,
            "risk_band": "High",
            "reason": "tied-asset-a2",
            "score_trace": {
                "cve_count": 3,
                "union_flags": {"exploit": True, "kev": True},
                "contributors": [
                    {"cve_id": "CVE-2024-1805", "exploit_available": True, "cisa_kev": True},
                ],
            },
        },
        "F-21": {
            "raw_score": 7.5,
            "operational_score": 7.5,
            "risk_band": "High",
            "reason": "second-a2",
            "score_trace": {"cve_count": 1, "union_flags": {}, "contributors": []},
        },
        "F-30": {
            "raw_score": 8.0,
            "operational_score": 8.0,
            "risk_band": "High",
            "reason": "tied-asset-a3",
            "score_trace": {
                "cve_count": 1,
                "union_flags": {"exploit": True, "kev": False},
                "contributors": [
                    {"cve_id": "CVE-2024-1806", "exploit_available": True, "cisa_kev": False},
                ],
            },
        },
    }

    scan = ScanResult(
        scan_metadata=_make_scan_metadata("topn-parity", asset_count=3, vulnerability_count=6),
        assets=[a1, a2, a3],
        derived=DerivedContext(
            passes={
                "Scoring@2.0": DerivedPassResult(
                    meta=PassMeta(name="Scoring", version="2.0", created_at_utc="2026-10-01T00:00:00Z"),
                    data={"scored_findings": scored_findings},
                ),
                "ACI@1.0": DerivedPassResult(
                    meta=PassMeta(name="ACI", version="1.0", created_at_utc="2026-10-01T00:00:00Z"),
                    data={"finding_semantics": {}, "asset_semantics": {}},
                ),
                "nmap_adapter@1.0": DerivedPassResult(
                    meta=PassMeta(name="nmap_adapter", version="1.0", created_at_utc="2026-10-01T00:00:00Z"),
                    data={"status": "enabled", "asset_open_ports": {"A1": [8080], "A2": [443]}},
                ),
            }
        ),
    )

    base_cfg = _safe_fallback_config()
    cfg_norm = dc_replace(
        base_cfg,
        topn=dc_replace(
            base_cfg.topn,
            max_assets=10,
            max_findings_per_asset=10,
            include_global_top_findings=True,
            global_top_findings=4,
        ),
    )

    seq_out = TopNPass(cfg_norm, process_pool_threshold=999_999).run(ctx, scan).data
    par_out = TopNPass(cfg_norm, process_pool_threshold=1, process_workers=2).run(ctx, scan).data
    assert not any("process pool unavailable" in w for w in warnings_seen)
    assert par_out["assets"] == seq_out["assets"]
    assert par_out["findings_by_asset"] == seq_out["findings_by_asset"]
    assert par_out["global_top_findings"] == seq_out["global_top_findings"]
    # Nmap confirmed port 8080 breaks tie on A1 (F-02 beats F-01 and F-10)
    assert seq_out["findings_by_asset"]["A1"][0]["finding_id"] == "F-02"

    # Zero-max boundary parity (max_assets=0, max_findings_per_asset=0, global_top_findings=0)
    cfg_zero = dc_replace(
        base_cfg,
        topn=dc_replace(
            base_cfg.topn,
            max_assets=0,
            max_findings_per_asset=0,
            include_global_top_findings=True,
            global_top_findings=0,
        ),
    )
    seq_zero = TopNPass(cfg_zero, process_pool_threshold=999_999).run(ctx, scan).data
    par_zero = TopNPass(cfg_zero, process_pool_threshold=1, process_workers=2).run(ctx, scan).data
    assert par_zero["assets"] == seq_zero["assets"] == ()
    assert par_zero["global_top_findings"] == seq_zero["global_top_findings"] == ()
    assert all(len(v) == 0 for v in par_zero["findings_by_asset"].values())
    assert par_zero["findings_by_asset"] == seq_zero["findings_by_asset"]

    # R3-AUD-03: legacy _rank_findings_parallel must also match _rank_findings_for_asset when aci_uplift breaks ties
    aci_tie_pass = DerivedPassResult(
        meta=PassMeta(name="ACI", version="1.0", created_at_utc="2026-10-01T00:00:00Z"),
        data={
            "finding_semantics": {
                "F-10": {"confidence": 0.95, "rank_uplift": 1.2, "capabilities": ["remote_execution"]},
                "F-01": {"confidence": 0.95, "rank_uplift": 0.2, "capabilities": ["info_leak"]},
            },
            "asset_semantics": {},
        },
    )
    cfg_aci = dc_replace(
        cfg_norm,
        aci=dc_replace(cfg_norm.aci, enabled=True, min_confidence=0.5, max_uplift=1.5),
    )
    topn_aci = TopNPass(cfg_aci, process_pool_threshold=1, process_workers=2)
    scoring_res = scan.derived.passes["Scoring@2.0"]
    seq_ranked_a1 = topn_aci._rank_findings_for_asset(
        scan=scan,
        scoring=scoring_res,
        aci=aci_tie_pass,
        asset_id="A1",
        finding_ids=["F-01", "F-02", "F-10"],
        rank_basis="operational",
        max_findings=10,
        ctx=ctx,
        nmap_confirmed_ports={8080},
    )
    par_ranked_map = topn_aci._rank_findings_parallel(
        ctx=ctx,
        scan=scan,
        scoring=scoring_res,
        aci=aci_tie_pass,
        asset_to_findings={"A1": ["F-01", "F-02", "F-10"]},
        rank_basis="operational",
        nmap_open_ports_by_asset={"A1": {8080}},
    )
    assert par_ranked_map["A1"] == seq_ranked_a1
    assert [r.finding_id for r in par_ranked_map["A1"]] == ["F-10", "F-01", "F-02"]


def test_topn_parallel_criticality_fallback_matches_sequential(tmp_path: Path) -> None:
    """R3-21 [Boundary]: Parallel TopN uses PostEnrichmentIndex observation criticality fallback when asset.criticality is None, matching sequential."""
    warnings_seen: List[str] = []
    logger = _make_logger("vulnparse_pin.test.topn_r3_21")
    orig_warn = logger.warning
    logger.warning = lambda msg, *a, **kw: (warnings_seen.append(str(msg)), orig_warn(msg, *a, **kw))

    a_high_obs = Asset(
        hostname="obs-fallback-asset",
        ip_address="10.0.1.1",
        findings=[_make_topn_finding("F-OBS", "A-OBS", port=443)],
    )
    a_high_obs.asset_id = "A-OBS"
    a_high_obs.criticality = None  # Must fall back to PostEnrichmentIndex obs.criticality == "extreme"

    a_low_override = Asset(
        hostname="explicit-low-asset",
        ip_address="10.0.1.2",
        findings=[_make_topn_finding("F-LOW", "A-LOW", port=443)],
    )
    a_low_override.asset_id = "A-LOW"
    a_low_override.criticality = "low"  # Explicit asset criticality overrides obs.criticality == "high"

    pe_index = PostEnrichmentIndex(
        findings_by_asset_id={"A-OBS": a_high_obs.findings, "A-LOW": a_low_override.findings},
        finding_by_id={"F-OBS": a_high_obs.findings[0], "F-LOW": a_low_override.findings[0]},
        asset_observations={
            "A-OBS": AssetObservation(asset_id="A-OBS", ip="10.0.1.1", hostname="obs-fallback-asset", criticality="extreme"),
            "A-LOW": AssetObservation(asset_id="A-LOW", ip="10.0.1.2", hostname="explicit-low-asset", criticality="high"),
        },
    )
    ctx = _make_run_ctx(tmp_path, post_enrichment_index=pe_index, logger=logger)

    same_score = {
        "raw_score": 7.5,
        "operational_score": 7.5,
        "risk_band": "High",
        "reason": "equal",
        "score_trace": {"cve_count": 1, "union_flags": {}, "contributors": []},
    }
    scan = ScanResult(
        scan_metadata=_make_scan_metadata("topn-crit-fb", asset_count=2, vulnerability_count=2),
        assets=[a_low_override, a_high_obs],
        derived=DerivedContext(
            passes={
                "Scoring@2.0": DerivedPassResult(
                    meta=PassMeta(name="Scoring", version="2.0", created_at_utc="2026-10-01T00:00:00Z"),
                    data={"scored_findings": {"F-OBS": dict(same_score), "F-LOW": dict(same_score)}},
                ),
                "ACI@1.0": DerivedPassResult(
                    meta=PassMeta(name="ACI", version="1.0", created_at_utc="2026-10-01T00:00:00Z"),
                    data={"finding_semantics": {}, "asset_semantics": {}},
                ),
            }
        ),
    )

    cfg = _safe_fallback_config()
    seq_out = TopNPass(cfg, process_pool_threshold=999_999).run(ctx, scan).data
    par_out = TopNPass(cfg, process_pool_threshold=1, process_workers=2).run(ctx, scan).data
    assert not any("process pool unavailable" in w for w in warnings_seen)
    assert [a["asset_id"] for a in seq_out["assets"]] == ["A-OBS", "A-LOW"]
    assert [a["asset_id"] for a in par_out["assets"]] == ["A-OBS", "A-LOW"]
    assert par_out["assets"] == seq_out["assets"]


def test_enrichment_source_loader_offline_mode_blocks_all_network_sources(tmp_path: Path) -> None:
    """R3-19 [Adversarial]: EnrichmentSourceLoader.load_sources fails closed under offline mode for every online/URL source."""
    ctx = _make_run_ctx(tmp_path, with_feed_cache=True)
    scan = ScanResult(
        scan_metadata=_make_scan_metadata("offline-test", asset_count=0, vulnerability_count=0),
        assets=[],
    )

    remote_cases = [
        {"exploit_enabled": True, "exploit_source": "online"},
        {"exploit_enabled": True, "exploit_source": "https://example.test/files_exploits.csv"},
        {"kev_enabled": True, "kev_source": "online"},
        {"kev_enabled": True, "kev_source": "https://www.cisa.gov/kev.json"},
        {"epss_enabled": True, "epss_source": "online"},
        {"epss_enabled": True, "epss_source": "http://example.test/epss.csv"},
        {"ghsa_enabled": True, "ghsa_source": "online"},
        {"ghsa_enabled": True, "ghsa_source": "https://api.github.com/advisories"},
        {"osv_enabled": True, "osv_source": "online"},
        {"osv_enabled": True, "osv_source": "ftp://example.test/osv.zip"},
        {"osv_enabled": True, "osv_source": "file:///tmp/osv.zip"},
    ]

    for overrides in remote_cases:
        plan_kwargs: Dict[str, Any] = {
            "kev_enabled": False,
            "epss_enabled": False,
            "exploit_enabled": False,
            "nvd_enabled": False,
            "kev_source": None,
            "epss_source": None,
            "exploit_source": None,
            "refresh_cache": False,
            "allow_regen": False,
            "ghsa_enabled": False,
            "ghsa_source": None,
            "osv_enabled": False,
            "osv_source": None,
            "offline": True,
        }
        plan_kwargs.update(overrides)
        plan = EnrichmentSourcePlan(**plan_kwargs)
        with pytest.raises(ValueError, match="Offline mode forbids"):
            EnrichmentSourceLoader.load_sources(
                ctx,
                scan,
                {},
                None,
                ctx.services.feed_cache,
                plan,
                2020,
                2026,
            )

    # Also enforce when offline is set only on args.offline=True
    plan_via_args = EnrichmentSourcePlan(
        kev_enabled=True,
        epss_enabled=False,
        exploit_enabled=False,
        nvd_enabled=False,
        kev_source="https://example.test/kev.json",
        epss_source=None,
        exploit_source=None,
        refresh_cache=False,
        allow_regen=False,
        offline=False,
    )
    with pytest.raises(ValueError, match="Offline mode forbids"):
        EnrichmentSourceLoader.load_sources(
            ctx,
            scan,
            {},
            None,
            ctx.services.feed_cache,
            plan_via_args,
            2020,
            2026,
            args=SimpleNamespace(offline=True),
        )


def test_feed_cache_symlink_defense_lstat_chmod_and_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-20 [Adversarial]: FeedCacheManager uses lstat and refuses symlinks in permission checks, chmod hardening, and tamper quarantine."""
    cache_dir = tmp_path / "fc_sym"
    cache_dir.mkdir(mode=0o700)
    decoy = tmp_path / "outside_decoy.txt"
    decoy.write_text("decoy-contents", encoding="utf-8")
    os.chmod(decoy, 0o644)

    sym_file = cache_dir / "kev_cache.json"
    os.symlink(decoy, sym_file)
    dangling_sym = cache_dir / "dangling.json"
    os.symlink(tmp_path / "does_not_exist.json", dangling_sym)

    # 1. _assert_not_world_writable uses lstat -> rejects both live and dangling symlinks
    with pytest.raises(PermissionError, match="symlink"):
        FeedCacheManager._assert_not_world_writable(sym_file, label="KEV Cache")
    with pytest.raises(PermissionError, match="symlink"):
        FeedCacheManager._assert_not_world_writable(dangling_sym, label="KEV Cache")

    # 2. _harden_file_mode refuses symlink and MUST NOT chmod target decoy
    with pytest.raises(PermissionError, match="symlink"):
        FeedCacheManager._harden_file_mode(sym_file)
    assert (os.lstat(decoy).st_mode & 0o777) == 0o644

    # 3. _quarantine_tampered_paths refuses symlink source
    with pytest.raises(PermissionError, match="symlink"):
        FeedCacheManager._quarantine_tampered_paths(sym_file)
    assert decoy.read_text(encoding="utf-8") == "decoy-contents"

    # 4. _quarantine_tampered_paths refuses pre-planted symlink at quarantine destination
    reg_file = cache_dir / "regular_feed.json"
    reg_file.write_text('{"tampered": true}', encoding="utf-8")
    os.chmod(reg_file, 0o600)
    fixed_dt = datetime(2026, 10, 1, 12, 34, 56, tzinfo=timezone.utc)

    class _FrozenDatetime:
        @staticmethod
        def now(_tz: Any = None) -> datetime:
            return fixed_dt

    monkeypatch.setattr(feed_cache_mod, "datetime", _FrozenDatetime)
    quarantine_dst = cache_dir / "regular_feed.json.tampered.20261001T123456Z"
    os.symlink(decoy, quarantine_dst)
    with pytest.raises(PermissionError, match="symlink"):
        FeedCacheManager._quarantine_tampered_paths(reg_file)
    assert reg_file.is_file()
    assert decoy.read_text(encoding="utf-8") == "decoy-contents"


def test_load_corpus_file_byte_cap_and_non_dict_rejection(tmp_path: Path) -> None:
    """R3-22 [Adversarial/Operational]: load_corpus_file enforces binary max_bytes cap and rejects non-dict JSON/JSONL records with ValueError."""
    pfh = _make_pfh(tmp_path)

    # Valid exact boundary (explicit 0o600 so test is immune to container umask 0000)
    exact_payload = json.dumps([{"text": "ok"}]).encode("utf-8")
    exact_path = tmp_path / "exact.json"
    exact_path.write_bytes(exact_payload)
    os.chmod(exact_path, 0o600)
    assert load_corpus_file(exact_path, max_bytes=len(exact_payload)) == [{"text": "ok"}]
    assert load_corpus_file(exact_path, pfh=pfh, max_bytes=len(exact_payload)) == [{"text": "ok"}]

    # Oversized by 1 byte -> ValueError (both pfh=None and pfh!=None)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        load_corpus_file(exact_path, max_bytes=len(exact_payload) - 1)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        load_corpus_file(exact_path, pfh=pfh, max_bytes=len(exact_payload) - 1)

    # Non-dict records rejected across JSON array, {"records": [...]}, and JSONL
    bad_cases = [
        ("bad_arr.json", '[123, "not-a-dict"]'),
        ("bad_env.json", '{"records": [{"ok": 1}, "bad"]}'),
        ("bad_jsonl.jsonl", '{"ok": 1}\n["not-an-object"]\n'),
        ("bad_nan.json", '[{"score": NaN}]'),
    ]
    for fname, body in bad_cases:
        p = tmp_path / fname
        p.write_text(body, encoding="utf-8")
        os.chmod(p, 0o600)
        with pytest.raises(ValueError):
            load_corpus_file(p)
        with pytest.raises(ValueError):
            load_corpus_file(p, pfh=pfh)


# ===========================================================================
# PILLAR 3 — WEBHOOKS, REPORTING, STORAGE & CLI/MCP DIFF SEAMS (R3-23..R3-29)
# ===========================================================================


def test_webhook_pinned_https_preserves_sni_and_cert_hostname_on_urllib3_2x(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-23 [Adversarial/Security]: _PinnedIPHTTPSAdapter dials pinned IP via _dns_host while keeping host/SNI intact and verifying peer IP."""
    pinned_ip = "93.184.216.34"
    adapter = _PinnedIPHTTPSAdapter(pinned_ip)
    req = requests.Request("POST", "https://hooks.example.test/v1/events").prepare()
    if hasattr(HTTPAdapter, "get_connection_with_tls_context"):
        pool = adapter.get_connection_with_tls_context(req, verify=True)
    else:
        pool = adapter.get_connection(req.url)

    dialed_targets: List[Tuple[str, int]] = []
    closed_flags: List[bool] = []

    class _FakeSocket:
        def __init__(self, peer_ip: str) -> None:
            self._peer_ip = peer_ip

        def getpeername(self) -> Tuple[str, int]:
            return (self._peer_ip, 443)

        def close(self) -> None:
            closed_flags.append(True)

    def _fake_create_connection(address: Tuple[str, int], *_args: Any, **_kwargs: Any) -> _FakeSocket:
        dialed_targets.append(address)
        return _FakeSocket(address[0])

    monkeypatch.setattr(urllib3.util.connection, "create_connection", _fake_create_connection)

    conn = pool.ConnectionCls("hooks.example.test", 443)
    sock = conn._new_conn()
    assert sock is not None
    assert dialed_targets == [(pinned_ip, 443)]
    # Critical urllib3 2.x invariant: conn.host and conn._dns_host preserve original hostname for SNI/cert verification
    assert conn.host == "hooks.example.test"
    assert conn._dns_host == "hooks.example.test"

    # Peer IP mismatch (e.g., DNS rebind / unexpected peer) raises ValueError, closes socket, and still restores _dns_host
    def _evil_peer_create_connection(address: Tuple[str, int], *_args: Any, **_kwargs: Any) -> _FakeSocket:
        return _FakeSocket("127.0.0.1")

    monkeypatch.setattr(urllib3.util.connection, "create_connection", _evil_peer_create_connection)
    conn2 = pool.ConnectionCls("hooks.example.test", 443)
    with pytest.raises(ValueError, match="unexpected IP"):
        conn2._new_conn()
    assert closed_flags == [True]
    assert conn2._dns_host == "hooks.example.test"

    # _post_pinned_https rejects private/loopback pinned_ip fail-closed before socket creation
    with pytest.raises(ValueError, match="not a routable public address"):
        _post_pinned_https(
            "https://hooks.example.test/v1/events",
            pinned_ip="127.0.0.1",
            data=b"{}",
            headers={},
            timeout=(1, 1),
        )


def test_dossier_renders_vex_source_format_and_escaped_product_purls(tmp_path: Path) -> None:
    """R3-24 [Boundary/Adversarial]: Dossier MD and HTML render exact VEX source_format (openvex/cyclonedx) and escape hostile product_purls."""
    db_path = tmp_path / "dossier_vex_r3_24.db"
    hostile_purl = "pkg:pypi/demo|pipe<img src=x onerror=alert(1)>@1.0.0"

    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-vex-24",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-2401"], scanner_sig="trivy:2401", title="VEX Rendered Finding")],
            score_specs={"VEX Rendered Finding": (6.0, 6.0, "Medium", False)},
            triage_specs={"VEX Rendered Finding": ("P3", "60-day", 60, "Track", "active")},
        )
        upsert_vex_statements(
            db,
            "run-vex-24",
            [
                {
                    "statement_id": "stmt-ovx-24",
                    "source_format": "openvex",
                    "document_id": "doc-ovx",
                    "document_sha256": "a" * 64,
                    "source_file": "doc.openvex.json",
                    "vuln_id": "CVE-2024-2401",
                    "status": "not_affected",
                    "justification": "code_not_reachable",
                    "impact_statement": "Not reachable.",
                    "action_statement": None,
                    "timestamp": "2026-10-01T00:00:00Z",
                    "product_purls_json": json.dumps([hostile_purl]),
                    "product_refs_json": json.dumps([]),
                    "asset_selectors_json": json.dumps([]),
                    "author": "psirt",
                    "valid_for_suppression": True,
                    "validation_note": None,
                    "requires_subcomponent_purl": False,
                },
                {
                    "statement_id": "stmt-cdx-24",
                    "source_format": "cyclonedx",
                    "document_id": "doc-cdx",
                    "document_sha256": "b" * 64,
                    "source_file": "doc.cdx.json",
                    "vuln_id": "CVE-2024-2402",
                    "status": "fixed",
                    "justification": None,
                    "impact_statement": None,
                    "action_statement": "Upgrade to 2.0",
                    "timestamp": "2026-10-01T00:00:00Z",
                    "product_purls_json": json.dumps(["pkg:npm/safe-pkg@2.0.0"]),
                    "product_refs_json": json.dumps([]),
                    "asset_selectors_json": json.dumps([]),
                    "author": "psirt",
                    "valid_for_suppression": False,
                    "validation_note": None,
                    "requires_subcomponent_purl": False,
                },
            ],
        )

        md_out = render_dossier_markdown(db, "run-vex-24")
        html_out = render_dossier_html(db, "run-vex-24")

    assert "| openvex |" in md_out
    assert "| cyclonedx |" in md_out
    assert "demo\\|pipe" in md_out
    assert "pkg:npm/safe-pkg@2.0.0" in md_out

    assert "openvex" in html_out
    assert "cyclonedx" in html_out
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out


def test_roadmap_quick_wins_urgency_rank_over_alphabetical_min(tmp_path: Path) -> None:
    """R3-25 [Operational]: Roadmap quick_wins aggregates priority_tier and sla_bucket by urgency rank (3-day < 14-day, P1 < P1b), not alphabetical MIN."""
    db_path = tmp_path / "roadmap_qw_r3_25.db"
    with VppDatabase(db_path) as db:
        records = [
            # CVE-2024-7777 across two assets: "14-day" (alphabetically earlier!) vs "3-day + Forensic Triage"
            _norm_rec(ip="10.10.1.10", hostname="web-prod.acme.test", cves=["CVE-2024-7777"], scanner_sig="n:1", title="QW-1-P2"),
            _norm_rec(ip="10.10.2.20", hostname="api-int.acme.test", cves=["CVE-2024-7777"], scanner_sig="n:2", title="QW-1-P1"),
            # CVE-2024-7778 across two assets: "14-day" vs "3-day"
            _norm_rec(ip="10.10.1.10", hostname="web-prod.acme.test", cves=["CVE-2024-7778"], scanner_sig="n:3", title="QW-2-14D"),
            _norm_rec(ip="10.10.2.20", hostname="api-int.acme.test", cves=["CVE-2024-7778"], scanner_sig="n:4", title="QW-2-3D"),
            # CVE-2024-7779 across two assets: P1b + Fix on upgrade vs P1 + 60-day
            _norm_rec(ip="10.10.1.10", hostname="web-prod.acme.test", cves=["CVE-2024-7779"], scanner_sig="n:5", title="QW-3-P1B"),
            _norm_rec(ip="10.10.2.20", hostname="api-int.acme.test", cves=["CVE-2024-7779"], scanner_sig="n:6", title="QW-3-P1"),
        ]
        _seed_run(
            db,
            "run-qw-25",
            created_at_utc="2026-10-01T00:00:00Z",
            records=records,
            score_specs={
                "QW-1-P2": (7.0, 7.0, "High", False),
                "QW-1-P1": (9.5, 9.5, "Critical", True),
                "QW-2-14D": (7.0, 7.0, "High", False),
                "QW-2-3D": (8.5, 8.5, "Critical", False),
                "QW-3-P1B": (6.0, 6.0, "Medium", False),
                "QW-3-P1": (9.0, 9.0, "Critical", False),
            },
            triage_specs={
                "QW-1-P2": ("P2", "14-day", 14, "Attend", "active"),
                "QW-1-P1": ("P1", "3-day + Forensic Triage", 3, "Act", "active"),
                "QW-2-14D": ("P2", "14-day", 14, "Attend", "active"),
                "QW-2-3D": ("P1", "3-day", 3, "Act", "active"),
                "QW-3-P1B": ("P1b", "Fix on upgrade", 90, "Track*", "active"),
                "QW-3-P1": ("P1", "60-day", 60, "Act", "active"),
            },
        )
        ctx_rm = _build_roadmap_context(db, "run-qw-25")

    qw_by_key = {item["fix_key"]: item for item in ctx_rm["quick_wins"]}
    assert qw_by_key["CVE-2024-7777"]["priority_tier"] == "P1"
    assert qw_by_key["CVE-2024-7777"]["sla_bucket"] == "3-day + Forensic Triage"
    assert qw_by_key["CVE-2024-7778"]["sla_bucket"] == "3-day"
    assert qw_by_key["CVE-2024-7779"]["priority_tier"] == "P1"
    assert qw_by_key["CVE-2024-7779"]["sla_bucket"] == "60-day"


def test_explicit_verify_handoffs_disables_auto_recorded_cli_and_mcp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-26 [Cross-Component Boundary]: Explicit verify_handoffs disables auto-verification of DB-recorded handoffs in both CLI and MCP while preserving MCP explicit override."""
    ws = tmp_path / "diff_handoff_ws"
    ws.mkdir()
    db_path = ws / ".vpp.db"
    rec_a = _norm_rec(cves=["CVE-2024-2601"], scanner_sig="nessus:2601", title="Recorded Target")
    rec_b = _norm_rec(cves=["CVE-2024-2602"], scanner_sig="nessus:2602", title="Explicit Target")

    with VppDatabase(db_path) as db:
        base_map = _seed_run(
            db,
            "run-base-26",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[rec_a, rec_b],
            score_specs={
                "Recorded Target": (9.0, 9.0, "Critical", True),
                "Explicit Target": (8.5, 8.5, "High", False),
            },
            triage_specs={
                "Recorded Target": ("P1", "3-day", 3, "Act", "active"),
                "Explicit Target": ("P2", "14-day", 14, "Attend", "active"),
            },
        )
        _seed_run(
            db,
            "run-target-26",
            created_at_utc="2026-10-02T00:00:00Z",
            records=[rec_a],  # Explicit Target remediated; Recorded Target still open
            score_specs={"Recorded Target": (9.0, 9.0, "Critical", True)},
            triage_specs={"Recorded Target": ("P1", "3-day", 3, "Act", "active")},
            baseline_run_id="run-base-26",
        )
        _seed_handoff_action(db, "run-base-26", base_map["Recorded Target"]["finding_id"], action_id="rem-rec-26")
        handoff_recorded = build_remediation_handoff(db, run_id="run-base-26", action_ids=["rem-rec-26"])
        save_remediation_handoff(db, handoff_recorded)

        _seed_handoff_action(db, "run-base-26", base_map["Explicit Target"]["finding_id"], action_id="rem-exp-26")
        handoff_explicit = build_remediation_handoff(db, run_id="run-base-26", action_ids=["rem-exp-26"])

    explicit_file = ws / "explicit_handoff.json"
    explicit_file.write_text(json.dumps(handoff_explicit, indent=2, sort_keys=True), encoding="utf-8")

    # 1. CLI `vpp diff`: explicit --verify-handoff sets auto_verify_recorded_handoffs=False; omitting sets True
    recorded_cli_kwargs: List[Dict[str, Any]] = []
    orig_compare = DiffEngine.compare

    def _spy_compare(self: DiffEngine, *a: Any, **kw: Any) -> Any:
        recorded_cli_kwargs.append(dict(kw))
        return orig_compare(self, *a, **kw)

    monkeypatch.setattr(DiffEngine, "compare", _spy_compare)
    monkeypatch.chdir(ws)

    rc_exp = cli_main(
        [
            "diff",
            "--portable",
            "--db",
            str(db_path),
            "run-base-26",
            "run-target-26",
            "--verify-handoff",
            str(explicit_file),
        ]
    )
    assert rc_exp == 0
    assert recorded_cli_kwargs[-1]["auto_verify_recorded_handoffs"] is False

    rc_auto = cli_main(["diff", "--portable", "--db", str(db_path), "run-base-26", "run-target-26"])
    assert rc_auto == 0
    assert recorded_cli_kwargs[-1]["auto_verify_recorded_handoffs"] is True

    # 2. MCP `vpp_diff_and_drift`: default auto_verify_recorded_handoffs = not bool(verify_handoffs)
    monkeypatch.setattr(DiffEngine, "compare", orig_compare)
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=ws, allow_write=False))

    res_explicit_only = disp.call_tool(
        "vpp_diff_and_drift",
        {
            "base_run_id": "run-base-26",
            "target_run_id": "run-target-26",
            "verify_handoffs": [str(explicit_file)],
        },
    )
    assert res_explicit_only.get("isError") is not True
    assert res_explicit_only["structuredContent"].get("_content_trust")
    verifs_exp = res_explicit_only["structuredContent"]["handoff_verifications"]
    assert [v["handoff_id"] for v in verifs_exp] == [handoff_explicit["handoff_id"]]

    # Explicit MCP override auto_verify_recorded_handoffs=True keeps BOTH explicit and DB-recorded handoffs
    res_both = disp.call_tool(
        "vpp_diff_and_drift",
        {
            "base_run_id": "run-base-26",
            "target_run_id": "run-target-26",
            "verify_handoffs": [str(explicit_file)],
            "auto_verify_recorded_handoffs": True,
        },
    )
    assert res_both.get("isError") is not True
    assert res_both["structuredContent"].get("_content_trust")
    verifs_both = res_both["structuredContent"]["handoff_verifications"]
    assert {v["handoff_id"] for v in verifs_both} == {
        handoff_explicit["handoff_id"],
        handoff_recorded["handoff_id"],
    }

    # Omitting verify_handoffs defaults to auto-verifying DB-recorded handoffs
    res_auto_only = disp.call_tool(
        "vpp_diff_and_drift",
        {"base_run_id": "run-base-26", "target_run_id": "run-target-26"},
    )
    assert res_auto_only.get("isError") is not True
    assert res_auto_only["structuredContent"].get("_content_trust")
    verifs_auto = res_auto_only["structuredContent"]["handoff_verifications"]
    assert [v["handoff_id"] for v in verifs_auto] == [handoff_recorded["handoff_id"]]


def test_webhook_delivery_accepts_2xx_with_none_or_empty_url_and_rejects_redirect_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-27 [Operational/Adversarial]: Webhook delivery accepts 2xx responses with url=None/'' and rejects mismatched redirect URLs or 3xx."""
    monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "test-hmac-secret-r3-27")
    endpoint_url = "https://hooks.example.test/v1/ingest"

    def _build_scan_and_ctx() -> Tuple[RunContext, ScanResult]:
        f = _make_topn_finding("F-WH-1", "A-WH-1")
        f.cisa_kev = True
        a = Asset(hostname="wh-host", ip_address="10.0.0.1", findings=[f])
        a.asset_id = "A-WH-1"
        scan = ScanResult(
            scan_metadata=_make_scan_metadata("wh-scan", asset_count=1, vulnerability_count=1),
            assets=[a],
            derived=DerivedContext(
                passes={
                    "Scoring@2.0": DerivedPassResult(
                        meta=PassMeta(name="Scoring", version="2.0", created_at_utc="2026-10-01T00:00:00Z"),
                        data={
                            "scored_findings": {
                                "F-WH-1": {
                                    "raw_score": 9.5,
                                    "operational_score": 9.5,
                                    "risk_band": "Critical",
                                    "reason": "KEV",
                                }
                            }
                        },
                    ),
                    "TopN@1.0": DerivedPassResult(
                        meta=PassMeta(name="TopN", version="1.0", created_at_utc="2026-10-01T00:00:00Z"),
                        data={
                            "global_top_findings": [
                                {
                                    "finding_id": "F-WH-1",
                                    "asset_id": "A-WH-1",
                                    "rank": 1,
                                    "score": 9.5,
                                    "risk_band": "Critical",
                                }
                            ]
                        },
                    ),
                }
            ),
        )
        cfg = WebhookRuntimeConfig(
            enabled=True,
            endpoints=(WebhookEndpointConfig(url=endpoint_url, enabled=True, oal_filter="all"),),
            allow_spool=False,
            max_retries=0,
        )
        return _make_run_ctx(tmp_path, webhook_config=cfg), scan

    class _FakeResp:
        def __init__(self, status_code: int, url: Optional[str]) -> None:
            self.status_code = status_code
            self.url = url

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise requests.HTTPError(f"HTTP {self.status_code}")

    monkeypatch.setattr(webhook_mod, "validate_webhook_resolved_dns", lambda _u, **_kw: ["93.184.216.34"])
    monkeypatch.setattr(webhook_mod, "_resolve_and_validate_webhook_ip", lambda _h, _p, **_kw: "93.184.216.34")

    # 1. 200 with url=None -> accepted
    ctx1, scan1 = _build_scan_and_ctx()
    monkeypatch.setattr(requests, "post", lambda *_a, **_kw: _FakeResp(200, None))
    s1 = emit_configured_webhooks(ctx=ctx1, scan_result=scan1, scanner_input=tmp_path / "in.xml", output_paths={})
    assert s1["sent"] == 1 and s1["failed"] == 0

    # 2. 202 with url="" -> accepted
    ctx2, scan2 = _build_scan_and_ctx()
    monkeypatch.setattr(requests, "post", lambda *_a, **_kw: _FakeResp(202, ""))
    s2 = emit_configured_webhooks(ctx=ctx2, scan_result=scan2, scanner_input=tmp_path / "in.xml", output_paths={})
    assert s2["sent"] == 1 and s2["failed"] == 0

    # 3. 200 with mismatched redirect url -> rejected
    ctx3, scan3 = _build_scan_and_ctx()
    monkeypatch.setattr(
        requests,
        "post",
        lambda *_a, **_kw: _FakeResp(200, "https://attacker.example.test/hijacked"),
    )
    s3 = emit_configured_webhooks(ctx=ctx3, scan_result=scan3, scanner_input=tmp_path / "in.xml", output_paths={})
    assert s3["sent"] == 0 and s3["failed"] == 1

    # 4. 302 redirect response -> rejected
    ctx4, scan4 = _build_scan_and_ctx()
    monkeypatch.setattr(requests, "post", lambda *_a, **_kw: _FakeResp(302, endpoint_url))
    s4 = emit_configured_webhooks(ctx=ctx4, scan_result=scan4, scanner_input=tmp_path / "in.xml", output_paths={})
    assert s4["sent"] == 0 and s4["failed"] == 1


def test_repositories_safe_bool_rejects_nan_and_inf() -> None:
    """R3-28 [Adversarial]: storage.repositories._safe_bool returns None for NaN, +Inf, and -Inf rather than True."""
    assert _safe_bool(float("nan")) is None
    assert _safe_bool(float("inf")) is None
    assert _safe_bool(float("-inf")) is None
    assert _safe_bool(None) is None
    assert _safe_bool(True) is True
    assert _safe_bool(False) is False
    assert _safe_bool("true") is True
    assert _safe_bool("1") is True
    assert _safe_bool("yes") is True
    assert _safe_bool("false") is False
    assert _safe_bool("0") is False
    assert _safe_bool("no") is False
    assert _safe_bool("maybe") is None
    assert _safe_bool(1) is True
    assert _safe_bool(0) is False


def test_dossier_md_and_html_report_true_totals_past_50_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-29 [Ergonomics/Operational]: Dossier Markdown and HTML report true uncapped totals (>50) for invalidated, deferred, and shadow assets."""
    monkeypatch.setattr(renderer_mod, "_DEFAULT_DOSSIER_SHADOW_ASSETS_LIMIT", 50)
    db_path = tmp_path / "dossier_cap_r3_29.db"
    records: List[Dict[str, Any]] = []
    score_specs: Dict[str, Tuple[float, float, str, bool]] = {}
    triage_specs: Dict[str, Tuple[str, str, int, str, str]] = {}

    # 55 invalidated + 55 validly deferred across 55 unique shadow hosts (none matched by _default_matcher)
    for idx in range(55):
        ip_shadow = f"198.51.100.{idx + 1}"
        host_shadow = f"shadow-{idx:03d}.unmanaged.test"
        t_inv = f"Invalidated-{idx:03d}"
        t_def = f"Deferred-{idx:03d}"
        records.append(
            _norm_rec(
                ip=ip_shadow,
                hostname=host_shadow,
                cves=[f"CVE-2024-{3000 + idx}"],
                scanner_sig=f"nessus:inv-{idx}",
                title=t_inv,
            )
        )
        records.append(
            _norm_rec(
                ip=ip_shadow,
                hostname=host_shadow,
                cves=[f"CVE-2024-{4000 + idx}"],
                scanner_sig=f"nessus:def-{idx}",
                title=t_def,
            )
        )
        score_specs[t_inv] = (8.5, 8.5, "High", False)
        score_specs[t_def] = (5.0, 5.0, "Medium", False)
        triage_specs[t_inv] = ("P1", "3-day", 3, "Act", "deferred_invalidated")
        triage_specs[t_def] = ("P3", "60-day", 60, "Track", "deferred_valid")

    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-cap-29",
            created_at_utc="2026-10-01T00:00:00Z",
            records=records,
            score_specs=score_specs,
            triage_specs=triage_specs,
        )
        ctx_dos = _build_dossier_context(db, "run-cap-29", max_deprioritized=50)
        md_out = render_dossier_markdown(db, "run-cap-29", max_deprioritized=50)
        html_out = render_dossier_html(db, "run-cap-29", max_deprioritized=50)

    trunc = ctx_dos["truncation"]
    assert trunc["is_truncated"] is True
    assert trunc["shown_invalidated"] == 50
    assert trunc["total_invalidated"] == 55
    assert trunc["shown_deferred"] == 50
    assert trunc["total_deferred"] == 55
    assert trunc["shown_shadow_assets"] == 50
    assert trunc["total_shadow_assets"] == 55

    assert "50 of 55 total" in md_out
    assert "of 55 total" in html_out
    assert "STALE-ASSUMPTION / INVALIDATED DEFERRALS ALERT (55):" in html_out
    assert "SHADOW ASSET DISCLOSURE (55 unmatched asset(s)):" in html_out


# ===========================================================================
# PILLAR 4 — RO ERGONOMICS, ATOMICITY, CONFINEMENT, SSRF/OFFLINE, CI/CD & TUI
# (R3-30..R3-37, R3-42..R3-44)
# ===========================================================================


def test_vpp_ui_starts_on_readonly_home_and_readonly_db_with_ro_decisions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-30 [Ergonomics/Operational]: vpp ui launches cleanly on read-only HOME/XDG + read-only .vpp.db + read-only decisions.yaml and decisions.d/."""
    ws = tmp_path / "ui_ro_all"
    ws.mkdir()
    db_path = ws / ".vpp.db"
    dec_file = ws / "decisions.yaml"
    dec_file.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    dec_dir = ws / "decisions.d"
    dec_dir.mkdir()
    (dec_dir / "00-base.yaml").write_text("version: v2\ndecisions: []\n", encoding="utf-8")

    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-ui-ro-30",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-3001"], scanner_sig="nessus:3001", title="UI RO Home Test")],
            score_specs={"UI RO Home Test": (7.5, 7.5, "High", False)},
            triage_specs={"UI RO Home Test": ("P2", "14-day", 14, "Attend", "active")},
        )

    ro_home = tmp_path / "ro_home"
    ro_home.mkdir()
    monkeypatch.setenv("HOME", str(ro_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(ro_home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(ro_home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(ro_home / "cache"))
    monkeypatch.chdir(ws)

    # Simulate an OS-level EROFS read-only mount under ro_home (container UID 0 safe)
    # WITHOUT mocking NVDFeedCache, ConfigSource, LoggerWrapper, or FeedCacheManager.
    ro_home_resolved = ro_home.resolve()
    real_path_mkdir = Path.mkdir
    real_os_mkdir = os.mkdir
    real_os_makedirs = os.makedirs
    real_os_access = os.access

    def _is_under(raw_p: Any, root_resolved: Path) -> bool:
        try:
            cand = Path(os.fspath(raw_p)).resolve(strict=False)
            return cand == root_resolved or root_resolved in cand.parents
        except (OSError, TypeError, ValueError):
            return False

    def _erofs_path_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        if _is_under(self, ro_home_resolved):
            raise PermissionError(errno.EROFS, "Read-only file system", str(self))
        return real_path_mkdir(self, *args, **kwargs)

    def _erofs_os_mkdir(path: Any, *args: Any, **kwargs: Any) -> None:
        if _is_under(path, ro_home_resolved):
            raise PermissionError(errno.EROFS, "Read-only file system", os.fspath(path))
        return real_os_mkdir(path, *args, **kwargs)

    def _erofs_os_makedirs(name: Any, *args: Any, **kwargs: Any) -> None:
        if _is_under(name, ro_home_resolved):
            raise PermissionError(errno.EROFS, "Read-only file system", os.fspath(name))
        return real_os_makedirs(name, *args, **kwargs)

    def _erofs_os_access(path: Any, mode: int, *args: Any, **kwargs: Any) -> bool:
        if (mode & os.W_OK) and _is_under(path, ro_home_resolved):
            return False
        return real_os_access(path, mode, *args, **kwargs)

    launched: List[Tuple[Path, Optional[Path]]] = []
    monkeypatch.setattr(VppApp, "run", lambda self: launched.append((self.db_path, self.decisions_path)))

    base_xml = ws / "base_scan.nessus"
    target_xml = ws / "target_scan.nessus"
    minimal_nessus = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<NessusClientData_v2>\n"
        '  <Policy><policyName>RO Diff Gate</policyName></Policy>\n'
        '  <Report name="RO Diff Gate">\n'
        '    <ReportHost name="10.10.1.10">\n'
        "      <HostProperties>\n"
        '        <tag name="host-ip">10.10.1.10</tag>\n'
        '        <tag name="host-fqdn">web-prod.acme.test</tag>\n'
        "      </HostProperties>\n"
        '      <ReportItem port="443" svc_name="https" protocol="tcp" severity="2" pluginID="30010" pluginName="Test RO Diff Item" pluginFamily="General">\n'
        "        <description>Minimal valid Nessus fixture for RO diff test.</description>\n"
        "        <cve>CVE-2024-3001</cve>\n"
        "        <cvss3_base_score>5.3</cvss3_base_score>\n"
        "      </ReportItem>\n"
        "    </ReportHost>\n"
        "  </Report>\n"
        "</NessusClientData_v2>\n"
    )
    base_xml.write_text(minimal_nessus, encoding="utf-8")
    target_xml.write_text(minimal_nessus, encoding="utf-8")

    try:
        os.chmod(ro_home, 0o555)
        os.chmod(db_path, 0o444)
        os.chmod(dec_file, 0o444)
        os.chmod(dec_dir / "00-base.yaml", 0o444)
        os.chmod(dec_dir, 0o555)

        with monkeypatch.context() as mp_erofs:
            mp_erofs.setattr(Path, "mkdir", _erofs_path_mkdir)
            mp_erofs.setattr(os, "mkdir", _erofs_os_mkdir)
            mp_erofs.setattr(os, "makedirs", _erofs_os_makedirs)
            mp_erofs.setattr(os, "access", _erofs_os_access)

            rc1 = cli_main(["ui", "--db", str(db_path), "--decisions", str(dec_file)])
            assert rc1 == 0
            assert launched[-1] == (db_path.resolve(), dec_file.resolve())

            rc2 = cli_main(["ui", "--db", str(db_path), "--decisions", str(dec_dir)])
            assert rc2 == 0
            assert launched[-1] == (db_path.resolve(), dec_dir.resolve())

            # File-pair `vpp diff --offline` also starts cleanly when nvd_cache.sqlite3 is absent on EROFS home
            rc_diff_absent = cli_main(["diff", "--offline", str(base_xml), str(target_xml)])
            assert rc_diff_absent == 0

            # Writable DB + read-only decisions.yaml / decisions.d/ directly exercises _is_path_target_writable
            os.chmod(db_path, 0o644)
            rc3 = cli_main(["ui", "--db", str(db_path), "--decisions", str(dec_file)])
            assert rc3 == 0
            assert launched[-1] == (db_path.resolve(), dec_file.resolve())

            rc4 = cli_main(["ui", "--db", str(db_path), "--decisions", str(dec_dir)])
            assert rc4 == 0
            assert launched[-1] == (db_path.resolve(), dec_dir.resolve())
    finally:
        _chmod_restore([ro_home, dec_dir, dec_dir / "00-base.yaml", dec_file, db_path])

    # R3-AUD-04: Unmocked NVDFeedCache on existing RO nvd_cache.sqlite3 — verified passes, tampered/corrupt/0o000 fail closed
    from vulnparse_pin.utils.nvdcacher import NVDFeedCache

    ro_nvd_home = tmp_path / "ro_nvd_home"
    ro_nvd_home.mkdir()
    monkeypatch.setenv("HOME", str(ro_nvd_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(ro_nvd_home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(ro_nvd_home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(ro_nvd_home / "cache"))

    # Seed a genuine signed nvd_cache.sqlite3 via unmocked NVDFeedCache while writable
    nvd_paths = AppPaths.resolve(portable=False)
    nvd_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    seed_ctx = _make_run_ctx(ro_nvd_home, cache_dir=nvd_paths.cache_dir)
    seed_nvd = NVDFeedCache(seed_ctx)
    assert seed_nvd._sqlite_enabled is True
    nvd_db = nvd_paths.cache_dir / "nvd_cache.sqlite3"
    nvd_sig = Path(f"{nvd_db}.sig.json")
    assert nvd_db.is_file() and nvd_sig.is_file()
    valid_sig_bytes = nvd_sig.read_bytes()

    ro_ui_args = SimpleNamespace(
        command="ui",
        portable=False,
        log_level="WARNING",
        log_file="vulnparse_pin.log",
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_root_read=False,
        enforce_root_write=False,
        file_mode=0o600,
        dir_mode=0o700,
        debug_path_policy=False,
        no_nvd=False,
        _quiet_banner=True,
        _read_only_bootstrap=True,
    )
    try:
        # 1. Valid signed RO (0o444) nvd_cache.sqlite3 succeeds on both vpp ui and file-pair vpp diff
        os.chmod(nvd_db, 0o444)
        os.chmod(nvd_sig, 0o444)
        os.chmod(nvd_paths.cache_dir, 0o555)
        rt_ok = bootstrap_mod.initialize_runtime(ro_ui_args, quiet_banner=True)
        assert rt_ok.nvd_cache is not None and rt_ok.nvd_status == "Enabled"
        assert rt_ok.nvd_cache._sqlite_read_only is True
        assert cli_main(["ui", "--db", str(db_path)]) == 0
        assert cli_main(["diff", "--offline", str(base_xml), str(target_xml)]) == 0

        # 2. Tampered .sig.json on RO (0o444) nvd_cache.sqlite3 MUST fail closed (never "Disabled (read-only cache)")
        os.chmod(nvd_paths.cache_dir, 0o700)
        os.chmod(nvd_sig, 0o600)
        tampered_sig = json.loads(valid_sig_bytes.decode("utf-8"))
        tampered_sig["signature"] = "0" * 64
        nvd_sig.write_text(json.dumps(tampered_sig), encoding="utf-8")
        os.chmod(nvd_sig, 0o444)
        os.chmod(nvd_paths.cache_dir, 0o555)
        with pytest.raises(PermissionError, match="signature verification failed"):
            bootstrap_mod.initialize_runtime(ro_ui_args, quiet_banner=True)
        assert cli_main(["ui", "--db", str(db_path)]) != 0
        assert cli_main(["diff", "--offline", str(base_xml), str(target_xml)]) != 0

        # 3. Corrupt RO (0o444) nvd_cache.sqlite3 with matching valid .sig.json (fails PRAGMA quick_check) MUST fail closed
        os.chmod(nvd_paths.cache_dir, 0o700)
        os.chmod(nvd_db, 0o600)
        os.chmod(nvd_sig, 0o600)
        corrupt_bytes = b"NOT A VALID SQLITE DATABASE PAYLOAD!!!"
        nvd_db.write_bytes(corrupt_bytes)
        corrupt_sha = hashlib.sha256(corrupt_bytes).hexdigest()
        nvd_sig.write_text(
            json.dumps({"mode": "sha256", "signature": corrupt_sha, "digest": corrupt_sha, "schema": 1}),
            encoding="utf-8",
        )
        os.chmod(nvd_db, 0o444)
        os.chmod(nvd_sig, 0o444)
        os.chmod(nvd_paths.cache_dir, 0o555)
        with pytest.raises(PermissionError, match="integrity check failed"):
            bootstrap_mod.initialize_runtime(ro_ui_args, quiet_banner=True)
        assert cli_main(["ui", "--db", str(db_path)]) != 0
        assert cli_main(["diff", "--offline", str(base_xml), str(target_xml)]) != 0

        # 4. Unreadable (0o000) nvd_cache.sqlite3 MUST fail closed
        os.chmod(nvd_paths.cache_dir, 0o700)
        os.chmod(nvd_db, 0o000)
        os.chmod(nvd_paths.cache_dir, 0o555)
        with pytest.raises((PermissionError, FilePermissionError)):
            bootstrap_mod.initialize_runtime(ro_ui_args, quiet_banner=True)
        assert cli_main(["ui", "--db", str(db_path)]) != 0
        assert cli_main(["diff", "--offline", str(base_xml), str(target_xml)]) != 0
    finally:
        _chmod_restore([nvd_paths.cache_dir, nvd_db, nvd_sig, ro_nvd_home])


def test_create_handoff_mcp_and_gui_atomic_rollback_on_partial_bundle_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-31 [Operational]: MCP and GUI create_handoff atomically roll back DB rows, ledger events, output file, and partial PR bundle files on mid-write failure."""
    ws = tmp_path / "handoff_rb_ws"
    ws.mkdir()
    db_path = ws / ".vpp.db"
    with VppDatabase(db_path) as db:
        fmap = _seed_run(
            db,
            "run-rb-31",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-3101"], scanner_sig="nessus:3101", title="Rollback Finding")],
            score_specs={"Rollback Finding": (9.2, 9.2, "Critical", True)},
            triage_specs={"Rollback Finding": ("P1", "3-day", 3, "Act", "active")},
        )
        _seed_handoff_action(db, "run-rb-31", fmap["Rollback Finding"]["finding_id"], action_id="rem-rb-31")

    orig_atomic_write = handoff_mod._atomic_write_text

    # 1. MCP vpp_create_handoff fails mid-bundle on CHECKLIST.md -> rolls back output_path, bundle_dir, DB, ledger
    def _fail_on_checklist(path: Path, content: str, **kwargs: Any) -> Path:
        if Path(path).name == "CHECKLIST.md":
            raise OSError("Simulated disk full during CHECKLIST.md write")
        return orig_atomic_write(path, content, **kwargs)

    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=ws, allow_write=True))
    mcp_out = ws / "mcp_out" / "handoff.json"
    mcp_bdir = ws / "mcp_bundle"

    with monkeypatch.context() as mp:
        mp.setattr(handoff_mod, "_atomic_write_text", _fail_on_checklist)
        res = disp.call_tool(
            "vpp_create_handoff",
            {
                "run_id": "run-rb-31",
                "action_ids": ["rem-rb-31"],
                "record_in_db": True,
                "output_path": str(mcp_out),
                "bundle_dir": str(mcp_bdir),
            },
        )
    assert res.get("isError") is True
    assert not mcp_out.exists()
    assert not mcp_bdir.exists()
    with VppDatabase(db_path, read_only=True) as db:
        assert db.execute("SELECT COUNT(*) FROM remediation_handoffs WHERE run_id = ?", ["run-rb-31"]).fetchone()[0] == 0
        assert (
            db.execute(
                "SELECT COUNT(*) FROM ledger_events WHERE run_id = ? AND event_type = 'REMEDIATION_HANDOFF_CREATED'",
                ["run-rb-31"],
            ).fetchone()[0]
            == 0
        )

    # 2. GUI VppGuiApp._handle_create_handoff fails on SHA256SUMS -> restores preexisting handoff.json, unlinks new files, rolls back DB
    gui_bdir = ws / "gui_bundle"
    gui_bdir.mkdir()
    preexisting_handoff = gui_bdir / "handoff.json"
    preexisting_handoff.write_bytes(b'{"sentinel": "preexisting"}\n')

    def _fail_on_sha256sums(path: Path, content: str, **kwargs: Any) -> Path:
        if Path(path).name == "SHA256SUMS":
            raise OSError("Simulated disk full during SHA256SUMS write")
        return orig_atomic_write(path, content, **kwargs)

    gui_app = VppGuiApp(GuiServerConfig(db_path=db_path, workspace_root=ws, allow_write=True))
    with monkeypatch.context() as mp:
        mp.setattr(handoff_mod, "_atomic_write_text", _fail_on_sha256sums)
        with pytest.raises(OSError, match="SHA256SUMS"):
            gui_app._handle_create_handoff(
                {
                    "run_id": "run-rb-31",
                    "action_ids": ["rem-rb-31"],
                    "write_bundle": True,
                    "bundle_dir": str(gui_bdir),
                }
            )

    assert preexisting_handoff.read_bytes() == b'{"sentinel": "preexisting"}\n'
    assert not (gui_bdir / "PR_BRIEF.md").exists()
    assert not (gui_bdir / "CHECKLIST.md").exists()
    assert not (gui_bdir / "SHA256SUMS").exists()
    with VppDatabase(db_path, read_only=True) as db:
        assert db.execute("SELECT COUNT(*) FROM remediation_handoffs WHERE run_id = ?", ["run-rb-31"]).fetchone()[0] == 0


def test_mcp_export_and_atomic_write_reject_protected_dir_before_mkdir(tmp_path: Path) -> None:
    """R3-32 [Adversarial]: MCP export and _atomic_write_text_pfh reject protected overlay directories (decisions.d/assets.d) BEFORE creating parent dirs."""
    ws = tmp_path / "mcp_prot_ws"
    ws.mkdir()
    db_path = ws / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-prot-32",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-3201"], scanner_sig="nessus:3201", title="Protected Dir Finding")],
            score_specs={"Protected Dir Finding": (7.0, 7.0, "High", False)},
            triage_specs={"Protected Dir Finding": ("P2", "14-day", 14, "Attend", "active")},
        )

    assert not (ws / "decisions.d").exists()
    assert not (ws / "assets.d").exists()

    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=ws, allow_write=True))

    # Attempt vpp_export_dossier into non-existent decisions.d/ and assets.d/
    for rel_target in ("decisions.d/nested/dossier.md", "assets.d/sub/dossier.md", "decisions.yaml", "evil.yml"):
        res = disp.call_tool(
            "vpp_export_dossier",
            {"run_id": "run-prot-32", "format": "dossier-md", "output_path": rel_target},
        )
        assert res.get("isError") is True

    # Neither protected overlay directory may have been created by mkdir!
    assert not (ws / "decisions.d").exists()
    assert not (ws / "assets.d").exists()

    # Direct _atomic_write_text_pfh check also rejects before mkdir
    for protected_target in (ws / "decisions.d" / "deep" / "out.json", ws / "assets.d" / "deep" / "out.json"):
        with pytest.raises(FilePathError, match="protected"):
            disp._atomic_write_text_pfh(protected_target, "{}", label="Test Export")
    assert not (ws / "decisions.d").exists()
    assert not (ws / "assets.d").exists()


def test_atomic_write_text_pfh_blocks_protected_mkdir_and_bundle_rolls_back_partial_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-42 [Adversarial]: _atomic_write_text_pfh blocks protected-dir mkdir and write_agent_pr_bundle rolls back partial files and restores preexisting bytes."""
    ws = tmp_path / "r3_42_ws"
    ws.mkdir()
    db_path = ws / ".vpp.db"
    with VppDatabase(db_path) as db:
        fmap = _seed_run(
            db,
            "run-r3-42",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-4201"], scanner_sig="nessus:4201", title="Bundle Rollback Finding")],
            score_specs={"Bundle Rollback Finding": (9.0, 9.0, "Critical", True)},
            triage_specs={"Bundle Rollback Finding": ("P1", "3-day", 3, "Act", "active")},
        )
        _seed_handoff_action(db, "run-r3-42", fmap["Bundle Rollback Finding"]["finding_id"], action_id="rem-r3-42")
        handoff = build_remediation_handoff(db, run_id="run-r3-42", action_ids=["rem-r3-42"])

    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=ws, allow_write=True))
    with pytest.raises(FilePathError, match="protected"):
        disp._atomic_write_text_pfh(ws / "decisions.d" / "sub" / "handoff.json", "{}", label="Handoff")
    assert not (ws / "decisions.d").exists()

    orig_atomic_write = handoff_mod._atomic_write_text
    pfh = _make_pfh(ws)

    # 1. Fresh bundle directory: fails on CHECKLIST.md -> unlinks partial files AND removes created dir
    fresh_dir = ws / "new_nested" / "bundle"
    with monkeypatch.context() as mp:
        mp.setattr(
            handoff_mod,
            "_atomic_write_text",
            lambda p, c, **kw: (_ for _ in ()).throw(OSError("boom-checklist"))
            if Path(p).name == "CHECKLIST.md"
            else orig_atomic_write(p, c, **kw),
        )
        with pytest.raises(OSError, match="boom-checklist"):
            write_agent_pr_bundle(handoff, fresh_dir, pfh=pfh)
    assert not fresh_dir.exists()
    assert not (ws / "new_nested").exists()

    # 2. Pre-existing bundle directory: fails on SHA256SUMS -> restores original handoff.json, unlinks new files, preserves dir
    exist_dir = ws / "existing_bundle"
    exist_dir.mkdir()
    orig_h = exist_dir / "handoff.json"
    orig_h.write_bytes(b"ORIGINAL-HANDOFF-BYTES\n")
    with monkeypatch.context() as mp:
        mp.setattr(
            handoff_mod,
            "_atomic_write_text",
            lambda p, c, **kw: (_ for _ in ()).throw(OSError("boom-sha"))
            if Path(p).name == "SHA256SUMS"
            else orig_atomic_write(p, c, **kw),
        )
        with pytest.raises(OSError, match="boom-sha"):
            write_agent_pr_bundle(handoff, exist_dir, pfh=pfh)
    assert exist_dir.is_dir()
    assert orig_h.read_bytes() == b"ORIGINAL-HANDOFF-BYTES\n"
    assert not (exist_dir / "PR_BRIEF.md").exists()
    assert not (exist_dir / "CHECKLIST.md").exists()
    assert not (exist_dir / "SHA256SUMS").exists()


def test_intel_sync_and_run_enforces_https_ssrf_and_offline_policy_all_feeds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-33 [Adversarial/Policy]: Intel sync and scan/run enforce HTTPS-only overrides, SSRF public-IP guards, and strict offline blocking across all feeds."""
    # 1. Unified validate_feed_override_url_policy checks
    for bad_url in (
        "http://insecure.example.test/kev.json",
        "ftp://ftp.example.test/kev.json",
        "file:///etc/passwd",
        "https:///missing-host.json",
        "",
        "bad\x00path",
    ):
        with pytest.raises(ValueError):
            validate_feed_override_url_policy(
                bad_url,
                eff_mode="online",
                feed_name="KEV",
                source_flag="--kev-source",
                feed_flag="--kev-feed",
            )

    # Offline mode rejects even HTTPS URLs
    for url in ("https://www.cisa.gov/kev.json", "http://example.test/kev.json", "file:///tmp/kev.json"):
        with pytest.raises(ValueError, match="offline"):
            validate_feed_override_url_policy(
                url,
                eff_mode="offline",
                feed_name="KEV",
                source_flag="--kev-source",
                feed_flag="--kev-feed",
            )

    # Valid HTTPS URL passes in online mode
    assert validate_feed_override_url_policy(
        "https://feeds.example.test/kev.json",
        eff_mode="online",
        feed_name="KEV",
        source_flag="--kev-source",
        feed_flag="--kev-feed",
    ) == ("https://feeds.example.test/kev.json", True)

    # 2. SSRF protection in VulnCheck/EUVD online endpoint validator rejects loopback, private, metadata, and HTTP
    for ssrf_url in (
        "http://api.vulncheck.com/v3/index",
        "https://127.0.0.1/v3/index",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://localhost/api",
        "https://10.0.0.1/api",
    ):
        with pytest.raises(ValueError):
            vc_euvd_mod._validate_intel_https_url_strict(ssrf_url, label="Test Intel")

    # 3. CLI `vpp intel sync` under --offline rejects online sync across all feeds (exit code 2)
    ws = tmp_path / "intel_policy_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    offline_cmd_cases = [
        ["intel", "sync", "--portable", "--offline", "--feed", "kev"],
        ["intel", "sync", "--portable", "--offline", "--feed", "kev", "--kev-feed", "https://example.test/kev.json"],
        ["intel", "sync", "--portable", "--offline", "--feed", "epss"],
        ["intel", "sync", "--portable", "--offline", "--feed", "epss", "--epss-feed", "https://example.test/epss.csv"],
        ["intel", "sync", "--portable", "--offline", "--feed", "exploit_db"],
        ["intel", "sync", "--portable", "--offline", "--feed", "nvd"],
        ["intel", "sync", "--portable", "--offline", "--vulncheck-online"],
        ["intel", "sync", "--portable", "--offline", "--euvd-online"],
        # Online mode rejects plain HTTP overrides
        ["intel", "sync", "--portable", "--feed", "kev", "--kev-feed", "http://example.test/kev.json"],
        ["intel", "sync", "--portable", "--feed", "epss", "--epss-feed", "http://example.test/epss.csv"],
    ]
    for argv in offline_cmd_cases:
        rc = cli_main(argv)
        assert rc == 2, f"Expected exit_code=2 for argv={argv}, got {rc}"


def test_intel_and_run_reject_url_in_local_feed_flags_and_online_edb_under_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-43 [Adversarial/Policy]: Both intel sync and scan/io_resolution reject URLs in local-only feed flags and reject --exploit-db online."""
    ws = tmp_path / "local_flags_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    # 1. `vpp intel sync` rejects URLs on all local-only feed flags & `--exploit-db online`
    # R3-AUD-01: Must fail closed BEFORE ANY network egress occurs (including ext_only_mode=False sibling feeds)
    from vulnparse_pin.utils import enricher as enricher_util_mod
    from vulnparse_pin.utils import exploit_enrichment_service as exploit_svc_mod
    from vulnparse_pin.utils import nvdcacher as nvd_cacher_mod

    def _forbid_network(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Unexpected network egress or feed loader execution before validation!")

    monkeypatch.setattr(enricher_util_mod, "load_kev", _forbid_network)
    monkeypatch.setattr(enricher_util_mod, "load_epss", _forbid_network)
    monkeypatch.setattr(exploit_svc_mod, "load_exploit_data", _forbid_network)
    monkeypatch.setattr(nvd_cacher_mod.NVDFeedCache, "refresh", _forbid_network)
    monkeypatch.setattr(GHSAEnrichmentSource, "preload_online_for_cves", _forbid_network)

    local_kev_stub = ws / "kev_stub.json"
    local_kev_stub.write_text('{"vulnerabilities": []}', encoding="utf-8")
    local_epss_stub = ws / "epss_stub.csv"
    local_epss_stub.write_text("cve,epss,percentile\n", encoding="utf-8")
    local_edb_stub = ws / "edb_stub.csv"
    local_edb_stub.write_text("id,codes\n", encoding="utf-8")

    intel_rejected = [
        ["intel", "sync", "--portable", "--feed", "exploit_db", "--exploit-db", "https://evil.test/edb.csv"],
        ["intel", "sync", "--portable", "--feed", "exploit_db", "--exploit-db", "online"],
        ["intel", "sync", "--portable", "--offline", "--feed", "exploit_db", "--exploit-db", "online"],
        ["intel", "sync", "--portable", "--feed", "ghsa", "--ghsa", "https://evil.test/ghsa.json"],
        ["intel", "sync", "--portable", "--feed", "osv", "--osv", "https://evil.test/osv.zip"],
        ["intel", "sync", "--portable", "--feed", "nvd", "--nvd", "https://evil.test/nvd.json.gz"],
        ["intel", "sync", "--portable", "--feed", "vulncheck", "--vulncheck-kev", "https://evil.test/vc.json"],
        ["intel", "sync", "--portable", "--feed", "euvd", "--euvd", "https://evil.test/euvd.json"],
        # ext_only_mode=False sibling feeds must NOT trigger KEV/EPSS/EDB/NVD egress before rejecting bad ext URLs
        ["intel", "sync", "--portable", "--feed", "kev", "--vulncheck-kev", "https://169.254.169.254/vc.json"],
        ["intel", "sync", "--portable", "--feed", "kev", "--euvd", "https://169.254.169.254/euvd.json"],
        ["intel", "sync", "--portable", "--feed", "all", "--nvd", str(local_kev_stub), "--euvd", "https://evil.test/euvd.json"],
        # offline --feed all with local KEV/EPSS/EDB but missing --nvd must reject online NVD BEFORE loading KEV/EPSS/EDB
        [
            "intel",
            "sync",
            "--portable",
            "--offline",
            "--feed",
            "all",
            "--kev-feed",
            str(local_kev_stub),
            "--epss-feed",
            str(local_epss_stub),
            "--exploit-db",
            str(local_edb_stub),
        ],
    ]
    for argv in intel_rejected:
        rc = cli_main(argv)
        assert rc == 2, f"Expected exit_code=2 for argv={argv}, got {rc}"

    # 2. `resolve_io_paths_and_modes` rejects `--exploit-db online` and URL in `--exploit-db`
    ctx = _make_run_ctx(ws, with_feed_cache=True)
    scan_in = ws / "scan.xml"
    scan_in.write_text("<report><results/></report>", encoding="utf-8")
    runtime_stub = SimpleNamespace(paths=ctx.paths, pfh=ctx.pfh, ctx=ctx, logger=ctx.logger)

    for edb_val, off_flag in (
        ("online", True),
        ("online", False),
        ("https://evil.test/files_exploits.csv", False),
        ("file:///etc/passwd", True),
    ):
        ns = SimpleNamespace(
            file=str(scan_in),
            offline=off_flag,
            no_exploit=False,
            exploit_db=edb_val,
            exploit_source="offline" if off_flag else "online",
            no_kev=True,
            no_epss=True,
            no_csv_sanitize=False,
        )
        with pytest.raises(ValueError):
            resolve_io_paths_and_modes(ns, runtime_stub, "https://cisa.gov/kev.json", "https://epss.test/epss.csv")

    # 3. Online `vpp scan` (NO `--no-*` suppressions) and `_load_duckdb_sources` fail closed with rc==2 and ZERO egress
    online_scan_cases = [
        ["--nvd", "https://evil.test/nvd.json.gz"],
        ["--nvd", "bad\x00nvd"],
        ["--kev-feed", "http://evil.test/kev.json"],
        ["--epss-feed", "ftp://evil.test/epss.csv"],
        ["--ghsa", "https://evil.test/ghsa.json"],
        ["--osv", "https://evil.test/osv.zip"],
        ["--vulncheck-kev", "https://169.254.169.254/vc.json"],
        ["--euvd", "http://127.0.0.1/euvd.json"],
        ["--offline", "--ghsa", "online"],
    ]
    for extra_flags in online_scan_cases:
        scan_db = ws / f"scan_no_egress_{abs(hash(tuple(extra_flags))) % 100000}.db"
        rc_scan = cli_main(["scan", "--portable", "--db", str(scan_db), *extra_flags, str(scan_in)])
        assert rc_scan == 2, f"Expected exit_code=2 for online scan flags={extra_flags}, got {rc_scan}"
        assert not scan_db.exists(), f"DB must not be created when feed flags fail pre-validation: {extra_flags}"

    db_path = ws / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run(
            db,
            "run-r3-43",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-4301"], scanner_sig="nessus:4301", title="Local Flag Test")],
        )
        rt = SimpleNamespace(
            cfg_yaml={},
            feed_cache=ctx.services.feed_cache,
            nvd_cache=None,
            nvd_status="Disabled",
            paths=ctx.paths,
        )
        for bad_kwargs in (
            {"offline": False, "no_exploit": False, "exploit_db": "https://evil.test/edb.csv"},
            {"offline": False, "no_exploit": False, "nvd_source": "bad\x00nvd"},
            {"offline": False, "no_exploit": False, "ghsa": "https://evil.test/ghsa.json"},
            {"offline": False, "no_exploit": False, "osv": "https://evil.test/osv.zip"},
            {"offline": False, "no_exploit": False, "vulncheck_kev": "https://evil.test/vc.json"},
            {"offline": False, "no_exploit": False, "euvd": "http://127.0.0.1/euvd.json"},
            {"offline": True, "no_exploit": False, "ghsa": "online"},
        ):
            args_ns = SimpleNamespace(**bad_kwargs)
            with pytest.raises(VppError) as exc_vpp:
                cli_commands_mod._load_duckdb_sources(ctx, db, "run-r3-43", args_ns, rt)
            assert exc_vpp.value.exit_code == 2

    # 4. `vpp scan --vex https://...` rejects URL fail-closed
    rc_vex_url = cli_main(
        [
            "scan",
            "--portable",
            "--offline",
            "--db",
            str(ws / "vex_url.db"),
            "--vex",
            "https://evil.test/vendor.openvex.json",
            str(scan_in),
        ]
    )
    assert rc_vex_url == 2


def test_drift_gate_enforces_gitlab_ci_sha256_image_pins() -> None:
    """R3-34 [Adversarial/Supply-Chain]: Real .gitlab-ci.yml passes check_gitlab_ci_supply_chain, drops dead alpine/git:v2.45.0, and synthetic unpinned jobs fail."""
    drift_mod = _load_script_module(REPO_ROOT / "scripts" / "check_release_drift.py", "_vpp_drift_r3_34")
    gitlab_text = (REPO_ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")

    # Real repo .gitlab-ci.yml must have zero supply-chain issues and pin alpine/git:v2.47.2@sha256:
    assert drift_mod.check_gitlab_ci_supply_chain(gitlab_text) == []
    assert "alpine/git:v2.45.0" not in gitlab_text
    assert "alpine/git:v2.47.2@sha256:" in gitlab_text

    # Synthetic unpinned direct image -> flagged
    unpinned_job = (
        "lint:\n"
        "  image: python:3.12-slim\n"
        "  script:\n"
        "    - echo ok\n"
    )
    issues_img = drift_mod.check_gitlab_ci_supply_chain(unpinned_job)
    assert any("unpinned GitLab CI image" in i for i in issues_img)

    # Synthetic unpinned parallel:matrix variable -> flagged
    unpinned_matrix = (
        "matrix-test:\n"
        "  image: $PY_IMG\n"
        "  parallel:\n"
        "    matrix:\n"
        "      - PY_IMG:\n"
        "          - python:3.11-slim\n"
        "  script:\n"
        "    - echo ok\n"
    )
    issues_mat = drift_mod.check_gitlab_ci_supply_chain(unpinned_matrix)
    assert any("unpinned GitLab CI image" in i for i in issues_mat)

    # Synthetic unpinned external docker run -> flagged
    pinned_digest = "a" * 64
    unpinned_drun = (
        "smoke:\n"
        f"  image: docker:27@sha256:{pinned_digest}\n"
        "  script:\n"
        "    - docker run --rm alpine:3.20 echo hi\n"
    )
    issues_drun = drift_mod.check_gitlab_ci_supply_chain(unpinned_drun)
    assert any("unpinned external docker run image" in i for i in issues_drun)

    # Job-local docker build + docker run of that local tag -> ALLOWED
    local_build_job = (
        "smoke-local:\n"
        f"  image: docker:27@sha256:{pinned_digest}\n"
        "  script:\n"
        "    - docker build -t vpp-smoke:test .\n"
        "    - docker run --rm --read-only vpp-smoke:test --version\n"
    )
    assert drift_mod.check_gitlab_ci_supply_chain(local_build_job) == []


def test_check_release_drift_rejects_unpinned_gitlab_images() -> None:
    """R3-44 [Adversarial/Supply-Chain]: check_gitlab_ci_supply_chain rejects :latest, short digests, image.name mapping, undefined vars, and flagged docker run."""
    drift_mod = _load_script_module(REPO_ROOT / "scripts" / "check_release_drift.py", "_vpp_drift_r3_44")
    good_sha = "b" * 64

    bad_manifests = [
        # :latest without digest
        "job_latest:\n  image: alpine:latest\n  script:\n    - echo hi\n",
        # Short non-64-char sha256 digest
        "job_short_sha:\n  image: alpine:3.20@sha256:deadbeef\n  script:\n    - echo hi\n",
        # Mapping form `image: { name: ... }` without digest
        "job_map:\n  image:\n    name: python:3.12-slim\n  script:\n    - echo hi\n",
        # Unresolved variable reference
        "job_undef:\n  image: $UNDEFINED_IMAGE_VAR\n  script:\n    - echo hi\n",
        # External docker run with value flags before image name
        f"job_drun_flags:\n  image: docker:27@sha256:{good_sha}\n  script:\n    - docker run --rm -e FOO=1 -v /tmp:/tmp ubuntu:24.04 true\n",
        # Missing trailing newline
        f"job_no_nl:\n  image: python:3.12-slim@sha256:{good_sha}\n  script:\n    - echo ok",
    ]
    for manifest in bad_manifests:
        issues = drift_mod.check_gitlab_ci_supply_chain(manifest)
        assert issues, f"Expected drift issues for manifest:\n{manifest}"

    # Properly pinned mapping form with trailing newline passes cleanly
    good_map = (
        "job_good_map:\n"
        "  image:\n"
        f"    name: python:3.12-slim@sha256:{good_sha}\n"
        "    entrypoint: ['']\n"
        "  script:\n"
        "    - echo ok\n"
    )
    assert drift_mod.check_gitlab_ci_supply_chain(good_map) == []


def test_docs_pages_workflow_declares_minimal_top_level_permissions() -> None:
    """R3-35 [Adversarial/CI]: docs-pages.yml declares top-level permissions: {} with minimal job permissions while preserving scorecard.yml permissions: read-all."""
    yaml_loader = YAML(typ="safe")
    docs_wf = yaml_loader.load((REPO_ROOT / ".github" / "workflows" / "docs-pages.yml").read_text(encoding="utf-8"))
    assert isinstance(docs_wf, dict)
    assert "permissions" in docs_wf
    assert docs_wf["permissions"] == {}
    assert docs_wf["jobs"]["build"]["permissions"] == {"contents": "read"}
    assert docs_wf["jobs"]["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}

    scorecard_wf = yaml_loader.load((REPO_ROOT / ".github" / "workflows" / "scorecard.yml").read_text(encoding="utf-8"))
    assert isinstance(scorecard_wf, dict)
    assert scorecard_wf.get("permissions") == "read-all"


def test_bench_scale_json_out_rejects_symlinks_and_writes_0644_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-36 [Adversarial/Symlink]: benchmarks/bench_scale.py --json-out writes 0644 atomically and refuses target or parent symlinks."""
    bench_mod = _load_script_module(REPO_ROOT / "benchmarks" / "bench_scale.py", "_vpp_bench_scale_r3_36")

    fake_result = bench_mod.ScaleBenchmarkResult(
        raw_findings=10,
        unique_findings=10,
        deduplicated_findings=0,
        total_assets=2,
        shadow_assets=0,
        p1_findings=1,
        kev_findings=1,
        synth_gen_s=0.01,
        parse_ingest_s=0.01,
        enrichment_s=0.01,
        pipeline_s=0.01,
        ui_query_s=0.01,
        total_s=0.05,
        throughput_raw_per_sec=200.0,
        throughput_unique_per_sec=200.0,
        peak_rss_mib=32.0,
        db_size_mib=0.5,
        profile="bod-26-04",
        batch_size=100,
    )
    monkeypatch.setattr(bench_mod, "run_single_scale", lambda *_a, **_kw: fake_result)

    # 1. Valid atomic write with mode 0o644
    out_json = tmp_path / "bench_out" / "scale.json"
    rc = bench_mod.main(["--findings", "10", "--json-out", str(out_json)])
    assert rc == 0
    assert out_json.is_file()
    if os.name == "posix":
        assert (os.lstat(out_json).st_mode & 0o777) == 0o644
    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(loaded["results"]) == 1
    assert loaded["results"][0]["raw_findings"] == 10

    # 2. Symlink at target path rejected; decoy untouched
    decoy = tmp_path / "decoy.json"
    decoy.write_text('{"untouched": true}\n', encoding="utf-8")
    sym_out = tmp_path / "sym_scale.json"
    os.symlink(decoy, sym_out)
    with pytest.raises((ValueError, PermissionError)):
        bench_mod.main(["--findings", "10", "--json-out", str(sym_out)])
    assert decoy.read_text(encoding="utf-8") == '{"untouched": true}\n'

    # 3. Symlink parent directory rejected
    real_dir = tmp_path / "real_target_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_parent_dir"
    os.symlink(real_dir, sym_dir)
    with pytest.raises((ValueError, PermissionError)):
        bench_mod.main(["--findings", "10", "--json-out", str(sym_dir / "nested.json")])
    assert not (real_dir / "nested.json").exists()


def test_tui_action_open_defer_modal_blocks_readonly_db_before_push_screen(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-37 [Ergonomics/TUI]: VppApp.action_open_defer_modal blocks read-only .vpp.db before calling push_screen and allows writable DB."""
    db_path = tmp_path / "tui_ro_37.db"
    with VppDatabase(db_path) as db:
        fmap = _seed_run(
            db,
            "run-tui-37",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[_norm_rec(cves=["CVE-2024-3701"], scanner_sig="nessus:3701", title="TUI Defer Modal Finding")],
            score_specs={"TUI Defer Modal Finding": (8.0, 8.0, "High", False)},
            triage_specs={"TUI Defer Modal Finding": ("P2", "14-day", 14, "Attend", "active")},
        )
    fid = fmap["TUI Defer Modal Finding"]["finding_id"]

    app = VppApp(db_path=db_path, run_id="run-tui-37")
    app.selected_finding_id = fid

    pushed: List[Any] = []
    monkeypatch.setattr(app, "push_screen", lambda screen, **_kw: pushed.append(screen))

    try:
        os.chmod(db_path, 0o444)
        app.action_open_defer_modal()
        assert pushed == []
        assert "read-only" in app.last_status_message.lower()
    finally:
        _chmod_restore([db_path])

    # Writable DB opens DeferralModal cleanly
    app.action_open_defer_modal()
    assert len(pushed) == 1
    assert isinstance(pushed[0], DeferralModal)


# ===========================================================================
# PILLAR 5 — CROSS-SEAM SQLITE CACHE, FIFO & PRE-EGRESS ADVERSARIAL GATES
# (R3-AUD-05..R3-AUD-09)
# ===========================================================================


def _minimal_nessus_scan_text(cve_id: str = "CVE-2024-3901") -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<NessusClientData_v2>\n"
        '  <Policy><policyName>SQLite Gate</policyName></Policy>\n'
        '  <Report name="SQLite Gate">\n'
        '    <ReportHost name="10.10.1.10">\n'
        "      <HostProperties>\n"
        '        <tag name="host-ip">10.10.1.10</tag>\n'
        '        <tag name="host-fqdn">web-prod.acme.test</tag>\n'
        "      </HostProperties>\n"
        f'      <ReportItem port="443" svc_name="https" protocol="tcp" severity="2" pluginID="39010" pluginName="Gate Item" pluginFamily="General">\n'
        "        <description>Minimal valid Nessus fixture for SQLite fail-closed gate.</description>\n"
        f"        <cve>{cve_id}</cve>\n"
        "        <cvss3_base_score>5.3</cvss3_base_score>\n"
        "      </ReportItem>\n"
        "    </ReportHost>\n"
        "  </Report>\n"
        "</NessusClientData_v2>\n"
    )


def test_r3_aud_05_kev_epss_ro_mount_and_unreadable_uid0_fail_closed(tmp_path: Path) -> None:
    """R3-AUD-05 [Adversarial/SQLite]: Unmocked KEVFeedCache and EPSSFeedCache enforce POSIX 0o444/0o555 RO verification and 0o000 fail-closed even under UID 0."""
    from vulnparse_pin.utils.enricher import EPSSFeedCache, KEVFeedCache

    for cls, filename in ((KEVFeedCache, "kev_cache.sqlite3"), (EPSSFeedCache, "epss_cache.sqlite3")):
        cdir = tmp_path / f"aud05_{filename}"
        cdir.mkdir(mode=0o700)
        ctx = _make_run_ctx(tmp_path, cache_dir=cdir)
        seeded = cls(ctx)
        assert seeded._sqlite_enabled is True
        db_file = cdir / filename
        sig_file = Path(f"{db_file}.sig.json")
        assert db_file.is_file() and sig_file.is_file()
        valid_sig = sig_file.read_bytes()

        try:
            # 1. Valid signed RO 0o444/0o555 opens strictly read-only without chmod or mutation
            os.chmod(db_file, 0o444)
            os.chmod(sig_file, 0o444)
            os.chmod(cdir, 0o555)
            ro_obj = cls(ctx)
            assert ro_obj._sqlite_enabled is True
            assert ro_obj._sqlite_read_only is True
            assert (os.lstat(db_file).st_mode & 0o777) == 0o444

            # 2. Tampered .sig.json on RO 0o444 fails closed with zero quarantine/mutation
            os.chmod(cdir, 0o700)
            os.chmod(sig_file, 0o600)
            bad_sig = json.loads(valid_sig.decode("utf-8"))
            bad_sig["signature"] = "f" * 64
            sig_file.write_text(json.dumps(bad_sig), encoding="utf-8")
            os.chmod(sig_file, 0o444)
            os.chmod(cdir, 0o555)
            with pytest.raises(PermissionError, match="signature verification failed"):
                cls(ctx)
            assert not any(p.name.startswith(f"{filename}.tampered.") for p in cdir.iterdir())
            assert (os.lstat(db_file).st_mode & 0o777) == 0o444

            # 3. Corrupt SQLite bytes with forged matching .sig.json fails closed on RO AND writable
            os.chmod(cdir, 0o700)
            os.chmod(db_file, 0o600)
            os.chmod(sig_file, 0o600)
            corrupt = b"CORRUPT_SQLITE_BYTES_FOR_AUD05"
            db_file.write_bytes(corrupt)
            digest = hashlib.sha256(corrupt).hexdigest()
            sig_file.write_text(
                json.dumps({"mode": "sha256", "signature": digest, "digest": digest, "schema": 1}),
                encoding="utf-8",
            )
            # Writable 0o600 forged-sig corrupt DB must also raise PermissionError (never silently disable)
            with pytest.raises(PermissionError, match="integrity check failed"):
                cls(ctx)
            os.chmod(db_file, 0o444)
            os.chmod(sig_file, 0o444)
            os.chmod(cdir, 0o555)
            with pytest.raises(PermissionError, match="integrity check failed"):
                cls(ctx)
            assert not any(p.name.startswith(f"{filename}.tampered.") for p in cdir.iterdir())

            # 4. Unreadable 0o000 fails closed even under UID 0
            os.chmod(cdir, 0o700)
            os.chmod(db_file, 0o000)
            with pytest.raises(PermissionError, match="not readable"):
                cls(ctx)
        finally:
            _chmod_restore([cdir, db_file, sig_file])


def test_r3_aud_06_file_pair_diff_writable_nvd_tamper_and_corrupt_no_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-06 [Adversarial/Seam]: File-pair vpp diff fails closed BEFORE initialize_runtime on writable 0o600 tampered or corrupt nvd_cache.sqlite3 with zero quarantine."""
    from vulnparse_pin.utils.nvdcacher import NVDFeedCache

    ws = tmp_path / "aud06_ws"
    ws.mkdir()
    base_scan = ws / "base.nessus"
    target_scan = ws / "target.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-6001"), encoding="utf-8")
    target_scan.write_text(_minimal_nessus_scan_text("CVE-2024-6001"), encoding="utf-8")

    home = tmp_path / "aud06_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    monkeypatch.chdir(ws)

    paths = AppPaths.resolve(portable=False)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)
    seed_ctx = _make_run_ctx(home, cache_dir=paths.cache_dir)
    NVDFeedCache(seed_ctx)
    nvd_db = paths.cache_dir / "nvd_cache.sqlite3"
    nvd_sig = Path(f"{nvd_db}.sig.json")
    assert nvd_db.is_file() and nvd_sig.is_file()

    # 1. Writable 0o600 tampered .sig.json must fail closed with ZERO quarantine/reset
    sig_obj = json.loads(nvd_sig.read_text(encoding="utf-8"))
    sig_obj["signature"] = "0" * 64
    nvd_sig.write_text(json.dumps(sig_obj), encoding="utf-8")
    os.chmod(nvd_db, 0o600)
    os.chmod(nvd_sig, 0o600)

    rc_tampered = cli_main(["diff", "--offline", str(base_scan), str(target_scan)])
    assert rc_tampered == 1
    assert not any(p.name.startswith("nvd_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())

    # 2. Writable 0o600 corrupt SQLite with forged matching .sig.json must fail closed with ZERO quarantine
    corrupt_bytes = b"NOT_A_SQLITE_DB_AUD06"
    nvd_db.write_bytes(corrupt_bytes)
    corrupt_sha = hashlib.sha256(corrupt_bytes).hexdigest()
    nvd_sig.write_text(
        json.dumps({"mode": "sha256", "signature": corrupt_sha, "digest": corrupt_sha, "schema": 1}),
        encoding="utf-8",
    )
    os.chmod(nvd_db, 0o600)
    os.chmod(nvd_sig, 0o600)

    rc_corrupt = cli_main(["diff", "--offline", str(base_scan), str(target_scan)])
    assert rc_corrupt == 1
    assert not any(p.name.startswith("nvd_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())


def test_r3_aud_07_verify_sqlite_sig_ro_fifo_nonblocking_journal_and_corrupt_no_nvd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-07 [Adversarial/DoS]: _verify_sqlite_caches_fail_closed rejects planted FIFOs without blocking, rejects -journal symlinks, and rejects corrupt sibling caches under --no-nvd."""
    ws = tmp_path / "aud07_ws"
    ws.mkdir()
    base_scan = ws / "base.nessus"
    target_scan = ws / "target.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-7001"), encoding="utf-8")
    target_scan.write_text(_minimal_nessus_scan_text("CVE-2024-7001"), encoding="utf-8")

    home = tmp_path / "aud07_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    monkeypatch.chdir(ws)

    paths = AppPaths.resolve(portable=False)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)

    # 1. Planted FIFO at kev_cache.sqlite3 fails fast non-zero on both vpp scan and file-pair vpp diff
    kev_fifo = paths.cache_dir / "kev_cache.sqlite3"
    os.mkfifo(str(kev_fifo))
    try:
        assert cli_commands_mod._verify_sqlite_sig_ro(kev_fifo, Path(f"{kev_fifo}.sig.json")) == "non-regular"
        assert cli_main(["scan", "--offline", "--db", str(ws / "fifo.db"), str(base_scan)]) == 1
        assert cli_main(["diff", "--offline", str(base_scan), str(target_scan)]) == 1
    finally:
        kev_fifo.unlink(missing_ok=True)

    # 2. Planted FIFO at nvd_cache.sqlite3.sig.json fails fast non-zero without blocking
    nvd_db = paths.cache_dir / "nvd_cache.sqlite3"
    nvd_db.write_bytes(b"placeholder")
    os.chmod(nvd_db, 0o600)
    nvd_sig_fifo = Path(f"{nvd_db}.sig.json")
    os.mkfifo(str(nvd_sig_fifo))
    try:
        assert cli_commands_mod._verify_sqlite_sig_ro(nvd_db, nvd_sig_fifo) == "non-regular"
        assert cli_main(["scan", "--offline", "--db", str(ws / "fifo2.db"), str(base_scan)]) == 1
        assert cli_main(["diff", "--offline", str(base_scan), str(target_scan)]) == 1
    finally:
        nvd_sig_fifo.unlink(missing_ok=True)
        nvd_db.unlink(missing_ok=True)

    # 3. Symlinked -journal sidecar rejected as symlink
    real_target = tmp_path / "journal_target.txt"
    real_target.write_text("decoy", encoding="utf-8")
    nvd_db.write_bytes(b"placeholder")
    os.chmod(nvd_db, 0o600)
    journal_link = Path(f"{nvd_db}-journal")
    os.symlink(real_target, journal_link)
    try:
        assert cli_commands_mod._verify_sqlite_sig_ro(nvd_db, Path(f"{nvd_db}.sig.json")) == "symlink"
    finally:
        journal_link.unlink(missing_ok=True)
        nvd_db.unlink(missing_ok=True)

    # 4. Corrupt RO 0o444 ghsa/osv/kev SQLite DB with forged valid .sig.json fails closed even under --no-nvd
    for sibling_name in ("ghsa_cache.sqlite3", "osv_cache.sqlite3", "kev_cache.sqlite3"):
        sib_db = paths.cache_dir / sibling_name
        sib_sig = Path(f"{sib_db}.sig.json")
        corrupt_payload = f"CORRUPT_{sibling_name}".encode("utf-8")
        sib_db.write_bytes(corrupt_payload)
        d = hashlib.sha256(corrupt_payload).hexdigest()
        sib_sig.write_text(json.dumps({"mode": "sha256", "signature": d, "digest": d, "schema": 1}), encoding="utf-8")
        try:
            os.chmod(sib_db, 0o444)
            os.chmod(sib_sig, 0o444)
            assert cli_commands_mod._verify_sqlite_sig_ro(sib_db, sib_sig) == "corrupt"
            rc_scan_sib = cli_main(
                ["scan", "--offline", "--no-nvd", "--db", str(ws / f"sib_{sibling_name}.db"), str(base_scan)]
            )
            assert rc_scan_sib == 1, f"Expected fail-closed exit 1 for corrupt {sibling_name} under vpp scan --no-nvd"
            rc_diff_sib = cli_main(["diff", "--offline", str(base_scan), str(target_scan)])
            assert rc_diff_sib == 1, f"Expected fail-closed exit 1 for corrupt {sibling_name} under file-pair vpp diff"
        finally:
            _chmod_restore([sib_db, sib_sig])
            sib_db.unlink(missing_ok=True)
            sib_sig.unlink(missing_ok=True)


def test_r3_aud_08_ghsa_osv_unreadable_0000_fail_closed_uid0(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-08 [Adversarial/Permissions]: Unmocked GHSAEnrichmentSource and OSVEnrichmentSource reject 0o000 SQLite caches even under UID 0."""
    ws = tmp_path / "aud08_ws"
    ws.mkdir()
    base_scan = ws / "base.nessus"
    target_scan = ws / "target.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-8001"), encoding="utf-8")
    target_scan.write_text(_minimal_nessus_scan_text("CVE-2024-8001"), encoding="utf-8")

    home = tmp_path / "aud08_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    monkeypatch.chdir(ws)

    paths = AppPaths.resolve(portable=False)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)
    ctx = _make_run_ctx(home, cache_dir=paths.cache_dir)

    for src_cls, filename in (
        (GHSAEnrichmentSource, "ghsa_cache.sqlite3"),
        (OSVEnrichmentSource, "osv_cache.sqlite3"),
    ):
        src_cls(ctx)
        db_file = paths.cache_dir / filename
        sig_file = Path(f"{db_file}.sig.json")
        assert db_file.is_file()
        try:
            os.chmod(db_file, 0o000)
            with pytest.raises(PermissionError, match="not readable"):
                src_cls(ctx)
            assert cli_main(["scan", "--offline", "--no-nvd", "--db", str(ws / f"unr_{filename}.db"), str(base_scan)]) == 1
            assert cli_main(["diff", "--offline", str(base_scan), str(target_scan)]) == 1
        finally:
            _chmod_restore([db_file, sig_file])
            db_file.unlink(missing_ok=True)
            sig_file.unlink(missing_ok=True)


def test_r3_aud_09_intel_sync_symlink_local_sources_zero_egress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-09 [Adversarial/Pre-Egress]: vpp intel sync rejects symlinked --ghsa, --osv, and --nvd BEFORE any online KEV/EPSS/EDB/NVD egress occurs."""
    from vulnparse_pin.utils import enricher as enricher_util_mod
    from vulnparse_pin.utils import exploit_enrichment_service as exploit_svc_mod
    from vulnparse_pin.utils import nvdcacher as nvd_cacher_mod

    ws = tmp_path / "aud09_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    real_json = ws / "real_feed.json"
    real_json.write_text("[]", encoding="utf-8")
    sym_json = ws / "sym_feed.json"
    os.symlink(real_json, sym_json)

    def _forbid_egress(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Unexpected network/feed call occurred before local symlink pre-validation!")

    monkeypatch.setattr(enricher_util_mod, "load_kev", _forbid_egress)
    monkeypatch.setattr(enricher_util_mod, "load_epss", _forbid_egress)
    monkeypatch.setattr(exploit_svc_mod, "load_exploit_data", _forbid_egress)
    monkeypatch.setattr(nvd_cacher_mod.NVDFeedCache, "refresh", _forbid_egress)

    for argv in (
        ["intel", "sync", "--portable", "--feed", "all", "--ghsa", str(sym_json)],
        ["intel", "sync", "--portable", "--feed", "all", "--osv", str(sym_json)],
        ["intel", "sync", "--portable", "--feed", "all", "--nvd", str(sym_json)],
    ):
        rc = cli_main(argv)
        assert rc == 1, f"Expected exit_code=1 for symlinked source argv={argv}, got {rc}"


def test_r3_aud_10_sqlite_journal_wal_shm_sidecars_rejected_even_under_refresh_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-10 [Adversarial/SQLite Sidecars]: All 5 SQLite caches and CLI pre-checks reject regular, symlink, and FIFO -journal/-wal/-shm sidecars even under --refresh-cache/--allow-regen with zero replay or re-signing."""
    import time
    from vulnparse_pin.utils.enricher import EPSSFeedCache, KEVFeedCache
    from vulnparse_pin.utils.nvdcacher import NVDFeedCache

    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r3-aud10-hmac-secret")

    ws = tmp_path / "aud10_ws"
    ws.mkdir()
    base_scan = ws / "base.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-9010"), encoding="utf-8")
    valid_nvd = ws / "valid_nvd.json"
    valid_nvd.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")

    home = tmp_path / "aud10_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    monkeypatch.chdir(ws)

    paths = AppPaths.resolve(portable=False)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)
    ctx = _make_run_ctx(home, cache_dir=paths.cache_dir)

    cache_specs = (
        (NVDFeedCache, "nvd_cache.sqlite3"),
        (KEVFeedCache, "kev_cache.sqlite3"),
        (EPSSFeedCache, "epss_cache.sqlite3"),
        (GHSAEnrichmentSource, "ghsa_cache.sqlite3"),
        (OSVEnrichmentSource, "osv_cache.sqlite3"),
    )

    # 1. Plant regular 0o600 -journal, -wal, -shm sidecars across all 5 HMAC-signed caches
    for cls, filename in cache_specs:
        cls(ctx)
        db_file = paths.cache_dir / filename
        sig_file = Path(f"{db_file}.sig.json")
        assert db_file.is_file() and sig_file.is_file()
        orig_db_bytes = db_file.read_bytes()
        orig_sig_bytes = sig_file.read_bytes()

        for sfx in ("-journal", "-wal", "-shm"):
            sidecar = Path(f"{db_file}{sfx}")
            sidecar.write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + b"\x00" * 504)
            os.chmod(sidecar, 0o600)
            try:
                assert cli_commands_mod._verify_sqlite_sig_ro(db_file, sig_file) == "unexpected-sidecar"
                with pytest.raises(PermissionError, match="sidecar"):
                    cls(ctx)
                # DB and .sig.json must remain byte-identical with zero quarantine/re-signing
                assert db_file.read_bytes() == orig_db_bytes
                assert sig_file.read_bytes() == orig_sig_bytes
                assert not any(p.name.startswith(f"{filename}.tampered.") for p in paths.cache_dir.iterdir())
            finally:
                sidecar.unlink(missing_ok=True)

    # 2. --refresh-cache and --allow-regen MUST still reject regular, symlink, and FIFO -journal sidecars
    nvd_db = paths.cache_dir / "nvd_cache.sqlite3"
    nvd_sig = Path(f"{nvd_db}.sig.json")
    orig_nvd_bytes = nvd_db.read_bytes()
    orig_nvd_sig = nvd_sig.read_bytes()

    # 2a. Regular 0o600 rollback -journal
    reg_journal = Path(f"{nvd_db}-journal")
    reg_journal.write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + b"\x00" * 504)
    os.chmod(reg_journal, 0o600)
    try:
        assert cli_main(["scan", "--offline", "--refresh-cache", "--db", str(ws / "rc_reg.db"), str(base_scan)]) == 1
        assert cli_main(["scan", "--offline", "--allow-regen", "--db", str(ws / "ar_reg.db"), str(base_scan)]) == 1
        assert nvd_db.read_bytes() == orig_nvd_bytes
        assert nvd_sig.read_bytes() == orig_nvd_sig
    finally:
        reg_journal.unlink(missing_ok=True)

    # 2b. Symlink -journal
    sym_target = tmp_path / "aud10_sym_target"
    sym_target.write_bytes(b"FAKE_JOURNAL")
    sym_journal = Path(f"{nvd_db}-journal")
    os.symlink(sym_target, sym_journal)
    try:
        assert cli_commands_mod._verify_sqlite_sig_ro(nvd_db, nvd_sig) == "symlink"
        with pytest.raises(PermissionError, match="symlink"):
            NVDFeedCache(ctx)
        assert cli_main(["scan", "--offline", "--refresh-cache", "--db", str(ws / "rc_sym.db"), str(base_scan)]) == 1
        assert nvd_db.read_bytes() == orig_nvd_bytes
        assert nvd_sig.read_bytes() == orig_nvd_sig
    finally:
        sym_journal.unlink(missing_ok=True)

    # 2c. POSIX FIFO -journal (must reject non-blocking in < 2.0s even under --refresh-cache / --refresh)
    fifo_journal = Path(f"{nvd_db}-journal")
    os.mkfifo(fifo_journal)
    try:
        t0 = time.monotonic()
        assert cli_commands_mod._verify_sqlite_sig_ro(nvd_db, nvd_sig) == "non-regular"
        with pytest.raises(PermissionError, match="non-regular"):
            NVDFeedCache(ctx)
        assert cli_main(["scan", "--offline", "--refresh-cache", "--db", str(ws / "rc_fifo.db"), str(base_scan)]) == 1
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0, f"FIFO -journal check blocked for {elapsed:.2f}s"
        assert nvd_db.read_bytes() == orig_nvd_bytes
        assert nvd_sig.read_bytes() == orig_nvd_sig
    finally:
        fifo_journal.unlink(missing_ok=True)

    # 2d. Portable vpp intel sync --feed nvd --refresh also rejects planted -journal
    p_paths = AppPaths.resolve(portable=True)
    p_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    p_ctx = _make_run_ctx(ws, cache_dir=p_paths.cache_dir)
    NVDFeedCache(p_ctx)
    p_nvd_db = p_paths.cache_dir / "nvd_cache.sqlite3"
    p_nvd_sig = Path(f"{p_nvd_db}.sig.json")
    p_orig_db = p_nvd_db.read_bytes()
    p_orig_sig = p_nvd_sig.read_bytes()
    p_journal = Path(f"{p_nvd_db}-journal")
    p_journal.write_bytes(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + b"\x00" * 504)
    os.chmod(p_journal, 0o600)
    try:
        rc_sync = cli_main(
            ["intel", "sync", "--portable", "--offline", "--feed", "nvd", "--refresh", "--nvd", str(valid_nvd)]
        )
        assert rc_sync == 1
        assert p_nvd_db.read_bytes() == p_orig_db
        assert p_nvd_sig.read_bytes() == p_orig_sig
        assert not any(p.name.startswith("nvd_cache.sqlite3.tampered.") for p in p_paths.cache_dir.iterdir())
    finally:
        p_journal.unlink(missing_ok=True)


def test_r3_aud_11_no_epss_skips_epss_sqlite_and_populate_snapshots_fails_closed_on_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-11 [Adversarial/Fail-Open Seam]: --no-epss never opens or quarantines epss_cache.sqlite3, and populate_enrichment_snapshots fails closed on tampered/unreadable/symlink/sidecar EPSS SQLite without auto-quarantine."""
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import ensure_run
    from vulnparse_pin.utils.enricher import EPSSFeedCache

    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r3-aud11-hmac-secret")

    ws = tmp_path / "aud11_ws"
    ws.mkdir()
    base_scan = ws / "base.nessus"
    target_scan = ws / "target.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-8111"), encoding="utf-8")
    target_scan.write_text(_minimal_nessus_scan_text("CVE-2024-8111"), encoding="utf-8")

    home = tmp_path / "aud11_home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(home / "cache"))
    monkeypatch.chdir(ws)

    paths = AppPaths.resolve(portable=False)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)
    ctx = _make_run_ctx(home, cache_dir=paths.cache_dir)

    # Seed valid signed 0o600 epss_cache.sqlite3, then tamper .sig.json while keeping writable 0o600
    EPSSFeedCache(ctx)
    epss_db = paths.cache_dir / "epss_cache.sqlite3"
    epss_sig = Path(f"{epss_db}.sig.json")
    valid_sig_bytes = epss_sig.read_bytes()
    tampered_sig_obj = json.loads(valid_sig_bytes.decode("utf-8"))
    tampered_sig_obj["signature"] = "0" * 64
    epss_sig.write_text(json.dumps(tampered_sig_obj), encoding="utf-8")
    os.chmod(epss_db, 0o600)
    os.chmod(epss_sig, 0o600)
    tampered_db_bytes = epss_db.read_bytes()

    # 1. vpp scan --offline --no-nvd --no-kev --no-epss must succeed and NEVER touch/quarantine epss_cache.sqlite3
    rc_disabled = cli_main(
        [
            "scan",
            "--offline",
            "--no-nvd",
            "--no-kev",
            "--no-epss",
            "--db",
            str(ws / "no_epss.db"),
            str(base_scan),
        ]
    )
    assert rc_disabled == 0
    assert epss_db.read_bytes() == tampered_db_bytes
    assert not any(p.name.startswith("epss_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())

    # 2. When EPSS is enabled, vpp scan and file-pair vpp diff must fail closed (exit 1) with zero quarantine
    rc_scan_enabled = cli_main(
        ["scan", "--offline", "--no-nvd", "--no-kev", "--db", str(ws / "with_epss.db"), str(base_scan)]
    )
    assert rc_scan_enabled == 1
    rc_diff_enabled = cli_main(["diff", "--offline", str(base_scan), str(target_scan)])
    assert rc_diff_enabled == 1
    assert not any(p.name.startswith("epss_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())

    # 3. Direct populate_enrichment_snapshots checks
    db = VppDatabase(":memory:")
    try:
        ensure_run(db, "r-aud11", created_at_utc="2026-11-01T00:00:00Z")
        db.execute("INSERT INTO assets (run_id, asset_id, canonical_key) VALUES ('r-aud11', 'a1', 'host:a1')")
        db.execute(
            "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title) "
            "VALUES ('r-aud11', 'f1', 'a1', 'cve_threat', 'CVE-2024-8111', '[\"CVE-2024-8111\"]', '[\"CWE-79\"]', 'AUD11')"
        )
        db.execute("INSERT INTO finding_cves VALUES ('r-aud11', 'f1', 'CVE-2024-8111')")

        # 3a. epss_disabled=True skips epss_cache.sqlite3 cleanly
        res_skip = app_enrichment_mod.populate_enrichment_snapshots(
            db,
            "r-aud11",
            ctx,
            {"epss_disabled": True, "epss_data": {}, "sources": {"epss": False}},
        )
        assert res_skip["snapshots_written"] == 1
        assert not any(p.name.startswith("epss_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())

        base_sources = {
            "epss_data": {"CVE-2024-8111": {"epss_score": 0.42, "epss_percentile": 0.9}},
            "sources": {"epss": True},
        }

        # 3b. Writable 0o600 tampered epss_cache.sqlite3 -> PermissionError, ZERO auto-quarantine
        with pytest.raises(PermissionError, match="signature verification failed"):
            app_enrichment_mod.populate_enrichment_snapshots(db, "r-aud11", ctx, base_sources)
        assert not any(p.name.startswith("epss_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())

        # 3c. RO 0o444 tampered epss_cache.sqlite3 -> PermissionError, ZERO auto-quarantine
        try:
            os.chmod(epss_db, 0o444)
            os.chmod(epss_sig, 0o444)
            with pytest.raises(PermissionError, match="signature verification failed"):
                app_enrichment_mod.populate_enrichment_snapshots(db, "r-aud11", ctx, base_sources)
            assert not any(p.name.startswith("epss_cache.sqlite3.tampered.") for p in paths.cache_dir.iterdir())

            # 3d. 0o000 unreadable epss_cache.sqlite3 (UID-0 safe) -> PermissionError
            os.chmod(epss_db, 0o000)
            with pytest.raises(PermissionError, match="not readable"):
                app_enrichment_mod.populate_enrichment_snapshots(db, "r-aud11", ctx, base_sources)
        finally:
            _chmod_restore([epss_db, epss_sig])

        # 3e. Valid signed 0o600 DB + planted -journal sidecar -> PermissionError
        epss_sig.write_bytes(valid_sig_bytes)
        os.chmod(epss_db, 0o600)
        os.chmod(epss_sig, 0o600)
        epss_journal = Path(f"{epss_db}-journal")
        epss_journal.write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 508)
        os.chmod(epss_journal, 0o600)
        try:
            with pytest.raises(PermissionError, match="sidecar"):
                app_enrichment_mod.populate_enrichment_snapshots(db, "r-aud11", ctx, base_sources)
        finally:
            epss_journal.unlink(missing_ok=True)

        # 3f. Symlink epss_cache.sqlite3 -> PermissionError
        real_copy = tmp_path / "real_epss.sqlite3"
        real_copy.write_bytes(epss_db.read_bytes())
        epss_db.unlink()
        os.symlink(real_copy, epss_db)
        try:
            with pytest.raises(PermissionError, match="symlink"):
                app_enrichment_mod.populate_enrichment_snapshots(db, "r-aud11", ctx, base_sources)
        finally:
            epss_db.unlink(missing_ok=True)
    finally:
        db.close()


def test_r3_aud_12_intel_sync_single_feed_does_not_touch_or_quarantine_tampered_nvd_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R3-AUD-12 [Adversarial/Single-Feed Seam]: vpp intel sync --feed kev|epss skips NVDFeedCache init so tampered 0o600 nvd_cache.sqlite3 is never touched or quarantined."""
    from vulnparse_pin.utils.nvdcacher import NVDFeedCache

    ws = tmp_path / "aud12_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    p_paths = AppPaths.resolve(portable=True)
    p_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    p_ctx = _make_run_ctx(ws, cache_dir=p_paths.cache_dir)
    NVDFeedCache(p_ctx)

    nvd_db = p_paths.cache_dir / "nvd_cache.sqlite3"
    nvd_sig = Path(f"{nvd_db}.sig.json")
    assert nvd_db.is_file() and nvd_sig.is_file()

    # Tamper writable 0o600 nvd_cache.sqlite3.sig.json
    bad_sig = json.loads(nvd_sig.read_text(encoding="utf-8"))
    bad_sig["signature"] = "a" * 64
    nvd_sig.write_text(json.dumps(bad_sig), encoding="utf-8")
    os.chmod(nvd_db, 0o600)
    os.chmod(nvd_sig, 0o600)
    tampered_db_bytes = nvd_db.read_bytes()
    tampered_sig_bytes = nvd_sig.read_bytes()

    kev_file = ws / "kev.json"
    kev_file.write_text(
        json.dumps(
            {
                "catalogVersion": "2026.11.01",
                "dateReleased": "2026-11-01T00:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-8120",
                        "dateAdded": "2026-10-01",
                        "dueDate": "2026-10-22",
                        "knownRansomwareCampaignUse": "Unknown",
                        "requiredAction": "Apply vendor updates",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    epss_file = ws / "epss.csv"
    epss_file.write_text(
        "#model_version:v2025.03.14,score_date:2026-11-01T00:00:00+0000\n"
        "cve,epss,percentile\n"
        "CVE-2024-8120,0.45123,0.92100\n",
        encoding="utf-8",
    )
    nvd_file = ws / "nvd.json"
    nvd_file.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")

    # 1. Single-feed KEV sync succeeds without instantiating NVDFeedCache or quarantining nvd_cache.sqlite3
    rc_kev = cli_main(
        ["intel", "sync", "--portable", "--offline", "--feed", "kev", "--kev-feed", str(kev_file)]
    )
    assert rc_kev == 0
    assert nvd_db.read_bytes() == tampered_db_bytes
    assert nvd_sig.read_bytes() == tampered_sig_bytes
    assert not any(p.name.startswith("nvd_cache.sqlite3.tampered.") for p in p_paths.cache_dir.iterdir())

    # 2. Single-feed EPSS sync also leaves nvd_cache.sqlite3 untouched
    rc_epss = cli_main(
        ["intel", "sync", "--portable", "--offline", "--feed", "epss", "--epss-feed", str(epss_file)]
    )
    assert rc_epss == 0
    assert nvd_db.read_bytes() == tampered_db_bytes
    assert nvd_sig.read_bytes() == tampered_sig_bytes
    assert not any(p.name.startswith("nvd_cache.sqlite3.tampered.") for p in p_paths.cache_dir.iterdir())

    # 3. vpp intel status --feed nvd STILL reports tampered (never silently healed or quarantined)
    capsys.readouterr()
    rc_status = cli_main(["intel", "status", "--portable", "--feed", "nvd", "--json"])
    assert rc_status == 0
    status_payload = json.loads(capsys.readouterr().out)
    assert status_payload["nvd"]["health"] == "tampered"

    # 4. Syncing --feed nvd without --refresh/--allow-regen fails closed with zero quarantine
    rc_nvd = cli_main(
        ["intel", "sync", "--portable", "--offline", "--feed", "nvd", "--nvd", str(nvd_file)]
    )
    assert rc_nvd == 1
    assert not any(p.name.startswith("nvd_cache.sqlite3.tampered.") for p in p_paths.cache_dir.iterdir())


def test_r3_aud_13_sibling_local_feed_flags_0000_uid0_and_vulncheck_symlink_zero_egress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-13 [Adversarial/Pre-Egress Parity]: Sibling local feed flags reject 0o000 files (even under UID 0) and --vulncheck-kev/--euvd unconditionally reject symlinks even under --allow-symlinks-read BEFORE any online egress."""
    from vulnparse_pin.utils import enricher as enricher_util_mod
    from vulnparse_pin.utils import exploit_enrichment_service as exploit_svc_mod
    from vulnparse_pin.utils import nvdcacher as nvd_cacher_mod
    from vulnparse_pin.utils import vulncheck_euvd as vc_euvd_mod

    ws = tmp_path / "aud13_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    base_scan = ws / "base.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-8130"), encoding="utf-8")
    valid_nvd = ws / "valid_nvd.json"
    valid_nvd.write_text(json.dumps({"vulnerabilities": []}), encoding="utf-8")

    # Create 0o000 regular files for all 5 sibling local flags
    unreadable_files: Dict[str, Path] = {}
    for key, fname, body in (
        ("--kev-feed", "unr_kev.json", '{"vulnerabilities": []}'),
        ("--epss-feed", "unr_epss.csv", "cve,epss,percentile\nCVE-2024-8130,0.1,0.5\n"),
        ("--exploit-db", "unr_edb.csv", "id,codes\n1,CVE-2024-8130\n"),
        ("--vulncheck-kev", "unr_vc.json", '{"data": []}'),
        ("--euvd", "unr_euvd.json", '{"items": []}'),
    ):
        fp = ws / fname
        fp.write_text(body, encoding="utf-8")
        unreadable_files[key] = fp

    # Create real + symlinked VulnCheck / EUVD snapshots for --allow-symlinks-read test
    real_vc = ws / "real_vc.json"
    real_vc.write_text('{"data": []}', encoding="utf-8")
    sym_vc = ws / "sym_vc.json"
    os.symlink(real_vc, sym_vc)

    real_euvd = ws / "real_euvd.json"
    real_euvd.write_text('{"items": []}', encoding="utf-8")
    sym_euvd = ws / "sym_euvd.json"
    os.symlink(real_euvd, sym_euvd)

    def _forbid_egress(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Unexpected network/feed egress occurred before local feed pre-validation!")

    monkeypatch.setattr(enricher_util_mod, "load_kev", _forbid_egress)
    monkeypatch.setattr(enricher_util_mod, "load_epss", _forbid_egress)
    monkeypatch.setattr(exploit_svc_mod, "load_exploit_data", _forbid_egress)
    monkeypatch.setattr(nvd_cacher_mod.NVDFeedCache, "refresh", _forbid_egress)
    monkeypatch.setattr(vc_euvd_mod, "refresh_vulncheck_kev_online", _forbid_egress)
    monkeypatch.setattr(vc_euvd_mod, "refresh_euvd_online", _forbid_egress)

    try:
        for fp in unreadable_files.values():
            os.chmod(fp, 0o000)

        # 1. All 5 sibling local flags with 0o000 files fail closed (exit 1) BEFORE any online egress
        zero_perm_argvs = [
            ["intel", "sync", "--portable", "--feed", "all", "--kev-feed", str(unreadable_files["--kev-feed"])],
            ["intel", "sync", "--portable", "--feed", "all", "--epss-feed", str(unreadable_files["--epss-feed"])],
            ["intel", "sync", "--portable", "--feed", "all", "--exploit-db", str(unreadable_files["--exploit-db"])],
            ["intel", "sync", "--portable", "--feed", "all", "--vulncheck-kev", str(unreadable_files["--vulncheck-kev"])],
            [
                "intel",
                "sync",
                "--portable",
                "--feed",
                "all",
                "--nvd",
                str(valid_nvd),
                "--vulncheck-kev",
                str(unreadable_files["--vulncheck-kev"]),
            ],
            ["intel", "sync", "--portable", "--feed", "all", "--euvd", str(unreadable_files["--euvd"])],
            [
                "intel",
                "sync",
                "--portable",
                "--feed",
                "all",
                "--nvd",
                str(valid_nvd),
                "--euvd",
                str(unreadable_files["--euvd"]),
            ],
        ]
        for argv in zero_perm_argvs:
            rc = cli_main(argv)
            assert rc == 1, f"Expected exit_code=1 for 0o000 local feed argv={argv}, got {rc}"

        # 2. --allow-symlinks-read MUST NOT bypass unconditional symlink rejection for --vulncheck-kev / --euvd
        symlink_argvs = [
            [
                "intel",
                "sync",
                "--portable",
                "--allow-symlinks-read",
                "--feed",
                "all",
                "--nvd",
                str(valid_nvd),
                "--vulncheck-kev",
                str(sym_vc),
            ],
            [
                "intel",
                "sync",
                "--portable",
                "--allow-symlinks-read",
                "--feed",
                "all",
                "--nvd",
                str(valid_nvd),
                "--euvd",
                str(sym_euvd),
            ],
            [
                "intel",
                "sync",
                "--portable",
                "--allow-symlinks-read",
                "--feed",
                "all",
                "--vulncheck-online",
                "--euvd",
                str(sym_euvd),
            ],
            [
                "intel",
                "sync",
                "--portable",
                "--allow-symlinks-read",
                "--feed",
                "all",
                "--euvd-online",
                "--vulncheck-kev",
                str(sym_vc),
            ],
            [
                "scan",
                "--offline",
                "--allow-symlinks-read",
                "--no-nvd",
                "--db",
                str(ws / "vc_sym_scan.db"),
                "--vulncheck-kev",
                str(sym_vc),
                str(base_scan),
            ],
            [
                "scan",
                "--offline",
                "--allow-symlinks-read",
                "--no-nvd",
                "--db",
                str(ws / "euvd_sym_scan.db"),
                "--euvd",
                str(sym_euvd),
                str(base_scan),
            ],
        ]
        for argv in symlink_argvs:
            rc = cli_main(argv)
            assert rc == 1, f"Expected exit_code=1 for symlinked extended intel argv={argv}, got {rc}"
    finally:
        _chmod_restore(list(unreadable_files.values()))
        sym_vc.unlink(missing_ok=True)
        sym_euvd.unlink(missing_ok=True)


def test_r3_aud_10_11_enricher_read_methods_propagate_toctou_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-10/R3-AUD-11 [Adversarial/TOCTOU]: All 7 EPSSFeedCache/KEVFeedCache read methods and populate_enrichment_snapshots propagate PermissionError raised by _open_sqlite_safe(read_only=True) after _verify_signature()."""
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import ensure_run
    from vulnparse_pin.utils.enricher import EPSSFeedCache, KEVFeedCache

    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r3-aud10-11-toctou-secret")

    home = tmp_path / "toctou_home"
    home.mkdir()
    cdir = home / "cache"
    cdir.mkdir()
    ctx = _make_run_ctx(home, cache_dir=cdir)

    # Seed valid signed EPSS and KEV SQLite caches
    EPSSFeedCache(ctx)
    KEVFeedCache(ctx)
    epss_cache = EPSSFeedCache(ctx, read_only=True)
    kev_cache = KEVFeedCache(ctx)
    epss_db = Path(epss_cache._sqlite_path)
    kev_db = Path(kev_cache._sqlite_path)

    # 1. Inject -journal sidecar right AFTER _verify_signature() returns True (TOCTOU window)
    orig_epss_verify = epss_cache._verify_signature
    orig_kev_verify = kev_cache._verify_signature

    def _epss_verify_plant_journal() -> bool:
        ok = orig_epss_verify()
        if ok:
            j = Path(f"{epss_db}-journal")
            j.write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 508)
            os.chmod(j, 0o600)
        return ok

    def _kev_verify_plant_journal() -> bool:
        ok = orig_kev_verify()
        if ok:
            j = Path(f"{kev_db}-journal")
            j.write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 508)
            os.chmod(j, 0o600)
        return ok

    monkeypatch.setattr(epss_cache, "_verify_signature", _epss_verify_plant_journal)
    monkeypatch.setattr(kev_cache, "_verify_signature", _kev_verify_plant_journal)

    for fn in (
        lambda: epss_cache.get_meta(),
        lambda: epss_cache.is_warm_for_sha("a" * 64),
        lambda: epss_cache.query_history({"CVE-2024-8111"}),
        lambda: epss_cache.query_cves({"CVE-2024-8111"}),
    ):
        try:
            with pytest.raises(PermissionError, match="sidecar"):
                fn()
        finally:
            Path(f"{epss_db}-journal").unlink(missing_ok=True)

    for fn in (
        lambda: kev_cache.get_meta(),
        lambda: kev_cache.is_warm_for_sha("b" * 64),
        lambda: kev_cache.query_cves({"CVE-2024-8111"}),
    ):
        try:
            with pytest.raises(PermissionError, match="sidecar"):
                fn()
        finally:
            Path(f"{kev_db}-journal").unlink(missing_ok=True)

    # 2. Inject world-writable 0o666 in the same post-verify TOCTOU window
    def _epss_verify_make_world_writable() -> bool:
        ok = orig_epss_verify()
        if ok:
            os.chmod(epss_db, 0o666)
        return ok

    monkeypatch.setattr(epss_cache, "_verify_signature", _epss_verify_make_world_writable)
    try:
        with pytest.raises(PermissionError, match="world-writable"):
            epss_cache.query_history({"CVE-2024-8111"})
    finally:
        os.chmod(epss_db, 0o600)

    # 3. End-to-end populate_enrichment_snapshots propagates TOCTOU PermissionError from query_history()
    verify_calls = {"count": 0}
    orig_cls_verify = EPSSFeedCache._verify_signature

    def _cls_verify_plant_on_query(self_obj: Any) -> bool:
        ok = orig_cls_verify(self_obj)
        verify_calls["count"] += 1
        # Call 1 is inside _verify_existing_readonly(__init__); call 2 is inside query_history()
        if ok and verify_calls["count"] >= 2 and self_obj._sqlite_path:
            j = Path(f"{self_obj._sqlite_path}-journal")
            j.write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 508)
            os.chmod(j, 0o600)
        return ok

    monkeypatch.setattr(EPSSFeedCache, "_verify_signature", _cls_verify_plant_on_query)
    db = VppDatabase(":memory:")
    try:
        ensure_run(db, "r-aud10-11-toctou", created_at_utc="2026-11-01T00:00:00Z")
        db.execute("INSERT INTO assets (run_id, asset_id, canonical_key) VALUES ('r-aud10-11-toctou', 'a1', 'host:a1')")
        db.execute(
            "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title) "
            "VALUES ('r-aud10-11-toctou', 'f1', 'a1', 'cve_threat', 'CVE-2024-8111', '[\"CVE-2024-8111\"]', '[\"CWE-79\"]', 'TOCTOU')"
        )
        db.execute("INSERT INTO finding_cves VALUES ('r-aud10-11-toctou', 'f1', 'CVE-2024-8111')")
        with pytest.raises(PermissionError, match="sidecar"):
            app_enrichment_mod.populate_enrichment_snapshots(
                db,
                "r-aud10-11-toctou",
                ctx,
                {"epss_data": {"CVE-2024-8111": {"epss_score": 0.42}}, "sources": {"epss": True}},
            )
    finally:
        Path(f"{epss_db}-journal").unlink(missing_ok=True)
        db.close()


def test_r3_aud_14_vulncheck_euvd_cache_0000_uid0_and_orphan_sidecars_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R3-AUD-14 [Adversarial/6th SQLite Cache Parity]: VulnCheckEuvdCache rejects 0o000 DB/sig/snapshots even under UID 0, and CLI/status fail closed on orphan .sig.json or -journal sidecars when DB is absent."""
    from vulnparse_pin.utils.vulncheck_euvd import (
        DEFAULT_CACHE_FILENAME,
        VulnCheckEuvdCache,
        load_euvd_snapshot,
        load_vulncheck_kev_snapshot,
    )

    ws = tmp_path / "aud14_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)
    base_scan = ws / "base.nessus"
    base_scan.write_text(_minimal_nessus_scan_text("CVE-2024-8140"), encoding="utf-8")

    p_paths = AppPaths.resolve(portable=True)
    p_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    ctx = _make_run_ctx(ws, cache_dir=p_paths.cache_dir)

    # Seed valid VulnCheckEuvdCache
    VulnCheckEuvdCache(cache_dir=p_paths.cache_dir, pfh=ctx.pfh, create_if_missing=True)
    vc_db = p_paths.cache_dir / DEFAULT_CACHE_FILENAME
    vc_sig = Path(f"{vc_db}.sig.json")
    assert vc_db.is_file() and vc_sig.is_file()

    snap_vc = ws / "vc_0000.json"
    snap_vc.write_text('{"data": []}', encoding="utf-8")
    snap_euvd = ws / "euvd_0000.json"
    snap_euvd.write_text('{"items": []}', encoding="utf-8")

    try:
        # 1. 0o000 DB fails closed even under UID 0
        os.chmod(vc_db, 0o000)
        with pytest.raises(ValueError, match="unreadable"):
            VulnCheckEuvdCache(cache_dir=p_paths.cache_dir, pfh=ctx.pfh, create_if_missing=False)
        capsys.readouterr()
        assert cli_main(["intel", "status", "--portable", "--feed", "vulncheck", "--json"]) == 0
        status_db = json.loads(capsys.readouterr().out)
        assert status_db["vulncheck_euvd"]["present"] is True
        assert status_db["vulncheck_euvd"]["health"] == "unreadable"
        assert cli_main(["scan", "--portable", "--offline", "--no-nvd", "--db", str(ws / "s1.db"), str(base_scan)]) == 1

        # 2. 0o000 .sig.json fails closed even under UID 0
        os.chmod(vc_db, 0o600)
        os.chmod(vc_sig, 0o000)
        with pytest.raises(ValueError, match="unreadable"):
            VulnCheckEuvdCache(cache_dir=p_paths.cache_dir, pfh=ctx.pfh, create_if_missing=False)
        capsys.readouterr()
        assert cli_main(["intel", "status", "--portable", "--feed", "vulncheck", "--json"]) == 0
        status_sig = json.loads(capsys.readouterr().out)
        assert status_sig["vulncheck_euvd"]["present"] is True
        assert status_sig["vulncheck_euvd"]["health"] == "unreadable"

        # 3. Direct snapshot loaders reject 0o000 snapshot files under UID 0
        os.chmod(snap_vc, 0o000)
        os.chmod(snap_euvd, 0o000)
        with pytest.raises(ValueError, match="unreadable"):
            load_vulncheck_kev_snapshot(snap_vc)
        with pytest.raises(ValueError, match="unreadable"):
            load_euvd_snapshot(snap_euvd)
    finally:
        _chmod_restore([vc_db, vc_sig, snap_vc, snap_euvd])

    # 4. Orphan .sig.json without DB file fails closed in both vpp scan and vpp intel status
    vc_db.unlink()
    capsys.readouterr()
    assert cli_main(["intel", "status", "--portable", "--feed", "vulncheck", "--json"]) == 0
    orphan_sig_status = json.loads(capsys.readouterr().out)
    assert orphan_sig_status["vulncheck_euvd"]["present"] is True
    assert orphan_sig_status["vulncheck_euvd"]["health"] == "tampered"
    assert cli_main(["scan", "--portable", "--offline", "--no-nvd", "--db", str(ws / "s2.db"), str(base_scan)]) == 1

    # 5. Orphan -journal sidecar without DB file fails closed in both vpp scan and vpp intel status
    vc_sig.unlink()
    orphan_journal = Path(f"{vc_db}-journal")
    orphan_journal.write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 508)
    os.chmod(orphan_journal, 0o600)
    try:
        capsys.readouterr()
        assert cli_main(["intel", "status", "--portable", "--feed", "vulncheck", "--json"]) == 0
        orphan_j_status = json.loads(capsys.readouterr().out)
        assert orphan_j_status["vulncheck_euvd"]["present"] is True
        assert orphan_j_status["vulncheck_euvd"]["health"] == "unexpected-sidecar"
        assert cli_main(["scan", "--portable", "--offline", "--no-nvd", "--db", str(ws / "s3.db"), str(base_scan)]) == 1
    finally:
        orphan_journal.unlink(missing_ok=True)


def test_r3_aud_15_ghsa_osv_quarantine_collision_fails_closed_without_resigning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-15 [Adversarial/Quarantine Collision]: GHSA and OSV _sqlite_quarantine_and_reset fail closed when destination collides with an existing directory instead of opening and re-signing the tampered DB."""
    from datetime import timedelta
    import secrets as secrets_mod

    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r3-aud15-quarantine-secret")
    monkeypatch.setattr(secrets_mod, "token_hex", lambda _n=6: "deadbeef0000")

    for src_cls, filename in (
        (GHSAEnrichmentSource, "ghsa_cache.sqlite3"),
        (OSVEnrichmentSource, "osv_cache.sqlite3"),
    ):
        home = tmp_path / f"aud15_{filename}"
        home.mkdir()
        cdir = home / "cache"
        cdir.mkdir()
        ctx = _make_run_ctx(home, cache_dir=cdir)

        # Seed valid signed DB then tamper its signature
        src_cls(ctx)
        db_file = cdir / filename
        sig_file = Path(f"{db_file}.sig.json")
        bad_sig = json.loads(sig_file.read_text(encoding="utf-8"))
        bad_sig["signature"] = "0" * 64
        sig_file.write_text(json.dumps(bad_sig), encoding="utf-8")
        os.chmod(db_file, 0o600)
        os.chmod(sig_file, 0o600)
        tampered_db_bytes = db_file.read_bytes()
        tampered_sig_bytes = sig_file.read_bytes()

        # Pre-create colliding non-empty directories across a 4-second window (zero clock-boundary flake)
        base_now = datetime.now(timezone.utc)
        pid = os.getpid()
        colliding_dirs: List[Path] = []
        for delta_s in range(-1, 4):
            ts_str = (base_now + timedelta(seconds=delta_s)).strftime("%Y%m%dT%H%M%SZ")
            c_dir = Path(f"{db_file}.tampered.{ts_str}.{pid}.deadbeef0000")
            c_dir.mkdir(exist_ok=True)
            (c_dir / "blocker").write_text("x", encoding="utf-8")
            colliding_dirs.append(c_dir)

        try:
            with pytest.raises(PermissionError, match="non-regular|quarantine move failed"):
                src_cls(ctx)
            # Tampered DB and .sig.json must remain untouched (never re-signed)
            assert db_file.read_bytes() == tampered_db_bytes
            assert sig_file.read_bytes() == tampered_sig_bytes
        finally:
            for c_dir in colliding_dirs:
                blocker = c_dir / "blocker"
                blocker.unlink(missing_ok=True)
                if c_dir.is_dir():
                    c_dir.rmdir()


def test_r3_aud_16_mcp_diff_re_enrich_rejects_orphan_vulncheck_euvd_sidecars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-16 [Adversarial/MCP Seam]: MCP vpp_diff_and_drift(re_enrich=True) fails closed on orphan vulncheck_euvd_cache.sqlite3.sig.json and -journal (regular and symlink) when the DB file is absent."""
    from vulnparse_pin.utils.vulncheck_euvd import DEFAULT_CACHE_FILENAME

    ws = tmp_path / "aud16_ws"
    ws.mkdir()
    monkeypatch.chdir(ws)

    # Seed two runs into a real workspace DuckDB via CLI scan --portable --offline --no-nvd
    scan1 = ws / "s1.nessus"
    scan2 = ws / "s2.nessus"
    scan1.write_text(_minimal_nessus_scan_text("CVE-2024-8160"), encoding="utf-8")
    scan2.write_text(_minimal_nessus_scan_text("CVE-2024-8160"), encoding="utf-8")
    db_path = ws / "mcp_aud16.db"
    assert cli_main(["scan", "--portable", "--offline", "--no-nvd", "--run-id", "run-base-16", "--db", str(db_path), str(scan1)]) == 0
    assert cli_main(["scan", "--portable", "--offline", "--no-nvd", "--run-id", "run-target-16", "--db", str(db_path), str(scan2)]) == 0

    p_paths = AppPaths.resolve(portable=True)
    p_paths.cache_dir.mkdir(parents=True, exist_ok=True)
    vc_db = p_paths.cache_dir / DEFAULT_CACHE_FILENAME
    assert not os.path.lexists(str(vc_db))

    disp = McpToolDispatcher(
        McpServerConfig(db_path=db_path, workspace_root=ws, portable=True, allow_write=False)
    )

    # Baseline clean re-enrich succeeds
    ok_res = disp._handle_diff_and_drift(
        {"base_run_id": "run-base-16", "target_run_id": "run-target-16", "re_enrich": True}
    )
    assert isinstance(ok_res, dict)

    # 1. Orphan .sig.json without DB file -> fail closed with VppError(exit_code=1)
    orphan_sig = Path(f"{vc_db}.sig.json")
    orphan_sig.write_text('{"mode":"sha256","sha256":"' + ("a" * 64) + '"}', encoding="utf-8")
    os.chmod(orphan_sig, 0o600)
    try:
        with pytest.raises(VppError) as exc_sig:
            disp._handle_diff_and_drift(
                {"base_run_id": "run-base-16", "target_run_id": "run-target-16", "re_enrich": True}
            )
        assert exc_sig.value.exit_code == 1
        res_sig = disp.call_tool(
            "vpp_diff_and_drift",
            {"base_run_id": "run-base-16", "target_run_id": "run-target-16", "re_enrich": True},
        )
        assert res_sig.get("isError") is True
    finally:
        orphan_sig.unlink(missing_ok=True)

    # 2. Orphan regular -journal without DB file -> fail closed with VppError(exit_code=1)
    orphan_j = Path(f"{vc_db}-journal")
    orphan_j.write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 508)
    os.chmod(orphan_j, 0o600)
    try:
        with pytest.raises(VppError) as exc_j:
            disp._handle_diff_and_drift(
                {"base_run_id": "run-base-16", "target_run_id": "run-target-16", "re_enrich": True}
            )
        assert exc_j.value.exit_code == 1
    finally:
        orphan_j.unlink(missing_ok=True)

    # 3. Orphan symlink -journal without DB file -> fail closed with VppError(exit_code=1)
    decoy = tmp_path / "aud16_decoy"
    decoy.write_bytes(b"DECOY")
    os.symlink(decoy, orphan_j)
    try:
        with pytest.raises(VppError) as exc_sym:
            disp._handle_diff_and_drift(
                {"base_run_id": "run-base-16", "target_run_id": "run-target-16", "re_enrich": True}
            )
        assert exc_sym.value.exit_code == 1
    finally:
        orphan_j.unlink(missing_ok=True)


def test_r3_aud_17_post_verify_0000_toctou_and_sig_0000_0666_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-17 [Adversarial/TOCTOU & Sig Perms]: Post-verify chmod 0o000 TOCTOU raises PermissionError across all 5 caches and populate_enrichment_snapshots, and 0o000/0o666 .sig.json raises PermissionError without quarantine/rebuild."""
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import ensure_run
    from vulnparse_pin.utils.enricher import EPSSFeedCache, KEVFeedCache
    from vulnparse_pin.utils.nvdcacher import NVDFeedCache
    from vulnparse_pin.utils.sqlite_hardening import inspect_sqlite_sig_safe

    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r3-aud17-secret")

    home = tmp_path / "aud17_home"
    home.mkdir()
    cdir = home / "cache"
    cdir.mkdir()
    ctx = _make_run_ctx(home, cache_dir=cdir)

    # Seed all 5 valid signed caches
    epss_seed = EPSSFeedCache(ctx)
    kev_seed = KEVFeedCache(ctx)
    nvd_seed = NVDFeedCache(ctx)
    ghsa_seed = GHSAEnrichmentSource(ctx)
    osv_seed = OSVEnrichmentSource(ctx)

    # 1. Post-verify chmod 0o000 TOCTOU must raise PermissionError("not readable") in every read/hydrate method
    cases = [
        (EPSSFeedCache(ctx, read_only=True), "_verify_signature", lambda c: c.query_history({"CVE-2024-8170"})),
        (EPSSFeedCache(ctx, read_only=True), "_verify_signature", lambda c: c.query_cves({"CVE-2024-8170"})),
        (EPSSFeedCache(ctx, read_only=True), "_verify_signature", lambda c: c.get_meta()),
        (KEVFeedCache(ctx), "_verify_signature", lambda c: c.query_cves({"CVE-2024-8170"})),
        (KEVFeedCache(ctx), "_verify_signature", lambda c: c.get_meta()),
        (NVDFeedCache(ctx), "_sqlite_verify_signature", lambda c: c._sqlite_get_one("CVE-2024-8170")),
        (NVDFeedCache(ctx), "_sqlite_verify_signature", lambda c: c._sqlite_hydrate_targets({"CVE-2024-8170"})),
        (GHSAEnrichmentSource(ctx), "_sqlite_verify_signature", lambda c: c._sqlite_has_rows()),
        (GHSAEnrichmentSource(ctx), "_sqlite_verify_signature", lambda c: c._sqlite_hydrate_targets({"CVE-2024-8170"})),
        (OSVEnrichmentSource(ctx), "_sqlite_verify_signature", lambda c: c._sqlite_has_rows()),
        (OSVEnrichmentSource(ctx), "_sqlite_verify_signature", lambda c: c._sqlite_hydrate_targets(target_cves={"CVE-2024-8170"})),
    ]
    for inst, verify_attr, op in cases:
        db_p = Path(inst._sqlite_path)
        orig_verify = getattr(inst, verify_attr)

        def _make_verify_chmod000(orig_fn: Any, target_p: Path) -> Any:
            def _wrapped() -> bool:
                ok = orig_fn()
                if ok:
                    os.chmod(target_p, 0o000)
                return ok
            return _wrapped

        with monkeypatch.context() as mp:
            mp.setattr(inst, verify_attr, _make_verify_chmod000(orig_verify, db_p))
            try:
                with pytest.raises(PermissionError, match="not readable"):
                    op(inst)
            finally:
                os.chmod(db_p, 0o600)

    # Also verify populate_enrichment_snapshots propagates post-verify 0o000 TOCTOU
    verify_hits = {"n": 0}
    orig_epss_cls_verify = EPSSFeedCache._verify_signature

    def _epss_cls_chmod000(self_obj: Any) -> bool:
        ok = orig_epss_cls_verify(self_obj)
        verify_hits["n"] += 1
        if ok and verify_hits["n"] >= 2 and self_obj._sqlite_path:
            os.chmod(self_obj._sqlite_path, 0o000)
        return ok

    epss_db_p = Path(epss_seed._sqlite_path)
    db = VppDatabase(":memory:")
    try:
        ensure_run(db, "r-aud17", created_at_utc="2026-11-01T00:00:00Z")
        db.execute("INSERT INTO assets (run_id, asset_id, canonical_key) VALUES ('r-aud17', 'a1', 'host:a1')")
        db.execute(
            "INSERT INTO findings (run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json, title) "
            "VALUES ('r-aud17', 'f1', 'a1', 'cve_threat', 'CVE-2024-8170', '[\"CVE-2024-8170\"]', '[\"CWE-79\"]', 'AUD17')"
        )
        db.execute("INSERT INTO finding_cves VALUES ('r-aud17', 'f1', 'CVE-2024-8170')")
        with monkeypatch.context() as mp:
            mp.setattr(EPSSFeedCache, "_verify_signature", _epss_cls_chmod000)
            with pytest.raises(PermissionError, match="not readable"):
                app_enrichment_mod.populate_enrichment_snapshots(
                    db,
                    "r-aud17",
                    ctx,
                    {"epss_data": {"CVE-2024-8170": {"epss_score": 0.42}}, "sources": {"epss": True}},
                )
    finally:
        os.chmod(epss_db_p, 0o600)
        db.close()

    # 2. 0o000 and 0o666 .sig.json MUST raise PermissionError in inspect_sqlite_sig_safe and all 5 cache __init__s with zero quarantine
    for cls, seed_obj, filename in (
        (EPSSFeedCache, epss_seed, "epss_cache.sqlite3"),
        (KEVFeedCache, kev_seed, "kev_cache.sqlite3"),
        (NVDFeedCache, nvd_seed, "nvd_cache.sqlite3"),
        (GHSAEnrichmentSource, ghsa_seed, "ghsa_cache.sqlite3"),
        (OSVEnrichmentSource, osv_seed, "osv_cache.sqlite3"),
    ):
        sig_p = Path(seed_obj._sqlite_sig_path)
        for bad_mode, expected_msg in ((0o000, "not readable"), (0o666, "world-writable")):
            try:
                os.chmod(sig_p, bad_mode)
                with pytest.raises(PermissionError, match=expected_msg):
                    inspect_sqlite_sig_safe(str(sig_p), label="Test Signature")
                with pytest.raises(PermissionError, match=expected_msg):
                    cls(ctx)
                assert not any(p.name.startswith(f"{filename}.tampered.") for p in cdir.iterdir())
            finally:
                os.chmod(sig_p, 0o600)


def test_r3_aud_18_feed_cache_quarantine_unique_suffix_and_collision_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-AUD-18 [Adversarial/FeedCache Quarantine]: FeedCacheManager._quarantine_tampered_paths uses unique .{pid}.{hex} suffix and fails closed with PermissionError on colliding destination directories instead of swallowing OSError."""
    from datetime import timedelta
    import secrets as secrets_mod
    from vulnparse_pin.utils import feed_cache as feed_cache_mod
    from vulnparse_pin.utils.feed_cache import FeedCacheManager, FeedChecksumError

    ws = tmp_path / "aud18_ws"
    ws.mkdir()
    cdir = ws / "cache"
    cdir.mkdir()
    ctx = _make_run_ctx(ws, cache_dir=cdir)

    pol = FeedCachePolicy(default_ttl_hours=24, ttl_hours={})
    specs = {
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
    }
    fc = FeedCacheManager.from_ctx(ctx, specs, pol)
    data_path, sha_path, _ = fc.resolve("kev")
    data_path.parent.mkdir(parents=True, exist_ok=True)
    orig_payload = '{"vulnerabilities": []}'
    data_path.write_text(orig_payload, encoding="utf-8")
    os.chmod(data_path, 0o600)
    real_sha = hashlib.sha256(orig_payload.encode("utf-8")).hexdigest()
    sha_path.write_text(f"{real_sha}  {data_path.name}\n", encoding="utf-8")
    os.chmod(sha_path, 0o600)
    fc._write_feed_integrity("kev", data_path, real_sha)

    # Tamper data_path so checksum mismatches
    data_path.write_text('{"vulnerabilities": [{"cveID": "CVE-2024-9999"}]}', encoding="utf-8")
    os.chmod(data_path, 0o600)

    monkeypatch.setattr(secrets_mod, "token_hex", lambda _n=6: "deadbeef0000")

    # 1. Pre-create colliding non-empty directories across a 4s window -> must fail closed with PermissionError
    base_now = datetime.now(timezone.utc)
    pid = os.getpid()
    colliding_dirs: List[Path] = []
    for delta_s in range(-1, 4):
        ts_str = (base_now + timedelta(seconds=delta_s)).strftime("%Y%m%dT%H%M%SZ")
        c_dir = Path(f"{data_path}.tampered.{ts_str}.{pid}.deadbeef0000")
        c_dir.mkdir(exist_ok=True)
        (c_dir / "blocker").write_text("x", encoding="utf-8")
        colliding_dirs.append(c_dir)

    try:
        with pytest.raises(PermissionError, match="non-regular|quarantine move failed"):
            fc.ensure_feed_checksum("kev", allow_regen=False)
        assert data_path.is_file()
    finally:
        for c_dir in colliding_dirs:
            (c_dir / "blocker").unlink(missing_ok=True)
            if c_dir.is_dir():
                c_dir.rmdir()

    # 2. Without collisions, quarantine succeeds with unique .{pid}.{hex} suffix and raises FeedChecksumError
    with pytest.raises(FeedChecksumError):
        fc.ensure_feed_checksum("kev", allow_regen=False)
    assert not data_path.exists()
    quarantined = [
        p.name for p in data_path.parent.iterdir()
        if p.name.startswith("kev_cache.json.tampered.") and p.name.endswith(f".{pid}.deadbeef0000")
    ]
    assert len(quarantined) == 1

    # 3. _assert_not_world_writable rejects 0o000 unreadable files even under UID 0
    unr = cdir / "unreadable_feed.json"
    unr.write_text("{}", encoding="utf-8")
    try:
        os.chmod(unr, 0o000)
        with pytest.raises(PermissionError, match="not readable"):
            FeedCacheManager._assert_not_world_writable(unr, label="KEV Cache")
    finally:
        _chmod_restore([unr])
