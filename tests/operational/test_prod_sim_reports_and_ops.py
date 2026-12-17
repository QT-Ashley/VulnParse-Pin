# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Production-simulation regression tests for reporting, RunManifest, CSV/JSON exports, and ops workflows."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import re
from types import SimpleNamespace
import subprocess
import sys

import pytest
from ruamel.yaml import YAML

from vulnparse_pin.app.output import _build_v2_webhook_scan_result, export_v2_outputs
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry
from vulnparse_pin.core.classes.dataclass import (
    AppPaths,
    Asset,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import DerivedContext, DerivedPassResult, PassMeta
from vulnparse_pin.core.diff_engine import DiffEngine
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.reporting.renderer import (
    _validate_template_dir,
    export_dossier_bundle,
    md_escape,
    render_diff_pr_comment,
    render_dossier_html,
    render_dossier_markdown,
    render_executive_roadmap_html,
    render_executive_roadmap_markdown,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    ingest_normalized_batches,
    insert_ledger_events,
    upsert_enrichment_snapshots,
    upsert_scores,
    upsert_triage_decisions,
)
from vulnparse_pin.utils.csv_exporter import (
    _sanitize_csv_cell,
    export_duckdb_csv,
    export_to_csv,
)
from vulnparse_pin.utils.markdown_report import generate_markdown_report
from vulnparse_pin.utils.reportgen import export_duckdb_json
from vulnparse_pin.utils.runmanifest import (
    build_runmanifest_from_db,
    verify_runmanifest,
    verify_runmanifest_file,
    verify_runmanifest_integrity,
    verify_runmanifest_outputs,
    write_runmanifest,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "examples"
WORKFLOWS_DIR = EXAMPLES_DIR / "workflows"
DEPLOY_DIR = EXAMPLES_DIR / "deploy"
CI_DIR = EXAMPLES_DIR / "ci"
_YAML = YAML(typ="safe", pure=True)


def _make_logger() -> SimpleNamespace:
    return SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        error=lambda *a, **k: None,
        phase=lambda *a, **k: None,
        print_info=lambda *a, **k: None,
        print_warning=lambda *a, **k: None,
        print_error=lambda *a, **k: None,
        print_success=lambda *a, **k: None,
    )


def _make_ctx(
    tmp_path: Path,
    db: VppDatabase,
    run_id: str,
    *,
    registry: DecisionsRegistry | None = None,
    ledger: LedgerService | None = None,
) -> RunContext:
    logger = _make_logger()
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    svc = Services(db=db, run_id=run_id, decisions_registry=registry, ledger=ledger)
    return RunContext(
        paths=AppPaths.resolve(portable=True),
        pfh=pfh,
        logger=logger,
        services=svc,
        db=db,
        run_id=run_id,
        decisions_registry=registry,
    )


def _seed_hostile_v2_workspace(tmp_path: Path) -> dict:
    db = VppDatabase(tmp_path / "hostile_reports.db")
    matcher = AssetContextMatcher(
        {
            "version": "v2",
            "defaults": {"criticality": "low", "internet_facing": False},
            "rules": [
                {
                    "id": "edge-rule",
                    "asset_id": "aid_edge_evil",
                    "aliases": [
                        "203.0.113.55",
                        'evil" onload="alert(1)|host\x1b[31mRED\x1b[0m',
                        "https://evil.test/app?x=<script>alert(1)</script>",
                    ],
                    "criticality": "critical",
                    "internet_facing": True,
                    "owner": 'owner|pipe<script>x</script>\x1b[31m[x](javascript:alert(1))',
                    "env": ["prod"],
                }
            ],
        }
    )

    evil_owner = 'sec" onload="alert(9)|</script>[click](javascript:alert(1))\x1b[31m'
    evil_rationale = (
        'Rationale | line1\r\n## Fake Heading\n'
        '<script>alert("xss")</script>\x1b]8;;javascript:alert(1)\x07link\x1b]8;;\x07'
    )
    registry = DecisionsRegistry.from_dict(
        {
            "version": "v2",
            "decisions": [
                {
                    "id": "DEC-EVIL-VALID",
                    "asset_id": "aid_edge_evil",
                    "cve_or_rule_id": "CVE-2024-9001",
                    "status": "deferred",
                    "rationale": evil_rationale,
                    "owner": evil_owner,
                    "created_at": "2026-10-01",
                    "expires_at": "2099-12-31",
                    "assumptions": {"in_kev": False, "max_epss": 0.50},
                },
                {
                    "id": "DEC-EVIL-STALE",
                    "asset_id": "aid_edge_evil",
                    "cve_or_rule_id": "CVE-2024-9002",
                    "status": "deferred",
                    "rationale": evil_rationale,
                    "owner": evil_owner,
                    "created_at": "2026-10-01",
                    "expires_at": "2099-12-31",
                    "assumptions": {"in_kev": False},
                },
            ],
        }
    )

    base_id = "run-hostile-base"
    ensure_run(db, base_id, created_at_utc="2026-11-20T00:00:00Z", vpp_version="2.0.0", profile="bod-26-04")
    ingest_normalized_batches(
        db,
        base_id,
        [
            [
                {
                    "ip_address": "203.0.113.55",
                    "hostname": 'evil" onload="alert(1)|host\x1b[31mRED\x1b[0m',
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:9002",
                    "title": "Old Finding | <script>alert(1)</script>",
                    "severity": "High",
                    "cves": ["CVE-2024-9002"],
                    "detection_mode": "credentialed_host",
                    "ingestion_confidence": 0.95,
                },
                {
                    "ip_address": "203.0.113.55",
                    "hostname": 'evil" onload="alert(1)|host\x1b[31mRED\x1b[0m',
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:9099",
                    "title": "Remediated | [x](javascript:alert(1))\r\n<img src=x onerror=alert(1)>",
                    "severity": "High",
                    "cves": ["CVE-2024-9099"],
                    "detection_mode": "credentialed_host",
                    "ingestion_confidence": 0.95,
                },
            ]
        ],
        asset_matcher=matcher,
    )
    upsert_enrichment_snapshots(
        db,
        base_id,
        [
            {
                "cve_id": "CVE-2024-9002",
                "cvss_score": 7.5,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.01,
                "epss_percentile": 0.30,
                "in_kev": False,
                "verified_exploit": False,
            },
            {
                "cve_id": "CVE-2024-9099",
                "cvss_score": 8.0,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.25,
                "epss_percentile": 0.95,
                "in_kev": True,
                "verified_exploit": True,
            },
        ],
    )
    run_v2_duckdb_pipeline(ctx=_make_ctx(tmp_path, db, base_id, registry=registry), profile="bod-26-04", decisions_registry=registry)

    target_id = "run-hostile-target"
    ledger = LedgerService()
    ledger.append_event(
        component="Enrichment",
        event_type="phase_complete",
        subject_ref=f"run:{target_id}",
        reason_code="ENRICHMENT_COMPLETE",
        reason_text="Completed enrichment.",
        factor_refs=["kev", "epss"],
    )
    ensure_run(
        db,
        target_id,
        created_at_utc="2026-11-24T00:00:00Z",
        vpp_version="2.0.0",
        profile="bod-26-04",
        baseline_run_id=base_id,
    )
    evil_title = (
        'RCE </script><script>alert(1)</script> " onload="alert(2)" '
        '[x](javascript:alert(1)) | pipe\r\nNewline\x1b[31mRED\x1b[0m\x00\x07'
    )
    evil_solution = (
        '=CMD()|</script><script>alert(3)</script>\r\n[fix](javascript:alert(1))'
        '\x1b]8;;http://evil\x07click\x1b]8;;\x07'
    )
    ingest_normalized_batches(
        db,
        target_id,
        [
            [
                # Prioritized KEV finding with hostile strings
                {
                    "ip_address": "203.0.113.55",
                    "hostname": 'evil" onload="alert(1)|host\x1b[31mRED\x1b[0m',
                    "target_uri": "https://evil.test/app?x=<script>alert(1)</script>",
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:9000",
                    "title": evil_title,
                    "description": evil_title,
                    "solution": evil_solution,
                    "severity": "Critical",
                    "cves": ["CVE-2021-44228"],
                    "cwes": ["CWE-79|<script>"],
                    "affected_port": 443,
                    "protocol": "tcp",
                    "detection_mode": "credentialed_host",
                    "ingestion_confidence": 0.98,
                    "raw_evidence_excerpt": evil_title,
                    "location_uri": "https://evil.test/|path\x1b[31m<script>",
                },
                # Validly deferred
                {
                    "ip_address": "203.0.113.55",
                    "hostname": 'evil" onload="alert(1)|host\x1b[31mRED\x1b[0m',
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:9001",
                    "title": evil_title,
                    "solution": evil_solution,
                    "severity": "High",
                    "cves": ["CVE-2024-9001"],
                    "detection_mode": "credentialed_host",
                    "ingestion_confidence": 0.95,
                },
                # Invalidated deferral
                {
                    "ip_address": "203.0.113.55",
                    "hostname": 'evil" onload="alert(1)|host\x1b[31mRED\x1b[0m',
                    "source_format": "nessus-xml",
                    "scanner_sig": "nessus:9002",
                    "title": evil_title,
                    "solution": evil_solution,
                    "severity": "High",
                    "cves": ["CVE-2024-9002"],
                    "detection_mode": "credentialed_host",
                    "ingestion_confidence": 0.95,
                },
                # Shadow asset finding
                {
                    "ip_address": "198.51.100.88",
                    "hostname": 'shadow|</script><script>alert(4)</script>\x1b[31m[x](javascript:alert(1))',
                    "source_format": "nuclei-jsonl",
                    "scanner_sig": "nuclei:evil",
                    "title": "Shadow | [x](javascript:alert(1))",
                    "severity": "Low",
                    "cves": ["CVE-2024-9003"],
                    "detection_mode": "active_dast",
                    "ingestion_confidence": 0.90,
                },
            ]
        ],
        asset_matcher=matcher,
    )
    upsert_enrichment_snapshots(
        db,
        target_id,
        [
            {
                "cve_id": "CVE-2021-44228",
                "cvss_score": 10.0,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.95,
                "epss_percentile": 0.99,
                "in_kev": True,
                "kev_date_added": "2021-12-10",
                "kev_due_date": "2021-12-24",
                "kev_ransomware": "Known",
                "verified_exploit": True,
            },
            {
                "cve_id": "CVE-2024-9001",
                "cvss_score": 7.5,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.01,
                "epss_percentile": 0.20,
                "in_kev": False,
                "verified_exploit": False,
            },
            {
                "cve_id": "CVE-2024-9002",
                "cvss_score": 8.8,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.40,
                "epss_percentile": 0.95,
                "in_kev": True,
                "verified_exploit": True,
            },
            {
                "cve_id": "CVE-2024-9003",
                "cvss_score": 3.5,
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "epss_score": 0.001,
                "epss_percentile": 0.10,
                "in_kev": False,
                "verified_exploit": False,
            },
        ],
    )
    tctx = _make_ctx(tmp_path, db, target_id, registry=registry, ledger=ledger)
    run_v2_duckdb_pipeline(ctx=tctx, profile="bod-26-04", decisions_registry=registry)

    # Inject hostile score_trace breakdown and ssvc_path values to verify template escaping
    log4j_fid = db.execute(
        "SELECT finding_id FROM findings WHERE run_id = ? AND primary_cve = 'CVE-2021-44228'",
        [target_id],
    ).fetchone()[0]
    raw_trace = json.loads(
        db.execute(
            "SELECT score_trace_json FROM scores WHERE run_id = ? AND finding_id = ?",
            [target_id, log4j_fid],
        ).fetchone()[0]
    )
    raw_trace["breakdown"] = {
        "cvss_base|<script>": '</script><script>alert("trace")</script>\x1b[31m[x](javascript:alert(1))\n## Inject',
    }
    db.execute(
        "UPDATE scores SET score_trace_json = ? WHERE run_id = ? AND finding_id = ?",
        [json.dumps(raw_trace), target_id, log4j_fid],
    )
    raw_assumed = json.loads(
        db.execute(
            "SELECT assumed_state_json FROM triage_decisions WHERE run_id = ? AND finding_id = ?",
            [target_id, log4j_fid],
        ).fetchone()[0]
        or "{}"
    )
    raw_assumed["ssvc_path"] = "exposed=True|exp=active`<script>alert(1)</script>`\x1b[31m\n## Break"
    db.execute(
        "UPDATE triage_decisions SET assumed_state_json = ? WHERE run_id = ? AND finding_id = ?",
        [json.dumps(raw_assumed), target_id, log4j_fid],
    )

    snap = ledger.snapshot()
    insert_ledger_events(
        db,
        target_id,
        [
            {
                "seq": e.seq,
                "ts": e.ts,
                "component": e.component,
                "event_type": e.event_type,
                "subject_ref": e.subject_ref,
                "why": {
                    "reason_code": e.why.reason_code,
                    "reason_text": e.why.reason_text,
                    "factor_refs": e.why.factor_refs,
                    "confidence": e.why.confidence,
                    "weight_context": e.why.weight_context,
                },
                "evidence_digest": e.evidence_digest,
                "prev_hash": e.prev_hash,
                "entry_hash": e.entry_hash,
            }
            for e in snap.entries
        ],
    )

    diff_report = DiffEngine(db, decisions_registry=registry).compare(base_id, target_id)
    return {"db": db, "base_id": base_id, "target_id": target_id, "diff_report": diff_report, "ctx": tctx}


def test_html_markdown_ansi_xss_and_table_injection_defense(tmp_path: Path) -> None:
    ws = _seed_hostile_v2_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["target_id"]
    diff_report = ws["diff_report"]

    dossier_html = render_dossier_html(db, run_id, diff_report=diff_report)
    roadmap_html = render_executive_roadmap_html(db, run_id, diff_report=diff_report)
    dossier_md = render_dossier_markdown(db, run_id, diff_report=diff_report)
    roadmap_md = render_executive_roadmap_markdown(db, run_id, diff_report=diff_report)
    pr_md = render_diff_pr_comment(diff_report)

    for artifact_name, text in (
        ("dossier.html", dossier_html),
        ("executive_roadmap.html", roadmap_html),
        ("dossier.md", dossier_md),
        ("executive_roadmap.md", roadmap_md),
        ("diff_pr_comment.md", pr_md),
    ):
        assert "<script>" not in text, f"Unescaped <script> in {artifact_name}"
        assert "</script>" not in text, f"Unescaped </script> in {artifact_name}"
        assert "\x1b" not in text, f"ANSI ESC leaked into {artifact_name}"
        assert "\x00" not in text, f"NUL byte leaked into {artifact_name}"
        assert "\x07" not in text, f"BEL control char leaked into {artifact_name}"
        assert "\x9b" not in text, f"C1 CSI leaked into {artifact_name}"

    for html_text in (dossier_html, roadmap_html):
        assert 'onload="alert' not in html_text
        assert "&#34; onload=&#34;" in html_text or "&quot; onload=&quot;" in html_text

    for md_text in (dossier_md, roadmap_md, pr_md):
        assert not any(line.lstrip().startswith("## Fake Heading") for line in md_text.splitlines())
        assert not any(line.lstrip().startswith("## Break") for line in md_text.splitlines())
        assert not any(line.lstrip().startswith("## Inject") for line in md_text.splitlines())
        assert "[x](javascript:alert(1))" not in md_text
        assert "[click](javascript:alert(1))" not in md_text
        assert "[fix](javascript:alert(1))" not in md_text
        # Every Markdown table row must stay single-line and balanced (no injected extra columns from raw pipes)
        for line in md_text.splitlines():
            if line.startswith("|"):
                assert "\r" not in line

    # Legitimate pipe-delimited ssvc_path preserved without backtick breakout
    assert "exposed=True|exp=active" in dossier_md
    assert "exposed=True|exp=active" in dossier_html

    # Legacy markdown_report.py also strips ANSI/control chars and escapes XSS/pipes/links
    f_legacy = Finding(
        finding_id="F_EVIL|1",
        vuln_id="V1",
        title='Evil | <script>alert(1)</script> [x](javascript:alert(1))\r\n\x1b[31mRED\x1b[0m',
        description="desc",
        severity="Critical",
        cves=["CVE-2024-0001|<script>"],
        asset_id="A_EVIL|1",
    )
    a_legacy = Asset(
        hostname='host|evil\x1b[31m<script>',
        ip_address="10.0.0.1",
        asset_id="A_EVIL|1",
        findings=[f_legacy],
    )
    summary_data = SimpleNamespace(
        overview={
            "total_assets": 1,
            "total_findings": 1,
            "average_asset_risk": 9.0,
            "exploitable_findings": 1,
            "kev_listed_findings": 1,
            "scan_timestamp": "2026-11-24T00:00:00Z\x1b[31m",
        },
        risk_distribution={
            "total_scored": 1,
            "by_risk_band": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
        },
        top_risks=[
            {
                "cve": "CVE-2024-0001|<script>\x1b[31m",
                "finding_risk_score": 9.5,
                "risk_band": "Critical|Bad",
                "exploit_available": True,
                "kev_listed": True,
                "cvss_base_score": 9.8,
                "occurrence_count": 1,
            }
        ],
        remediation_priorities={"immediate_action": 1, "high_priority": 0, "medium_priority": 0, "immediate_cves": ["CVE-2024-0001|<script>"]},
        asset_summary={
            "total_assets": 1,
            "assets": [
                {
                    "asset_id": "A_EVIL|1",
                    "ip": "10.0.0.1",
                    "hostname": "host|evil\x1b[31m<script>",
                    "criticality": "Critical",
                    "total_findings": 1,
                    "risk_score": 9.5,
                    "critical_findings": 1,
                    "high_findings": 0,
                    "top_cve": "CVE-2024-0001|<script>",
                }
            ],
        },
        finding_summary={
            "total": 1,
            "by_severity": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
        },
        enrichment_metrics={"enriched_findings": 1, "total_findings": 1, "total_cves": 1, "enrichment_coverage": 1.0},
    )
    scan_legacy = ScanResult(
        scan_metadata=ScanMetaData(source="nessus", scan_date=datetime.now(timezone.utc), asset_count=1, vulnerability_count=1),
        assets=[a_legacy],
        derived=DerivedContext(
            passes={
                "Summary@1.0": DerivedPassResult(
                    meta=PassMeta(name="Summary", version="1.0", created_at_utc="2026-11-24T00:00:00Z"),
                    data=summary_data,
                )
            }
        ),
    )
    legacy_md_path = tmp_path / "legacy_tech.md"
    legacy_exec_path = tmp_path / "legacy_exec.md"
    generate_markdown_report(_make_ctx(tmp_path, db, run_id), scan_legacy, legacy_md_path, report_type="technical")
    generate_markdown_report(_make_ctx(tmp_path, db, run_id), scan_legacy, legacy_exec_path, report_type="executive")
    for p in (legacy_md_path, legacy_exec_path):
        legacy_text = p.read_text(encoding="utf-8")
        assert "<script>" not in legacy_text
        assert "\x1b" not in legacy_text
    assert md_escape("\x1b]8;;javascript:alert(1)\x07click\x1b]8;;\x07[x](javascript:alert(1))") == "click\\[x\\](javascript:alert(1))"


def test_custom_template_dir_missing_nested_symlinks_and_clear_errors(tmp_path: Path) -> None:
    ws = _seed_hostile_v2_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["target_id"]

    # 1. Missing template_dir -> clear FileNotFoundError
    with pytest.raises(FileNotFoundError, match="Template directory does not exist"):
        render_dossier_markdown(db, run_id, template_dir=tmp_path / "does_not_exist")

    # 2. Regular file passed as template_dir -> clear ValueError
    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("hi", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        render_dossier_markdown(db, run_id, template_dir=not_a_dir)

    # 3. Nested symlink file AND symlinked subdirectory inside template_dir must be rejected
    nested_dir = tmp_path / "tpl_nested"
    sub_dir = nested_dir / "partials"
    sub_dir.mkdir(parents=True)
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("SECRET", encoding="utf-8")
    (sub_dir / "evil.j2").symlink_to(secret_file)
    with pytest.raises(ValueError, match="Refusing symlink"):
        _validate_template_dir(nested_dir)

    sym_sub_parent = tmp_path / "tpl_sym_subdir"
    sym_sub_parent.mkdir()
    (sym_sub_parent / "partials").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError, match="Refusing symlink"):
        _validate_template_dir(sym_sub_parent)

    # 4. Custom template including missing partial -> clear FileNotFoundError (not raw TemplateNotFound('missing.j2'))
    broken_inc_dir = tmp_path / "tpl_missing_include"
    broken_inc_dir.mkdir()
    (broken_inc_dir / "dossier.md.j2").write_text('{% include "missing_partial.j2" %}', encoding="utf-8")
    with pytest.raises(FileNotFoundError, match="Missing Jinja2 template 'missing_partial.j2'"):
        render_dossier_markdown(db, run_id, template_dir=broken_inc_dir)

    # 5. Custom template with syntax error -> clear ValueError with line number
    bad_syntax_dir = tmp_path / "tpl_bad_syntax"
    bad_syntax_dir.mkdir()
    (bad_syntax_dir / "dossier.html.j2").write_text("{{ unclosed", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid Jinja2 template syntax.*line 1"):
        render_dossier_html(db, run_id, template_dir=bad_syntax_dir)


def test_csv_formula_injection_all_profiles_and_streaming_json_edge_cases(tmp_path: Path) -> None:
    # 1. Hostile CSV formula injection probes
    formula_probes = [
        ("=CMD()", "'=CMD()"),
        ("+1+1", "'+1+1"),
        ("-1+1", "'-1+1"),
        ("@SUM(1,2)", "'@SUM(1,2)"),
        (" =CMD()", " '=CMD()"),
        ("\t=CMD()", "\t'=CMD()"),
        ("\r\n=CMD()", "\\n=CMD()"),
        ("\n=CMD()", "\\n=CMD()"),
        ("\r=CMD()", "\\n=CMD()"),
        ("\x00=CMD()", "'=CMD()"),
        ("\x0b=CMD()", "'=CMD()"),
        ("\x0c=CMD()", "'=CMD()"),
        ("\x1b[31m=CMD()", "'=CMD()"),
        ("\u2028=CMD()", "\\n=CMD()"),
        ("\u2029=CMD()", "\\n=CMD()"),
        ("\x85=CMD()", "\\n=CMD()"),
        ("\u200c=CMD()", "\u200c'=CMD()"),
        ("\u200d=CMD()", "\u200d'=CMD()"),
        ("\u2060=CMD()", "\u2060'=CMD()"),
        ("\ufeff=CMD()", "\ufeff'=CMD()"),
    ]
    for raw, expected in formula_probes:
        sanitized = _sanitize_csv_cell(raw)
        assert sanitized == expected, f"Failed for {raw!r}: got {sanitized!r}"
        assert "\r" not in sanitized and "\n" not in sanitized and "\x0c" not in sanitized and "\x1b" not in sanitized

    # Non-string numbers/booleans/None must pass through unchanged
    assert _sanitize_csv_cell(42) == 42
    assert _sanitize_csv_cell(-1.0) == -1.0
    assert _sanitize_csv_cell(True) is True
    assert _sanitize_csv_cell(False) is False
    assert _sanitize_csv_cell(None) is None

    # 2. Legacy export_to_csv across all profiles + empty run
    ctx = _make_ctx(tmp_path, VppDatabase(":memory:"), "r-csv")
    empty_scan = ScanResult(
        scan_metadata=ScanMetaData(source="unit", scan_date=datetime.now(timezone.utc), asset_count=0, vulnerability_count=0),
        assets=[],
    )
    empty_legacy_csv = tmp_path / "empty_legacy.csv"
    export_to_csv(ctx, empty_scan, csv_path=empty_legacy_csv, csv_profile="full")
    assert not empty_legacy_csv.exists()

    evil_finding = Finding(
        finding_id="F1",
        vuln_id="V1",
        title="\r\n=CMD()",
        description="\ufeff=EVIL()",
        severity="High",
        cves=["CVE-2024-0001"],
        asset_id="A1",
    )
    evil_finding.solution = "\x0c-IMPERSONATION"
    scan_with_evil = ScanResult(
        scan_metadata=ScanMetaData(source="unit", scan_date=datetime.now(timezone.utc), asset_count=1, vulnerability_count=1),
        assets=[Asset(hostname="\x1b[31m=HOST()", ip_address="10.0.0.1", asset_id="A1", findings=[evil_finding])],
    )
    for prof in ("full", "analyst", "audit"):
        out_p = tmp_path / f"legacy_{prof}.csv"
        export_to_csv(ctx, scan_with_evil, csv_path=out_p, csv_profile=prof)
        with out_p.open("r", encoding="utf-8", newline="") as fh:
            row = next(csv.DictReader(fh))
        assert row["asset_hostname"] == "'=HOST()"
        assert row["title"] == "\\n=CMD()"
        if prof == "full":
            assert row["description"] == "\ufeff'=EVIL()"
            assert row["solution"] == "'-IMPERSONATION"

    # 3. DuckDB streaming JSON >200 assets (multi-batch boundary), pretty/compact, NaN/Inf/Decimal/empty run
    db = VppDatabase(tmp_path / "stream_json.db")
    run_id = "run-230-assets"
    ensure_run(db, run_id, created_at_utc="2026-11-24T00:00:00Z", vpp_version="2.0.0", profile="default")
    batch = [
        {
            "ip_address": f"10.1.{i // 250}.{i % 250}",
            "hostname": f"asset-{i}.corp.test",
            "source_format": "nessus-xml",
            "scanner_sig": f"nessus:{i}",
            "title": f"Vuln {i} \u2603 \x1b[31m",
            "severity": "Medium",
            "cves": ["CVE-2024-1234"],
            "detection_mode": "credentialed_host",
            "ingestion_confidence": 0.9,
        }
        for i in range(230)
    ]
    ingest_normalized_batches(db, run_id, [batch])
    first_fid, first_aid = db.execute(
        "SELECT finding_id, asset_id FROM findings WHERE run_id = ? LIMIT 1", [run_id]
    ).fetchone()
    # V22-007 fail-closed repository guard: upsert_scores must reject non-finite NaN/Inf values
    with pytest.raises(ValueError):
        upsert_scores(
            db,
            run_id,
            [
                {
                    "finding_id": first_fid,
                    "asset_id": first_aid,
                    "scoring_track": "cve_threat",
                    "raw_risk_score": float("nan"),
                    "operational_score": float("inf"),
                    "risk_band": "Medium",
                    "score_trace": {"nan_field": float("nan")},
                }
            ],
        )
    # Seed a legacy/corrupt NaN/Inf row directly in SQL to verify streaming JSON/CSV export resilience
    db.execute(
        """
        INSERT OR REPLACE INTO scores (
            run_id, finding_id, asset_id, scoring_track,
            raw_risk_score, operational_score, risk_band, score_trace_json
        ) VALUES (?, ?, ?, 'cve_threat', CAST('NaN' AS DOUBLE), CAST('Infinity' AS DOUBLE), 'Medium', ?)
        """,
        [run_id, first_fid, first_aid, '{"nan_field": null}'],
    )
    from vulnparse_pin.utils.reportgen import _stream_json_dump

    stream_types_path = tmp_path / "stream_types.json"
    with stream_types_path.open("w", encoding="utf-8") as fh:
        _stream_json_dump(
            {
                "dec": Decimal("3.14"),
                "dec_nan": Decimal("NaN"),
                "dt": datetime(2026, 11, 24, tzinfo=timezone.utc),
                "raw_bytes": b"ok",
                "bad_float": float("inf"),
            },
            fh,
        )
    stream_types = json.loads(stream_types_path.read_text(encoding="utf-8"))
    assert stream_types["dec"] == 3.14
    assert stream_types["dec_nan"] is None
    assert stream_types["bad_float"] is None
    assert stream_types["raw_bytes"] == "ok"
    for pres in ("namespace", "flatten"):
        for pretty in (False, True):
            out_json = tmp_path / f"stream_{pres}_{pretty}.json"
            export_duckdb_json(db, run_id, out_json, presentation=pres, pretty_print=pretty)
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            assert len(parsed["assets"]) == 230

    # DuckDB CSV all 3 profiles on hostile run
    for prof in ("full", "analyst", "audit"):
        out_csv = tmp_path / f"duck_{prof}.csv"
        export_duckdb_csv(db, run_id, out_csv, profile=prof)
        assert out_csv.is_file()


def test_runmanifest_portable_relocation_tamper_and_webhook_cap(tmp_path: Path) -> None:
    ws = _seed_hostile_v2_workspace(tmp_path)
    db = ws["db"]
    run_id = ws["target_id"]
    ctx = ws["ctx"]

    stage_dir = tmp_path / "stage_bundle"
    stage_dir.mkdir(parents=True)
    args = SimpleNamespace(
        output_all=None,
        output=str(stage_dir / "report.json"),
        output_csv=str(stage_dir / "report.csv"),
        output_md=str(stage_dir / "roadmap.md"),
        output_md_technical=None,
        output_html=None,
        output_dossier=str(stage_dir / "dossier"),
        output_runmanifest=str(stage_dir / "runmanifest.json"),
        template_dir=None,
        csv_profile="full",
        no_csv_sanitize=False,
        confirm_unsafe_csv=False,
        overlay_mode="namespace",
        pretty_print=False,
        runmanifest_mode="compact",
    )
    written = export_v2_outputs(ctx=ctx, db=db, run_id=run_id, args=args, diff_report=ws["diff_report"])
    rm_stage = Path(written["runmanifest"])
    manifest_data = json.loads(rm_stage.read_text(encoding="utf-8"))
    assert manifest_data["outputs_rel"]["dossier_html"] == "dossier.html"
    assert manifest_data["outputs_rel"]["csv"] == "report.csv"

    # Copy bundle to relocated dir WHILE stage_dir still exists, tamper copied dossier.html, verify MUST fail!
    copied_dir = tmp_path / "copied_bundle"
    import shutil

    shutil.copytree(stage_dir, copied_dir)
    verify_runmanifest_file(copied_dir / "runmanifest.json", verify_outputs=True)

    (copied_dir / "dossier.html").write_text("tampered copy", encoding="utf-8")
    with pytest.raises(ValueError, match="digest mismatch"):
        verify_runmanifest_file(copied_dir / "runmanifest.json", verify_outputs=True)

    # Move bundle to relocated container path and remove original stage_dir -> verification MUST pass!
    moved_dir = tmp_path / "moved_bundle"
    shutil.move(str(stage_dir), str(moved_dir))
    assert not stage_dir.exists()
    verify_runmanifest_file(moved_dir / "runmanifest.json", verify_outputs=True)

    # Truncation (0 bytes) detected
    (moved_dir / "report.csv").write_bytes(b"")
    with pytest.raises(ValueError, match="digest mismatch"):
        verify_runmanifest_outputs(json.loads((moved_dir / "runmanifest.json").read_text(encoding="utf-8")), base_dir=moved_dir)

    # Missing output detected
    (moved_dir / "report.csv").unlink()
    with pytest.raises(ValueError, match="is missing"):
        verify_runmanifest_outputs(json.loads((moved_dir / "runmanifest.json").read_text(encoding="utf-8")), base_dir=moved_dir)

    # Ledger seq=True bool spoofing & chain tampering detected
    bad_seq = json.loads((moved_dir / "runmanifest.json").read_text(encoding="utf-8"))
    bad_seq["decision_ledger"]["entries"][0]["seq"] = True
    with pytest.raises(ValueError, match="non-sequential entry seq"):
        verify_runmanifest_integrity(bad_seq)

    bad_digest = json.loads((moved_dir / "runmanifest.json").read_text(encoding="utf-8"))
    bad_digest["outputs_rel"]["csv"] = "evil.csv"
    with pytest.raises(ValueError, match="manifest_digest mismatch"):
        verify_runmanifest(bad_digest)

    # Malformed non-object outputs_rel must fail closed; v2.0.0 manifests omitting outputs_rel remain valid
    from vulnparse_pin.utils.runmanifest import _compute_manifest_digest

    bad_rel_type = json.loads((moved_dir / "runmanifest.json").read_text(encoding="utf-8"))
    bad_rel_type["outputs_rel"] = ["not-a-dict"]
    with pytest.raises(ValueError, match="outputs_rel|validation failed"):
        verify_runmanifest(bad_rel_type)
    with pytest.raises(ValueError, match="outputs_rel must be an object"):
        verify_runmanifest_outputs(bad_rel_type, base_dir=moved_dir)

    no_rel = json.loads((moved_dir / "runmanifest.json").read_text(encoding="utf-8"))
    no_rel.pop("outputs_rel", None)
    no_rel["verification"]["manifest_digest"] = _compute_manifest_digest(no_rel)
    verify_runmanifest(no_rel)

    # Large scan webhook projection must cap global_top_findings to avoid max_payload_bytes blowup
    big_run = "run-big-webhook"
    ensure_run(db, big_run, vpp_version="2.0.0", profile="bod-26-04")
    big_batch = [
        {
            "ip_address": f"10.5.{i // 250}.{i % 250}",
            "hostname": f"big-{i}.corp.test",
            "source_format": "nessus-xml",
            "scanner_sig": f"nessus:{i}",
            "title": f"Big Finding {i}",
            "severity": "Medium",
            "cves": ["CVE-2024-1234"],
            "detection_mode": "credentialed_host",
            "ingestion_confidence": 0.9,
        }
        for i in range(250)
    ]
    ingest_normalized_batches(db, big_run, [big_batch])
    scan_proj, _ = _build_v2_webhook_scan_result(db, big_run, SimpleNamespace(db=None))
    topn_proj = scan_proj.derived.get("TopN@1.0").data["global_top_findings"]
    assert len(topn_proj) == 200
    assert scan_proj.scan_metadata.vulnerability_count == 250


def _make_vpp_diff_shim(bin_dir: Path, *, diff_rc: int = 2) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    shim = bin_dir / "vpp"
    shim.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "cmd = sys.argv[1] if len(sys.argv) > 1 else ''\n"
        "args = sys.argv[2:]\n"
        "Path(sys.argv[0]).with_name('invocations.log').open('a').write(json.dumps([cmd] + args) + '\\n')\n"
        "if cmd == 'intel' and 'status' in args:\n"
        "    print(json.dumps({'kev': {'health': 'valid'}, 'epss': {'health': 'valid'}}))\n"
        "    raise SystemExit(0)\n"
        "if cmd == 'scan':\n"
        "    # Assert non-empty scan inputs\n"
        "    assert args and not args[0].startswith('--'), f'Missing scan input: {args}'\n"
        "    for i, a in enumerate(args):\n"
        "        if a == '--output-runmanifest' and i + 1 < len(args):\n"
        "            p = Path(args[i + 1]); p.parent.mkdir(parents=True, exist_ok=True); p.write_text('{}')\n"
        "    raise SystemExit(0)\n"
        "if cmd == 'diff':\n"
        "    for i, a in enumerate(args):\n"
        "        if a in ('--output-md', '--output-json', '--output-pr-comment') and i + 1 < len(args):\n"
        "            p = Path(args[i + 1]); p.parent.mkdir(parents=True, exist_ok=True); p.write_text('ok')\n"
        f"    raise SystemExit({diff_rc})\n"
        "raise SystemExit(0)\n",
        encoding="utf-8",
    )
    shim.chmod(0o755)
    return shim


def test_workflows_deploy_and_ci_edge_cases(tmp_path: Path) -> None:
    bin_dir = tmp_path / "shim bin"
    vpp_shim = _make_vpp_diff_shim(bin_dir, diff_rc=2)
    work = tmp_path / "work dir with spaces"
    work.mkdir()
    scan_with_spaces = work / "my scan file.nessus"
    scan_with_spaces.write_text("<NessusClientData_v2/>", encoding="utf-8")
    decisions = work / "decisions file.yaml"
    decisions.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    assets = work / "assets file.yaml"
    assets.write_text("version: v2\nrules: []\n", encoding="utf-8")

    env = dict(
        os.environ,
        VPP_BIN=str(vpp_shim),
        DB_PATH=str(work / "my db.vpp.db"),
        OUT_DIR=str(work / "out dir"),
        DECISIONS_FILE=str(decisions),
        ASSETS_FILE=str(assets),
        SKIP_INTEL_SYNC="1",
    )

    # 1. scheduled-kev-drift-check.sh: whitespace-only SCAN_FILES triggers --re-enrich and handles exit 2 under set -e
    ws_env = dict(env, SCAN_FILES="   ")
    proc_ws = subprocess.run(
        ["bash", str(WORKFLOWS_DIR / "scheduled-kev-drift-check.sh")],
        cwd=str(work),
        env=ws_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ws.returncode == 2, proc_ws.stderr
    assert "[ALERT]" in proc_ws.stderr
    calls = [json.loads(line) for line in (bin_dir / "invocations.log").read_text().splitlines()]
    assert calls[-1][0] == "diff" and "--re-enrich" in calls[-1]

    # 2. scheduled-kev-drift-check.sh: single path with spaces preserved
    (bin_dir / "invocations.log").unlink()
    sp_env = dict(env, SCAN_FILES=str(scan_with_spaces))
    proc_sp = subprocess.run(
        ["bash", str(WORKFLOWS_DIR / "scheduled-kev-drift-check.sh")],
        cwd=str(work),
        env=sp_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_sp.returncode == 2, proc_sp.stderr
    calls_sp = [json.loads(line) for line in (bin_dir / "invocations.log").read_text().splitlines()]
    assert calls_sp[0][0] == "scan" and calls_sp[0][1] == str(scan_with_spaces)

    # 3. airgapped-sync-and-scan.sh: empty scan args fail closed; path with spaces succeeds
    proc_empty_ag = subprocess.run(
        ["bash", str(WORKFLOWS_DIR / "airgapped-sync-and-scan.sh"), "scan", "   "],
        cwd=str(work),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_empty_ag.returncode == 1

    proc_sp_ag = subprocess.run(
        ["bash", str(WORKFLOWS_DIR / "airgapped-sync-and-scan.sh"), "scan", str(scan_with_spaces)],
        cwd=str(work),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_sp_ag.returncode == 0, proc_sp_ag.stderr

    # 4. mssp-assessment.sh: missing/empty scan inputs fail cleanly; spaces in paths + diff exit 2 handled
    proc_empty_mssp = subprocess.run(
        ["bash", str(WORKFLOWS_DIR / "mssp-assessment.sh")],
        cwd=str(work),
        env=dict(env, NESSUS_FILE="", TRIVY_FILE="", NUCLEI_FILE=""),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_empty_mssp.returncode == 1

    # 5. docker-compose.yml vpp-drift script handles exit code 2 + whitespace-only SCAN_FILES under set -euo pipefail
    compose_doc = _YAML.load((DEPLOY_DIR / "docker-compose.yml").read_text(encoding="utf-8"))
    drift_script = compose_doc["services"]["vpp-drift"]["command"][0]
    ro_work = tmp_path / "dc_work"
    (ro_work / "out").mkdir(parents=True)
    patched_script = drift_script.replace("/work", str(ro_work)).replace("vpp ", f'"{vpp_shim}" ')
    proc_dc = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", patched_script],
        env=dict(os.environ, SCAN_FILES="   "),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_dc.returncode == 2, proc_dc.stderr
    assert "[ALERT]" in proc_dc.stderr

    # 6. CI workflows (GitHub Actions + GitLab CI) use --re-enrich on cold 1-run DB instead of failing exit 1
    gh_text = (CI_DIR / "github-actions-trivy-vpp.yml").read_text(encoding="utf-8")
    gl_text = (CI_DIR / "gitlab-ci-trivy-vpp.yml").read_text(encoding="utf-8")
    assert "--re-enrich" in gh_text
    assert "--re-enrich" in gl_text
    # Execute extracted GitHub Actions diff logic against a real 1-run .vpp.db
    ci_dir = tmp_path / "ci_cold"
    ci_dir.mkdir()
    with VppDatabase(ci_dir / ".vpp.db") as cidb:
        ensure_run(cidb, "ci-run-1", vpp_version="2.0.0", profile="bod-26-04")
    (ci_dir / "decisions.yaml").write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    gh_doc = _YAML.load(gh_text)
    diff_step = next(
        s["run"]
        for s in gh_doc["jobs"]["trivy-vpp-gate"]["steps"]
        if "run" in s and "diff" in s.get("name", "").lower()
    )
    diff_step_run = (
        diff_step.replace("python ", f'"{sys.executable}" ')
        .replace("vpp ", f'"{vpp_shim}" ')
    )
    (bin_dir / "invocations.log").unlink(missing_ok=True)
    proc_ci = subprocess.run(
        ["bash", "-c", diff_step_run],
        cwd=str(ci_dir),
        env=os.environ,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ci.returncode == 2, proc_ci.stderr
    ci_calls = [json.loads(line) for line in (bin_dir / "invocations.log").read_text().splitlines()]
    assert ci_calls[0][0] == "diff" and "--re-enrich" in ci_calls[0]
