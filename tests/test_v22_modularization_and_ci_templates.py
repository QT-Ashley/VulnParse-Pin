# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 4 SSDLC 4-pillar modularization, security, and CI template gate test suite.

Covers R4-01 through R4-14 across all 4 testing pillars:
  - Pillar 1 (Modular Architecture & Ergonomics): R4-06, R4-07
  - Pillar 2 (Operational Edge Cases & CI Shell Execution): R4-02, R4-10, R4-11, R4-14
  - Pillar 3 (Cross-Component Monkeypatch & Concurrency Boundaries): R4-07, R4-08, R4-09
  - Pillar 4 (Adversarial Supply-Chain, Symlink & Protected-Config Gates): R4-01..R4-05,
    R4-11, R4-12, R4-13
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from importlib import resources
import inspect
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest
from ruamel.yaml import YAML

from vulnparse_pin import __version__
from vulnparse_pin.cli import commands as cmd_mod
from vulnparse_pin.cli.args import get_args
from vulnparse_pin.cli.errors import VppError
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.mcp import server as mcp_server_mod
from vulnparse_pin.mcp import tools as tools_mod
from vulnparse_pin.mcp.tools import (
    VALID_MCP_SCOPES,
    McpServerConfig,
    McpToolDispatcher,
)
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    ensure_run,
    ingest_normalized_batches,
    upsert_enrichment_snapshots,
    upsert_remediation_actions,
    upsert_scores,
    upsert_triage_decisions,
)
from vulnparse_pin.utils.http_hardening import safe_finite_nonneg

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
CI_DIR = REPO_ROOT / "examples" / "ci"

_YAML = YAML(typ="safe")

_ALL_CI_TEMPLATES: Tuple[str, ...] = (
    "github-actions-trivy-vpp.yml",
    "gitlab-ci-trivy-vpp.yml",
    "github-actions-vpp-closed-loop-gitops.yml",
    "gitlab-ci-vpp-closed-loop-gitops.yml",
)
_GHA_TEMPLATES: Tuple[str, ...] = (
    "github-actions-trivy-vpp.yml",
    "github-actions-vpp-closed-loop-gitops.yml",
)
_GITLAB_TEMPLATES: Tuple[str, ...] = (
    "gitlab-ci-trivy-vpp.yml",
    "gitlab-ci-vpp-closed-loop-gitops.yml",
)

_PINNED_SHA_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
_OCI_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}\b")
_PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b")
_RAW_MAIN_URL_RE = re.compile(r"raw\.githubusercontent\.com/[^\s]+/main/")


@pytest.fixture(autouse=True)
def _isolated_r4_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate XDG directories and signing/portable env vars across all Round 4 gate tests."""
    for env_name, sub in (
        ("XDG_DATA_HOME", "xdg_data"),
        ("XDG_CONFIG_HOME", "xdg_config"),
        ("XDG_CACHE_HOME", "xdg_cache"),
    ):
        d = tmp_path / sub
        d.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(env_name, str(d))
    for unset_var in (
        "VULNPARSE_PIN_PORTABLE",
        "VP_HANDOFF_HMAC_KEY",
        "VP_WEBHOOK_HMAC_KEY",
        "VP_FEED_CACHE_HMAC_KEY",
        "VP_SQLITE_HMAC_KEY",
        "VP_WEBHOOK_ALLOW_PRIVATE",
    ):
        monkeypatch.delenv(unset_var, raising=False)


# ------------------------------------------------------------------
# Shared Fixture & Seeding Helpers
# ------------------------------------------------------------------


def _minimal_sarif(cve_id: str, uri: str = "app/requirements.txt", msg: str = "Sample finding") -> Dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Trivy", "rules": []}},
                "results": [
                    {
                        "ruleId": cve_id,
                        "level": "error",
                        "message": {"text": msg},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _norm_record(
    *,
    cve: str,
    title: str,
    scanner_sig: str,
    ip: str = "198.51.100.10",
    hostname: str = "api-edge-01",
    severity: str = "High",
    scanner_cvss_score: Optional[float] = 8.2,
    package_purl: Optional[str] = "pkg:pypi/demo-lib@1.0.0",
) -> Dict[str, Any]:
    return {
        "ip_address": ip,
        "hostname": hostname,
        "target_uri": None,
        "image_or_repo": None,
        "os": "Ubuntu 24.04",
        "asset_metadata": {"credentialed": True, "open_ports": [443]},
        "source_format": "nessus-xml",
        "scanner_sig": scanner_sig,
        "title": title,
        "description": f"Description for {title}",
        "solution": "Upgrade affected package.",
        "plugin_output": "Vulnerable version installed.",
        "severity": severity,
        "cves": [cve],
        "cwes": ["CWE-94"],
        "ghsa_ids": [],
        "affected_port": 443,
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
        "raw_evidence_excerpt": "package version check",
    }


def _seed_run_with_action(
    db: VppDatabase,
    run_id: str,
    *,
    created_at_utc: str = "2026-10-01T00:00:00Z",
    records: Optional[Sequence[Dict[str, Any]]] = None,
    enrichment_snapshots: Optional[Sequence[Dict[str, Any]]] = None,
    with_action: bool = True,
    profile: str = "default",
) -> List[Tuple[str, str, Optional[str]]]:
    ensure_run(
        db,
        run_id,
        created_at_utc=created_at_utc,
        vpp_version=__version__,
        profile=profile,
        input_files=["seed.nessus"],
        overwrite=True,
    )
    recs = list(records) if records is not None else [
        _norm_record(cve="CVE-2025-8001", title="Seeded Critical Finding", scanner_sig="nessus:8001")
    ]
    ingest_normalized_batches(db, run_id, [recs])
    finding_rows = db.execute(
        "SELECT finding_id, asset_id, primary_cve FROM findings WHERE run_id = ? ORDER BY finding_id",
        [run_id],
    ).fetchall()
    if enrichment_snapshots:
        upsert_enrichment_snapshots(db, run_id, list(enrichment_snapshots))
    upsert_scores(
        db,
        run_id,
        [
            {
                "finding_id": fid,
                "asset_id": aid,
                "scoring_track": "cve_threat",
                "raw_risk_score": 8.4,
                "operational_score": 8.4,
                "risk_band": "High",
                "score_trace": {"primary_cve": pcve},
            }
            for fid, aid, pcve in finding_rows
        ],
    )
    upsert_triage_decisions(
        db,
        run_id,
        [
            {
                "finding_id": fid,
                "asset_id": aid,
                "profile": profile,
                "priority_tier": "P1",
                "oal_compat": "Immediate",
                "ssvc_action": "Act",
                "sla_bucket": "3-day",
                "sla_days": 3,
                "decision_status": "active",
                "rationale_summary": "Seeded active finding",
            }
            for fid, aid, _ in finding_rows
        ],
    )
    if with_action and finding_rows:
        fids = [fid for fid, _, _ in finding_rows]
        aids = sorted({aid for _, aid, _ in finding_rows})
        upsert_remediation_actions(
            db,
            run_id,
            [
                {
                    "action_id": f"act-{run_id}-01",
                    "rank": 1,
                    "action_type": "upgrade_package",
                    "target_key": "pkg:pypi/demo-lib",
                    "title": "Upgrade demo-lib to patched release",
                    "summary": "Resolves seeded high-priority findings.",
                    "finding_count": len(fids),
                    "asset_count": len(aids),
                    "kev_count": 0,
                    "p1_count": len(fids),
                    "p2_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 8.4 * len(fids),
                    "cumulative_risk_share": 1.0,
                }
            ],
            [
                {"action_id": f"act-{run_id}-01", "finding_id": fid, "is_primary_action": True}
                for fid in fids
            ],
        )
    return [(str(fid), str(aid), str(pcve) if pcve is not None else None) for fid, aid, pcve in finding_rows]


def _copy_packaged_config_triplet(dest_dir: Path, *, ml_mode: Optional[str] = None, comment_tag: str = "") -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        res_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources")))
        for fname in ("config.yaml", "scoring.json", "tn_triage.json"):
            shutil.copy2(res_dir / fname, dest_dir / fname)
    cfg_path = dest_dir / "config.yaml"
    cfg_text = cfg_path.read_text(encoding="utf-8")
    if ml_mode is not None:
        cfg_text, n_subs = re.subn(
            r"(?m)^(\s*mode:\s*)[A-Za-z0-9_-]+$",
            rf"\g<1>{ml_mode}",
            cfg_text,
            count=1,
        )
        assert n_subs == 1, "Failed to update ml.mode in packaged config.yaml"
    if comment_tag:
        cfg_text = f"# {comment_tag}\n{cfg_text}"
    cfg_path.write_text(cfg_text, encoding="utf-8")
    return cfg_path


# ------------------------------------------------------------------
# Pillar 1: Modular Architecture & Ergonomics (R4-06, R4-07)
# ------------------------------------------------------------------


def test_pillar1_r4_06_cli_and_mcp_modularization_line_budgets() -> None:
    """R4-06: CLI and MCP façades and all split submodules remain <= 750 LOC."""
    cli_facade = SRC_ROOT / "vulnparse_pin" / "cli" / "commands.py"
    cli_sub_dir = SRC_ROOT / "vulnparse_pin" / "cli" / "subcommands"
    mcp_facade = SRC_ROOT / "vulnparse_pin" / "mcp" / "tools.py"
    mcp_handlers_dir = SRC_ROOT / "vulnparse_pin" / "mcp" / "handlers"

    assert cli_sub_dir.is_dir(), "Missing split package src/vulnparse_pin/cli/subcommands/"
    assert mcp_handlers_dir.is_dir(), "Missing split package src/vulnparse_pin/mcp/handlers/"

    cli_subs = sorted(cli_sub_dir.glob("*.py"))
    mcp_subs = sorted(mcp_handlers_dir.glob("*.py"))
    assert len([p for p in cli_subs if p.name != "__init__.py"]) >= 2
    assert len([p for p in mcp_subs if p.name != "__init__.py"]) >= 2

    checked_files = [cli_facade, *cli_subs, mcp_facade, *mcp_subs]
    oversized: List[Tuple[str, int]] = []
    for py_file in checked_files:
        line_count = len(py_file.read_text(encoding="utf-8").splitlines())
        if line_count > 750:
            oversized.append((py_file.relative_to(REPO_ROOT).as_posix(), line_count))
    assert not oversized, f"Modularization LOC budget (>750) exceeded: {oversized}"


def test_pillar1_r4_06_fresh_interpreter_cross_order_imports_cycle_free() -> None:
    """R4-06: Fresh isolated Python interpreters import CLI, MCP, UI, and main in all cross-orders without cycles."""
    import_orders: Tuple[Tuple[str, ...], ...] = (
        ("vulnparse_pin.cli.commands", "vulnparse_pin.mcp.tools"),
        ("vulnparse_pin.mcp.tools", "vulnparse_pin.cli.commands"),
        ("vulnparse_pin.ui.gui_server", "vulnparse_pin.cli.commands", "vulnparse_pin.mcp.tools"),
        ("vulnparse_pin.ui.app", "vulnparse_pin.mcp.tools", "vulnparse_pin.cli.commands"),
        ("vulnparse_pin.cli.args", "vulnparse_pin.main", "vulnparse_pin.mcp.tools"),
        ("vulnparse_pin.main", "vulnparse_pin.ui.gui_server", "vulnparse_pin.ui.app"),
    )
    src_literal = json.dumps(str(SRC_ROOT))
    for order in import_orders:
        mods_literal = json.dumps(list(order))
        code = (
            "import importlib, sys\n"
            f"sys.path.insert(0, {src_literal})\n"
            f"for mod_name in {mods_literal}:\n"
            "    importlib.import_module(mod_name)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", code],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, f"Cross-order import failed for {order}:\n{proc.stderr}"


def test_pillar1_r4_07_facade_exports_and_run_defer_source_contract() -> None:
    """R4-07: All public/private façade symbols remain exported and run_defer_command preserves its transactional contract."""
    cli_expected = (
        "KEV_FEED",
        "EPSS_FEED",
        "run_scan_command",
        "run_demo_command",
        "run_diff_command",
        "run_ui_command",
        "run_export_command",
        "run_verify_command",
        "run_defer_command",
        "run_intel_command",
        "run_ml_command",
        "run_mcp_command",
        "run_gui_command",
        "run_assets_command",
        "run_simulate_command",
        "_load_assets_target",
        "_load_decisions_target",
        "_copy_db_to_temp_for_re_enrich",
        "_re_evaluate_stored_triage_assumptions",
        "_flush_ledger_to_db",
        "_stream_files_to_db",
        "_check_feed_health",
        "_inspect_sqlite_health",
        "_print_v2_summary",
        "_verify_sqlite_caches_fail_closed",
        "_call_v2_duckdb_pipeline",
        "DiffEngine",
        "populate_enrichment_snapshots",
    )
    missing_cli = [sym for sym in cli_expected if not hasattr(cmd_mod, sym)]
    assert not missing_cli, f"Missing CLI façade symbols on vulnparse_pin.cli.commands: {missing_cli}"

    # Includes all 8 imports required by src/vulnparse_pin/ui/gui_server.py
    mcp_expected = (
        "_ALLOWED_STATUSES",
        "McpServerConfig",
        "McpToolDispatcher",
        "ToolDisabledError",
        "_build_silent_mcp_logger",
        "_normalize_assumptions",
        "_parse_future_iso_expiry",
        "_resolve_run_id",
        "McpToolSpec",
        "VALID_MCP_SCOPES",
        "WRITE_MCP_SCOPES",
        "parse_mcp_scopes",
        "_SilentFeedLogger",
        "_simulate_remediation_fallback",
        "_evaluate_fail_gate_compat",
        "_invoke_simulate_remediation",
        "_append_rechained_ledger_events_to_db",
        "DiffEngine",
        "_safe_finite_nonneg",
    )
    missing_mcp = [sym for sym in mcp_expected if not hasattr(tools_mod, sym)]
    assert not missing_mcp, f"Missing MCP façade symbols on vulnparse_pin.mcp.tools: {missing_mcp}"

    assert tools_mod._safe_finite_nonneg is safe_finite_nonneg

    defer_src = inspect.getsource(cmd_mod.run_defer_command)
    assert "execute_transactional_deferral" in defer_src
    assert "db_record_fn=record_deferral_db_update" in defer_src
    assert "_check_no_symlinks_or_loops" in defer_src
    assert ".unlink(" not in defer_src


# ------------------------------------------------------------------
# Pillar 2: Operational Edge Cases & CI Shell Execution (R4-02, R4-10, R4-11, R4-14)
# ------------------------------------------------------------------


def test_pillar2_r4_02_all_ci_templates_parse_and_pass_bash_syntax() -> None:
    """R4-02: All 4 CI templates parse cleanly with ruamel.yaml and every shell block passes bash -n."""
    for fname in _ALL_CI_TEMPLATES:
        fpath = CI_DIR / fname
        assert fpath.is_file(), f"Missing CI template: {fpath}"
        doc = _YAML.load(fpath.read_text(encoding="utf-8"))
        assert isinstance(doc, dict), f"Top-level YAML must be a mapping in {fname}"

        if fname in _GHA_TEMPLATES:
            for job_id, job_cfg in (doc.get("jobs") or {}).items():
                for step in job_cfg.get("steps") or []:
                    if "run" in step:
                        proc = subprocess.run(
                            ["bash", "-n"],
                            input=str(step["run"]),
                            text=True,
                            capture_output=True,
                            check=False,
                        )
                        assert proc.returncode == 0, (
                            f"bash -n failed in {fname} job={job_id} step={step.get('name')!r}: {proc.stderr}"
                        )
        else:
            for job_id, job_cfg in doc.items():
                if not isinstance(job_cfg, dict):
                    continue
                for section in ("before_script", "script", "after_script"):
                    entries = job_cfg.get(section)
                    if not isinstance(entries, list):
                        continue
                    shell_bins = ("sh", "bash")
                    for sh_bin in shell_bins:
                        for idx, entry in enumerate(entries):
                            proc = subprocess.run(
                                [sh_bin, "-n"],
                                input=str(entry),
                                text=True,
                                capture_output=True,
                                check=False,
                            )
                            assert proc.returncode == 0, (
                                f"{sh_bin} -n failed in {fname} job={job_id}.{section}[{idx}]: {proc.stderr}"
                            )
                        combined = "\n".join(str(e) for e in entries)
                        proc_all = subprocess.run(
                            [sh_bin, "-n"],
                            input=combined,
                            text=True,
                            capture_output=True,
                            check=False,
                        )
                        assert proc_all.returncode == 0, (
                            f"{sh_bin} -n failed on combined {fname} {job_id}.{section}: {proc_all.stderr}"
                        )


def test_pillar2_closed_loop_ci_diff_scripts_execute_cold_and_patched_handoffs(tmp_path: Path) -> None:
    """Execute extracted closed-loop diff/verify-handoff shell blocks from both new CI templates."""
    gh_doc = _YAML.load((CI_DIR / "github-actions-vpp-closed-loop-gitops.yml").read_text(encoding="utf-8"))
    gl_doc = _YAML.load((CI_DIR / "gitlab-ci-vpp-closed-loop-gitops.yml").read_text(encoding="utf-8"))

    gh_diff_block = next(
        str(s["run"])
        for s in gh_doc["jobs"]["vpp-closed-loop-gitops"]["steps"]
        if "run" in s and "verify-handoff" in str(s["run"])
    )
    gl_diff_block = next(
        str(entry)
        for entry in gl_doc["vpp_gitops_handoff_gate"]["script"]
        if "verify-handoff" in str(entry)
    )

    bin_dir = tmp_path / "shim_bin"
    bin_dir.mkdir()
    invocations_log = bin_dir / "invocations.jsonl"
    vpp_shim = bin_dir / "vpp_shim.py"
    vpp_shim.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"with open({json.dumps(str(invocations_log))}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "raise SystemExit(int(os.environ.get('VPP_SHIM_EXIT', '0')))\n",
        encoding="utf-8",
    )
    vpp_shim.chmod(0o755)

    def _run_extracted(script_text: str, cwd: Path, *, exit_code: int) -> Tuple[int, List[str]]:
        invocations_log.unlink(missing_ok=True)
        patched = script_text.replace("python ", f'"{sys.executable}" ').replace("vpp ", f'"{vpp_shim}" ')
        env = dict(os.environ, VPP_SHIM_EXIT=str(exit_code), VPP_DB_PATH=".vpp.db", VPP_OUT_DIR="out")
        proc = subprocess.run(
            ["bash", "-c", patched],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        calls = [json.loads(line) for line in invocations_log.read_text(encoding="utf-8").splitlines()]
        assert len(calls) == 1, f"Expected 1 vpp call, got {calls} (stderr={proc.stderr})"
        return proc.returncode, calls[0]

    for label, block in (("github", gh_diff_block), ("gitlab", gl_diff_block)):
        # Case 1: Cold 1-run DB + active handoff + decisions.d/ -> --re-enrich + --verify-handoff, exit 2 propagates
        cold_dir = tmp_path / f"{label}_cold_handoff"
        cold_dir.mkdir()
        (cold_dir / "decisions.d").mkdir()
        (cold_dir / "handoffs").mkdir()
        (cold_dir / "handoffs" / "active-handoff.json").write_text('{"handoff_id":"hf-1"}\n', encoding="utf-8")
        with VppDatabase(cold_dir / ".vpp.db") as db:
            ensure_run(db, "run-1", vpp_version=__version__, profile="bod-26-04")
        rc, argv = _run_extracted(block, cold_dir, exit_code=2)
        assert rc == 2, f"{label} cold handoff should propagate exit 2"
        assert argv[0] == "diff"
        assert "--re-enrich" in argv
        assert "--verify-handoff" in argv and "handoffs/active-handoff.json" in argv
        assert "--fail-on" in argv and "handoff-unverified" in argv
        assert "--decisions" in argv and "decisions.d" in argv

        # Case 2: 2-run patched DB + active handoff + decisions.yaml -> no --re-enrich, exit 0 propagates
        warm_dir = tmp_path / f"{label}_warm_patched"
        warm_dir.mkdir()
        (warm_dir / "decisions.yaml").write_text("version: v2\ndecisions: []\n", encoding="utf-8")
        (warm_dir / "handoffs").mkdir()
        (warm_dir / "handoffs" / "active-handoff.json").write_text('{"handoff_id":"hf-1"}\n', encoding="utf-8")
        with VppDatabase(warm_dir / ".vpp.db") as db:
            ensure_run(db, "run-1", created_at_utc="2026-10-01T00:00:00Z", vpp_version=__version__, profile="bod-26-04")
            ensure_run(db, "run-2", created_at_utc="2026-10-02T00:00:00Z", vpp_version=__version__, profile="bod-26-04")
        rc2, argv2 = _run_extracted(block, warm_dir, exit_code=0)
        assert rc2 == 0, f"{label} warm patched handoff should exit 0"
        assert argv2[0] == "diff"
        assert "--re-enrich" not in argv2
        assert "--verify-handoff" in argv2 and "handoffs/active-handoff.json" in argv2
        assert "--fail-on" in argv2 and "handoff-unverified" in argv2
        assert "--decisions" in argv2 and "decisions.yaml" in argv2

        # Case 3: Cold 1-run DB WITHOUT active handoff -> stale-assumption fallback + --re-enrich
        no_hf_dir = tmp_path / f"{label}_no_handoff"
        no_hf_dir.mkdir()
        (no_hf_dir / "decisions.yaml").write_text("version: v2\ndecisions: []\n", encoding="utf-8")
        with VppDatabase(no_hf_dir / ".vpp.db") as db:
            ensure_run(db, "run-1", vpp_version=__version__, profile="bod-26-04")
        rc3, argv3 = _run_extracted(block, no_hf_dir, exit_code=0)
        assert rc3 == 0
        assert "--re-enrich" in argv3
        assert "--verify-handoff" not in argv3
        assert "--fail-on" in argv3 and "stale-assumption" in argv3


def test_pillar2_r4_10_cli_vs_mcp_re_enrich_parity_and_broken_symlink_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-10: CLI & MCP --re-enrich preserve identical Pre-KEV/EPSS/GHSA rows, fail exit 2 on pre-kev, and reject broken kev_cache.json symlinks."""
    db_path = tmp_path / "r4_10_parity.vpp.db"
    rec_pk = _norm_record(
        cve="CVE-2025-8101",
        title="Pre-KEV Surge CVE",
        scanner_sig="nessus:8101",
        scanner_cvss_score=5.5,
    )
    rec_ghsa = _norm_record(
        cve="CVE-2025-8102",
        title="Standalone GHSA Without CVSS",
        scanner_sig="nessus:8102",
        scanner_cvss_score=None,
    )
    snaps_target = [
        {
            "cve_id": "CVE-2025-8101",
            "cvss_score": 5.5,
            "cvss_version": "3.1",
            "cvss_provenance": "NVD",
            "epss_score": 0.18,
            "epss_percentile": 0.65,
            "epss_date": "2026-09-01",
            "epss_model_version": "v2025.03.14",
            "epss_delta_7d": 0.16,
            "in_kev": False,
            "pre_kev_flag": True,
            "pre_kev_score": 0.84,
            "pre_kev_reasons": ["epss_surge_7d"],
        },
        {
            "cve_id": "CVE-2025-8102",
            "cvss_score": None,
            "cvss_provenance": None,
            "epss_score": None,
            "in_kev": False,
            "ghsa_ids": ["GHSA-7777-8888-9999"],
        },
    ]

    with VppDatabase(db_path) as db:
        _seed_run_with_action(
            db,
            "run-curr",
            created_at_utc="2026-10-02T00:00:00Z",
            records=[rec_pk, rec_ghsa],
            enrichment_snapshots=snaps_target,
        )

    captured_snaps: Dict[str, Dict[str, Dict[str, Any]]] = {}

    def _make_capture_diff_cls(label: str, base_cls: Any) -> Any:
        class _CapturingDiffEngine(base_cls):
            def compare(self, base_run_id: Any = None, target_run_id: Any = None, **kwargs: Any) -> Any:
                cur = self.conn.execute(
                    """
                    SELECT UPPER(cve_id), pre_kev_flag, pre_kev_score, epss_delta_7d,
                           epss_date, epss_model_version, ghsa_ids_json, cvss_score
                    FROM enrichment_snapshots
                    WHERE run_id = ?
                    ORDER BY UPPER(cve_id)
                    """,
                    [target_run_id],
                )
                rows: Dict[str, Dict[str, Any]] = {}
                for row in cur.fetchall():
                    rows[str(row[0])] = {
                        "pre_kev_flag": bool(row[1]),
                        "pre_kev_score": row[2],
                        "epss_delta_7d": row[3],
                        "epss_date": row[4],
                        "epss_model_version": row[5],
                        "ghsa_ids": json.loads(row[6]) if row[6] else [],
                        "cvss_score": row[7],
                    }
                captured_snaps[label] = rows
                return super().compare(base_run_id, target_run_id, **kwargs)

        return _CapturingDiffEngine

    orig_cli_diff = cmd_mod.DiffEngine
    orig_mcp_diff = tools_mod.DiffEngine
    monkeypatch.setattr(cmd_mod, "DiffEngine", _make_capture_diff_cls("cli", orig_cli_diff))
    monkeypatch.setattr(tools_mod, "DiffEngine", _make_capture_diff_cls("mcp", orig_mcp_diff))

    # 1. Cold 1-run --re-enrich parity (no local caches -> stored snapshots preserved identically)
    cli_args = get_args(["diff", "--db", str(db_path), "--re-enrich"])
    assert cmd_mod.run_diff_command(cli_args) == 0

    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=tmp_path, allow_write=False))
    mcp_res = disp.call_tool("vpp_diff_and_drift", {"re_enrich": True})
    assert not mcp_res.get("isError", False), mcp_res

    assert "cli" in captured_snaps and "mcp" in captured_snaps
    cli_pk = captured_snaps["cli"]["CVE-2025-8101"]
    mcp_pk = captured_snaps["mcp"]["CVE-2025-8101"]
    assert cli_pk == mcp_pk, f"CLI vs MCP preserved Pre-KEV/EPSS mismatch: cli={cli_pk} mcp={mcp_pk}"
    assert cli_pk["pre_kev_flag"] is True
    assert cli_pk["pre_kev_score"] == pytest.approx(0.84)
    assert cli_pk["epss_delta_7d"] == pytest.approx(0.16)
    assert cli_pk["epss_date"] == "2026-09-01"
    assert cli_pk["epss_model_version"] == "v2025.03.14"

    cli_ghsa = captured_snaps["cli"]["CVE-2025-8102"]
    mcp_ghsa = captured_snaps["mcp"]["CVE-2025-8102"]
    assert cli_ghsa["ghsa_ids"] == ["GHSA-7777-8888-9999"]
    assert mcp_ghsa["ghsa_ids"] == ["GHSA-7777-8888-9999"]
    assert cli_ghsa["cvss_score"] is None and mcp_ghsa["cvss_score"] is None

    # 2. --fail-on pre-kev exits 2 in BOTH CLI and MCP when run-base had pre_kev_flag=False
    with VppDatabase(db_path) as db:
        _seed_run_with_action(
            db,
            "run-base",
            created_at_utc="2026-10-01T00:00:00Z",
            records=[rec_pk, rec_ghsa],
            enrichment_snapshots=[
                {
                    "cve_id": "CVE-2025-8101",
                    "cvss_score": 5.5,
                    "cvss_version": "3.1",
                    "cvss_provenance": "NVD",
                    "epss_score": 0.18,
                    "epss_percentile": 0.65,
                    "epss_date": "2026-08-25",
                    "epss_model_version": "v2025.03.14",
                    "in_kev": False,
                    "pre_kev_flag": False,
                    "pre_kev_score": 0.10,
                }
            ],
        )

    cli_gate_args = get_args(
        ["diff", "run-base", "run-curr", "--db", str(db_path), "--re-enrich", "--fail-on", "pre-kev"]
    )
    assert cmd_mod.run_diff_command(cli_gate_args) == 2

    mcp_gate_res = disp.call_tool(
        "vpp_diff_and_drift",
        {
            "base_run_id": "run-base",
            "target_run_id": "run-curr",
            "re_enrich": True,
            "fail_on": "pre-kev",
        },
    )
    assert not mcp_gate_res.get("isError", False), mcp_gate_res
    assert mcp_gate_res["structuredContent"]["gate_exit_code"] == 2
    assert mcp_gate_res["structuredContent"]["gate_triggered"] is True

    # 3. Broken symlink kev_cache.json fails closed in BOTH CLI and MCP
    app_paths = AppPaths.resolve(portable=False)
    kev_dir = app_paths.cache_dir / "kev"
    kev_dir.mkdir(parents=True, exist_ok=True)
    broken_kev = kev_dir / "kev_cache.json"
    broken_kev.symlink_to(tmp_path / "does_not_exist_kev.json")

    with pytest.raises(VppError) as cli_exc:
        cmd_mod.run_diff_command(get_args(["diff", "--db", str(db_path), "--re-enrich"]))
    assert cli_exc.value.exit_code == 1

    mcp_sym_res = disp.call_tool("vpp_diff_and_drift", {"re_enrich": True})
    assert mcp_sym_res.get("isError") is True


def test_pillar2_r4_11_and_r4_14_ml_mode_propagation_nul_byte_and_legacy_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-11 & R4-14: ML mode propagates in file-pair & --re-enrich diffs; NUL bytes exit 2; legacy snapshots avoid BinderException."""
    # 1. R4-14: NUL byte in diff path argument fails closed with VppError(exit_code=2)
    db_nul = tmp_path / "nul.vpp.db"
    with VppDatabase(db_nul) as db:
        _seed_run_with_action(db, "run-1")
    nul_args = get_args(["diff", "--db", str(db_nul)])
    nul_args.base = "foo\x00bar"
    nul_args.target = "run-1"
    with pytest.raises(VppError) as nul_exc:
        cmd_mod.run_diff_command(nul_args)
    assert nul_exc.value.exit_code == 2

    # 2. R4-11: ml.mode ('off' vs 'active') propagates through _call_v2_duckdb_pipeline
    # in BOTH file-pair diff AND --re-enrich diff
    app_paths = AppPaths.resolve(portable=False)
    scan_a = tmp_path / "base.sarif"
    scan_b = tmp_path / "target.sarif"
    scan_a.write_text(json.dumps(_minimal_sarif("CVE-2025-8201", msg="Base SARIF")), encoding="utf-8")
    scan_b.write_text(json.dumps(_minimal_sarif("CVE-2025-8202", msg="Target SARIF")), encoding="utf-8")

    db_ml = tmp_path / "ml_prop.vpp.db"
    with VppDatabase(db_ml) as db:
        _seed_run_with_action(db, "run-ml-1")

    seen_ml_modes: List[Optional[str]] = []
    in_spy = False
    orig_call_pipe = cmd_mod._call_v2_duckdb_pipeline

    def _spy_call_pipeline(v2_ctx: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal in_spy
        if not in_spy:
            in_spy = True
            try:
                seen_ml_modes.append(kwargs.get("ml_mode"))
                return orig_call_pipe(v2_ctx, *args, **kwargs)
            finally:
                in_spy = False
        return orig_call_pipe(v2_ctx, *args, **kwargs)

    monkeypatch.setattr(cmd_mod, "_call_v2_duckdb_pipeline", _spy_call_pipeline)

    for expected_mode in ("off", "active"):
        _copy_packaged_config_triplet(app_paths.config_dir, ml_mode=expected_mode)

        seen_ml_modes.clear()
        fp_args = get_args(["diff", str(scan_a), str(scan_b), "--offline"])
        assert cmd_mod.run_diff_command(fp_args) == 0
        assert seen_ml_modes == [expected_mode, expected_mode], (
            f"File-pair diff failed to propagate ml_mode={expected_mode!r}: {seen_ml_modes}"
        )

        seen_ml_modes.clear()
        re_args = get_args(["diff", "--db", str(db_ml), "--re-enrich"])
        assert cmd_mod.run_diff_command(re_args) == 0
        assert seen_ml_modes == [expected_mode], (
            f"--re-enrich diff failed to propagate ml_mode={expected_mode!r}: {seen_ml_modes}"
        )

    # 3. R4-14: Legacy-schema enrichment_snapshots + mocked populate_enrichment_snapshots without BinderException
    legacy_db = tmp_path / "legacy_schema.vpp.db"
    with VppDatabase(legacy_db) as db:
        _seed_run_with_action(
            db,
            "run-legacy",
            enrichment_snapshots=[
                {
                    "cve_id": "CVE-2025-8001",
                    "cvss_score": 8.5,
                    "cvss_version": "3.1",
                    "cvss_provenance": "NVD",
                    "epss_score": 0.35,
                    "epss_percentile": 0.80,
                    "in_kev": False,
                    "ghsa_ids": ["GHSA-legacy-0001"],
                }
            ],
        )

    legacy_populate_calls: List[str] = []

    def _legacy_populate_stub(db: Any, run_id: str, ctx: Any, sources: Any, **kwargs: Any) -> int:
        # Downgrade enrichment_snapshots inside the stub (after VppDatabase.initialize_schema)
        # so the post-populate preservation SQL genuinely hits a legacy v2.0 schema.
        legacy_populate_calls.append(str(run_id))
        db.execute("DROP TABLE enrichment_snapshots")
        db.execute(
            """
            CREATE TABLE enrichment_snapshots (
                run_id VARCHAR NOT NULL,
                cve_id VARCHAR NOT NULL,
                cvss_score DOUBLE,
                cvss_vector VARCHAR,
                cvss_version VARCHAR,
                cvss_provenance VARCHAR,
                epss_score DOUBLE,
                epss_percentile DOUBLE,
                epss_model_version VARCHAR,
                epss_date VARCHAR,
                in_kev BOOLEAN,
                kev_date_added VARCHAR,
                kev_due_date VARCHAR,
                kev_ransomware VARCHAR,
                kev_required_action VARCHAR,
                verified_exploit BOOLEAN,
                heuristic_exploit_mention BOOLEAN,
                exploit_refs_json VARCHAR,
                ghsa_ids_json VARCHAR,
                osv_ids_json VARCHAR,
                enrichment_confidence DOUBLE,
                sources_json VARCHAR,
                PRIMARY KEY (run_id, cve_id)
            )
            """
        )
        db.execute(
            """
            INSERT INTO enrichment_snapshots (
                run_id, cve_id, cvss_score, cvss_version, cvss_provenance,
                epss_score, epss_percentile, epss_model_version, epss_date,
                in_kev, verified_exploit, heuristic_exploit_mention,
                exploit_refs_json, ghsa_ids_json, osv_ids_json,
                enrichment_confidence, sources_json
            ) VALUES
                ('run-legacy', 'CVE-2025-8001', 8.5, '3.1', 'NVD',
                 0.35, 0.80, 'v2025.03.14', '2026-09-01',
                 FALSE, FALSE, FALSE, '[]', '["GHSA-legacy-0001"]', '[]', 0.9, '["nvd"]'),
                (?, 'CVE-2025-8001', NULL, NULL, 'Missing',
                 0.35, 0.80, NULL, NULL,
                 FALSE, FALSE, FALSE, '[]', '[]', '[]', 0.5, '[]')
            """,
            [run_id],
        )
        return 1

    monkeypatch.setattr("vulnparse_pin.cli.commands.populate_enrichment_snapshots", _legacy_populate_stub)
    rc_legacy = cmd_mod.run_diff_command(get_args(["diff", "--db", str(legacy_db), "--re-enrich"]))
    assert rc_legacy == 0
    assert len(legacy_populate_calls) == 1


def test_pillar2_r4_aud_01_run_gui_and_demo_gui_forward_serve_gui_kwargs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-AUD-01: run_gui_command and vpp demo --gui forward host/port/auth_token_env/allowed_hosts/open_browser to serve_gui without TypeError."""
    import vulnparse_pin.ui.gui_server as gui_server_mod
    from vulnparse_pin.ui.gui_server import GuiServerConfig

    db_path = tmp_path / "gui_aud01.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-gui-1")

    monkeypatch.setenv("TEST_GUI_TOK", "r4-aud-01-gui-bearer-token-32chars")
    captured_calls: List[Dict[str, Any]] = []

    def _spy_serve_gui(
        config: Any,
        *,
        host: str = "127.0.0.1",
        port: int = 8787,
        auth_token_env: Optional[str] = None,
        open_browser: bool = True,
        allowed_hosts: Optional[Sequence[str]] = None,
    ) -> int:
        captured_calls.append(
            {
                "config": config,
                "host": host,
                "port": port,
                "auth_token_env": auth_token_env,
                "open_browser": open_browser,
                "allowed_hosts": list(allowed_hosts) if allowed_hosts is not None else None,
            }
        )
        return 0

    monkeypatch.setattr(gui_server_mod, "serve_gui", _spy_serve_gui)

    # 1. Direct vpp gui CLI invocation with non-loopback bind + bearer auth + allowed-host + --no-open
    gui_args = get_args(
        [
            "gui",
            "--db",
            str(db_path),
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--auth-token-env",
            "TEST_GUI_TOK",
            "--allowed-host",
            "localhost",
            "--no-open",
        ]
    )
    assert cmd_mod.run_gui_command(gui_args) == 0
    assert len(captured_calls) == 1
    first = captured_calls[0]
    assert isinstance(first["config"], GuiServerConfig)
    assert first["host"] == "0.0.0.0"
    assert first["port"] == 0
    assert first["auth_token_env"] == "TEST_GUI_TOK"
    assert first["allowed_hosts"] == ["localhost"]
    assert first["open_browser"] is False

    # 2. vpp demo --gui routes through run_gui_command -> serve_gui cleanly without TypeError
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    demo_db = tmp_path / "demo_gui.vpp.db"
    demo_out = tmp_path / "demo_gui_out"
    demo_args = get_args(["demo", "--db", str(demo_db), "--output-dir", str(demo_out), "--gui"])
    assert cmd_mod.run_demo_command(demo_args) == 0
    assert len(captured_calls) == 2
    second = captured_calls[1]
    assert isinstance(second["config"], GuiServerConfig)
    assert second["host"] == "127.0.0.1"
    assert second["port"] == 8787
    assert second["auth_token_env"] is None
    assert second["allowed_hosts"] is None
    assert second["open_browser"] is False


def test_pillar2_r4_aud_02_mcp_re_enrich_null_meta_ml_off_reasons_merge_and_legacy_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-AUD-02: MCP re-enrich preserves EPSS metadata on NULL intel_metadata_json, respects ml.mode=off, merges corroboration reasons, and handles legacy schemas."""
    from vulnparse_pin.mcp.handlers.diff_re_enrich import reconcile_post_enrichment_snapshots

    captured_rows: Dict[str, Dict[str, Any]] = {}
    orig_mcp_diff = tools_mod.DiffEngine

    def _make_spy(tag: str) -> Any:
        class _SpyDiff(orig_mcp_diff):
            def compare(self, base_run_id: Any = None, target_run_id: Any = None, **kwargs: Any) -> Any:
                cur = self.conn.execute(
                    """
                    SELECT UPPER(cve_id), epss_date, epss_model_version,
                           pre_kev_flag, pre_kev_score, pre_kev_reasons_json
                    FROM enrichment_snapshots
                    WHERE run_id = ?
                    """,
                    [target_run_id],
                )
                captured_rows[tag] = {
                    str(r[0]): {
                        "epss_date": r[1],
                        "epss_model_version": r[2],
                        "pre_kev_flag": bool(r[3]),
                        "pre_kev_score": r[4],
                        "pre_kev_reasons": json.loads(r[5]) if r[5] else [],
                    }
                    for r in cur.fetchall()
                }
                return super().compare(base_run_id, target_run_id, **kwargs)

        return _SpyDiff

    # (a) NULL runs.intel_metadata_json preserves snapshot epss_model_version & epss_date
    ws_null = tmp_path / "ws_null_meta"
    ws_null.mkdir()
    db_null = ws_null / ".vpp.db"
    with VppDatabase(db_null) as db:
        _seed_run_with_action(
            db,
            "run-null-meta",
            records=[_norm_record(cve="CVE-2025-8401", title="Null Intel Meta CVE", scanner_sig="nessus:8401", scanner_cvss_score=5.5)],
            enrichment_snapshots=[
                {
                    "cve_id": "CVE-2025-8401",
                    "cvss_score": 5.5,
                    "cvss_version": "3.1",
                    "cvss_provenance": "NVD",
                    "epss_score": 0.18,
                    "epss_percentile": 0.65,
                    "epss_date": "2026-09-10",
                    "epss_model_version": "v2025.09.10",
                    "in_kev": False,
                }
            ],
        )
        db.execute("UPDATE runs SET intel_metadata_json = NULL WHERE run_id = 'run-null-meta'")

    monkeypatch.setattr(tools_mod, "DiffEngine", _make_spy("null_meta"))
    disp_null = McpToolDispatcher(McpServerConfig(db_path=db_null, workspace_root=ws_null, allow_write=False))
    res_null = disp_null.call_tool("vpp_diff_and_drift", {"re_enrich": True})
    assert not res_null.get("isError", False), res_null
    null_row = captured_rows["null_meta"]["CVE-2025-8401"]
    assert null_row["epss_date"] == "2026-09-10"
    assert null_row["epss_model_version"] == "v2025.09.10"

    # (b) ml.mode="off" suppresses Pre-KEV restoration in MCP vpp_diff_and_drift(re_enrich=True)
    ws_off = tmp_path / "ws_ml_off"
    _copy_packaged_config_triplet(ws_off, ml_mode="off")
    db_off = ws_off / ".vpp.db"
    with VppDatabase(db_off) as db:
        _seed_run_with_action(
            db,
            "run-ml-off",
            records=[_norm_record(cve="CVE-2025-8402", title="ML Off CVE", scanner_sig="nessus:8402", scanner_cvss_score=5.5)],
            enrichment_snapshots=[
                {
                    "cve_id": "CVE-2025-8402",
                    "cvss_score": 5.5,
                    "cvss_version": "3.1",
                    "cvss_provenance": "NVD",
                    "epss_score": 0.18,
                    "epss_percentile": 0.65,
                    "epss_date": "2026-09-10",
                    "epss_model_version": "v2025.09.10",
                    "in_kev": False,
                    "pre_kev_flag": True,
                    "pre_kev_score": 0.88,
                    "pre_kev_reasons": ["epss_surge_7d"],
                }
            ],
        )

    monkeypatch.setattr(tools_mod, "DiffEngine", _make_spy("ml_off"))
    disp_off = McpToolDispatcher(McpServerConfig(db_path=db_off, workspace_root=ws_off, allow_write=False))
    res_off = disp_off.call_tool("vpp_diff_and_drift", {"re_enrich": True})
    assert not res_off.get("isError", False), res_off
    assert captured_rows["ml_off"]["CVE-2025-8402"]["pre_kev_flag"] is False

    # (c) pre_kev_reasons_json merges corroboration tokens instead of clobbering them
    with VppDatabase(":memory:") as db_mem:
        ensure_run(db_mem, "run-merge", vpp_version=__version__, profile="default", overwrite=True)
        upsert_enrichment_snapshots(
            db_mem,
            "run-merge",
            [
                {
                    "cve_id": "CVE-2025-8403",
                    "cvss_score": 5.5,
                    "cvss_provenance": "NVD",
                    "epss_score": 0.18,
                    "in_kev": False,
                    "pre_kev_flag": False,
                    "pre_kev_score": 0.40,
                    "pre_kev_reasons": ["vulncheck_kev_corroborated"],
                }
            ],
        )
        reconcile_post_enrichment_snapshots(
            db_mem,
            "run-merge",
            [
                {
                    "cve_id": "CVE-2025-8403",
                    "pre_kev_flag": True,
                    "pre_kev_score": 0.86,
                    "pre_kev_reasons_json": '["epss_surge_7d"]',
                }
            ],
            epss_local_present=False,
        )
        pk_flag, pk_score, pk_reasons_raw = db_mem.execute(
            "SELECT pre_kev_flag, pre_kev_score, pre_kev_reasons_json FROM enrichment_snapshots WHERE run_id = 'run-merge' AND cve_id = 'CVE-2025-8403'"
        ).fetchone()
        assert bool(pk_flag) is True
        assert pk_score == pytest.approx(0.86)
        merged_reasons = json.loads(pk_reasons_raw)
        assert "epss_surge_7d" in merged_reasons
        assert "vulncheck_kev_corroborated" in merged_reasons

    # (d) Legacy-schema enrichment_snapshots (missing v2.1/v2.2 columns) succeeds without BinderException
    with VppDatabase(":memory:") as db_leg:
        ensure_run(db_leg, "run-legacy-mcp", vpp_version=__version__, profile="default", overwrite=True)
        db_leg.execute("DROP TABLE enrichment_snapshots")
        db_leg.execute(
            """
            CREATE TABLE enrichment_snapshots (
                run_id VARCHAR NOT NULL,
                cve_id VARCHAR NOT NULL,
                cvss_score DOUBLE,
                cvss_vector VARCHAR,
                cvss_version VARCHAR,
                cvss_provenance VARCHAR,
                epss_score DOUBLE,
                epss_percentile DOUBLE,
                epss_model_version VARCHAR,
                epss_date VARCHAR,
                in_kev BOOLEAN,
                kev_date_added VARCHAR,
                kev_due_date VARCHAR,
                kev_ransomware VARCHAR,
                kev_required_action VARCHAR,
                verified_exploit BOOLEAN,
                heuristic_exploit_mention BOOLEAN,
                exploit_refs_json VARCHAR,
                ghsa_ids_json VARCHAR,
                osv_ids_json VARCHAR,
                enrichment_confidence DOUBLE,
                sources_json VARCHAR,
                PRIMARY KEY (run_id, cve_id)
            )
            """
        )
        db_leg.execute(
            """
            INSERT INTO enrichment_snapshots (
                run_id, cve_id, cvss_score, cvss_version, cvss_provenance,
                epss_score, epss_percentile, epss_model_version, epss_date,
                in_kev, verified_exploit, heuristic_exploit_mention,
                exploit_refs_json, ghsa_ids_json, osv_ids_json,
                enrichment_confidence, sources_json
            ) VALUES (
                'run-legacy-mcp', 'CVE-2025-8404', NULL, NULL, 'Missing',
                0.22, 0.70, NULL, NULL,
                FALSE, FALSE, FALSE, '[]', '[]', '[]', 0.5, '[]'
            )
            """
        )
        reconcile_post_enrichment_snapshots(
            db_leg,
            "run-legacy-mcp",
            [
                {
                    "cve_id": "CVE-2025-8404",
                    "cvss_score": 8.1,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    "cvss_version": "3.1",
                    "cvss_provenance": "NVD",
                    "epss_date": "2026-09-12",
                    "epss_model_version": "v2025.09.12",
                    "epss_delta_7d": 0.15,
                    "pre_kev_flag": True,
                    "pre_kev_score": 0.85,
                    "pre_kev_reasons_json": '["epss_surge_7d"]',
                    "ghsa_ids_json": '["GHSA-1234-5678-9012"]',
                }
            ],
            epss_local_present=False,
        )
        leg_row = db_leg.execute(
            """
            SELECT cvss_score, cvss_provenance, epss_date, epss_model_version, ghsa_ids_json
            FROM enrichment_snapshots
            WHERE run_id = 'run-legacy-mcp' AND cve_id = 'CVE-2025-8404'
            """
        ).fetchone()
        assert leg_row[0] == pytest.approx(8.1)
        assert leg_row[1] == "NVD"
        assert leg_row[2] == "2026-09-12"
        assert leg_row[3] == "v2025.09.12"
        assert json.loads(leg_row[4]) == ["GHSA-1234-5678-9012"]


# ------------------------------------------------------------------
# Pillar 3: Cross-Component Monkeypatch & Concurrency Boundaries (R4-07, R4-08, R4-09)
# ------------------------------------------------------------------


def test_pillar3_r4_07_facade_monkeypatch_interception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-07: Monkeypatching façade symbols on cli.commands & mcp.tools intercepts calls inside split submodules."""
    db_path = tmp_path / "r4_07_monkey.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-1", created_at_utc="2026-10-01T00:00:00Z")
        _seed_run_with_action(db, "run-2", created_at_utc="2026-10-02T00:00:00Z")

    hits: Dict[str, int] = {
        "cli_diff_engine": 0,
        "cli_populate": 0,
        "mcp_diff_engine": 0,
        "mcp_ledger_append": 0,
    }

    orig_cli_diff = cmd_mod.DiffEngine
    orig_cli_pop = cmd_mod.populate_enrichment_snapshots
    orig_mcp_diff = tools_mod.DiffEngine
    orig_mcp_ledger = tools_mod._append_rechained_ledger_events_to_db

    class _SpyCliDiffEngine(orig_cli_diff):
        def compare(self, *args: Any, **kwargs: Any) -> Any:
            hits["cli_diff_engine"] += 1
            return super().compare(*args, **kwargs)

    def _spy_cli_populate(*args: Any, **kwargs: Any) -> Any:
        hits["cli_populate"] += 1
        return orig_cli_pop(*args, **kwargs)

    class _SpyMcpDiffEngine(orig_mcp_diff):
        def compare(self, *args: Any, **kwargs: Any) -> Any:
            hits["mcp_diff_engine"] += 1
            return super().compare(*args, **kwargs)

    def _spy_mcp_ledger(*args: Any, **kwargs: Any) -> Any:
        hits["mcp_ledger_append"] += 1
        return orig_mcp_ledger(*args, **kwargs)

    # Patch ONLY the façade modules (strict R4-07 contract)
    monkeypatch.setattr(cmd_mod, "DiffEngine", _SpyCliDiffEngine)
    monkeypatch.setattr("vulnparse_pin.cli.commands.populate_enrichment_snapshots", _spy_cli_populate)
    monkeypatch.setattr(tools_mod, "DiffEngine", _SpyMcpDiffEngine)
    monkeypatch.setattr(tools_mod, "_append_rechained_ledger_events_to_db", _spy_mcp_ledger)

    # 1 & 2. CLI DiffEngine + populate_enrichment_snapshots via run_diff_command(--re-enrich)
    assert cmd_mod.run_diff_command(get_args(["diff", "--db", str(db_path), "--re-enrich"])) == 0
    assert hits["cli_diff_engine"] == 1
    assert hits["cli_populate"] == 1

    # 3. MCP DiffEngine via vpp_diff_and_drift
    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=tmp_path,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    diff_res = disp.call_tool("vpp_diff_and_drift", {"base_run_id": "run-1", "target_run_id": "run-2"})
    assert not diff_res.get("isError", False), diff_res
    assert hits["mcp_diff_engine"] == 1

    # 4. MCP _append_rechained_ledger_events_to_db via vpp_create_handoff
    hf_res = disp.call_tool("vpp_create_handoff", {"run_id": "run-2", "top_n": 1, "record_in_db": True})
    assert not hf_res.get("isError", False), hf_res
    assert hits["mcp_ledger_append"] >= 1


def test_pillar3_r4_aud_04_cli_facade_monkeypatch_pfh_merge_webhook_and_table_cols(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-AUD-04: Façade-only monkeypatching on vulnparse_pin.cli.commands intercepts PermFileHandler, merge_decisions_registries, validate_webhook_https_url, and _table_columns."""
    import vulnparse_pin.ui.gui_server as gui_server_mod

    db_path = tmp_path / "r4_aud04.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-aud04")

    assets_inline = tmp_path / "assets_inline.yaml"
    assets_inline.write_text(
        (
            "version: v2\n"
            "rules: []\n"
            "decisions:\n"
            "  - id: dec-inline-aud04\n"
            "    asset_pattern: \"*\"\n"
            "    cve_or_rule_id: CVE-2025-8001\n"
            "    status: deferred\n"
            "    rationale: Inline waiver verifying merge_decisions_registries facade hook\n"
        ),
        encoding="utf-8",
    )

    hits: Dict[str, int] = {
        "PermFileHandler": 0,
        "merge_decisions_registries": 0,
        "validate_webhook_https_url": 0,
        "_table_columns": 0,
    }

    orig_pfh = cmd_mod.PermFileHandler
    orig_merge = cmd_mod.merge_decisions_registries
    orig_table_cols = cmd_mod._table_columns

    class _SpyPermFileHandler(orig_pfh):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            hits["PermFileHandler"] += 1
            super().__init__(*args, **kwargs)

    def _spy_merge(*args: Any, **kwargs: Any) -> Any:
        hits["merge_decisions_registries"] += 1
        return orig_merge(*args, **kwargs)

    def _spy_validate_webhook(url: str) -> str:
        hits["validate_webhook_https_url"] += 1
        raise ValueError("spy-intercepted-webhook-url")

    def _spy_table_columns(*args: Any, **kwargs: Any) -> Any:
        hits["_table_columns"] += 1
        return orig_table_cols(*args, **kwargs)

    # Patch ONLY the façade module vulnparse_pin.cli.commands
    monkeypatch.setattr(cmd_mod, "PermFileHandler", _SpyPermFileHandler)
    monkeypatch.setattr(cmd_mod, "merge_decisions_registries", _spy_merge)
    monkeypatch.setattr(cmd_mod, "validate_webhook_https_url", _spy_validate_webhook)
    monkeypatch.setattr(cmd_mod, "_table_columns", _spy_table_columns)
    monkeypatch.setattr(gui_server_mod, "serve_gui", lambda *a, **kw: 0)

    # 1. PermFileHandler via run_gui_command
    assert cmd_mod.run_gui_command(get_args(["gui", "--db", str(db_path), "--no-open"])) == 0
    assert hits["PermFileHandler"] >= 1

    # 2. merge_decisions_registries via run_export_command with inline-decision assets.yaml
    out_md = tmp_path / "aud04_dossier.md"
    assert (
        cmd_mod.run_export_command(
            get_args(
                [
                    "export",
                    "--db",
                    str(db_path),
                    "--assets",
                    str(assets_inline),
                    "--format",
                    "dossier-md",
                    "-o",
                    str(out_md),
                ]
            )
        )
        == 0
    )
    assert hits["merge_decisions_registries"] >= 1

    # 3. validate_webhook_https_url via run_export_command handoff-json --webhook-url (no network I/O)
    with pytest.raises(VppError) as wh_exc:
        cmd_mod.run_export_command(
            get_args(
                [
                    "export",
                    "--db",
                    str(db_path),
                    "--format",
                    "handoff-json",
                    "--top",
                    "1",
                    "--webhook-url",
                    "https://hooks.example.test/vpp",
                ]
            )
        )
    assert wh_exc.value.exit_code == 2
    assert "spy-intercepted-webhook-url" in str(wh_exc.value)
    assert hits["validate_webhook_https_url"] == 1

    # 4. _table_columns via run_diff_command(--re-enrich)
    assert cmd_mod.run_diff_command(get_args(["diff", "--db", str(db_path), "--re-enrich"])) == 0
    assert hits["_table_columns"] >= 1


def test_pillar3_r4_08_multithreaded_mcp_stdout_isolation_and_no_deadlock(tmp_path: Path) -> None:
    """R4-08: Parallel call_tool() across 2+ distinct McpToolDispatcher instances never corrupts sys.stdout or deadlocks."""
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()
    db_a = ws_a / ".vpp.db"
    db_b = ws_b / ".vpp.db"
    with VppDatabase(db_a) as db:
        _seed_run_with_action(db, "run-a")
    with VppDatabase(db_b) as db:
        _seed_run_with_action(db, "run-b")

    disp_a = McpToolDispatcher(McpServerConfig(db_path=db_a, workspace_root=ws_a, allow_write=False))
    disp_b = McpToolDispatcher(McpServerConfig(db_path=db_b, workspace_root=ws_b, allow_write=False))

    orig_stdout = sys.stdout
    worker_count = 8
    iterations_per_worker = 4
    barrier = threading.Barrier(worker_count)

    def _worker(idx: int) -> List[bool]:
        disp = disp_a if idx % 2 == 0 else disp_b
        barrier.wait(timeout=5.0)
        outcomes: List[bool] = []
        for step in range(iterations_per_worker):
            if step % 2 == 0:
                res = disp.call_tool("vpp_run_overview", {})
            else:
                res = disp.call_tool("vpp_query_findings", {"limit": 5})
            outcomes.append(bool(res.get("isError", False)))
        return outcomes

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [pool.submit(_worker, i) for i in range(worker_count)]
        for fut in futures:
            errs = fut.result(timeout=20.0)
            assert errs == [False] * iterations_per_worker

    assert sys.stdout is orig_stdout, "sys.stdout identity was corrupted after concurrent MCP calls"


def test_pillar3_r4_09_mcp_scan_and_diff_workspace_config_sqlite_pfh_and_assets(tmp_path: Path) -> None:
    """R4-09: vpp_scan_and_diff hashes workspace config triplet, rejects tampered SQLite cache, honors custom pfh, and fails closed on missing/broken assets_path."""
    ws_dir = tmp_path / "r4_09_ws"
    ws_dir.mkdir()
    db_path = ws_dir / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-base")

    ws_cfg = _copy_packaged_config_triplet(ws_dir, comment_tag="r4-09-custom-workspace-config-triplet")
    expected_cfg_sha = f"sha256:{hashlib.sha256(ws_cfg.read_bytes()).hexdigest()}"

    scan_file = ws_dir / "ws_scan.sarif"
    scan_file.write_text(json.dumps(_minimal_sarif("CVE-2025-8301", msg="R4-09 workspace scan")), encoding="utf-8")

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws_dir,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )

    # 1. Workspace-scoped config triplet -> exact runs.config_sha256 match
    scan_res = disp.call_tool("vpp_scan_and_diff", {"inputs": ["ws_scan.sarif"], "baseline_run_id": "run-base"})
    assert not scan_res.get("isError", False), scan_res
    new_run_id = scan_res["structuredContent"]["run_id"]
    with VppDatabase(db_path, read_only=True) as db:
        row = db.execute("SELECT config_sha256 FROM runs WHERE run_id = ?", [new_run_id]).fetchone()
    assert row is not None and row[0] == expected_cfg_sha

    # 2. Tampered workspace SQLite cache fails closed
    bad_sqlite = ws_dir / "nvd_cache.sqlite3"
    bad_sqlite.write_bytes(b"corrupted-unsigned-sqlite-payload")
    tamper_res = disp.call_tool("vpp_scan_and_diff", {"inputs": ["ws_scan.sarif"]})
    assert tamper_res.get("isError") is True
    bad_sqlite.unlink()

    # 3. Custom pfh is respected (allows inside allowed_dir, rejects outside allowed_dir)
    allowed_dir = ws_dir / "allowed_scans"
    disallowed_dir = ws_dir / "disallowed_scans"
    allowed_dir.mkdir()
    disallowed_dir.mkdir()
    ok_scan = allowed_dir / "ok.sarif"
    blocked_scan = disallowed_dir / "blocked.sarif"
    ok_scan.write_text(json.dumps(_minimal_sarif("CVE-2025-8302", msg="Allowed scan")), encoding="utf-8")
    blocked_scan.write_text(json.dumps(_minimal_sarif("CVE-2025-8303", msg="Blocked scan")), encoding="utf-8")

    custom_pfh = PermFileHandler(
        logger=logging.getLogger("test.r4_09.custom_pfh"),
        root_dir=allowed_dir,
        allowed_roots=[allowed_dir],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )
    disp_custom = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws_dir,
            pfh=custom_pfh,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    ok_res = disp_custom.call_tool("vpp_scan_and_diff", {"inputs": [str(ok_scan)]})
    assert not ok_res.get("isError", False), ok_res
    blk_res = disp_custom.call_tool("vpp_scan_and_diff", {"inputs": [str(blocked_scan)]})
    assert blk_res.get("isError") is True

    # 4. Missing explicit config.assets_path fails closed
    missing_assets = ws_dir / "missing_assets.yaml"
    disp_missing_assets = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws_dir,
            assets_path=missing_assets,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    with pytest.raises(FilePathError):
        disp_missing_assets._resolve_existing_assets_path()
    miss_res = disp_missing_assets.call_tool("vpp_scan_and_diff", {"inputs": ["ws_scan.sarif"]})
    assert miss_res.get("isError") is True

    # 5. Broken-symlink explicit config.assets_path fails closed (both default and relaxed symlink flag)
    broken_assets = ws_dir / "broken_assets.yaml"
    broken_assets.symlink_to(ws_dir / "nonexistent_assets_target.yaml")
    with pytest.raises((ValueError, FilePathError)):
        McpToolDispatcher(
            McpServerConfig(
                db_path=db_path,
                workspace_root=ws_dir,
                assets_path=broken_assets,
                allow_write=True,
                mcp_scopes=VALID_MCP_SCOPES,
            )
        )
    disp_broken_relaxed = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws_dir,
            assets_path=broken_assets,
            forbid_symlinks_read=False,
            forbid_symlinks_write=False,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )
    with pytest.raises(FilePathError):
        disp_broken_relaxed._resolve_existing_assets_path()
    brk_res = disp_broken_relaxed.call_tool("vpp_scan_and_diff", {"inputs": ["ws_scan.sarif"]})
    assert brk_res.get("isError") is True


# ------------------------------------------------------------------
# Pillar 4: Adversarial Supply-Chain, Symlink & Protected-Config Gates
# (R4-01..R4-05, R4-11, R4-12, R4-13)
# ------------------------------------------------------------------


def test_pillar4_ci_templates_supply_chain_permissions_cache_and_pr_script_audit(tmp_path: Path) -> None:
    """R4-01..R4-05 & R4-12: Static and JS runtime security audit across all 4 examples/ci/*.yml templates."""
    expected_pip_pin = f"vulnparse-pin=={__version__}"
    expected_ghcr_ref = f"ghcr.io/qt-ashley/vulnparse-pin:{__version__}"
    node_bin = shutil.which("node")

    for fname in _ALL_CI_TEMPLATES:
        fpath = CI_DIR / fname
        text = fpath.read_text(encoding="utf-8")
        doc = _YAML.load(text)

        if os.name == "posix":
            assert stat.S_IMODE(fpath.stat().st_mode) == 0o644, f"{fname} must be 0o644"

        # R4-01 / R4-02 / R4-04 common supply-chain bans
        assert not _PIPE_TO_SHELL_RE.search(text), f"Pipe-to-shell found in {fname}"
        assert not _RAW_MAIN_URL_RE.search(text), f"Floating raw.githubusercontent.com/.../main/ URL in {fname}"
        assert "apt-get install" not in text, f"Unpinned apt-get install found in {fname}"
        assert "--upgrade pip" not in text, f"Floating pip self-upgrade found in {fname}"
        assert "pull_request_target" not in text, f"Forbidden pull_request_target in {fname}"
        assert ".cache/pip" not in text, f"Mixed .cache/pip cache path found in {fname}"
        assert expected_pip_pin in text, f"Missing exact pin {expected_pip_pin!r} in {fname}"
        assert "--no-cache-dir" in text, f"Missing --no-cache-dir in {fname}"
        assert "--require-hashes" in text, f"Missing --require-hashes guidance in {fname}"
        assert expected_ghcr_ref in text, f"Missing container reference {expected_ghcr_ref!r} in {fname}"
        assert "--re-enrich" in text, f"Missing cold 1-run --re-enrich handling in {fname}"

        if fname in _GHA_TEMPLATES:
            # R4-03: Least-privilege root & job permissions, persist-credentials: false, zero ${{ in run:
            assert doc.get("permissions") == {}, f"{fname} must set top-level permissions: {{}}"
            on_block = doc.get("on") or {}
            assert "pull_request" in on_block and "pull_request_target" not in on_block

            for job_id, job_cfg in (doc.get("jobs") or {}).items():
                job_perms = job_cfg.get("permissions")
                assert isinstance(job_perms, dict) and job_perms != "write-all", (
                    f"{fname}:{job_id} must declare explicit minimal job permissions"
                )
                assert set(job_perms.keys()).issubset({"contents", "pull-requests"})
                assert job_perms.get("contents") == "read"

                steps = job_cfg.get("steps") or []
                checkout_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
                assert checkout_steps, f"{fname}:{job_id} missing checkout step"
                for cs in checkout_steps:
                    assert (cs.get("with") or {}).get("persist-credentials") is False

                for step in steps:
                    if "uses" in step:
                        uses_ref = str(step["uses"])
                        assert _PINNED_SHA_USES_RE.fullmatch(uses_ref), (
                            f"Unpinned action in {fname}: {uses_ref!r}"
                        )
                    if "run" in step:
                        run_body = str(step["run"])
                        assert "${{" not in run_body, (
                            f"Raw GitHub expression interpolation in run: of {fname}:{step.get('name')!r}"
                        )
                        if "docker run" in run_body:
                            assert _OCI_DIGEST_RE.search(run_body), f"Unpinned docker run image in {fname}"
                            assert "--read-only" in run_body and "--cap-drop=ALL" in run_body

                # R4-05: Branch-scoped .vpp.db cache ONLY (no bare vpp-db- catch-all)
                cache_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/cache@")]
                assert cache_steps, f"{fname}:{job_id} missing cache step"
                for cache_s in cache_steps:
                    with_cfg = cache_s.get("with") or {}
                    assert with_cfg.get("path") == ".vpp.db"
                    rk_lines = [ln.strip() for ln in str(with_cfg.get("restore-keys") or "").splitlines() if ln.strip()]
                    assert rk_lines and all(ln != "vpp-db-" for ln in rk_lines), (
                        f"Catch-all vpp-db- restore-key present in {fname}: {rk_lines}"
                    )

                # R4-03: Bounded $GITHUB_STEP_SUMMARY step for fork PR visibility
                summary_steps = [s for s in steps if "GITHUB_STEP_SUMMARY" in str(s.get("run", ""))]
                assert summary_steps, f"{fname}:{job_id} missing GITHUB_STEP_SUMMARY step"

                # R4-03 & R4-12: Fork PR guard + paginated bot-only comment update + <= 65536 truncation
                gh_script_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/github-script@")]
                assert gh_script_steps, f"{fname}:{job_id} missing actions/github-script step"
                for gs in gh_script_steps:
                    cond = str(gs.get("if") or "")
                    assert "github.event.pull_request.head.repo.fork == false" in cond
                    assert "always()" in cond and "github.event_name == 'pull_request'" in cond
                    js_code = str((gs.get("with") or {}).get("script") or "")
                    assert "github.paginate(github.rest.issues.listComments" in js_code
                    assert "per_page: 100" in js_code
                    assert "c.user.login === 'github-actions[bot]'" in js_code
                    assert "65536" in js_code and "65000" in js_code

                    if node_bin:
                        work = tmp_path / f"js_check_{fname}"
                        (work / "out").mkdir(parents=True, exist_ok=True)
                        (work / "out" / "pr_comment.md").write_text("Z" * 70000, encoding="utf-8")
                        wrapped = (
                            f"async function run(github, context, core) {{\n{js_code}\n}}\n"
                            "(async () => {\n"
                            "  const updated = [];\n"
                            "  const github = {\n"
                            "    paginate: async () => [\n"
                            "      { id: 10, user: { login: 'external-attacker' }, body: '<!-- vpp-diff-report --><!-- vpp-closed-loop-report -->' },\n"
                            "      { id: 20, user: { login: 'github-actions[bot]' }, body: '<!-- vpp-diff-report --><!-- vpp-closed-loop-report -->' }\n"
                            "    ],\n"
                            "    rest: { issues: { listComments: () => {}, updateComment: async (p) => updated.push(p), createComment: async () => { throw new Error('should update'); } } }\n"
                            "  };\n"
                            "  const core = { warning: () => {} };\n"
                            "  await run(github, { repo: { owner: 'o', repo: 'r' }, issue: { number: 7 } }, core);\n"
                            "  if (updated.length !== 1 || updated[0].comment_id !== 20) throw new Error('wrong comment target');\n"
                            "  if (updated[0].body.length > 65536) throw new Error('body exceeds 65536');\n"
                            "})();\n"
                        )
                        proc_js = subprocess.run(
                            [node_bin, "-e", wrapped],
                            cwd=str(work),
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        assert proc_js.returncode == 0, f"JS runtime audit failed for {fname}: {proc_js.stderr}"

        else:
            # GitLab CI checks (R4-01, R4-02, R4-05)
            assert "trivy_scan" in doc, f"Missing dedicated trivy_scan job in {fname}"
            comment_lines = "\n".join(ln for ln in text.splitlines() if ln.lstrip().startswith("#"))
            assert 'entrypoint: [""]' in comment_lines, (
                f"{fname} container drop-in comment must show entrypoint: [\"\"] to override Dockerfile ENTRYPOINT"
            )
            assert "before_script" in comment_lines, (
                f"{fname} container drop-in comment must note removing before_script pip install"
            )
            for job_id, job_cfg in doc.items():
                if not isinstance(job_cfg, dict) or "image" not in job_cfg:
                    continue
                img = job_cfg["image"]
                img_name = img["name"] if isinstance(img, dict) else str(img)
                assert _OCI_DIGEST_RE.search(img_name), f"Unpinned GitLab image in {fname}:{job_id}: {img_name!r}"

            gate_job_name = next(k for k in doc if k.startswith("vpp_") and isinstance(doc[k], dict))
            gate_job = doc[gate_job_name]
            assert "trivy_scan" in (gate_job.get("needs") or [])
            cache_cfg = gate_job.get("cache") or {}
            assert cache_cfg.get("paths") == [".vpp.db"]
            assert cache_cfg.get("key") == "vpp-db-$CI_DEFAULT_BRANCH"
            assert "fallback_keys" not in cache_cfg
            assert (gate_job.get("variables") or {}).get("VPP_DB_CACHE_POLICY") == "pull"

            rules = gate_job.get("rules") or []
            push_rules = [r for r in rules if (r.get("variables") or {}).get("VPP_DB_CACHE_POLICY") == "pull-push"]
            assert len(push_rules) == 1, f"Expected exactly 1 default-branch pull-push rule in {fname}"
            assert "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH" in str(push_rules[0].get("if") or "")
            mr_rules = [r for r in rules if "merge_request_event" in str(r.get("if") or "")]
            assert mr_rules and all(
                (r.get("variables") or {}).get("VPP_DB_CACHE_POLICY") == "pull" for r in mr_rules
            )


def test_pillar4_r4_11_run_mcp_command_rejects_outside_symlink_assets_with_allow_symlinks_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-11: run_mcp_command with --allow-symlinks-read rejects symlinked --assets outside workspace before expanding mcp_pfh_roots."""
    ws_dir = tmp_path / "mcp_ws"
    outside_dir = tmp_path / "outside_secret"
    ws_dir.mkdir()
    outside_dir.mkdir()

    db_path = ws_dir / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-mcp-sym")

    outside_assets = outside_dir / "outside_assets.yaml"
    outside_assets.write_text("version: v2\nrules: []\n", encoding="utf-8")
    symlink_assets = ws_dir / "assets_link.yaml"
    symlink_assets.symlink_to(outside_assets)

    server_invoked = {"called": False}

    def _forbid_serve(*args: Any, **kwargs: Any) -> int:
        server_invoked["called"] = True
        return 0

    monkeypatch.setattr(mcp_server_mod, "serve_http", _forbid_serve)
    monkeypatch.setattr(mcp_server_mod.VppMcpServer, "serve_stdio", _forbid_serve)

    args = get_args(
        [
            "mcp",
            "--db",
            str(db_path),
            "--assets",
            str(symlink_assets),
            "--allow-symlinks-read",
        ]
    )
    with pytest.raises(VppError) as exc_info:
        cmd_mod.run_mcp_command(args)
    assert exc_info.value.exit_code == 1
    assert server_invoked["called"] is False


def test_pillar4_r4_13_mcp_portable_without_workspace_root_blocks_protected_config_overwrites(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-13: portable=True, workspace_root=None MCP writes targeting portable config scoring.json / tn_triage.json fail closed with FilePathError."""
    portable_dir = tmp_path / "portable_cwd"
    portable_dir.mkdir()
    monkeypatch.chdir(portable_dir)

    db_path = portable_dir / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-port-1")

    portable_cfg_dir = AppPaths.resolve(portable=True).config_dir
    portable_cfg_dir.mkdir(parents=True, exist_ok=True)
    sentinels: Dict[Path, str] = {}
    for protected_name in ("scoring.json", "tn_triage.json"):
        p = portable_cfg_dir / protected_name
        sentinel_content = json.dumps({"sentinel": protected_name}) + "\n"
        p.write_text(sentinel_content, encoding="utf-8")
        sentinels[p] = sentinel_content

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=None,
            portable=True,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )

    # Control: benign export inside portable_dir succeeds (proves failure below is strictly the protected-file gate)
    benign_out = portable_dir / "benign_export.json"
    ok_exp = disp.call_tool("vpp_export_dossier", {"output_path": str(benign_out), "format": "json"})
    assert not ok_exp.get("isError", False), ok_exp
    assert benign_out.is_file()

    for target_path, orig_content in sentinels.items():
        # 1. vpp_export_dossier direct FilePathError + call_tool fail-closed
        with pytest.raises(FilePathError):
            disp._tools["vpp_export_dossier"].handler({"output_path": str(target_path), "format": "json"})
        res_exp = disp.call_tool("vpp_export_dossier", {"output_path": str(target_path), "format": "json"})
        assert res_exp.get("isError") is True

        # 2. vpp_create_handoff direct FilePathError + call_tool fail-closed
        with pytest.raises(FilePathError):
            disp._tools["vpp_create_handoff"].handler(
                {"output_path": str(target_path), "top_n": 1, "record_in_db": False}
            )
        res_hf = disp.call_tool(
            "vpp_create_handoff",
            {"output_path": str(target_path), "top_n": 1, "record_in_db": False},
        )
        assert res_hf.get("isError") is True

        assert target_path.read_text(encoding="utf-8") == orig_content


def test_pillar4_r4_aud_03_gha_templates_clean_out_gate_outcomes_and_block_symlinks(tmp_path: Path) -> None:
    """R4-AUD-03: CI templates wipe out/ upfront, gate always() steps on step outcomes, and reject symlinked reports via lstat."""
    node_bin = shutil.which("node")

    # GitLab templates also clean $VPP_OUT_DIR upfront for symmetry
    for gl_name in _GITLAB_TEMPLATES:
        gl_text = (CI_DIR / gl_name).read_text(encoding="utf-8")
        assert 'rm -rf "$VPP_OUT_DIR" && mkdir -p "$VPP_OUT_DIR"' in gl_text, (
            f"{gl_name} must clean $VPP_OUT_DIR before running"
        )

    for gha_name in _GHA_TEMPLATES:
        doc = _YAML.load((CI_DIR / gha_name).read_text(encoding="utf-8"))
        job_cfg = next(iter((doc.get("jobs") or {}).values()))
        steps = job_cfg.get("steps") or []

        # 1. Clean out/ runs strictly BEFORE Install VulnParse-Pin
        clean_idx = next(
            (i for i, s in enumerate(steps) if "rm -rf out && mkdir -p out" in str(s.get("run", ""))),
            None,
        )
        install_idx = next(
            (i for i, s in enumerate(steps) if "Install VulnParse-Pin" in str(s.get("name", ""))),
            None,
        )
        assert clean_idx is not None and install_idx is not None and clean_idx < install_idx, (
            f"{gha_name} must clean out/ before Install VulnParse-Pin (clean={clean_idx}, install={install_idx})"
        )

        # 2. Explicit step id: vpp_diff (and shadow_audit in closed-loop template)
        step_ids = {s.get("id") for s in steps if s.get("id")}
        assert "vpp_diff" in step_ids, f"{gha_name} missing id: vpp_diff"
        if "closed-loop" in gha_name:
            assert "shadow_audit" in step_ids, f"{gha_name} missing id: shadow_audit"

        # 3. PR comment step gated on steps.vpp_diff.outcome != 'skipped', deleted-fork null guard, and lstatSync
        pr_step = next(s for s in steps if str(s.get("uses", "")).startswith("actions/github-script@"))
        pr_if = str(pr_step.get("if") or "")
        assert "steps.vpp_diff.outcome != 'skipped'" in pr_if
        assert (
            "github.event.pull_request.head.repo != null && github.event.pull_request.head.repo.fork == false"
            in pr_if
        ), f"{gha_name} missing deleted-fork null guard in PR comment if: {pr_if!r}"
        js_code = str((pr_step.get("with") or {}).get("script") or "")
        assert "lstatSync" in js_code and "isSymbolicLink" in js_code

        # 4. Step Summary step passes outcomes via env: (zero ${{ in run:) and uses os.lstat + S_ISREG
        sum_step = next(s for s in steps if "GITHUB_STEP_SUMMARY" in str(s.get("run", "")))
        sum_env = sum_step.get("env") or {}
        assert sum_env.get("VPP_DIFF_OUTCOME") == "${{ steps.vpp_diff.outcome }}"
        if "closed-loop" in gha_name:
            assert sum_env.get("SHADOW_AUDIT_OUTCOME") == "${{ steps.shadow_audit.outcome }}"
        sum_run = str(sum_step["run"])
        assert "${{" not in sum_run
        assert "os.lstat" in sum_run and "S_ISREG" in sum_run

        # 5. Live adversarial test: pre-committed symlinks out/pr_comment.md & out/inventory_audit.md -> /etc/hosts
        sym_target = Path("/etc/hosts") if Path("/etc/hosts").exists() else (tmp_path / "secret_target.txt")
        if not sym_target.exists():
            sym_target.write_text("SECRET_HOST_CONTENT\n", encoding="utf-8")

        sym_work = tmp_path / f"sym_files_{gha_name}"
        (sym_work / "out").mkdir(parents=True)
        (sym_work / "out" / "pr_comment.md").symlink_to(sym_target)
        (sym_work / "out" / "inventory_audit.md").symlink_to(sym_target)

        summary_file = tmp_path / f"summary_sym_{gha_name}.md"
        patched_sum = sum_run.replace("python ", f'"{sys.executable}" ')
        env_fail = dict(
            os.environ,
            GITHUB_STEP_SUMMARY=str(summary_file),
            VPP_DIFF_OUTCOME="failure",
            SHADOW_AUDIT_OUTCOME="failure",
        )
        proc_sym = subprocess.run(
            ["bash", "-c", patched_sum],
            cwd=str(sym_work),
            env=env_fail,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_sym.returncode == 0, proc_sym.stderr
        assert (not summary_file.exists()) or summary_file.read_text(encoding="utf-8") == "", (
            f"Step Summary exfiltrated symlink target in {gha_name}!"
        )

        # 6. Live adversarial test: skipped outcome suppresses even a regular pre-committed file
        skip_work = tmp_path / f"skipped_{gha_name}"
        (skip_work / "out").mkdir(parents=True)
        (skip_work / "out" / "pr_comment.md").write_text("SPOOFED_PR_COMMENT\n", encoding="utf-8")
        (skip_work / "out" / "inventory_audit.md").write_text("SPOOFED_AUDIT\n", encoding="utf-8")
        summary_skip = tmp_path / f"summary_skip_{gha_name}.md"
        env_skip = dict(
            os.environ,
            GITHUB_STEP_SUMMARY=str(summary_skip),
            VPP_DIFF_OUTCOME="skipped",
            SHADOW_AUDIT_OUTCOME="skipped",
        )
        proc_skip = subprocess.run(
            ["bash", "-c", patched_sum],
            cwd=str(skip_work),
            env=env_skip,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_skip.returncode == 0, proc_skip.stderr
        assert (not summary_skip.exists()) or summary_skip.read_text(encoding="utf-8") == "", (
            f"Step Summary leaked pre-committed files when outcomes were skipped in {gha_name}!"
        )

        # 7. Live adversarial test: symlinked out/ directory itself is rejected
        dir_sym_work = tmp_path / f"sym_dir_{gha_name}"
        dir_sym_work.mkdir()
        (dir_sym_work / "out").symlink_to(sym_target.parent)
        summary_dir_sym = tmp_path / f"summary_dir_sym_{gha_name}.md"
        proc_dir_sym = subprocess.run(
            ["bash", "-c", patched_sum],
            cwd=str(dir_sym_work),
            env=dict(env_fail, GITHUB_STEP_SUMMARY=str(summary_dir_sym)),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_dir_sym.returncode == 0, proc_dir_sym.stderr
        assert (not summary_dir_sym.exists()) or summary_dir_sym.read_text(encoding="utf-8") == ""

        # 8. Live JS adversarial test (file symlink AND directory symlink) via node
        if node_bin:
            js_harness = (
                f"async function run(github, context, core) {{\n{js_code}\n}}\n"
                "(async () => {\n"
                "  let apiCalls = 0;\n"
                "  const warnings = [];\n"
                "  const github = {\n"
                "    paginate: async () => { apiCalls++; return []; },\n"
                "    rest: { issues: { listComments: () => {}, updateComment: async () => { apiCalls++; }, createComment: async () => { apiCalls++; } } }\n"
                "  };\n"
                "  const core = { warning: (m) => warnings.push(String(m)) };\n"
                "  await run(github, { repo: { owner: 'o', repo: 'r' }, issue: { number: 1 } }, core);\n"
                "  if (apiCalls !== 0) throw new Error('JS script made GitHub API call on symlinked report!');\n"
                "})();\n"
            )
            for test_cwd in (sym_work, dir_sym_work):
                proc_js = subprocess.run(
                    [node_bin, "-e", js_harness],
                    cwd=str(test_cwd),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert proc_js.returncode == 0, (
                    f"JS symlink rejection failed for {gha_name} in {test_cwd.name}: {proc_js.stderr}"
                )


def test_pillar4_r4_13_portable_false_and_yaml_dir_target_pfh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-13 & _make_yaml_target_pfh: portable=False blocks <cwd>/data/versions/<ver>/config/{scoring,tn_triage}.json and nonexistent decisions.d classifies as dir_target."""
    work_cwd = tmp_path / "non_portable_cwd"
    work_cwd.mkdir()
    monkeypatch.chdir(work_cwd)

    db_path = work_cwd / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-nonport-1")

    cwd_cfg_dir = work_cwd / "data" / "versions" / __version__ / "config"
    cwd_cfg_dir.mkdir(parents=True, exist_ok=True)
    sentinels: Dict[Path, str] = {}
    for protected_name in ("scoring.json", "tn_triage.json"):
        p = cwd_cfg_dir / protected_name
        sentinel_content = json.dumps({"sentinel": protected_name, "mode": "portable_false"}) + "\n"
        p.write_text(sentinel_content, encoding="utf-8")
        sentinels[p] = sentinel_content

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=None,
            portable=False,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )

    # Control: benign file inside work_cwd succeeds
    benign_out = work_cwd / "benign_nonport.json"
    ok_exp = disp.call_tool("vpp_export_dossier", {"output_path": str(benign_out), "format": "json"})
    assert not ok_exp.get("isError", False), ok_exp
    assert benign_out.is_file()

    for target_path, orig_content in sentinels.items():
        with pytest.raises(FilePathError):
            disp._tools["vpp_export_dossier"].handler({"output_path": str(target_path), "format": "json"})
        assert disp.call_tool("vpp_export_dossier", {"output_path": str(target_path), "format": "json"}).get("isError") is True

        with pytest.raises(FilePathError):
            disp._tools["vpp_create_handoff"].handler(
                {"output_path": str(target_path), "top_n": 1, "record_in_db": False}
            )
        assert (
            disp.call_tool(
                "vpp_create_handoff",
                {"output_path": str(target_path), "top_n": 1, "record_in_db": False},
            ).get("isError")
            is True
        )
        assert target_path.read_text(encoding="utf-8") == orig_content

    # _make_yaml_target_pfh classifies nonexistent decisions.d in dir_targets (not file targets)
    nonexistent_dir = work_cwd / "decisions.d"
    assert not nonexistent_dir.exists()
    yaml_pfh = tools_mod._make_yaml_target_pfh(nonexistent_dir, base_pfh=disp.pfh)
    norm_dir = disp.pfh.normalize(nonexistent_dir)
    assert norm_dir in yaml_pfh._exact_dirs
    assert norm_dir not in yaml_pfh._exact_targets
    assert yaml_pfh.is_authorized_path(nonexistent_dir / "01-waiver.yaml") is True


def test_pillar2_re_enrich_rejects_nan_and_inf_epss_velocity_writeback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI & MCP --re-enrich never write NaN/Inf epss_delta_7d or epss_slope back into enrichment_snapshots."""
    db_path = tmp_path / "nan_inf_velocity.vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(
            db,
            "run-nan-inf",
            records=[_norm_record(cve="CVE-2025-8501", title="NaN Velocity CVE", scanner_sig="nessus:8501", scanner_cvss_score=5.5)],
            enrichment_snapshots=[
                {
                    "cve_id": "CVE-2025-8501",
                    "cvss_score": 5.5,
                    "cvss_version": "3.1",
                    "cvss_provenance": "NVD",
                    "epss_score": 0.18,
                    "epss_percentile": 0.65,
                    "epss_date": "2026-09-01",
                    "epss_model_version": "v2025.03.14",
                    "in_kev": False,
                }
            ],
        )
        db.execute(
            """
            UPDATE enrichment_snapshots
            SET epss_delta_7d = CAST('NaN' AS DOUBLE),
                epss_slope = CAST('Infinity' AS DOUBLE)
            WHERE run_id = 'run-nan-inf' AND cve_id = 'CVE-2025-8501'
            """
        )

    observed: Dict[str, Tuple[Any, Any]] = {}

    def _make_vel_spy(tag: str, base_cls: Any) -> Any:
        class _VelSpyDiff(base_cls):
            def compare(self, base_run_id: Any = None, target_run_id: Any = None, **kwargs: Any) -> Any:
                row = self.conn.execute(
                    "SELECT epss_delta_7d, epss_slope FROM enrichment_snapshots WHERE run_id = ? AND UPPER(cve_id) = 'CVE-2025-8501'",
                    [target_run_id],
                ).fetchone()
                observed[tag] = (row[0], row[1]) if row is not None else (None, None)
                return super().compare(base_run_id, target_run_id, **kwargs)

        return _VelSpyDiff

    monkeypatch.setattr(cmd_mod, "DiffEngine", _make_vel_spy("cli", cmd_mod.DiffEngine))
    monkeypatch.setattr(tools_mod, "DiffEngine", _make_vel_spy("mcp", tools_mod.DiffEngine))

    assert cmd_mod.run_diff_command(get_args(["diff", "--db", str(db_path), "--re-enrich"])) == 0
    disp = McpToolDispatcher(McpServerConfig(db_path=db_path, workspace_root=tmp_path, allow_write=False))
    mcp_res = disp.call_tool("vpp_diff_and_drift", {"re_enrich": True})
    assert not mcp_res.get("isError", False), mcp_res

    for surface in ("cli", "mcp"):
        assert surface in observed
        d7, slope = observed[surface]
        assert d7 is None or math.isfinite(float(d7)), f"{surface} wrote non-finite epss_delta_7d={d7!r}"
        assert slope is None or math.isfinite(float(slope)), f"{surface} wrote non-finite epss_slope={slope!r}"


def test_pillar3_mcp_create_handoff_db_rollback_restores_prev_handoff_row(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """vpp_create_handoff restores a preexisting remediation_handoffs row atomically in a single transaction on post-save failure."""
    ws_dir = tmp_path / "handoff_rb_ws"
    ws_dir.mkdir()
    db_path = ws_dir / ".vpp.db"
    with VppDatabase(db_path) as db:
        _seed_run_with_action(db, "run-rb")

    disp = McpToolDispatcher(
        McpServerConfig(
            db_path=db_path,
            workspace_root=ws_dir,
            allow_write=True,
            mcp_scopes=VALID_MCP_SCOPES,
        )
    )

    first_res = disp.call_tool("vpp_create_handoff", {"run_id": "run-rb", "top_n": 1, "record_in_db": True})
    assert not first_res.get("isError", False), first_res
    handoff_id = first_res["structuredContent"]["handoff_id"]

    # Stamp a distinct bundle_path marker on the prior persisted handoff row
    with VppDatabase(db_path, read_only=False) as db:
        db.execute(
            "UPDATE remediation_handoffs SET bundle_path = ? WHERE run_id = 'run-rb' AND handoff_id = ?",
            ["prior/verified/bundle/marker", handoff_id],
        )
        before_row = db.execute(
            "SELECT handoff_id, bundle_path, payload_sha256, metadata_json FROM remediation_handoffs WHERE run_id = 'run-rb' AND handoff_id = ?",
            [handoff_id],
        ).fetchone()
        before_ledger_cnt = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-rb'"
        ).fetchone()[0]
    assert before_row is not None and before_row[1] == "prior/verified/bundle/marker"

    def _fail_ledger_append(*args: Any, **kwargs: Any) -> int:
        raise RuntimeError("injected-post-save-failure")

    monkeypatch.setattr(tools_mod, "_append_rechained_ledger_events_to_db", _fail_ledger_append)
    failed_out = ws_dir / "failed_handoff.json"
    second_res = disp.call_tool(
        "vpp_create_handoff",
        {
            "run_id": "run-rb",
            "top_n": 1,
            "record_in_db": True,
            "output_path": str(failed_out),
        },
    )
    assert second_res.get("isError") is True
    assert not failed_out.exists()

    with VppDatabase(db_path, read_only=True) as db:
        after_row = db.execute(
            "SELECT handoff_id, bundle_path, payload_sha256, metadata_json FROM remediation_handoffs WHERE run_id = 'run-rb' AND handoff_id = ?",
            [handoff_id],
        ).fetchone()
        after_ledger_cnt = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'run-rb'"
        ).fetchone()[0]
    assert after_row == before_row, f"Prior handoff row not restored: before={before_row} after={after_row}"
    assert after_ledger_cnt == before_ledger_cnt
